"""What the dashboard says for a given check history. Synthetic rows only; nothing is probed or sent."""
import asyncio
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from html import unescape
from importlib.util import find_spec
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from jinja2 import Environment, FileSystemLoader, select_autoescape

# Same arguments as main.py; the last three tests go through main.dashboard() itself.
TEMPLATES = Environment(loader=FileSystemLoader(str(Path(__file__).resolve().parents[1] / 'templates')),
                        autoescape=select_autoescape(['html', 'xml']))
NOW = datetime.fromisoformat('2026-12-24T03:42:10+08:00')
SSH = 'ssh-auth-v1; window=15m; signals=x; failed=57; successful=0; invalid_users=16; malformed=0; from 203.0.113.9 as mallory'


def row(minutes_ago, kind='http', **values):
    return {'probe_name': 'x', 'probe_type': kind, 'up': 1, 'response_time_ms': None, 'status_code': None, 'stale': None,
            'rates_count': None, 'content_ok': None, 'error_message': None, 'conclusion': None, 'matched_keywords': None,
            'created_at': (NOW - timedelta(minutes=minutes_ago)).isoformat(), **values}


def history(kind='http', bad=0, step=5, checks=200, last=3, before=None, **fault):
    """Newest first: `bad` faulty checks, then normal ones (or `before`)."""
    return [row(last + n * step, kind, **(fault if n < bad else before or {})) for n in range(checks)]


def render(checks):
    return TEMPLATES.get_template('dashboard.html').render(checks=checks, now=NOW.strftime('%Y-%m-%d %H:%M:%S HKT'))


def text(html):
    body = re.sub(r'<(script|style|title)\b.*?</\1>', ' ', html.split('<body>')[1], flags=re.S)
    return re.sub(r'\s+', ' ', unescape(re.sub(r'<[^>]+>', ' ', body)))


@contextmanager
def monitor(*probes):
    """main.py and storage.py with only these probes configured and an empty database."""
    import main
    import storage
    with tempfile.TemporaryDirectory() as folder, patch.object(main, 'PROBES', list(probes)), \
            patch.object(storage, 'DATABASE_PATH', str(Path(folder) / 'test.db')):
        asyncio.run(storage.init_db())
        yield main, storage


class Dashboard(unittest.TestCase):
    def answer(self, checks, expected):
        html = render(checks)
        self.assertEqual(re.sub(r'<[^>]+>', '', re.search(r'<h1 id="big">(.*?)</h1>', html).group(1)), expected)
        self.assertIn(f'<title>{expected} · Watchtower</title>', html)
        return text(html)

    def problems(self, checks):
        return re.findall(r'<article class="case (\w+)" data-name="([^"]+)"', render(checks))

    def test_first_line_answers_whether_anything_needs_attention(self):
        fine, down = history(), history(bad=3, up=0, error_message='HTTP 503')
        self.assertIn('2 項正常，最近一次檢查 03:39。', self.answer({'a': fine, 'b': fine}, '全部正常'))
        self.answer({'a': fine, 'b': down}, '1 項要睇')
        self.answer({'a': down, 'b': down, 'c': fine}, '2 項要睇')
        self.answer({}, '未有檢查紀錄')
        self.answer({'a': [], 'b': []}, '全部冇結果')

    def test_missing_data_is_neither_a_fault_nor_all_normal(self):
        said = self.answer({'a': history(), 'quiet': []}, '冇嘢要睇')
        self.assertIn('24 小時內冇任何結果', said)
        self.assertEqual(self.problems({'a': history(), 'quiet': []}), [])

    def test_problem_shows_start_duration_and_last_normal_result(self):
        items = history(bad=13, up=0, error_message='HTTP 503')
        [r.update(up=0) for r in items[50:55]]  # an earlier fault that ended must not move the times
        said = self.answer({'shop': items}, '1 項要睇')
        for part in ('故障', '冇正常回應', '02:39 開始', '已經 1 小時 3 分', '最近一次正常回應 02:34', 'HTTP 503'):
            self.assertIn(part, said)

    def test_start_is_only_a_limit_when_the_rows_do_not_reach_it(self):
        said = self.answer({'shop': history(bad=20, checks=20, up=0)}, '1 項要睇')
        for part in ('02:04 之前已經開始', '超過 1 小時', '最近一次正常回應 未見過'):
            self.assertIn(part, said)

    def test_yesterday_is_named_after_midnight(self):
        said = self.answer({'backup': history('output', bad=22, step=15, checks=96, last=11, up=0)}, '1 項要睇')
        for part in ('尋日 22:16 開始', '已經 5 小時 26 分', '最近一次確認成功 尋日 22:01'):
            self.assertIn(part, said)

    def test_fault_behind_an_up_response_is_a_fault(self):
        self.assertIn('有回應，但內容唔啱', self.answer({'a': history(bad=2, content_ok=0)}, '1 項要睇'))
        self.assertIn('回應太慢', self.answer({'a': history(bad=2, response_time_ms=5001)}, '1 項要睇'))
        self.answer({'a': history(bad=2, response_time_ms=5000, content_ok=1)}, '全部正常')

    def test_stale_and_unknown_are_not_called_faults(self):
        checks = {'rates': history(bad=2, stale=1),
                  'mac': history('mac_health', bad=2, up=0, conclusion='collection_error'),
                  'job': history('output', bad=2, up=0, error_message='check error: KeyError')}
        self.assertCountEqual(self.problems(checks), [('stale', 'rates'), ('unknown', 'mac'), ('unknown', 'job')])
        self.assertNotIn('故障 ', self.answer(checks, '3 項要睇').split('正常 準時')[0])

    def test_probe_that_stops_reporting_is_stale_after_two_intervals(self):
        self.assertEqual(self.problems({'a': history(), 'job': history('output', step=15, last=31)}), [])
        checks = {'a': history(), 'job': history('output', step=15, last=32)}
        self.assertEqual(self.problems(checks), [('stale', 'job')])
        self.assertIn('03:10 之後冇結果', self.answer(checks, '1 項要睇'))

    def test_everything_silent_means_the_checks_stopped(self):
        self.assertIn('最後一次結果係 02:12', self.answer({'a': history(last=90), 'b': history(last=91)}, '檢查停咗'))

    def test_new_faults_come_first_and_old_ones_last(self):
        checks = {'a-old': history(bad=200, up=0), 'b-stale': history(bad=1, stale=1), 'c-long': history(bad=30, up=0), 'd-new': history(bad=2, up=0)}
        self.assertEqual([name for _, name in self.problems(checks)], ['d-new', 'c-long', 'b-stale', 'a-old'])

    def test_unknown_result_in_the_middle_does_not_restart_the_fault(self):
        items = history('mac_health', bad=13, up=0, matched_keywords='["disk_warning"]')
        items[4].update(conclusion='collection_error', matched_keywords=None)
        said = self.answer({'mac': items}, '1 項要睇')
        self.assertIn('02:39 開始', said)
        self.assertIn('磁碟空間偏低', said)

    def test_recovered_probe_is_normal_and_keeps_its_story(self):
        items = history(); [r.update(up=0) for r in items[4:10]]
        said = self.answer({'shop': items}, '全部正常')
        self.assertIn('1 項出過問題，已經好返。', said)
        self.assertIn('03:24 好返，之前壞咗 30 分鐘', said)

    def test_security_probes_show_totals_only(self):
        for state, answer in ((dict(up=0, conclusion='security_signal', matched_keywords='["failure_burst_sources", "mallory"]'), '1 項要睇'),
                              (dict(up=1, conclusion='no_signal'), '全部正常')):
            html = render({'ssh': history('ssh_security', bad=2, before={'error_message': SSH}, error_message=SSH, **state)})
            self.assertNotIn('203.0.113.9', html)
            self.assertNotIn('mallory', html)
            self.assertIn('失敗登入 57', text(html))
            self.assertIn(answer, html)

    def test_sporadic_web_signals_never_count_but_a_burst_does(self):
        quiet = dict(up=0, conclusion='security_signal', matched_keywords='["waf_mitigation", "sensitive_path_probe"]')
        self.assertIn('有零星試探，未到警戒線', self.answer({'web': history('web_security', bad=2, **quiet)}, '全部正常'))
        burst = {**quiet, 'matched_keywords': '["waf_mitigation", "mitigation_burst"]'}
        self.assertIn('有攔截、攔截量突然升高', self.answer({'web': history('web_security', bad=2, **burst)}, '1 項要睇'))

    def test_names_and_messages_stay_escaped(self):
        nasty = '</script><img src=x onerror=alert(1)>"\'&'
        html = render({nasty: history(bad=2, up=0, error_message=nasty), 'log': history('log_parser', bad=1, up=0, matched_keywords=json.dumps([nasty]))})
        self.assertNotIn('<img', html)
        self.assertEqual(html.count('</script>'), 1)
        self.assertIn(nasty, text(html))

    @unittest.skipUnless(find_spec('aiosqlite'), 'needs requirements.txt')
    def test_real_route_renders_stored_rows(self):
        with monitor({'name': 'shop'}, {'name': 'rates'}) as (main, storage):
            self.assertIn('全部冇結果', asyncio.run(main.dashboard()))
            asyncio.run(storage.record_check('shop', 'http', True, 120.5, 200, content_ok=True))
            asyncio.run(storage.record_check('rates', 'http', False, error_message='<b>Timeout</b> after 10s'))
            html = asyncio.run(main.dashboard())
        self.assertIn('1</span> 項要睇</h1>', html)
        self.assertIn('&lt;b&gt;Timeout&lt;/b&gt; after 10s', html)

    @unittest.skipUnless(find_spec('aiosqlite'), 'needs requirements.txt')
    def test_real_route_reaches_back_a_whole_day(self):
        now = datetime.now(timezone(timedelta(hours=8)))
        rows = [('shop', 'http', int(n >= 280), (now - timedelta(minutes=3 + 5 * n)).isoformat()) for n in range(287)]
        with monitor({'name': 'shop'}) as (main, storage):
            with closing(sqlite3.connect(storage.DATABASE_PATH)) as db:
                db.executemany('INSERT INTO checks (probe_name, probe_type, up, created_at) VALUES (?, ?, ?, ?)', rows)
                db.commit()
            said = text(asyncio.run(main.dashboard()))
        self.assertIn('已經 23 小時', said)

    @unittest.skipUnless(find_spec('aiosqlite'), 'needs requirements.txt')
    def test_real_route_lists_exactly_what_is_being_checked(self):
        probes = [{'name': 'shop'}, {'name': 'ending', 'active_until': '2999-01-01T00:00:00+08:00'},
                  {'name': 'ended', 'active_until': '2026-11-13T08:00:00+08:00'}]
        with monitor(*probes) as (main, storage):
            for name in ('shop', 'ending', 'ended', 'removed'):
                asyncio.run(storage.record_check(name, 'http', name in ('shop', 'ending')))
            html = asyncio.run(main.dashboard())
            main.PROBES.append({'name': 'never-reported'})
            with_silent = asyncio.run(main.dashboard())
        self.assertEqual(re.findall(r'data-name="([^"]+)"', html), ['ending', 'shop'])
        self.assertIn('<title>全部正常 · Watchtower</title>', html)
        self.assertIn('<title>冇嘢要睇 · Watchtower</title>', with_silent)
        self.assertIn('never-reported', with_silent)


if __name__ == '__main__':
    unittest.main()
