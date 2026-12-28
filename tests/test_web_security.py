import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import config
import main
from probes import web_security as web
from relay import web_security as relay

NOW = 1800000000
VISITOR = '203.0.113.9'


def line(age=60, path='/', status=200, **extra):
    """One line as Caddy writes it with deploy/winwin.caddy of the website repository."""
    return json.dumps({'level': 'info', 'ts': NOW - age + 0.25, 'logger': 'http.log.access.log0', 'msg': 'handled request',
                       'bytes_read': 0, 'duration': 0.02, 'size': 138556, 'status': status, 'path': path, 'method': 'GET', **extra})


class WebSecurity(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.log = Path(folder.name) / 'site-access.log'

    def write(self, *lines, name=None, age=0):
        file = self.log.with_name(name) if name else self.log
        file.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        os.utime(file, (NOW - age, NOW - age))

    def check(self):
        return web.collect(self.log, NOW)

    def test_ordinary_visitors_are_quiet(self):
        # A browser asks for the same few icons the site does not have, however many people come.
        self.write(*[line(n % 1700, '/favicon.ico' if n % 3 else '/', 404 if n % 3 else 200) for n in range(2999)])
        result = self.check()
        self.assertEqual((result['conclusion'], result['up']), ('no_signal', True))
        self.assertIn('requests=2999; refused=1999; refused_paths=1;', result['error_message'])

    def test_a_scanner_trying_many_addresses_is_reported(self):
        self.write(*[line(path=f'/old-{n}.php', status=404) for n in range(49)])
        self.assertEqual(self.check()['conclusion'], 'no_signal')
        self.write(*[line(path=f'/old-{n}.php', status=404) for n in range(50)])
        self.assertEqual(self.check()['matched_keywords'], ['path_scan'])

    def test_a_flood_is_reported_across_log_files(self):
        self.write(*[line(1200)] * 1500, name='site-access-2027-01-15T07-40-00.000-size.log', age=1200)
        self.write(*[line()] * 1499)
        self.assertEqual(self.check()['conclusion'], 'no_signal')
        self.write(*[line()] * 1500)
        self.assertEqual(self.check()['matched_keywords'], ['request_volume'])

    def test_only_the_last_half_hour_counts(self):
        self.write(*[line(1801, f'/{n}', 404) for n in range(4000)], line())
        self.assertIn('requests=1; refused=0;', self.check()['error_message'])
        self.write(*[line(path=f'/{n}', status=404) for n in range(4000)], name='site-access-old.log', age=1801)
        self.assertIn('requests=1;', self.check()['error_message'])

    def test_a_sensitive_path_shows_but_a_visitor_who_left_does_not_count_as_refused(self):
        self.write(line(path='/.env', status=404), line(path='/en', status=499), line(path='/api/rates', status=502))
        result = self.check()
        self.assertEqual(result['matched_keywords'], ['sensitive_path_probe'])
        self.assertIn('requests=3; refused=1; refused_paths=1; probe_paths=1;', result['error_message'])

    def test_no_evidence_is_never_called_quiet(self):
        self.assertEqual(self.check()['conclusion'], 'collection_error')  # no file
        for lines in ([''], ['not json'], [line(901)], ['{"ts":1}', '5', 'null', line(path='/x', status=None)]):
            with self.subTest(lines=lines):
                self.write(*lines)
                self.assertEqual(self.check()['conclusion'], 'collection_error')

    def test_one_broken_line_does_not_stop_the_check(self):
        self.write(line(), '\0\0\0{"ts":18000', line())
        self.assertIn('requests=2;', self.check()['error_message'])

    def test_result_never_repeats_what_was_asked(self):
        self.write(*[line(path=f'/{VISITOR}/{n}', status=404) for n in range(60)])
        self.assertNotIn(VISITOR, json.dumps(self.check()))
        with patch.object(web, 'read', side_effect=OSError(VISITOR)):
            self.assertNotIn(VISITOR, json.dumps(self.check()))

    def test_configured_alerts_fire_for_attacks_and_not_for_a_single_try(self):
        probe = next(p for p in config.PROBES if p['type'] == 'web_security')
        self.write(line(path='/.env', status=404))
        self.assertEqual(main.alert_states(probe, self.check())[0], set())
        self.write(*[line(path=f'/{n}', status=404) for n in range(3000)])
        self.assertEqual(main.alert_states(probe, self.check())[0], {'path_scan', 'request_volume'})
        self.log.unlink()
        self.assertEqual(main.alert_states(probe, self.check()), ({'collection_error'}, set()))
        with patch.object(web, 'collect', return_value={'up': True}) as collect:
            asyncio.run(main.run_probe(probe))
        collect.assert_called_once_with(probe['log'])

    def test_notifications_can_be_turned_off(self):
        self.write(*[line()] * 3000)
        probe = {'name': 'example', 'type': 'web_security', 'log': str(self.log), 'notifications_enabled': False}
        with patch.object(main, 'run_probe', AsyncMock(return_value=self.check())), \
             patch.object(main, 'record_check', AsyncMock()) as saved, patch.object(main, 'send_alert', AsyncMock()) as sent:
            asyncio.run(main.check_and_alert(probe))
        saved.assert_awaited_once(); sent.assert_not_awaited()


class ScannerRelay(unittest.TestCase):
    def test_sends_only_the_summary_and_reports_a_failed_upload(self):
        with tempfile.TemporaryDirectory() as folder:
            source, receipt = Path(folder) / 'latest.json', Path(folder) / 'new/upload.json'
            source.write_text(json.dumps({'run': 'x/' + 'a' * 32, 'generated_at': '2027-01-15T00:00:00+00:00', 'status': 'partial',
                                          'rehearsal': False, 'rule_review': {'status': 'CURRENT'}, 'findings': ['private']}))
            heartbeat = relay.scanner_heartbeat(source)
            self.assertEqual((heartbeat['run_id'], heartbeat['status'], heartbeat['rule_status']), ('a' * 32, 'partial', 'CURRENT'))
            self.assertNotIn('private', json.dumps(heartbeat))
            self.assertEqual(relay.scanner_heartbeat(Path(folder) / 'none.json')['error_kind'], 'FileNotFoundError')
            with patch.object(relay, 'RECEIPT', receipt), patch.object(relay.sys, 'argv', ['x']), \
                 patch.object(relay.subprocess, 'run') as run:
                run.return_value.returncode = 0
                self.assertEqual(relay.main(), 0)
                self.assertIn('scanner', json.loads(run.call_args.kwargs['input']))
                run.return_value.returncode = 255
                self.assertEqual(relay.main(), 2)
                self.assertIn('failed_at', json.loads(receipt.read_text()))


if __name__ == '__main__':
    unittest.main()
