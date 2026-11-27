import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, AsyncMock

import main
from probes import web_security as web
from relay import web_security as relay

NOW = 1800000300
END = NOW - 300
CONFIG = {'schema_version':1,'site':'example','project':'prj_example','scope':'example-team','hosts':['example.invalid']}


def report(actions=None, probes=None, rules=None):
    return {'schema_version':1,'rule_version':web.RULE_VERSION,'site':'example',
            'scope_sha256':web.config_digest(CONFIG),'generated_at':NOW,
            'window_start':END-web.WINDOW,'window_end':END,'status':'complete',
            'hosts':[{'host':'example.invalid','request_actions':actions or {},
                      'probe_actions':probes or {},'rule_counts':rules or {}}]}


def provider():
    return {'period':{'start':relay.stamp(END-web.WINDOW),'end':relay.stamp(END),'granularity':{'minutes':5}},
            'filter':'requestHostname:"example.invalid"','stats':{'deny':1},
            'series':[{'action':'deny','timeseries':[{'timestamp':relay.stamp(t),'value':int(t==END-300)}
                       for t in range(END-web.WINDOW,END,300)]}],
            'topLists':[{'dimension':'action','rows':[{'value':'deny','total':1}]},
                        {'dimension':'rule','rows':[{'value':'sys_dos_mitigation','total':1,'label':'ignored'}]}]}


class WebSecurityTests(unittest.TestCase):
    def test_signals_and_counts(self):
        result=web.evaluate(report({'allow':1000,'deny':50},{'allow':1},{'rule_1':50}),CONFIG,NOW)
        self.assertEqual(result['conclusion'],'security_signal')
        self.assertEqual(set(result['matched_keywords']),{'waf_mitigation','waf_rule_match','sensitive_path_probe','mitigation_burst','request_volume'})
        self.assertEqual(result['counts']['requests'],1050)
        self.assertIn('window=2027-',result['error_message'])
        self.assertNotIn('example.invalid',json.dumps(result))

    def test_empty_valid_scope_is_quiet(self):
        self.assertEqual(web.evaluate(report(),CONFIG,NOW)['conclusion'],'no_signal')

    def test_stale_scope_incomplete_unknown_and_malformed_not_clean(self):
        cases=[]
        for key,value in [('generated_at',NOW-1000),('scope_sha256','wrong'),('status','collection_error'),
                          ('hosts',[]),('window_end',END+1),('generated_at',float('nan'))]:
            row=report(); row[key]=value; cases.append(row)
        for actions,probes in [({'unexpected':1},{}),({'allow':True},{}),({'deny':-1},{}),({'allow':1},{'deny':1})]:
            cases.append(report(actions,probes))
        for row in cases:
            with self.subTest(row=row), self.assertRaises((ValueError,KeyError,TypeError)):
                web.evaluate(row,CONFIG,NOW)

    def test_provider_parser_enforces_filter_window_and_completeness(self):
        raw=provider()
        self.assertEqual(relay.parse_traffic(json.dumps(raw),'example.invalid',END-web.WINDOW,END)[0],{'deny':1})
        cases=[]
        for key,value in [('filter','wrong'),('stats',{'deny':0}),('series',[]),('topLists',[])]:
            r=copy.deepcopy(raw); r[key]=value; cases.append(r)
        r=copy.deepcopy(raw); r['topLists'][1]['available']=False; cases.append(r)
        r=copy.deepcopy(raw); r['topLists'][1]['rows'] *= 100; cases.append(r)
        r=copy.deepcopy(raw); r['series'][0]['timeseries'][0]['value']=-1; cases.append(r)
        for row in cases:
            with self.subTest(row=row), self.assertRaises(ValueError):
                relay.parse_traffic(json.dumps(row),'example.invalid',END-web.WINDOW,END)

    def test_probe_filter_has_fixed_scope(self):
        raw=provider(); raw['filter']=f'(requestHostname:"example.invalid") AND ({relay.PROBE_QUERY})'
        relay.parse_traffic(json.dumps(raw),'example.invalid',END-web.WINDOW,END,True)
        self.assertNotIn('ip',relay.PROBE_QUERY)

    def test_collection_errors_gap_replay_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d); config=folder/'config.json'; source=folder/'source.json'; state=folder/'state.json'
            config.write_text(json.dumps(CONFIG)); source.write_text(json.dumps(report()))
            result=web.collect(NOW,source,config,state)
            self.assertEqual(result['conclusion'],'no_signal')
            before=state.read_bytes()
            source.write_text('{}')
            self.assertEqual(web.collect(NOW,source,config,state)['conclusion'],'collection_error')
            self.assertEqual(before,state.read_bytes())
            row=report(); row['generated_at']+=2100; row['window_start']+=2100; row['window_end']+=2100
            source.write_text(json.dumps(row))
            self.assertIn('gap',web.collect(NOW+2100,source,config,state)['error_message'])
            source.write_text(json.dumps(report()))
            self.assertEqual(web.collect(NOW,source,config,state)['conclusion'],'collection_error')

    def test_dashboard_only_web_does_not_notify(self):
        import asyncio
        probe={'name':'example-web-security','type':'web_security','notifications_enabled':False}
        with patch.object(main,'run_probe',AsyncMock(return_value=web.evaluate(report({'deny':1}),CONFIG,NOW))), \
             patch.object(main,'record_check',AsyncMock()) as saved, \
             patch.object(main,'send_alert',AsyncMock()) as sent, \
             patch.object(main,'resolve_alert',AsyncMock()) as resolved:
            asyncio.run(main.check_and_alert(probe))
            saved.assert_awaited_once(); sent.assert_not_awaited(); resolved.assert_not_awaited()
    def test_host_limit_matches_task_time_budget(self):
        config=copy.deepcopy(CONFIG); config['hosts']=['a.invalid','b.invalid','c.invalid']
        with self.assertRaises(ValueError):
            web.config_digest(config)

    def test_collector_error_discards_partial_results_and_private_diagnostic(self):
        with tempfile.TemporaryDirectory() as d:
            cli=Path(d)/'dist/vc.js'; cli.parent.mkdir()
            (Path(d)/'package.json').write_text('{"version":"68.0.0"}')
            with patch.object(relay,'CLI',cli), patch.object(relay.shutil,'which',return_value='node'), \
                 patch.object(relay,'command',side_effect=ValueError('private provider response')):
                result=relay.collect(CONFIG,NOW)
            self.assertEqual(result['status'],'collection_error')
            self.assertEqual(result['hosts'],[])
            self.assertNotIn('private provider response',json.dumps(result))
