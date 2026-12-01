import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

import main
import storage
import alerter
from probes import scanner_health


class Reliability(unittest.TestCase):
    PROBE = {'name': 'security-fixture', 'type': 'web_security', 'target': 'synthetic',
             'notifications_enabled': True, 'alert_on': ['collection_error', 'mitigation_burst', 'request_volume']}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        for p in [patch.object(storage, 'DATABASE_PATH', str(Path(self.temp.name) / 'test.db')),
                  patch.object(main, 'send_alert', AsyncMock(return_value=True)),
                  patch.object(main, 'send_recovered', AsyncMock(return_value=True))]:
            p.start(); self.addCleanup(p.stop)
        asyncio.run(storage.init_db())

    def check(self, conclusion, signals=()):
        with patch.object(main, 'run_probe', AsyncMock(return_value={
            'up': not signals, 'conclusion': conclusion, 'matched_keywords': list(signals)})):
            asyncio.run(main.check_and_alert(self.PROBE))

    def test_rule_dedup_escalation_and_outage_preserves_security(self):
        self.check('security_signal', ['waf_mitigation'])
        main.send_alert.assert_not_awaited()
        self.check('security_signal', ['mitigation_burst'])
        self.check('security_signal', ['mitigation_burst'])
        self.assertEqual(main.send_alert.await_count, 1)
        self.check('collection_error')
        main.send_recovered.assert_not_awaited()
        self.check('security_signal', ['mitigation_burst', 'request_volume'])
        self.assertEqual(main.send_alert.await_count, 3)
        self.assertIsNone(asyncio.run(storage.get_unresolved_alert(self.PROBE['name'], 'collection_error')))
        self.assertIsNotNone(asyncio.run(storage.get_unresolved_alert(self.PROBE['name'], 'mitigation_burst')))

    def test_failed_recovery_retries_before_resolving(self):
        self.check('security_signal', ['request_volume'])
        main.send_recovered.return_value = False
        self.check('no_signal')
        self.assertEqual(main.probe_runtime[self.PROBE['name']]['status'], 'notification_failed')
        self.assertIsNotNone(asyncio.run(storage.get_unresolved_alert(self.PROBE['name'], 'request_volume')))
        main.send_recovered.return_value = True
        self.check('no_signal'); self.check('no_signal')
        self.assertEqual(main.send_recovered.await_count, 2)
        self.assertIsNone(asyncio.run(storage.get_unresolved_alert(self.PROBE['name'], 'request_volume')))

    def test_unknown_ordinary_probe_never_recovers_and_legacy_task_needs_full_result(self):
        for kind, alert in [('github_actions', 'failure'), ('log_parser', 'keyword_found')]:
            self.assertEqual(main.alert_states({'type': kind, 'alert_on': [alert]}, {'up': False}), (set(), set()))
        probe = {'type': 'scanner_health', 'alert_on': ['scan_partial', 'collection_error']}
        self.assertNotIn('bad_output', main.alert_states(probe, {'up': False, 'conclusion': 'security_signal', 'matched_keywords': ['scan_partial']})[1])
        self.assertIn('bad_output', main.alert_states(probe, {'up': True, 'conclusion': 'no_signal'})[1])

    def test_accepted_notification_with_unreadable_optional_receipt_is_success(self):
        response = Mock(status_code=202)
        response.json.side_effect = ValueError('no JSON')
        client = AsyncMock()
        client.__aenter__.return_value = client
        client.post.return_value = response
        with patch.dict('os.environ', {'RESEND_API_KEY': 'synthetic', 'ALERT_EMAIL': 'owner@example.invalid'}), \
             patch.object(alerter.httpx, 'AsyncClient', return_value=client):
            self.assertTrue(asyncio.run(alerter.send_recovered(self.PROBE, {})))

    def test_pipeline_failure_visible_without_private_exception(self):
        with patch.object(main, 'record_check', AsyncMock(side_effect=ValueError('synthetic-secret'))), \
             self.assertLogs(main.logger, level='ERROR') as logs:
            self.check('no_signal')
        self.assertNotIn('synthetic-secret', str(logs.output))
        self.assertEqual(main.probe_runtime[self.PROBE['name']]['status'], 'failed')

    def test_slow_threshold_uses_config(self):
        probe = {'type': 'http', 'alert_on': ['down', 'slow_5s'], 'timeout_seconds': 10}
        for value, expected in [(4999, None), (5000, None), (5001, 'slow_5s')]:
            self.assertEqual(main.should_alert(probe, {'up': True, 'response_time_ms': value}), expected)
        self.assertEqual(main.should_alert(probe, {'up': False, 'response_time_ms': 6000}), 'down')

    def test_security_and_daily_alerts_do_not_enter_ai_triage(self):
        with patch.object(main, 'get_open_alerts', AsyncMock(return_value=[
            {'probe_name': 'devops-scanner'}, {'probe_name': 'winwin-web-security'},
            {'probe_name': 'vps-ssh-security'}, {'probe_name': 'winwin-website'},
            {'probe_name': 'mac-health'}, {'probe_name': 'mac-vulnpulse'},
            {'probe_name': 'mac-asset-radar'}, {'probe_name': 'mac-hk-civic-newsroom'},
            {'probe_name': 'mac-meme-agent'}, {'probe_name': 'mac-smartflow-research'}])):
            self.assertEqual(asyncio.run(main.api_open_alerts()), [{'probe_name': 'winwin-website'}])

    def test_mac_retry_dedup_and_verified_recovery(self):
        from probes.mac_health import gap_result
        self.PROBE = {'name': 'mac-fixture', 'type': 'mac_health', 'target': 'synthetic'}
        failed = {'up': False, 'active': {'job:test'}, 'cleared': {'heartbeat_gap'}}
        recovered = {'up': True, 'active': set(), 'cleared': {'heartbeat_gap', 'job:test'}}
        def run(result):
            with patch.object(main, 'run_probe', AsyncMock(return_value=result)):
                asyncio.run(main.check_and_alert(self.PROBE))
        main.send_alert.side_effect = [False, True, True]
        run(failed); run(failed); run(failed)
        self.assertEqual(main.send_alert.await_count, 2)
        run(gap_result())
        main.send_recovered.assert_not_awaited()
        main.send_recovered.side_effect = [True, False, True]
        run(recovered); run(recovered); run(recovered)
        self.assertEqual(main.send_recovered.await_count, 3)
        self.assertIsNone(asyncio.run(storage.get_unresolved_alert('mac-fixture', 'job:test')))

    def test_scanner_fresh_partial_failed_and_stale(self):
        now = time.time()
        row = {'schema_version': 1, 'rehearsal': False, 'run_id': 'a' * 32, 'status': 'complete',
               'rule_status': 'CURRENT', 'generated_at': datetime.fromtimestamp(now, timezone.utc).isoformat()}
        def evaluate(value):
            return scanner_health.evaluate({'generated_at': now, 'scanner': value}, now)
        self.assertTrue(evaluate(row)['up'])
        for status in ('partial', 'failed'):
            self.assertIn('scan_' + status, evaluate({**row, 'status': status})['matched_keywords'])
        self.assertIn('rules_not_current', evaluate({**row, 'rule_status': 'BUNDLE_CHANGED'})['matched_keywords'])
        for age in (27 * 3600, -120):
            with self.assertRaises(ValueError):
                evaluate({**row, 'generated_at': datetime.fromtimestamp(now-age, timezone.utc).isoformat()})
        with self.assertRaises(ValueError):
            evaluate({**row, 'rehearsal': True})
        with self.assertRaises(ValueError):
            scanner_health.evaluate({'generated_at': now - 901, 'scanner': row}, now)

    def test_provider_errors_do_not_log_secrets_and_recovery_returns_false(self):
        client = AsyncMock()
        client.__aenter__.return_value = client
        client.post.side_effect = ValueError('synthetic-secret')
        with patch.dict('os.environ', {'RESEND_API_KEY': 'synthetic', 'ALERT_EMAIL': 'owner@example.invalid',
                                       'TELEGRAM_BOT_TOKEN': ''}), \
             patch.object(alerter.httpx, 'AsyncClient', return_value=client), \
             self.assertLogs(alerter.logger, level='ERROR') as logs:
            self.assertFalse(asyncio.run(alerter.send_recovered(self.PROBE, {})))
        self.assertNotIn('synthetic-secret', str(logs.output))
