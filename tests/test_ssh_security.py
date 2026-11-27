import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, AsyncMock
from types import SimpleNamespace

import main
from probes import ssh_security as ssh

NOW = 1800000000


def row(message, number, age=30):
    return {"__CURSOR": f"cursor-{number}", "__REALTIME_TIMESTAMP": str((NOW-age)*1000000), "MESSAGE": message}


def failures(count=20, address="192.0.2.10"):
    return [row(f"Failed password for test-user from {address} port 5000 ssh2", n, 60) for n in range(count)]


class SSHTests(unittest.TestCase):
    def test_burst_and_redaction(self):
        result = ssh.evaluate(failures(), NOW)
        self.assertEqual(result["conclusion"], "security_signal")
        self.assertIn("failure_burst_sources", result["matched_keywords"])
        self.assertNotIn("192.0.2.10", json.dumps(result))
        self.assertNotIn("test-user", json.dumps(result))

    def test_normal_login_and_old_failures(self):
        rows = failures(3) + [row("Accepted publickey for test-user from 192.0.2.10 port 5000 ssh2", 50)]
        rows += [row("Failed password for test-user from 192.0.2.10 port 5000 ssh2", 100+n, 1000) for n in range(30)]
        self.assertEqual(ssh.evaluate(rows, NOW)["conclusion"], "no_signal")

    def test_correlation_requires_earlier_failures_for_same_account_and_ip(self):
        success = row("Accepted publickey for test-user from 192.0.2.10 port 5000 ssh2", 50)
        self.assertEqual(ssh.evaluate(failures(5)+[success], NOW)["counts"]["failure_then_success"], 1)
        success["MESSAGE"] = "Accepted publickey for other-user from 192.0.2.10 port 5000 ssh2"
        self.assertEqual(ssh.evaluate(failures(5)+[success], NOW)["counts"]["failure_then_success"], 0)
        success["MESSAGE"] = "Accepted publickey for test-user from 192.0.2.10 port 5000 ssh2"
        success["__REALTIME_TIMESTAMP"] = str((NOW-100)*1000000)
        self.assertEqual(ssh.evaluate(failures(5)+[success], NOW)["counts"]["failure_then_success"], 0)

    def test_duplicates_not_counted_twice(self):
        rows = failures(10)
        result = ssh.evaluate(rows+rows, NOW)
        self.assertEqual(result["counts"]["failed_auth"], 10)
        self.assertEqual(result["conclusion"], "no_signal")

    def test_ipv6_invalid_user_burst(self):
        rows = [row("Invalid user test-user from 2001:db8::1 port 5000", n) for n in range(10)]
        self.assertIn("invalid_user_burst_sources", ssh.evaluate(rows, NOW)["matched_keywords"])

    def test_bad_data_and_truncation_are_not_clean(self):
        for rows in [[{}], [row("Accepted malformed", 1)], [row("Failed password for u from invalid port 1", 1)],
                     [row("normal", 1, -100)], [row("normal", n) for n in range(10001)]]:
            self.assertEqual(ssh.evaluate(rows, NOW)["conclusion"], "collection_error")

    def test_collection_error_does_not_advance_checkpoint(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)/"state.json"
            with patch.object(ssh.subprocess, "run", side_effect=OSError("private diagnostic")):
                result = ssh.collect(NOW, state)
            self.assertFalse(state.exists())
            self.assertEqual(result["conclusion"], "collection_error")
            self.assertNotIn("private diagnostic", result["error_message"])

    def test_collection_checkpoint_gap_and_bounded_fields(self):
        responses = [SimpleNamespace(returncode=0, stdout=b"active\n", stderr=b""),
                     SimpleNamespace(returncode=0, stdout=b'{}\n', stderr=b""),
                     SimpleNamespace(returncode=0, stdout=b"", stderr=b"")]
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)/"state.json"
            with patch.object(ssh.subprocess, "run", side_effect=responses) as runner:
                first = ssh.collect(NOW, state)
            self.assertEqual(first["conclusion"], "no_signal")
            self.assertTrue(first["initial_observation"])
            self.assertEqual(json.loads(state.read_text())["last_window_end"], NOW)
            command = runner.call_args_list[-1].args[0]
            self.assertIn("--output-fields=__CURSOR,__REALTIME_TIMESTAMP,MESSAGE", command)
            self.assertEqual(command[command.index("-n")+1], str(ssh.MAX_RECORDS+1))
            with patch.object(ssh.subprocess, "run", side_effect=responses):
                after_gap = ssh.collect(NOW+1000, state)
            self.assertEqual(after_gap["conclusion"], "collection_error")
            self.assertEqual(after_gap["coverage"], "gap_before_window")
            before_error = state.read_bytes()
            with patch.object(ssh.subprocess, "run", side_effect=OSError("denied")):
                ssh.collect(NOW+1100, state)
            self.assertEqual(state.read_bytes(), before_error)

    def test_dashboard_only_probe_never_sends_notifications(self):
        probe = {"name": "vps-ssh-security", "type": "ssh_security", "notifications_enabled": False}
        import asyncio
        with patch.object(main, "run_probe", AsyncMock(return_value=ssh.evaluate(failures(), NOW))), \
             patch.object(main, "record_check", AsyncMock()) as saved, \
             patch.object(main, "send_alert", AsyncMock()) as sent, \
             patch.object(main, "resolve_alert", AsyncMock()) as resolved:
            asyncio.run(main.check_and_alert(probe))
            saved.assert_awaited_once()
            sent.assert_not_awaited()
            resolved.assert_not_awaited()
