"""No database or helper process is launched by these smoke-script tests."""

import contextlib
import hashlib
import io
import subprocess
import unittest
from unittest.mock import patch

from . import managed_pg_smoke as smoke


class ManagedPgSmokeTests(unittest.TestCase):
    def run_smoke(self, helper, sql=None):
        output = io.StringIO()
        with patch.object(smoke, "helper", side_effect=helper), \
                patch.object(smoke, "sql", side_effect=sql), \
                contextlib.redirect_stdout(output):
            rc = smoke.main()
        return rc, output.getvalue()

    def test_existing_database_is_not_stopped(self):
        calls = []
        def helper(action):
            calls.append(action)
            return {"state": "running"}
        rc, output = self.run_smoke(helper)
        self.assertEqual(rc, 1)
        self.assertEqual(calls, ["status"])
        self.assertNotIn("PASS STOP", output)

    def test_ambiguous_start_is_stopped_and_checked_without_leaking_errors(self):
        calls = []
        def helper(action):
            calls.append(action)
            if action in {"start", "stop"}:
                raise subprocess.TimeoutExpired("secret-command", 200, stderr="secret-password")
            return {"state": "stopped"}
        rc, output = self.run_smoke(helper)
        self.assertEqual(rc, 1)
        self.assertEqual(calls, ["status", "start", "stop", "status"])
        self.assertIn("PASS CLEANUP_STATUS_STOPPED", output)
        self.assertNotIn("secret", output)

    def test_initial_status_failure_never_starts_or_stops(self):
        calls = []
        def helper(action):
            calls.append(action)
            raise ValueError("secret")
        rc, output = self.run_smoke(helper)
        self.assertEqual(rc, 1)
        self.assertEqual(calls, ["status"])
        self.assertNotIn("secret", output)

    def test_closed_log_pipe_does_not_interrupt_cleanup(self):
        calls = []
        def helper(action):
            calls.append(action)
            if action == "start":
                raise ValueError("ambiguous start")
            return {"state": "stopped"}
        with patch("builtins.print", side_effect=BrokenPipeError):
            rc, _ = self.run_smoke(helper)
        self.assertEqual(rc, 1)
        self.assertEqual(calls, ["status", "start", "stop", "status"])

    def test_invalid_connection_is_never_used_and_still_cleaned(self):
        for extra in ({"PGHOST": "production.example"}, {"PGPORT": "0"}, {"PGHOSTADDR": "192.0.2.1"}):
            calls = []
            def helper(action):
                calls.append(action)
                if action == "start":
                    return {"connection": dict(PGHOST="127.0.0.1", PGPORT="54321",
                            PGDATABASE="test", PGUSER="test", PGPASSWORD="secret") | extra}
                return {"state": "stopped"}
            with patch.object(smoke, "sql") as sql:
                output = io.StringIO()
                with patch.object(smoke, "helper", side_effect=helper), contextlib.redirect_stdout(output):
                    self.assertEqual(smoke.main(), 1)
                sql.assert_not_called()
            self.assertEqual(calls, ["status", "start", "stop", "status"])

    def test_real_helper_rejects_malformed_replies_without_raw_output(self):
        for code, stdout, stderr in ((1, "secret-output", "secret-error"),
                                     (0, "secret-invalid-json", ""),
                                     (0, '{"ok":false,"secret":"password"}', "")):
            output = io.StringIO()
            with patch.object(smoke.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], code, stdout, stderr)), contextlib.redirect_stdout(output):
                with self.assertRaises(ValueError):
                    smoke.helper("status")
            self.assertEqual(output.getvalue(), "")

    def test_success_uses_returned_connection_not_inherited_libpq_overrides(self):
        calls = []
        connection = dict(PGHOST="127.0.0.1", PGPORT="54321", PGDATABASE="test",
                          PGUSER="test", PGPASSWORD="secret-password")
        def helper(action):
            calls.append(action)
            return {"connection": connection} if action == "start" else {"state": "stopped"}
        def sql(env, statement, refused=False):
            self.assertNotIn("PGHOSTADDR", env)
            self.assertNotIn("PGSERVICE", env)
            self.assertEqual(env["PGHOST"], "127.0.0.1")
            self.assertEqual(env["PGOPTIONS"], "-c statement_timeout=10000")
            self.assertEqual(env["PGPASSWORD"], "secret-password")
            self.assertEqual(env["PGPASSFILE"], smoke.os.devnull)
            self.assertEqual(env["PGCONNECT_TIMEOUT"], "5")
            self.assertEqual(env["PGSSLMODE"], "disable")
            if statement.startswith("SHOW"):
                return "150019"
            if statement.startswith("SELECT r.rolsuper"):
                return "f|f|f|f|f|f|f"
            if statement.startswith("CREATE TABLE"):
                return "7\n0"
            if statement.startswith("CREATE EXTENSION"):
                return hashlib.sha256(b"managed-pg-smoke").hexdigest()
            self.assertTrue(refused)
            return ""
        with patch.dict(smoke.os.environ, PGHOSTADDR="192.0.2.1", PGSERVICE="production",
                        PGOPTIONS="bad-options"):
            rc, output = self.run_smoke(helper, sql)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, ["status", "start", "stop", "status"])
        self.assertIn("PASS MANAGED_PG_SMOKE", output)
        self.assertNotIn("secret", output)

    def test_refusal_requires_permission_sqlstate_not_generic_error(self):
        for code, error, accepted in (
            (3, "ERROR:  42501: permission denied", True),
            (3, "ERROR:  42601: syntax error", False),
            (2, "connection failed", False),
            (0, "ERROR:  42501: spoofed", False),
        ):
            with self.subTest(code=code, error=error), patch.object(
                smoke.subprocess, "run", return_value=subprocess.CompletedProcess([], code, "", error)
            ):
                if accepted:
                    smoke.sql({}, "irrelevant", refused=True)
                else:
                    with self.assertRaises(ValueError):
                        smoke.sql({}, "irrelevant", refused=True)

    def test_sql_failure_still_stops_database(self):
        calls = []
        def helper(action):
            calls.append(action)
            if action == "start":
                return {"connection": dict(PGHOST="127.0.0.1", PGPORT="54321",
                        PGDATABASE="test", PGUSER="test", PGPASSWORD="secret-password")}
            return {"state": "stopped"}
        def sql(*args, **kwargs):
            raise ValueError("secret-password in database error")
        rc, output = self.run_smoke(helper, sql)
        self.assertEqual(rc, 1)
        self.assertEqual(calls, ["status", "start", "stop", "status"])
        self.assertIn("PASS STOP", output)
        self.assertNotIn("secret", output)

    def test_privileged_role_is_rejected_before_any_mutating_sql(self):
        for field in range(7):
            with self.subTest(field=field):
                actions, statements = [], []
                def helper(action):
                    actions.append(action)
                    if action == "start":
                        return {"connection": dict(PGHOST="127.0.0.1", PGPORT="54321",
                                PGDATABASE="test", PGUSER="test", PGPASSWORD="secret-password")}
                    return {"state": "stopped"}
                def sql(env, statement, refused=False):
                    statements.append(statement)
                    if statement.startswith("SHOW"):
                        return "150019"
                    flags = ["f"] * 7
                    flags[field] = "t"
                    return "|".join(flags)
                rc, output = self.run_smoke(helper, sql)
                self.assertEqual(rc, 1)
                self.assertIn("FAIL ROLE_RESTRICTED", output)
                self.assertEqual(len(statements), 2)
                self.assertEqual(actions, ["status", "start", "stop", "status"])
