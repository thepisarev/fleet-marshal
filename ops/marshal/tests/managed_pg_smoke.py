#!/usr/bin/env python3
"""Disposable managed worker database smoke."""

import hashlib
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

HELPER = str(Path.home() / ".local/bin/ai-link")
PSQL = "/usr/local/libexec/ai-link/pg15/bin/psql"
CONNECTION_KEYS = {"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD"}
REFUSALS = (
    "test database requires a managed Pro task, not a manual session",
    "test database accepts only start, stop or status on its bound Pro task",
    "agent-db is available only inside a managed Pro task; never connects to production",
)


def report(message):
    # A closed log pipe must never interrupt database cleanup.
    try:
        print(message, flush=True)
    except OSError:
        pass


def require(condition):
    if not condition:
        raise ValueError("check failed")


def helper(action):
    result = subprocess.run(
        [HELPER, "agent-db", action, "--json"], capture_output=True,
        text=True, timeout=200, stdin=subprocess.DEVNULL,
    )
    if result.returncode:
        # Only known literal diagnostics may leave memory, never raw output.
        for refusal in REFUSALS:
            if refusal in result.stderr or refusal in result.stdout:
                report("FAIL " + refusal)
                break
        raise ValueError("helper failed")
    payload = json.loads(result.stdout)
    require(isinstance(payload, dict) and payload.get("ok") is True)
    return payload


def sql(env, statement, refused=False):
    result = subprocess.run(
        [PSQL, "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
         "-v", "VERBOSITY=verbose", "-f", "-"],
        input=statement, capture_output=True, text=True, env=env, timeout=30,
    )
    if refused:
        require(result.returncode == 3 and
                re.search(r"ERROR:\s+42501:", result.stderr) is not None)
    else:
        require(result.returncode == 0)
    return result.stdout.strip()


def main():
    requested_start = False
    failed = False
    stage = "INITIAL_STATUS"
    try:
        require(helper("status").get("state") == "stopped")
        report("PASS INITIAL_STATUS_STOPPED")
        stage = "START"
        requested_start = True  # Even a timeout or malformed reply needs stop.
        connection = helper("start").get("connection")
        require(isinstance(connection, dict) and set(connection) == CONNECTION_KEYS)
        require(all(isinstance(v, str) and v and "\0" not in v
                    for v in connection.values()))
        require(connection["PGHOST"] == "127.0.0.1")
        require(connection["PGPORT"].isdigit() and
                1 <= int(connection["PGPORT"]) <= 65535)
        # Discard inherited libpq settings (service files, hostaddr, options).
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env.update(connection, PGCONNECT_TIMEOUT="5", PGPASSFILE=os.devnull,
                   PGOPTIONS="-c statement_timeout=10000", PGSSLMODE="disable", LC_ALL="C")
        report("PASS START")
        stage = "POSTGRESQL_MAJOR_15"
        version = sql(env, "SHOW server_version_num;")
        require(re.fullmatch(r"15[0-9]{4}", version) is not None)
        report("PASS POSTGRESQL_MAJOR_15 " + version)
        stage = "ROLE_RESTRICTED"
        require(sql(env,
            "SELECT r.rolsuper, r.rolcreaterole, r.rolreplication, r.rolbypassrls,"
            " pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER'),"
            " pg_has_role(current_user, 'pg_read_server_files', 'MEMBER'),"
            " pg_has_role(current_user, 'pg_write_server_files', 'MEMBER')"
            " FROM pg_roles r WHERE r.rolname = current_user;") == "f|f|f|f|f|f|f")
        report("PASS ROLE_RESTRICTED")
        stage = "TRANSACTION_ROLLBACK"
        table = "managed_pg_smoke_" + uuid.uuid4().hex
        require(sql(env, f"CREATE TABLE {table} (value integer);\n"
                    f"BEGIN; INSERT INTO {table} VALUES (7);\n"
                    f"SELECT value FROM {table}; ROLLBACK;\n"
                    f"SELECT count(*) FROM {table}; DROP TABLE {table};") == "7\n0")
        report("PASS TRANSACTION_ROLLBACK")
        stage = "PGCRYPTO_DIGEST"
        require(sql(env, "CREATE EXTENSION IF NOT EXISTS pgcrypto;\n"
                    "SELECT encode(digest('managed-pg-smoke', 'sha256'), 'hex');")
                == hashlib.sha256(b"managed-pg-smoke").hexdigest())
        report("PASS PGCRYPTO_DIGEST")
        stage = "CREATE_SUPERUSER_REFUSED"
        sql(env, f"BEGIN; CREATE ROLE {table} SUPERUSER; ROLLBACK;", refused=True)
        report("PASS CREATE_SUPERUSER_REFUSED")
        stage = "COPY_PROGRAM_REFUSED"
        sql(env, "BEGIN; COPY (SELECT 1) TO PROGRAM 'true'; ROLLBACK;", refused=True)
        report("PASS COPY_PROGRAM_REFUSED")
    except (Exception, KeyboardInterrupt):
        # Exception text can include passwords, SQL output or subprocess env.
        report("FAIL " + stage)
        failed = True
    finally:
        if requested_start:
            try:
                require(helper("stop").get("state") == "stopped")
                report("PASS STOP")
            except (Exception, KeyboardInterrupt):
                report("FAIL STOP")
                failed = True
            # Check even when stop failed or its reply was lost.
            try:
                require(helper("status").get("state") == "stopped")
                report("PASS CLEANUP_STATUS_STOPPED")
            except (Exception, KeyboardInterrupt):
                report("FAIL CLEANUP_STATUS_STOPPED")
                failed = True
    report("FAIL MANAGED_PG_SMOKE" if failed else "PASS MANAGED_PG_SMOKE")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
