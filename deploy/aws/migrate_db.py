"""Migrates the database in APP_CONFIG in the local .env:

    python deploy/aws/migrate_db.py --check         only test the connection and show the schema version
    python deploy/aws/migrate_db.py                 create or update the tables (applies the missing migrations)
    python deploy/aws/migrate_db.py --from-aws /tthoron/dev/app-config:1
                                                    also bring the data from the database in those stored settings
                                                    (:1 = version 1)
    python deploy/aws/migrate_db.py --from-env-file .env.old
                                                    the same, from the database in another .env file

Bringing data: the old database is only read, and the new one must not have the app's tables yet. Nothing is
overwritten, and a copy that fails leaves nothing behind. Stop the app first: rows written meanwhile would be missed.
No secret is printed. Needs Go and the PostgreSQL client tools (PATH or .tools/pgsql/bin).
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERSIONS = "public.app_goose_db_version"  # goose's record of applied migrations


def read_env(path) -> dict:
    m = re.search(r"^\s*APP_CONFIG=(['\"]?)(\{.*\})\1\s*$", pathlib.Path(path).read_text(encoding="utf-8"), re.S | re.M)
    if not m:
        sys.exit(f"APP_CONFIG not found in {path}")
    return json.loads(m[2])


def read_aws(name: str, a) -> dict:
    r = subprocess.run(["aws", "ssm", "get-parameter", "--name", name, "--with-decryption", "--query", "Parameter.Value",
                        "--output", "text", "--profile", a.profile, "--region", a.region],
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        sys.exit(f"Can't read {name}: {r.stderr.strip()}")
    return json.loads(r.stdout)


def tool(name: str) -> str:
    local = ROOT / ".tools" / "pgsql" / "bin" / (name + (".exe" if os.name == "nt" else ""))
    found = str(local) if local.exists() else shutil.which(name)
    return found or sys.exit(f"{name} not found: install the PostgreSQL client tools")


class DB:
    def __init__(self, label: str, cfg: dict):
        self.label = label
        u = urlsplit(cfg["db"].get("migrator_dsn") or cfg["db"]["dsn"])
        port = u.port or 5432
        if (u.hostname or "").endswith(".pooler.supabase.com"):
            port = 5432  # the session pooler: the transaction pooler can't dump or migrate
        self.host = u.hostname or ""
        self.where = f"{self.host}:{port}{u.path}"
        self.id = (self.host, port, u.username, u.path)
        local = self.host in ("localhost", "127.0.0.1", "::1")
        self.env = {**os.environ, "PGHOST": self.host, "PGPORT": str(port), "PGUSER": unquote(u.username or ""),
                    "PGPASSWORD": unquote(u.password or ""), "PGDATABASE": u.path[1:] or "postgres", "PGCONNECT_TIMEOUT": "10",
                    "PGSSLMODE": parse_qs(u.query).get("sslmode", ["prefer" if local else "require"])[0]}

    def run(self, name: str, *args) -> str:
        r = subprocess.run([tool(name), *args], env=self.env, capture_output=True, text=True, encoding="utf-8")
        if r.returncode:
            err = r.stderr.strip()
            hint = ""
            if self.host.startswith("db.") and self.host.endswith(".supabase.co") and "translate host name" in err:
                hint = ("\nThis is Supabase's direct address. It needs IPv6, and doesn't exist while a project is paused or "
                        "deleted.\nIn the dashboard, check that the project is active, then use Connect > Session pooler.")
            elif "ENOTFOUND" in err or "enant or user not found" in err:
                hint = "\nThis pooler doesn't know the project: it is paused, deleted, or in another region."
            sys.exit(f"{self.label} database ({self.where}): {err[:600]}{hint}")
        return r.stdout.strip()

    def sql(self, q: str) -> str:
        return self.run("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", q)

    def check(self):
        self.version = int(self.sql("SHOW server_version_num")) // 10000
        self.has_app = self.sql(f"SELECT to_regclass('app.users') IS NOT NULL OR to_regclass('{VERSIONS}') IS NOT NULL "
                                "OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'app')") == "t"
        print(f"{self.label} database: {self.where}, PostgreSQL {self.version}, "
              + (f"app schema at version {self.schema()}" if self.has_app else "no app tables"))

    def schema(self) -> str:
        if self.sql(f"SELECT to_regclass('{VERSIONS}') IS NOT NULL") != "t":
            return "unknown"
        return self.sql(f"SELECT max(version_id) FROM {VERSIONS} WHERE is_applied")

    def counts(self) -> dict:
        out = self.sql("SELECT format('%I.%I', n.nspname, c.relname), (xpath('/row/n/text()', query_to_xml(format("
                       "'SELECT count(*) AS n FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text "
                       "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                       "WHERE n.nspname = 'app' AND c.relkind = 'r' ORDER BY 1")
        return dict(line.split("|") for line in out.splitlines())


def copy(old: DB, new: DB):
    with tempfile.TemporaryDirectory() as d:  # holds user data for a moment; deleted on every exit
        parts = []
        for i, what in enumerate((["-n", "app"], ["-t", VERSIONS])):
            f = pathlib.Path(d) / f"{i}.sql"
            old.run("pg_dump", "--no-owner", "--no-privileges", *what, "-f", str(f))
            parts.append(f)
        if new.version < 17:  # a setting that older servers don't know
            text = parts[0].read_bytes(), parts[1].read_bytes()
            for f, t in zip(parts, text):
                f.write_bytes(re.sub(rb"^SET transaction_timeout = 0;\r?\n", b"", t, count=1, flags=re.M))
        pre = pathlib.Path(d) / "pre.sql"
        pre.write_text("CREATE EXTENSION IF NOT EXISTS citext;\nCREATE EXTENSION IF NOT EXISTS pg_trgm;\n", encoding="utf-8")
        new.run("psql", "-Xq", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-o", os.devnull,
                *(x for f in (pre, *parts) for x in ("-f", str(f))))
    new.sql("ANALYZE")
    a, b = old.counts(), new.counts()
    diff = [f"  {t}: {a.get(t)} -> {b.get(t)}" for t in sorted({*a, *b}) if a.get(t) != b.get(t)]
    if diff:
        sys.exit("The copy is there, but these row counts differ. Was the app still running?\n" + "\n".join(diff))
    print(f"Copied {sum(map(int, a.values()))} rows in {len(a)} tables; every count matches. Schema version {new.schema()}.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--from-aws", metavar="NAME[:VERSION]")
    p.add_argument("--from-env-file", metavar="FILE")
    p.add_argument("--check", action="store_true")
    p.add_argument("--env-file", default=str(ROOT / ".env"), help="names the database to migrate (default: .env)")
    p.add_argument("--profile", default="tthoron")
    p.add_argument("--region", default="ap-southeast-2")
    a = p.parse_args()
    if a.from_aws and a.from_env_file:
        p.error("choose one of --from-aws and --from-env-file")

    cfg = read_env(a.env_file)
    old_cfg = read_aws(a.from_aws, a) if a.from_aws else read_env(a.from_env_file) if a.from_env_file else None
    new = DB("New" if old_cfg else "The", cfg)
    if old_cfg:
        old = DB("Old", old_cfg)
        if old.id == new.id:
            sys.exit(f"The old and the new database are the same: {new.where}")
        for part, key, what in (("providers", "keys_key", "provider API keys"), ("admin", "totp_key", "admin authenticator codes")):
            if old_cfg.get(part, {}).get(key) != cfg.get(part, {}).get(key):
                sys.exit(f"{part}.{key} differs between the old and the new settings: the copied {what} couldn't be read. "
                         "Use the old value in the new settings.")
        old.check()
        if not old.has_app:
            sys.exit("The old database has no app tables.")
    new.check()
    if old_cfg and new.has_app:
        sys.exit("The new database already has the app's tables, so no data was brought over. Nothing was changed.")
    if a.check:
        return print("Ready. Nothing was changed.")
    if old_cfg:
        copy(old, new)
    sys.stdout.flush()
    e = new.env
    dsn = "host='{PGHOST}' port={PGPORT} user='{PGUSER}' dbname='{PGDATABASE}' sslmode={PGSSLMODE}".format(**e)
    if subprocess.run(["go", "run", "./cmd/migrate", "up"], cwd=ROOT, env={**e, "DB_MIGRATOR_DSN": dsn}).returncode:
        sys.exit("The migrations failed.")
    print(f"Done. {new.where} is at schema version {new.schema()}.")


main()
