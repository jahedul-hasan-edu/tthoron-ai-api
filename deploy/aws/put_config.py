"""Copies APP_CONFIG from the local .env into an encrypted Parameter Store parameter, which the Lambda
functions read at startup:

    python deploy/aws/put_config.py /tthoron/dev/app-config [--check]

No secret is printed, and the temporary file is deleted. For a Supabase pooler address it switches the API to
the transaction pooler (port 6543) and keeps the session pooler (port 5432) for migrations.
--check only shows what would be stored.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]

p = argparse.ArgumentParser()
p.add_argument("name")
p.add_argument("--env-file", default=str(ROOT / ".env"))
p.add_argument("--profile", default="tthoron")
p.add_argument("--region", default="ap-southeast-2")
p.add_argument("--check", action="store_true")
a = p.parse_args()

m = re.search(r"^\s*APP_CONFIG=(['\"]?)(\{.*\})\1\s*$", pathlib.Path(a.env_file).read_text(encoding="utf-8"), re.S | re.M)
if not m:
    sys.exit(f"APP_CONFIG not found in {a.env_file}")
cfg = json.loads(m[2])
db = cfg["db"]
if re.search(r"\.pooler\.supabase\.com:5432/", db["dsn"]):
    db["migrator_dsn"] = db.get("migrator_dsn") or db["dsn"]
    db["dsn"] = db["dsn"].replace(".pooler.supabase.com:5432/", ".pooler.supabase.com:6543/")
    db["pooler_mode"] = "transaction"
value = json.dumps(cfg, ensure_ascii=False, separators=(",", ":"))
size = len(value.encode())
if size > 4096:
    sys.exit(f"The settings are {size} bytes; a standard parameter holds 4096.")


def host(dsn: str) -> str:
    u = urlsplit(dsn)
    return f"{u.hostname}:{u.port}"


print(f"Settings: {size} bytes. API database: {host(db['dsn'])} ({db.get('pooler_mode')}). "
      f"Migrations: {host(db.get('migrator_dsn') or db['dsn'])}.")
if a.check:
    sys.exit()

fd, tmp = tempfile.mkstemp()
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"Name": a.name, "Type": "SecureString", "Overwrite": True, "Value": value,
                   "Description": "tthoron API settings (APP_CONFIG)"}, f)
    ok = subprocess.run(["aws", "ssm", "put-parameter", "--cli-input-json", f"file://{tmp}",
                         "--profile", a.profile, "--region", a.region, "--output", "text"], stdout=subprocess.DEVNULL).returncode == 0
finally:
    os.unlink(tmp)
if not ok:
    sys.exit(f"Not stored. If your sign-in expired: aws login --profile {a.profile}")
print(f"Stored in {a.name}.")
