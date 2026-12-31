"""Builds the Lambda packages: python deploy/aws/build.py

Writes bin/lambda/<name>-<hash>.zip for cmd/api, cmd/jobs and cmd/migrate, and prints their paths as JSON.
The same source gives the same hash, so an unchanged function is not released again.
"""
import hashlib
import io
import json
import os
import pathlib
import subprocess
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "bin" / "lambda"


def build(name: str) -> pathlib.Path:
    binary = OUT / name / "bootstrap"  # the name that the provided.al2023 runtime starts
    subprocess.run(
        ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", str(binary), f"./cmd/{name}"],
        cwd=ROOT, check=True, env={**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        info = zipfile.ZipInfo("bootstrap", date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3  # Unix, so that the executable bit below counts on Windows too
        info.external_attr = 0o755 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, binary.read_bytes(), compresslevel=9)
    package = OUT / f"{name}-{hashlib.sha256(binary.read_bytes()).hexdigest()[:16]}.zip"
    package.write_bytes(buf.getvalue())
    return package


if __name__ == "__main__":
    for old in OUT.glob("*.zip"):
        old.unlink()
    print(json.dumps({n: build(n).relative_to(ROOT).as_posix() for n in ("api", "jobs", "migrate")}, indent=2))
