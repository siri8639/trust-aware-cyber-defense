"""Phase 2 environment check. Uses only the Python standard library.

Checks, in order:
  1. .env exists and no CHANGE_ME placeholders remain.
  2. The three database containers are running (skipped with --skip-docker).
  3. The backend health endpoint reports every data store as reachable.

Exit code 0 means everything passed; 1 means at least one check failed.

Usage (from the project folder):
  python scripts/verify_env.py
  python scripts/verify_env.py --skip-docker --url http://localhost:8000
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CONTAINERS = ("postgres", "neo4j", "chroma")
PLACEHOLDER = "CHANGE_ME"


def report(ok: bool, label: str, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {label}" + (f" - {detail}" if detail else ""))
    return ok


def check_env_file(env_path: Path) -> bool:
    if not env_path.is_file():
        return report(False, ".env file", f"not found at {env_path}; copy .env.example to .env")
    leftovers = []
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            if PLACEHOLDER in value:
                leftovers.append(key.strip())
    if leftovers:
        return report(False, ".env file", "replace CHANGE_ME in: " + ", ".join(leftovers))
    return report(True, ".env file", "present, no placeholders left")


def check_containers() -> bool:
    if shutil.which("docker") is None:
        return report(False, "Docker", "docker command not found")
    try:
        result = subprocess.run(
            ["docker", "compose", "ps", "--all", "--format", "json"],
            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
    except subprocess.TimeoutExpired:
        return report(False, "Docker", "docker compose ps timed out; is Docker Desktop running?")
    if result.returncode != 0:
        return report(False, "Docker", result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "docker compose ps failed")

    # Depending on the Compose version, output is one JSON array or one object per line.
    text = result.stdout.strip()
    rows = json.loads(text) if text.startswith("[") else [json.loads(line) for line in text.splitlines() if line.strip()]
    by_service = {row.get("Service"): row for row in rows}

    all_ok = True
    for service in EXPECTED_CONTAINERS:
        row = by_service.get(service)
        if row is None:
            all_ok &= report(False, f"container {service}", "not created; run: docker compose up -d")
            continue
        state, health = row.get("State", "?"), row.get("Health", "")
        healthy = state == "running" and health in ("", "healthy")
        all_ok &= report(healthy, f"container {service}", f"state={state}" + (f", health={health}" if health else ""))
    return all_ok


def check_backend(base_url: str) -> bool:
    url = base_url.rstrip("/") + "/api/v1/system/health"
    try:
        with urllib.request.urlopen(url, timeout=20) as response:  # noqa: S310 - local URL from the user
            body = json.load(response)
    except urllib.error.URLError as exc:
        return report(False, "backend health", f"cannot reach {url} ({exc.reason}); start the backend first")
    except (TimeoutError, json.JSONDecodeError) as exc:
        return report(False, "backend health", f"bad response from {url}: {exc}")

    all_ok = True
    for service in body.get("services", []):
        ok = service.get("status") == "ok"
        latency = service.get("latency_ms")
        detail = f"{latency} ms" if ok else service.get("detail", "")
        all_ok &= report(ok, f"service {service.get('name')}", detail)
    all_ok &= report(body.get("status") == "ok", "overall", f"backend {body.get('version')} reports {body.get('status')}")
    return all_ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the Phase 2 development environment.")
    parser.add_argument("--url", default="http://localhost:8000", help="backend base URL")
    parser.add_argument("--env-file", type=Path, default=PROJECT_ROOT / ".env")
    parser.add_argument("--skip-docker", action="store_true", help="skip the container check")
    args = parser.parse_args(argv)

    results = [check_env_file(args.env_file)]
    if not args.skip_docker:
        results.append(check_containers())
    results.append(check_backend(args.url))

    passed = all(results)
    print("\nAll checks passed." if passed else "\nSome checks failed. Fix the FAIL lines above and run again.")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
