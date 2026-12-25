#!/usr/bin/env python3
"""Zero-token webxtract upstream precheck. Only a confirmed upstream advance returns exit 0."""
import sys
sys.dont_write_bytecode = True

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import subprocess

SENSITIVE_CONTROL_VARS = (
    "OP_SERVICE_ACCOUNT_TOKEN",
    "OP_CONNECT_TOKEN",
    "OP_CONNECT_HOST",
    "OP_ACCOUNT",
    "OP_BIOMETRIC_UNLOCK_ENABLED",
    "SOPS_AGE_KEY",
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_KEY_CMD",
    "SOPS_AGE_RECIPIENTS",
    "WRR_SERVE_TOKEN",
    "WRR_SAG_TOKEN",
    "HITHINK_FINANCE_API_KEY",
)


def _sanitized_child_env() -> dict[str, str]:
    blocked = set(SENSITIVE_CONTROL_VARS)
    return {
        k: v
        for k, v in os.environ.items()
        if k not in blocked
        and not k.startswith("OP_SESSION_")
        and not k.upper().startswith("WRR_DIRECT_")
    }

NPM_LATEST = "https://registry.npmjs.org/webxtract/latest"
GITHUB_API = "https://api.github.com/repos/taehnkim/webxtract"
SHA_RE = r"[0-9a-f]{40}"
NUMBER_RE = r"(?:0|[1-9][0-9]*)"
IDENT_RE = rf"(?:{NUMBER_RE}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION_RE = (
    rf"{NUMBER_RE}\.{NUMBER_RE}\.{NUMBER_RE}"
    rf"(?:-{IDENT_RE}(?:\.{IDENT_RE})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "vendor" / "webxtract" / "UPSTREAM_MANIFEST.json"


def _github_headers() -> dict[str, str]:
    headers = {"User-Agent": "wrr-webxtract-upstream-precheck"}
    try:
        tok = (
            subprocess.check_output(
                ["gh", "auth", "token"],
                timeout=4,
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_sanitized_child_env(),
            )
            .decode("utf-8")
            .strip()
        )
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        pass
    return headers


def fetch_json(url: str):
    host, path = url.removeprefix("https://").split("/", 1)
    headers = _github_headers() if host == "api.github.com" else {"User-Agent": "wrr-webxtract-upstream-precheck"}
    conn = http.client.HTTPSConnection(host, timeout=10)
    try:
        conn.request("GET", "/" + path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            return None
        return json.loads(response.read(2_000_000))
    finally:
        conn.close()


def read_manifest(path: Path) -> tuple[str | None, str | None]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest root must be a JSON object")
    ver = data.get("version")
    commit = data.get("commit_sha")
    return (
        ver if isinstance(ver, str) else None,
        commit if isinstance(commit, str) else None,
    )


def read_value(reader, pattern: str) -> str | None:
    try:
        value = reader()
        if isinstance(value, str) and len(value) <= 256 and re.fullmatch(pattern, value):
            return value
    except (
        OSError,
        http.client.HTTPException,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
    ):
        pass
    return None


def precedence(version: str):
    core, _, pre = version.split("+")[0].partition("-")
    parts = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")) if pre else ()
    return tuple(map(int, core.split("."))), not pre, parts


def evaluate(
    local_version: str | None,
    upstream_version: str | None,
    local_commit: str | None,
    upstream_tag_or_commit: str | None,
    compare=fetch_json,
) -> dict:
    npm_update = None
    repo_update = None
    if local_version and upstream_version:
        npm_update = precedence(upstream_version) > precedence(local_version)
    if local_commit and upstream_tag_or_commit:
        if local_commit == upstream_tag_or_commit:
            repo_update = False
        else:
            status = read_value(
                lambda: compare(f"{GITHUB_API}/compare/{local_commit}...{upstream_tag_or_commit}?per_page=1")["status"],
                r"ahead|behind|identical|diverged",
            )
            if status in ("ahead", "behind", "identical"):
                repo_update = status == "ahead"
    return {
        "npm": {"local": local_version, "upstream": upstream_version, "update": npm_update},
        "repo": {"local": local_commit, "upstream": upstream_tag_or_commit, "update": repo_update},
        "exit_code": int(not (npm_update is True or repo_update is True)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--simulate-stale", action="store_true")
    args = parser.parse_args(argv)

    if args.simulate_stale:
        result = evaluate(
            "0.0.6",
            "0.0.7",
            "a" * 40,
            "b" * 40,
            compare=lambda _url: {"status": "ahead"},
        )
        result["simulated"] = True
    else:
        try:
            local_ver, local_sha = read_manifest(args.manifest)
        except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
            err_result = {
                "error": "invalid_or_missing_manifest",
                "detail": type(exc).__name__,
                "npm": {"local": None, "upstream": None, "update": None},
                "repo": {"local": None, "upstream": None, "update": None},
                "exit_code": 2,
            }
            stream = sys.stdout if args.check else sys.stderr
            print(json.dumps(err_result, separators=(",", ":")), file=stream)
            return 2
        npm_ver = read_value(lambda: fetch_json(NPM_LATEST)["version"], VERSION_RE)
        rel_tag = read_value(
            lambda: fetch_json(f"{GITHUB_API}/releases/latest")["tag_name"],
            rf"v?{VERSION_RE}",
        )
        gh_ref = None
        if rel_tag:
            gh_ref = read_value(
                lambda: fetch_json(f"{GITHUB_API}/commits/{rel_tag}")["sha"],
                SHA_RE,
            )
        result = evaluate(
            read_value(lambda: local_ver, VERSION_RE),
            npm_ver,
            read_value(lambda: local_sha, SHA_RE),
            gh_ref,
        )
    if args.check:
        print(json.dumps(result, separators=(",", ":")))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
