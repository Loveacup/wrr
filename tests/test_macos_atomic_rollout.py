"""Offline behavior-seam tests for WRR W1.3 rollout script and daily wrapper."""

import hashlib
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DAILY_WRAPPER = REPO_ROOT / "tools" / "wrr-research-daily"
ROLLOUT_SCRIPT = REPO_ROOT / "tools" / "macos_atomic_rollout.sh"
EXPECTED_DAILY_SHA256 = (
    "a5eed41237e333c2abacf692ad5a15ac45976d8e0f4b2a6b7ea98c7908541776"
)
VALID_ROOT_HASH = "0123456789abcdef0123456789abcdef01234567"
OLD_BINARY_BYTES = b"#!/bin/sh\necho OLD_WRR_BINARY\n"
NEW_BINARY_BYTES = b"#!/bin/sh\necho NEW_WRR_BINARY\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


CODESIGN_MOCK_SOURCE = r"""
import json, os, sys
from pathlib import Path

state = json.loads(Path(os.environ["MOCK_STATE_PATH"]).read_text(encoding="utf-8"))
log_path = Path(os.environ["MOCK_CODESIGN_LOG"])
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": args}) + "\n")

if "--force" in args:
    if state.get("sign_exit", 0) != 0:
        sys.stderr.write("mock codesign sign failed\n")
        sys.exit(state["sign_exit"])
    target = Path(args[-1])
    target.write_bytes(target.read_bytes() + b"\n#SIGNED_MARKER\n")
    sys.exit(0)

if "--verify" in args:
    rc = state.get("verify_exit", 0)
    if rc != 0:
        sys.stderr.write("invalid signature\n")
    else:
        sys.stderr.write(f"{args[-1]}: valid on disk\n")
    sys.exit(rc)

if "-dv" in args:
    ident = state.get("identifier", "local.wrr.serve")
    auth = state.get("authority", "WRR Local Signer")
    sys.stderr.write(f"Executable={args[-1]}\n")
    sys.stderr.write(f"Identifier={ident}\n")
    if state.get("signature_adhoc", False):
        sys.stderr.write("Signature=adhoc\n")
    else:
        sys.stderr.write(f"Authority={auth}\n")
    sys.exit(state.get("dv_exit", 0))

if "-d" in args and "-r-" in args:
    sys.stderr.write(f"Executable={args[-1]}\n")
    sys.stdout.write(state.get("designated_requirement", "") + "\n")
    sys.exit(state.get("dr_exit", 0))

sys.stderr.write(f"unexpected codesign args: {args}\n")
sys.exit(99)
"""

LAUNCHCTL_MOCK_SOURCE = r"""
import hashlib, json, os, sys
from pathlib import Path

state_path = Path(os.environ["MOCK_STATE_PATH"])
state = json.loads(state_path.read_text(encoding="utf-8"))
log_path = Path(os.environ["MOCK_LAUNCHCTL_LOG"])
target_bin = Path(state["target_bin"])
target_bytes = target_bin.read_bytes() if target_bin.exists() else b""
kind = "new" if b"NEW_WRR_BINARY" in target_bytes else "old"
args = sys.argv[1:]

with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "argv": args,
        "kind": kind,
        "target_sha256": hashlib.sha256(target_bytes).hexdigest() if target_bytes else "",
    }) + "\n")

if not args:
    sys.exit(2)

cmd = args[0]
if cmd == "kickstart":
    sys.stderr.write("FORBIDDEN kickstart invoked\n")
    sys.exit(97)

if cmd == "bootout":
    if not state.get("loaded", True):
        sys.stderr.write("Boot-out failed: 3: No such process\n")
        sys.exit(3)
    state["loaded"] = False
    state["bootout_count"] = state.get("bootout_count", 0) + 1
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

if cmd == "bootstrap":
    fail_kinds = state.get("bootstrap_fail_kinds", [])
    if kind in fail_kinds:
        sys.stderr.write("Bootstrap failed: 5: Input/output error\n")
        sys.exit(5)
    state["loaded"] = True
    state["bootstrap_count"] = state.get("bootstrap_count", 0) + 1
    state["print_calls"] = 0
    state["active_kind"] = kind
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

if cmd == "print":
    if not state.get("loaded", False):
        sys.stderr.write("Could not find service\n")
        sys.exit(113)
    active_kind = state.get("active_kind", kind)
    pids = state.get(f"{active_kind}_pids", [3100 if active_kind == "old" else 4100])
    idx = min(state.get("print_calls", 0), len(pids) - 1)
    pid = pids[idx]
    state["print_calls"] = state.get("print_calls", 0) + 1
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.stdout.write(f"gui/501/local.wrr.serve = {{\n\tstate = running\n\tpid = {pid}\n}}\n")
    sys.exit(0)

sys.stderr.write(f"unexpected launchctl args: {args}\n")
sys.exit(98)
"""

CURL_MOCK_SOURCE = r"""
import json, os, re, sys
from pathlib import Path

state_path = Path(os.environ["MOCK_STATE_PATH"])
state = json.loads(state_path.read_text(encoding="utf-8"))
log_path = Path(os.environ["MOCK_CURL_LOG"])
args = sys.argv[1:]
stdin_data = ""
if "-K" in args:
    k_idx = args.index("-K")
    if k_idx + 1 < len(args) and args[k_idx + 1] == "-":
        stdin_data = sys.stdin.read()

active_kind = state.get("active_kind", "old")
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "argv": args,
        "stdin": stdin_data,
        "active_kind": active_kind,
    }) + "\n")

expected_token = state.get("expected_token", "")
auth_ok = False
m = re.search(r'^header\s*=\s*"((?:\\.|[^"\\])*)"\s*$', stdin_data, re.MULTILINE)
if m:
    raw = m.group(1)
    unescaped = re.sub(r'\\(.)', r'\1', raw)
    if unescaped == f"Authorization: Bearer {expected_token}":
        auth_ok = True

if auth_ok:
    code = state.get(f"{active_kind}_auth_code", 200)
elif "-K" in args:
    code = 403
else:
    code = state.get(f"{active_kind}_anon_code", 401)

sys.stdout.write(str(code))
sys.exit(0)
"""


class RolloutTestCase(unittest.TestCase):
    """Isolated temp-dir harness with mocked codesign, launchctl, and curl."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.bin_dir = self.root / "bin"
        self.mock_dir = self.root / "mocks"
        self.agent_dir = self.root / "launchagents"
        self.config_dir = self.root / "config"
        self.state_dir = self.root / "state"
        self.backup_dir = self.root / "backup"
        self.cand_dir = self.root / "candidates"
        for d in (
            self.home,
            self.bin_dir,
            self.mock_dir,
            self.agent_dir,
            self.config_dir,
            self.cand_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        self.target_bin = self.bin_dir / "wrr"
        self.target_bin.write_bytes(OLD_BINARY_BYTES)
        os.chmod(self.target_bin, 0o755)

        self.candidate_bin = self.cand_dir / "wrr-new"
        self.candidate_bin.write_bytes(NEW_BINARY_BYTES)
        os.chmod(self.candidate_bin, 0o755)

        self.plist = self.agent_dir / "local.wrr.serve.plist"
        with self.plist.open("wb") as fh:
            plistlib.dump(
                {
                    "Label": "local.wrr.serve",
                    "ProgramArguments": [str(self.target_bin), "serve"],
                    "EnvironmentVariables": {
                        "WRR_CACHE_DIR": str(self.state_dir),
                        "WRR_LOG_LEVEL": "info",
                    },
                },
                fh,
            )

        self.profile = self.config_dir / "profile.json"
        self.codesign_log = self.mock_dir / "codesign.jsonl"
        self.launchctl_log = self.mock_dir / "launchctl.jsonl"
        self.curl_log = self.mock_dir / "curl.jsonl"
        self.mock_state_path = self.mock_dir / "state.json"

        self.mock_codesign = self._write_shim("codesign", CODESIGN_MOCK_SOURCE)
        self.mock_launchctl = self._write_shim("launchctl", LAUNCHCTL_MOCK_SOURCE)
        self.mock_curl = self._write_shim("curl", CURL_MOCK_SOURCE)

        self.token = "test-rollout-token-value"
        self.set_mock_state(
            target_bin=str(self.target_bin),
            expected_token=self.token,
            identifier="local.wrr.serve",
            authority="WRR Local Signer",
            signature_adhoc=False,
            verify_exit=0,
            sign_exit=0,
            designated_requirement=(
                'designated => identifier "local.wrr.serve" '
                f'and certificate root = H"{VALID_ROOT_HASH}"'
            ),
            loaded=True,
            active_kind="old",
            old_pids=[3100],
            new_pids=[4100],
            old_anon_code=401,
            old_auth_code=200,
            new_anon_code=401,
            new_auth_code=200,
            bootstrap_fail_kinds=[],
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_shim(self, name: str, source: str) -> Path:
        path = self.mock_dir / name
        path.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
        os.chmod(path, 0o755)
        return path

    def set_mock_state(self, **overrides: object) -> None:
        if self.mock_state_path.exists():
            data = json.loads(self.mock_state_path.read_text(encoding="utf-8"))
        else:
            data = {}
        data.update(overrides)
        self.mock_state_path.write_text(json.dumps(data), encoding="utf-8")

    def base_rollout_args(self) -> list[str]:
        return [
            "--candidate",
            str(self.candidate_bin),
            "--target-bin",
            str(self.target_bin),
            "--plist",
            str(self.plist),
            "--profile",
            str(self.profile),
            "--state-cache-dir",
            str(self.state_dir),
            "--backup-dir",
            str(self.backup_dir),
            "--label",
            "local.wrr.serve",
            "--uid",
            "501",
            "--signer",
            "WRR Local Signer",
            "--health-url",
            "http://127.0.0.1:18991/v1/health",
            "--health-timeout",
            "2",
            "--pid-stable-secs",
            "1",
        ]

    def run_script(
        self, args: list[str], env_extra: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("WRR_SERVE_TOKEN", None)
        env.update(
            {
                "HOME": str(self.home),
                "CODESIGN_BIN": str(self.mock_codesign),
                "LAUNCHCTL_BIN": str(self.mock_launchctl),
                "CURL_BIN": str(self.mock_curl),
                "PYTHON_BIN": sys.executable,
                "MOCK_STATE_PATH": str(self.mock_state_path),
                "MOCK_CODESIGN_LOG": str(self.codesign_log),
                "MOCK_LAUNCHCTL_LOG": str(self.launchctl_log),
                "MOCK_CURL_LOG": str(self.curl_log),
            }
        )
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(ROLLOUT_SCRIPT), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def leftover_stage_files(self) -> list[Path]:
        return list(self.bin_dir.glob(".wrr-rollout-*"))


class TestWrrResearchDailyContract(unittest.TestCase):
    """Behavior and static-hygiene contract for tools/wrr-research-daily."""

    def test_exists_executable_and_matches_pinned_sha256(self) -> None:
        self.assertTrue(DAILY_WRAPPER.is_file(), "tools/wrr-research-daily must exist")
        self.assertFalse(DAILY_WRAPPER.is_symlink(), "must be a regular file")
        mode = stat.S_IMODE(DAILY_WRAPPER.stat().st_mode)
        self.assertEqual(mode, 0o755, f"expected mode 0755, got {oct(mode)}")
        digest = hashlib.sha256(DAILY_WRAPPER.read_bytes()).hexdigest()
        self.assertEqual(digest, EXPECTED_DAILY_SHA256)

    def test_passes_bash_syntax_check(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(DAILY_WRAPPER)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_contains_no_hardcoded_secrets_private_paths_or_lan_ips(self) -> None:
        text = DAILY_WRAPPER.read_text(encoding="utf-8")
        forbidden_literals = (
            "/Users/",
            "/Volumes/",
            "sk-",
            "ghp_",
            "glpat-",
            "AKIA",
            "Bearer ",
            "xoxb-",
            "op://",
        )
        for token in forbidden_literals:
            self.assertNotIn(token, text, f"unexpected forbidden token: {token!r}")

        lan_ip_patterns = (
            r"\b192\.168\.\d+\.\d+\b",
            r"\b10\.\d+\.\d+\.\d+\b",
            r"\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b",
            r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b",
        )
        for pattern in lan_ip_patterns:
            self.assertIsNone(
                re.search(pattern, text),
                f"unexpected private/LAN IP matching {pattern}",
            )


class TestRolloutPreflightAndCodesign(RolloutTestCase):
    """Static contract, preflight validation, and strict codesign/DR gating."""

    def test_script_static_contract(self) -> None:
        self.assertTrue(ROLLOUT_SCRIPT.is_file(), "rollout script must exist")
        self.assertEqual(stat.S_IMODE(ROLLOUT_SCRIPT.stat().st_mode), 0o755)
        syntax = subprocess.run(
            ["bash", "-n", str(ROLLOUT_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        text = ROLLOUT_SCRIPT.read_text(encoding="utf-8")
        for forbidden in ("/Users/", "/Volumes/", "kickstart", "<<", "<<<"):
            self.assertNotIn(forbidden, text, f"forbidden token: {forbidden!r}")

    def test_preflight_rejects_invalid_inputs_without_touching_target(self) -> None:
        old_sha = sha256_file(self.target_bin)
        symlink_cand = self.cand_dir / "wrr-link"
        symlink_cand.symlink_to(self.candidate_bin)
        non_exec_cand = self.cand_dir / "wrr-noexec"
        non_exec_cand.write_bytes(NEW_BINARY_BYTES)
        os.chmod(non_exec_cand, 0o644)
        empty_token_file = self.root / "empty.token"
        empty_token_file.write_text("\n", encoding="utf-8")

        cases = [
            ("missing_candidate", ["--candidate", str(self.cand_dir / "missing")], {"WRR_SERVE_TOKEN": self.token}),
            ("non_exec_candidate", ["--candidate", str(non_exec_cand)], {"WRR_SERVE_TOKEN": self.token}),
            ("symlink_candidate", ["--candidate", str(symlink_cand)], {"WRR_SERVE_TOKEN": self.token}),
            ("missing_plist", ["--plist", str(self.root / "missing.plist")], {"WRR_SERVE_TOKEN": self.token}),
            ("missing_target_dir", ["--target-bin", str(self.root / "nope" / "wrr")], {"WRR_SERVE_TOKEN": self.token}),
            ("missing_token_env", [], {}),
            ("empty_token_file", ["--token-file", str(empty_token_file)], {}),
            ("conflict_check_and_candidate", ["--check"], {"WRR_SERVE_TOKEN": self.token}),
            ("conflict_migrate_and_candidate", ["--migrate-cache-dir"], {"WRR_SERVE_TOKEN": self.token}),
        ]
        for name, extra_args, env_extra in cases:
            with self.subTest(case=name):
                args = self.base_rollout_args()
                # Replace overridden flags cleanly.
                if name in {"missing_candidate", "non_exec_candidate", "symlink_candidate", "missing_plist", "missing_target_dir"}:
                    flag = extra_args[0]
                    idx = args.index(flag)
                    args[idx + 1] = extra_args[1]
                else:
                    args.extend(extra_args)
                res = self.run_script(args, env_extra=env_extra)
                self.assertNotEqual(res.returncode, 0, f"{name} unexpectedly succeeded")
                self.assertEqual(sha256_file(self.target_bin), old_sha)
                self.assertEqual(read_jsonl(self.launchctl_log), [])
                self.assertEqual(self.leftover_stage_files(), [])

        with self.subTest(case="conflict_check_and_migrate"):
            res = self.run_script(["--check", "--migrate-cache-dir"])
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(read_jsonl(self.launchctl_log), [])

    def test_codesign_and_dr_failures_block_swap_and_cleanup(self) -> None:
        old_sha = sha256_file(self.target_bin)
        cases = [
            (
                "adhoc_cdhash_only_dr",
                {
                    "designated_requirement": 'designated => cdhash H"0123456789abcdef0123456789abcdef01234567"',
                },
            ),
            (
                "missing_commented_dr",
                {
                    "designated_requirement": "# designated => (none)",
                },
            ),
            (
                "wrong_identifier",
                {
                    "identifier": "com.example.other",
                },
            ),
            (
                "wrong_authority",
                {
                    "authority": "Untrusted Signer",
                },
            ),
            (
                "verify_strict_failed",
                {
                    "verify_exit": 1,
                },
            ),
        ]
        for name, overrides in cases:
            with self.subTest(case=name):
                self.codesign_log.unlink(missing_ok=True)
                self.launchctl_log.unlink(missing_ok=True)
                state_update = {
                    "identifier": "local.wrr.serve",
                    "authority": "WRR Local Signer",
                    "signature_adhoc": False,
                    "verify_exit": 0,
                    "designated_requirement": (
                        'designated => identifier "local.wrr.serve" '
                        f'and certificate root = H"{VALID_ROOT_HASH}"'
                    ),
                }
                state_update.update(overrides)
                self.set_mock_state(**state_update)
                res = self.run_script(
                    self.base_rollout_args(), env_extra={"WRR_SERVE_TOKEN": self.token}
                )
                self.assertNotEqual(res.returncode, 0, f"{name} unexpectedly succeeded")
                self.assertEqual(sha256_file(self.target_bin), old_sha)
                self.assertEqual(read_jsonl(self.launchctl_log), [])
                self.assertEqual(self.leftover_stage_files(), [])


class TestHappyRollout(RolloutTestCase):
    """End-to-end happy rollout behavior seam (token-env and token-file)."""

    def _assert_happy_rollout_contracts(
        self, res: subprocess.CompletedProcess[str], old_sha: str, secret: str
    ) -> None:
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        expected_new_sha = sha256_bytes(NEW_BINARY_BYTES + b"\n#SIGNED_MARKER\n")

        payload = json.loads(res.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["old_sha256"], old_sha)
        self.assertEqual(payload["new_sha256"], expected_new_sha)
        self.assertEqual(payload["pid"], 4100)
        self.assertTrue(payload["health_verified"])

        # Zero secret leakage in outputs.
        self.assertNotIn(secret, res.stdout)
        self.assertNotIn(secret, res.stderr)

        # Codesign sequence.
        cs_calls = [row["argv"] for row in read_jsonl(self.codesign_log)]
        self.assertEqual(len(cs_calls), 4)
        self.assertEqual(
            cs_calls[0][:-1],
            [
                "--force",
                "--sign",
                "WRR Local Signer",
                "--identifier",
                "local.wrr.serve",
                "--timestamp=none",
            ],
        )
        self.assertEqual(cs_calls[1][:-1], ["--verify", "--strict", "--verbose=2"])
        self.assertEqual(cs_calls[2][:-1], ["-dv", "--verbose=2"])
        self.assertEqual(cs_calls[3][:-1], ["-d", "-r-"])

        # Backup directory, preserved previous binary, and manifest.
        self.assertEqual(stat.S_IMODE(self.backup_dir.stat().st_mode), 0o700)
        prev_bin = self.backup_dir / "wrr.prev"
        self.assertEqual(sha256_file(prev_bin), old_sha)
        manifest_path = self.backup_dir / "manifest.json"
        self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o600)
        manifest_raw = manifest_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, manifest_raw)
        manifest = json.loads(manifest_raw)
        self.assertEqual(manifest["label"], "local.wrr.serve")
        self.assertEqual(manifest["signer"], "WRR Local Signer")
        self.assertEqual(manifest["old_sha256"], old_sha)
        self.assertEqual(manifest["new_sha256"], expected_new_sha)
        self.assertIn("timestamp_utc", manifest)

        # Swapped binary bytes and executability.
        self.assertEqual(sha256_file(self.target_bin), expected_new_sha)
        self.assertTrue(os.access(self.target_bin, os.X_OK))
        self.assertEqual(self.leftover_stage_files(), [])

        # launchctl uses bootout then bootstrap, never kickstart.
        lc_calls = [row["argv"] for row in read_jsonl(self.launchctl_log)]
        self.assertFalse(any(call and call[0] == "kickstart" for call in lc_calls))
        bootout_idx = next(
            i for i, c in enumerate(lc_calls) if c == ["bootout", "gui/501/local.wrr.serve"]
        )
        bootstrap_idx = next(
            i
            for i, c in enumerate(lc_calls)
            if c == ["bootstrap", "gui/501", str(self.plist)]
        )
        self.assertLess(bootout_idx, bootstrap_idx)
        print_after = [
            c for c in lc_calls[bootstrap_idx + 1 :] if c == ["print", "gui/501/local.wrr.serve"]
        ]
        self.assertGreaterEqual(len(print_after), 2)

        # curl probes: --noproxy '*', anon without -K -, auth with -K - and token off argv.
        curl_calls = read_jsonl(self.curl_log)
        self.assertGreaterEqual(len(curl_calls), 4)
        for row in curl_calls:
            argv = row["argv"]
            self.assertIn("--noproxy", argv)
            np_idx = argv.index("--noproxy")
            self.assertEqual(argv[np_idx + 1], "*")
            for arg in argv:
                self.assertNotIn(secret, arg)
        anon_calls = [r for r in curl_calls if "-K" not in r["argv"]]
        auth_calls = [r for r in curl_calls if "-K" in r["argv"]]
        self.assertGreaterEqual(len(anon_calls), 2)
        self.assertGreaterEqual(len(auth_calls), 2)
        for row in auth_calls:
            k_idx = row["argv"].index("-K")
            self.assertEqual(row["argv"][k_idx + 1], "-")
            self.assertIn("Authorization: Bearer ", row["stdin"])

    def test_happy_rollout_with_token_env(self) -> None:
        old_sha = sha256_file(self.target_bin)
        res = self.run_script(
            self.base_rollout_args(), env_extra={"WRR_SERVE_TOKEN": self.token}
        )
        self._assert_happy_rollout_contracts(res, old_sha, self.token)

    def test_happy_rollout_with_token_file_special_chars(self) -> None:
        special_token = 'tok"with\\slash and space'
        self.set_mock_state(expected_token=special_token)
        token_file = self.root / "serve.token"
        token_file.write_text(special_token + "\n", encoding="utf-8")
        os.chmod(token_file, 0o600)
        old_sha = sha256_file(self.target_bin)
        args = self.base_rollout_args() + ["--token-file", str(token_file)]
        res = self.run_script(args)
        self._assert_happy_rollout_contracts(res, old_sha, special_token)


class TestAutomaticRollback(RolloutTestCase):
    """Post-swap failure handling and automatic rollback behavior seam."""

    def _run_rollback_case(
        self, expected_rollback_ok: bool, **state_overrides: object
    ) -> dict:
        old_sha = sha256_file(self.target_bin)
        self.set_mock_state(**state_overrides)
        res = self.run_script(
            self.base_rollout_args(), env_extra={"WRR_SERVE_TOKEN": self.token}
        )
        self.assertEqual(res.returncode, 1, f"stdout={res.stdout}\nstderr={res.stderr}")
        self.assertNotIn(self.token, res.stdout)
        self.assertNotIn(self.token, res.stderr)
        self.assertEqual(sha256_file(self.target_bin), old_sha)
        self.assertTrue(os.access(self.target_bin, os.X_OK))
        self.assertEqual(self.leftover_stage_files(), [])

        lc_calls = [row["argv"] for row in read_jsonl(self.launchctl_log)]
        self.assertFalse(any(call and call[0] == "kickstart" for call in lc_calls))
        bootouts = [c for c in lc_calls if c == ["bootout", "gui/501/local.wrr.serve"]]
        bootstraps = [
            c for c in lc_calls if c == ["bootstrap", "gui/501", str(self.plist)]
        ]
        self.assertEqual(len(bootouts), 2)
        self.assertEqual(len(bootstraps), 2)

        payload = json.loads(res.stdout)
        self.assertTrue(payload["rollback_attempted"])
        self.assertIs(payload["rollback_succeeded"], expected_rollback_ok)
        self.assertEqual(payload["restored_sha256"], old_sha)
        return payload

    def test_auth_health_500_triggers_rollback(self) -> None:
        payload = self._run_rollback_case(True, new_auth_code=500)
        self.assertEqual(payload["status"], "rolled_back")

    def test_anon_health_200_triggers_rollback(self) -> None:
        payload = self._run_rollback_case(True, new_anon_code=200)
        self.assertEqual(payload["status"], "rolled_back")

    def test_pid_change_during_stability_window_triggers_rollback(self) -> None:
        payload = self._run_rollback_case(True, new_pids=[4101, 4102], old_pids=[3100])
        self.assertEqual(payload["status"], "rolled_back")
        self.assertEqual(payload["failure_reason"], "pid_changed")

    def test_bootstrap_failure_triggers_rollback(self) -> None:
        payload = self._run_rollback_case(True, bootstrap_fail_kinds=["new"])
        self.assertEqual(payload["status"], "rolled_back")

    def test_rollback_reports_failure_when_old_binary_also_unhealthy(self) -> None:
        payload = self._run_rollback_case(
            False, new_auth_code=500, old_auth_code=503
        )
        self.assertEqual(payload["status"], "rollback_failed")


class TestCacheCheckMode(RolloutTestCase):
    """Read-only --check cache-dir inspection seam."""

    def _write_plist_cache(self, cache_dir: str | None) -> None:
        env_vars = {"WRR_LOG_LEVEL": "info"}
        if cache_dir is not None:
            env_vars["WRR_CACHE_DIR"] = cache_dir
        with self.plist.open("wb") as fh:
            plistlib.dump(
                {
                    "Label": "local.wrr.serve",
                    "ProgramArguments": [str(self.target_bin), "serve"],
                    "EnvironmentVariables": env_vars,
                },
                fh,
            )

    def _write_profile(self, data: dict) -> None:
        self.profile.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.chmod(self.profile, 0o600)

    def _check_args(self, target_dir: Path | None = None) -> list[str]:
        return [
            "--check",
            "--plist",
            str(self.plist),
            "--profile",
            str(self.profile),
            "--state-cache-dir",
            str(target_dir or self.state_dir),
        ]

    def test_detects_split_brain_without_leaking_profile_secrets(self) -> None:
        dir_a = self.root / "cache-a"
        dir_b = self.root / "cache-b"
        self._write_plist_cache(str(dir_a))
        self._write_profile(
            {
                "cache_dir": str(dir_b),
                "op_secret_refs": {"brave": "op://vault/item/key"},
                "api_key": "DUMMY_SECRET_VALUE_999",
            }
        )
        res = self.run_script(self._check_args())
        self.assertEqual(res.returncode, 1, f"stdout={res.stdout}\nstderr={res.stderr}")
        payload = json.loads(res.stdout)
        self.assertFalse(payload["unified"])
        self.assertTrue(payload["split_brain"])
        self.assertTrue(payload["needs_migration"])
        self.assertEqual(payload["target_state_cache_dir"], os.path.normpath(str(self.state_dir)))
        self.assertEqual(payload["plist_cache_dir"], os.path.normpath(str(dir_a)))
        self.assertEqual(payload["profile_cache_dir"], os.path.normpath(str(dir_b)))
        for secret in ("op_secret_refs", "op://vault/item/key", "api_key", "DUMMY_SECRET_VALUE_999"):
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
        self.assertFalse(self.state_dir.exists())
        self.assertEqual(read_jsonl(self.launchctl_log), [])
        self.assertEqual(read_jsonl(self.codesign_log), [])
        self.assertEqual(read_jsonl(self.curl_log), [])

    def test_unified_matching_target_normalizes_tilde_and_trailing_slash(self) -> None:
        home_state = self.home / ".local" / "state" / "wrr"
        self._write_plist_cache("~/.local/state/wrr/")
        self._write_profile({"cache_dir": str(home_state) + "/"})
        res = self.run_script(self._check_args(target_dir=home_state))
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        payload = json.loads(res.stdout)
        self.assertTrue(payload["unified"])
        self.assertFalse(payload["split_brain"])
        self.assertFalse(payload["needs_migration"])
        self.assertEqual(payload["plist_cache_dir"], os.path.normpath(str(home_state)))
        self.assertEqual(payload["profile_cache_dir"], os.path.normpath(str(home_state)))
        self.assertEqual(payload["legacy_cache_dirs_present"], [])

    def test_detects_legacy_home_cache_with_missing_or_newer_files(self) -> None:
        self._write_plist_cache(str(self.state_dir))
        self._write_profile({"cache_dir": str(self.state_dir)})
        self.state_dir.mkdir(parents=True, exist_ok=True)
        legacy_dir = self.home / ".cache" / "wrr"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        legacy_file = legacy_dir / "runtime.json"
        legacy_file.write_text("LEGACY_CONTENT", encoding="utf-8")
        os.utime(legacy_file, ns=(2_000_000_000_000, 2_000_000_000_000))

        # Missing file in target -> exit 1
        res_missing = self.run_script(self._check_args())
        self.assertEqual(res_missing.returncode, 1, f"stdout={res_missing.stdout}")
        p_missing = json.loads(res_missing.stdout)
        self.assertFalse(p_missing["unified"])
        self.assertTrue(p_missing["needs_migration"])
        self.assertEqual(
            p_missing["legacy_cache_dirs_present"],
            [os.path.normpath(str(legacy_dir))],
        )

        # Older file in target -> exit 1
        target_file = self.state_dir / "runtime.json"
        target_file.write_text("OLDER_TARGET", encoding="utf-8")
        os.utime(target_file, ns=(1_000_000_000_000, 1_000_000_000_000))
        res_older = self.run_script(self._check_args())
        self.assertEqual(res_older.returncode, 1, f"stdout={res_older.stdout}")
        p_older = json.loads(res_older.stdout)
        self.assertFalse(p_older["unified"])
        self.assertTrue(p_older["needs_migration"])

        # Newer/equal file in target -> exit 0 even though legacy dir still exists
        os.utime(target_file, ns=(3_000_000_000_000, 3_000_000_000_000))
        res_ok = self.run_script(self._check_args())
        self.assertEqual(res_ok.returncode, 0, f"stdout={res_ok.stdout}")
        p_ok = json.loads(res_ok.stdout)
        self.assertTrue(p_ok["unified"])
        self.assertFalse(p_ok["needs_migration"])
        self.assertEqual(
            p_ok["legacy_cache_dirs_present"],
            [os.path.normpath(str(legacy_dir))],
        )

    def test_same_old_dir_not_matching_target_needs_migration(self) -> None:
        old_dir = self.root / "legacy-cache"
        self._write_plist_cache(str(old_dir))
        self._write_profile({"cache_dir": str(old_dir)})
        res = self.run_script(self._check_args())
        self.assertEqual(res.returncode, 1)
        payload = json.loads(res.stdout)
        self.assertFalse(payload["unified"])
        self.assertFalse(payload["split_brain"])
        self.assertTrue(payload["needs_migration"])

    def test_one_sided_missing_reports_split_brain(self) -> None:
        self._write_plist_cache(None)
        self._write_profile({"cache_dir": str(self.state_dir)})
        res = self.run_script(self._check_args())
        self.assertEqual(res.returncode, 1)
        payload = json.loads(res.stdout)
        self.assertFalse(payload["unified"])
        self.assertTrue(payload["split_brain"])
        self.assertTrue(payload["needs_migration"])
        self.assertIsNone(payload["plist_cache_dir"])


class TestCacheMigrateMode(RolloutTestCase):
    """Controlled --migrate-cache-dir behavior seam."""

    def test_migrates_non_destructively_updates_configs_and_passes_check(self) -> None:
        dir_a = self.root / "old-cache-a"
        dir_b = self.root / "old-cache-b"
        outside_file = self.root / "outside-secret.txt"
        outside_file.write_text("OUTSIDE_SECRET_PAYLOAD", encoding="utf-8")

        (dir_a / "nested").mkdir(parents=True, exist_ok=True)
        nested_file = dir_a / "nested" / "item.json"
        nested_file.write_text("STATE_BODY_A", encoding="utf-8")
        os.chmod(nested_file, 0o640)
        (dir_a / "shared.json").write_text("FROM_OLD_A", encoding="utf-8")
        (dir_a / "escape.json").symlink_to(outside_file)

        dir_b.mkdir(parents=True, exist_ok=True)
        (dir_b / "from_b.json").write_text("SECRET_STATE_BODY_B", encoding="utf-8")

        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "shared.json").write_text("EXISTING_TARGET_CONTENT", encoding="utf-8")

        with self.plist.open("wb") as fh:
            plistlib.dump(
                {
                    "Label": "local.wrr.serve",
                    "ProgramArguments": [str(self.target_bin), "serve"],
                    "EnvironmentVariables": {
                        "WRR_CACHE_DIR": str(dir_a),
                        "WRR_LOG_LEVEL": "info",
                    },
                },
                fh,
            )

        profile_data = {
            "cache_dir": str(dir_b),
            "op_secret_refs": {"brave": "op://vault/item/key"},
            "api_key": "DUMMY_SECRET_VALUE_999",
            "custom_nested": {"flag": True, "count": 7},
        }
        self.profile.write_text(json.dumps(profile_data, indent=2) + "\n", encoding="utf-8")
        os.chmod(self.profile, 0o600)

        res = self.run_script(
            [
                "--migrate-cache-dir",
                "--plist",
                str(self.plist),
                "--profile",
                str(self.profile),
                "--state-cache-dir",
                str(self.state_dir),
                "--backup-dir",
                str(self.backup_dir),
            ]
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        summary = json.loads(res.stdout)
        self.assertEqual(summary["copied_files"], 2)
        self.assertEqual(summary["skipped_existing"], 1)
        self.assertEqual(summary["skipped_symlinks"], 1)
        self.assertEqual(summary["skipped_files"], 2)

        # Zero secret or state-body leakage.
        for secret in (
            "op_secret_refs",
            "op://vault/item/key",
            "api_key",
            "DUMMY_SECRET_VALUE_999",
            "STATE_BODY_A",
            "SECRET_STATE_BODY_B",
            "OUTSIDE_SECRET_PAYLOAD",
            "EXISTING_TARGET_CONTENT",
        ):
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)

        # Backups and permissions.
        self.assertEqual(stat.S_IMODE(self.backup_dir.stat().st_mode), 0o700)
        self.assertTrue((self.backup_dir / "local.wrr.serve.plist").is_file())
        profile_backup = self.backup_dir / "profile.json"
        self.assertTrue(profile_backup.is_file())
        self.assertEqual(stat.S_IMODE(profile_backup.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o700)

        # Non-destructive copy results.
        self.assertEqual(
            (self.state_dir / "shared.json").read_text(encoding="utf-8"),
            "EXISTING_TARGET_CONTENT",
        )
        copied_nested = self.state_dir / "nested" / "item.json"
        self.assertEqual(copied_nested.read_text(encoding="utf-8"), "STATE_BODY_A")
        self.assertEqual(stat.S_IMODE(copied_nested.stat().st_mode), 0o640)
        self.assertEqual(
            (self.state_dir / "from_b.json").read_text(encoding="utf-8"),
            "SECRET_STATE_BODY_B",
        )
        self.assertFalse(os.path.lexists(self.state_dir / "escape.json"))

        # Plist updated with unrelated keys preserved.
        with self.plist.open("rb") as fh:
            updated_plist = plistlib.load(fh)
        expected_target = os.path.normpath(str(self.state_dir))
        self.assertEqual(updated_plist["Label"], "local.wrr.serve")
        self.assertEqual(updated_plist["ProgramArguments"], [str(self.target_bin), "serve"])
        self.assertEqual(updated_plist["EnvironmentVariables"]["WRR_LOG_LEVEL"], "info")
        self.assertEqual(updated_plist["EnvironmentVariables"]["WRR_CACHE_DIR"], expected_target)

        # Profile updated with mode 0600 and unrelated keys preserved.
        self.assertEqual(stat.S_IMODE(self.profile.stat().st_mode), 0o600)
        updated_profile = json.loads(self.profile.read_text(encoding="utf-8"))
        self.assertEqual(updated_profile["cache_dir"], expected_target)
        self.assertEqual(updated_profile["op_secret_refs"], profile_data["op_secret_refs"])
        self.assertEqual(updated_profile["api_key"], profile_data["api_key"])
        self.assertEqual(updated_profile["custom_nested"], profile_data["custom_nested"])

        # Never touches launchctl.
        self.assertEqual(read_jsonl(self.launchctl_log), [])

        # Subsequent --check exits 0 and reports unified.
        chk = self.run_script(
            [
                "--check",
                "--plist",
                str(self.plist),
                "--profile",
                str(self.profile),
                "--state-cache-dir",
                str(self.state_dir),
            ]
        )
        self.assertEqual(chk.returncode, 0, f"stdout={chk.stdout}\nstderr={chk.stderr}")
        chk_payload = json.loads(chk.stdout)
        self.assertTrue(chk_payload["unified"])
        self.assertFalse(chk_payload["split_brain"])
        self.assertFalse(chk_payload["needs_migration"])

    def test_migrates_coexisting_profile_and_default_legacy_cache_with_newer_mtime_wins(self) -> None:
        dir_p = self.root / "profile-old-cache"
        dir_legacy = self.home / ".cache" / "wrr"
        dir_p.mkdir(parents=True, exist_ok=True)
        dir_legacy.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)

        t1000 = 1_000_000_000_000
        t1500 = 1_500_000_000_000
        t1800 = 1_800_000_000_000
        t2000 = 2_000_000_000_000
        t3000 = 3_000_000_000_000

        p_newer_loser = dir_p / "conflict_newer_in_legacy.json"
        p_newer_loser.write_text("OLD_FROM_PROFILE", encoding="utf-8")
        os.utime(p_newer_loser, ns=(t1000, t1000))

        l_newer_winner = dir_legacy / "conflict_newer_in_legacy.json"
        l_newer_winner.write_text("NEW_FROM_LEGACY", encoding="utf-8")
        os.utime(l_newer_winner, ns=(t2000, t2000))

        p_winner = dir_p / "conflict_older_in_legacy.json"
        p_winner.write_text("NEW_FROM_PROFILE", encoding="utf-8")
        os.utime(p_winner, ns=(t3000, t3000))

        l_older_loser = dir_legacy / "conflict_older_in_legacy.json"
        l_older_loser.write_text("OLD_FROM_LEGACY", encoding="utf-8")
        os.utime(l_older_loser, ns=(t1500, t1500))

        l_only = dir_legacy / "only_in_legacy.json"
        l_only.write_text("ONLY_LEGACY_PAYLOAD", encoding="utf-8")
        os.utime(l_only, ns=(t1800, t1800))

        with self.plist.open("wb") as fh:
            plistlib.dump(
                {
                    "Label": "local.wrr.serve",
                    "ProgramArguments": [str(self.target_bin), "serve"],
                    "EnvironmentVariables": {"WRR_CACHE_DIR": str(self.state_dir)},
                },
                fh,
            )
        self.profile.write_text(json.dumps({"cache_dir": str(dir_p)}) + "\n", encoding="utf-8")
        os.chmod(self.profile, 0o600)

        res = self.run_script(
            [
                "--migrate-cache-dir",
                "--plist",
                str(self.plist),
                "--profile",
                str(self.profile),
                "--state-cache-dir",
                str(self.state_dir),
                "--backup-dir",
                str(self.backup_dir),
            ]
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        summary = json.loads(res.stdout)
        self.assertGreaterEqual(summary["updated_newer_files"], 1)
        self.assertGreaterEqual(summary["skipped_existing"], 1)

        for secret in ("OLD_FROM_PROFILE", "NEW_FROM_LEGACY", "NEW_FROM_PROFILE", "OLD_FROM_LEGACY", "ONLY_LEGACY_PAYLOAD"):
            self.assertNotIn(secret, res.stdout + res.stderr)

        dst1 = self.state_dir / "conflict_newer_in_legacy.json"
        self.assertEqual(dst1.read_text(encoding="utf-8"), "NEW_FROM_LEGACY")
        self.assertEqual(dst1.stat().st_mtime_ns, t2000)

        dst2 = self.state_dir / "conflict_older_in_legacy.json"
        self.assertEqual(dst2.read_text(encoding="utf-8"), "NEW_FROM_PROFILE")
        self.assertEqual(dst2.stat().st_mtime_ns, t3000)

        dst3 = self.state_dir / "only_in_legacy.json"
        self.assertEqual(dst3.read_text(encoding="utf-8"), "ONLY_LEGACY_PAYLOAD")
        self.assertEqual(dst3.stat().st_mtime_ns, t1800)

        overwritten_backups = list((self.backup_dir / "overwritten").glob("*conflict_newer_in_legacy.json"))
        self.assertEqual(len(overwritten_backups), 1)
        self.assertEqual(overwritten_backups[0].read_text(encoding="utf-8"), "OLD_FROM_PROFILE")
        self.assertEqual(stat.S_IMODE(overwritten_backups[0].stat().st_mode), 0o600)

        skipped_backups = list((self.backup_dir / "skipped-older").glob("*conflict_older_in_legacy.json"))
        self.assertEqual(len(skipped_backups), 1)
        self.assertEqual(skipped_backups[0].read_text(encoding="utf-8"), "OLD_FROM_LEGACY")
        self.assertEqual(stat.S_IMODE(skipped_backups[0].stat().st_mode), 0o600)

        chk = self.run_script(
            [
                "--check",
                "--plist",
                str(self.plist),
                "--profile",
                str(self.profile),
                "--state-cache-dir",
                str(self.state_dir),
            ]
        )
        self.assertEqual(chk.returncode, 0, f"stdout={chk.stdout}\nstderr={chk.stderr}")
        chk_payload = json.loads(chk.stdout)
        self.assertTrue(chk_payload["unified"])
        self.assertFalse(chk_payload["needs_migration"])


if __name__ == "__main__":
    unittest.main()
