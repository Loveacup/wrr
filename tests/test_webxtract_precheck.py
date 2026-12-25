"""Offline contract tests for tools/webxtract-upstream-precheck.py and vendored webxtract@0.0.7."""

import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PRECHECK_SCRIPT = REPO_ROOT / "tools" / "webxtract-upstream-precheck.py"
VENDOR_DIR = REPO_ROOT / "tools" / "vendor" / "webxtract"
MANIFEST_PATH = VENDOR_DIR / "UPSTREAM_MANIFEST.json"


def _load_precheck():
    spec = importlib.util.spec_from_file_location("webxtract_precheck", PRECHECK_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestWebxtractVendorAndPrecheck(unittest.TestCase):
    def test_exact_10_files_and_manifest_sha256(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(manifest["npm_package"], "webxtract")
        self.assertEqual(manifest["version"], "0.0.7")
        self.assertEqual(manifest["npm_shasum"], "007687abcb65fa060d8d95bc9660c05a9f68c459")
        self.assertEqual(
            manifest["npm_integrity"],
            "sha512-2SDzJ60ClP4nSj6vqnbwqr0Mi3yp2v/W8ynC9rwc0fhM9uWhbJFwJPbs/H0/Fd8D2CkHmJLlKYkrecxah3ttGw==",
        )
        self.assertEqual(
            sorted(manifest["licenses"]),
            ["BSD-2-Clause", "BSD-3-Clause", "MIT"],
        )

        expected_files = sorted(manifest["files"].keys())
        self.assertEqual(
            expected_files,
            sorted(
                [
                    "LICENSE",
                    "THIRD_PARTY_LICENSES.txt",
                    "package.json",
                    "schema.json",
                    "README.md",
                    "dist/index.js",
                    "dist/index.d.ts",
                    "dist/browser.js",
                    "dist/batch.js",
                    "dist/batch.d.ts",
                ]
            ),
        )

        actual_files = sorted(
            str(p.relative_to(VENDOR_DIR)).replace("\\", "/")
            for p in VENDOR_DIR.rglob("*")
            if p.is_file() and p.name != "UPSTREAM_MANIFEST.json"
        )
        self.assertEqual(actual_files, expected_files)

        # Ensure no site/ or purify.es.mjs ever sneaks in.
        for rel in actual_files:
            self.assertFalse(rel.startswith("site/"), rel)
            self.assertNotIn("purify", rel.lower(), rel)

        for rel, meta in manifest["files"].items():
            raw = (VENDOR_DIR / rel).read_bytes()
            self.assertEqual(len(raw), meta["size_bytes"], rel)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), meta["sha256"], rel)

        # License notices intact.
        lic = (VENDOR_DIR / "LICENSE").read_text(encoding="utf-8")
        third = (VENDOR_DIR / "THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)
        self.assertIn("Tae Kim", lic)
        self.assertIn("entities 7.0.1", third)
        self.assertIn("Felix Böhm", third)
        self.assertIn("Redistribution and use in source and binary forms", third)
        self.assertIn("Marked 18.4.2", third)
        self.assertIn("John Gruber", third)
        self.assertIn("promote products derived from this software", third)

    def test_precheck_simulate_stale_cli_returns_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PRECHECK_SCRIPT), "--check", "--simulate-stale"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["simulated"])
        self.assertTrue(data["npm"]["update"])
        self.assertTrue(data["repo"]["update"])
        self.assertEqual(data["exit_code"], 0)

    def test_precheck_evaluate_cases(self) -> None:
        mod = _load_precheck()
        # Same version & commit -> exit 1
        same = mod.evaluate("0.0.7", "0.0.7", "a" * 40, "a" * 40)
        self.assertEqual(same["exit_code"], 1)
        self.assertFalse(same["npm"]["update"])
        self.assertFalse(same["repo"]["update"])

        # Behind / diverged / rollback -> exit 1
        behind = mod.evaluate(
            "0.0.7",
            "0.0.6",
            "a" * 40,
            "b" * 40,
            compare=lambda _url: {"status": "behind"},
        )
        self.assertEqual(behind["exit_code"], 1)
        diverged = mod.evaluate(
            "0.0.7",
            "0.0.7",
            "a" * 40,
            "b" * 40,
            compare=lambda _url: {"status": "diverged"},
        )
        self.assertEqual(diverged["exit_code"], 1)
        self.assertIsNone(diverged["repo"]["update"])

        # Missing upstream / network error -> exit 1
        net_err = mod.evaluate(None, None, None, None)
        self.assertEqual(net_err["exit_code"], 1)

        # Strict semver precedence: 0.0.10 > 0.0.7 > 0.0.7-alpha.1
        self.assertTrue(mod.precedence("0.0.10") > mod.precedence("0.0.7"))
        self.assertTrue(mod.precedence("0.0.7") > mod.precedence("0.0.7-alpha.1"))

    def test_precheck_missing_and_malformed_manifest_returns_nonzero_json(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.json"
            p_missing = subprocess.run(
                [sys.executable, "-B", str(PRECHECK_SCRIPT), "--check", "--manifest", str(missing)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_missing.returncode, 2)
            d_missing = json.loads(p_missing.stdout)
            self.assertEqual(d_missing["error"], "invalid_or_missing_manifest")
            self.assertEqual(d_missing["exit_code"], 2)

            bad = Path(tmp) / "bad.json"
            bad.write_text("{not valid json", encoding="utf-8")
            p_bad = subprocess.run(
                [sys.executable, "-B", str(PRECHECK_SCRIPT), "--check", "--manifest", str(bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad.returncode, 2)
            d_bad = json.loads(p_bad.stdout)
            self.assertEqual(d_bad["error"], "invalid_or_missing_manifest")

            arr = Path(tmp) / "array.json"
            arr.write_text("[1, 2, 3]", encoding="utf-8")
            p_arr = subprocess.run(
                [sys.executable, "-B", str(PRECHECK_SCRIPT), "--check", "--manifest", str(arr)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_arr.returncode, 2)
            d_arr = json.loads(p_arr.stdout)
            self.assertEqual(d_arr["error"], "invalid_or_missing_manifest")

    def test_precheck_sanitized_child_env_strips_sensitive_vars(self) -> None:
        import os

        mod = _load_precheck()
        injected = {
            "OP_SERVICE_ACCOUNT_TOKEN": "op-dummy-val",
            "OP_SESSION_work": "sess-dummy-val",
            "SOPS_AGE_KEY": "age-dummy-val",
            "WRR_SERVE_TOKEN": "serve-dummy-val",
            "WRR_DIRECT_HUB_KEY": "direct-dummy-val",
            "HITHINK_FINANCE_API_KEY": "hithink-dummy-val",
            "PATH": os.environ.get("PATH", "/usr/bin"),
        }
        old = {k: os.environ.get(k) for k in injected}
        try:
            os.environ.update(injected)
            clean = mod._sanitized_child_env()
            for k in (
                "OP_SERVICE_ACCOUNT_TOKEN",
                "OP_SESSION_work",
                "SOPS_AGE_KEY",
                "WRR_SERVE_TOKEN",
                "WRR_DIRECT_HUB_KEY",
                "HITHINK_FINANCE_API_KEY",
            ):
                self.assertNotIn(k, clean)
            self.assertIn("PATH", clean)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
