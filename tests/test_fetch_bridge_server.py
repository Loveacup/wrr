"""Offline behavior-seam tests for tools/fetch_bridge_server.py (W1.4)."""

from __future__ import annotations

import errno
import gzip
import http.client
import importlib.util
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = REPO_ROOT / "tools" / "fetch_bridge_server.py"
EXAMPLE_MANIFEST = REPO_ROOT / "tools" / "fetch_bridge_manifest.example.json"


def _load_server_module():
    spec = importlib.util.spec_from_file_location("fetch_bridge_server", SERVER_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


bridge = _load_server_module()

SLUG_RE = re.compile(r"^[a-z0-9_-]{1,48}$", re.ASCII)
EXPECTED_DEFAULT_MANIFEST = [
    {
        "id": "bridge:bilibili_search",
        "cost": "free_capped",
        "quota_group": "bilibili_anon",
        "capabilities": ["search"],
        "tags": ["video", "zh", "bilibili", "tech"],
    },
    {
        "id": "bridge:hn_algolia",
        "cost": "free_capped",
        "quota_group": "hn_algolia",
        "capabilities": ["search"],
        "tags": ["tech", "community", "en", "news"],
    },
    {
        "id": "bridge:wiki_zh",
        "cost": "free_capped",
        "quota_group": "wikimedia",
        "capabilities": ["search"],
        "tags": ["encyclopedia", "zh", "reference"],
    },
    {
        "id": "bridge:wiki_en",
        "cost": "free_capped",
        "quota_group": "wikimedia",
        "capabilities": ["search"],
        "tags": ["encyclopedia", "en", "reference"],
    },
    {
        "id": "bridge:youtube_search",
        "cost": "free_capped",
        "quota_group": "youtube_web",
        "capabilities": ["search"],
        "tags": ["video", "en", "zh", "youtube"],
    },
]


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(SERVER_SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )


class ManifestAndCliTests(unittest.TestCase):
    def test_print_manifest_matches_contract_and_example(self) -> None:
        proc = run_cli("--print-manifest")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        raw_bytes = proc.stdout.encode("utf-8")
        self.assertLessEqual(len(raw_bytes), 65536)

        entries = json.loads(proc.stdout)
        self.assertIsInstance(entries, list)
        self.assertLessEqual(len(entries), 128)
        self.assertEqual(entries, EXPECTED_DEFAULT_MANIFEST)

        expected_keys = {"id", "cost", "quota_group", "capabilities", "tags"}
        ids = []
        for entry in entries:
            self.assertEqual(set(entry.keys()), expected_keys)
            self.assertTrue(entry["id"].startswith("bridge:"))
            self.assertRegex(entry["id"].removeprefix("bridge:"), SLUG_RE)
            self.assertRegex(entry["quota_group"], SLUG_RE)
            self.assertEqual(entry["cost"], "free_capped")
            self.assertEqual(entry["capabilities"], ["search"])
            self.assertTrue(all(SLUG_RE.fullmatch(t) for t in entry["tags"]))
            ids.append(entry["id"])

        for excluded in ("stackexchange", "ddg", "reddit", "rednote"):
            self.assertFalse(any(excluded in sid for sid in ids))

        wiki_groups = {
            e["id"]: e["quota_group"]
            for e in entries
            if e["id"] in {"bridge:wiki_zh", "bridge:wiki_en"}
        }
        self.assertEqual(
            wiki_groups,
            {"bridge:wiki_zh": "wikimedia", "bridge:wiki_en": "wikimedia"},
        )

        self.assertTrue(EXAMPLE_MANIFEST.is_file(), "example manifest missing")
        example_entries = json.loads(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(example_entries, entries)

    def test_write_manifest_writes_valid_json_with_0600_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "sub" / "manifest.json"
            proc = run_cli("--write-manifest", str(dest))
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(dest.is_file())
            self.assertEqual(
                json.loads(dest.read_text(encoding="utf-8")),
                EXPECTED_DEFAULT_MANIFEST,
            )
            if os.name == "posix":
                mode = stat.S_IMODE(dest.stat().st_mode)
                self.assertEqual(mode, 0o600)

    def test_cli_fails_closed_for_non_loopback_host(self) -> None:
        for bad_host in ("0.0.0.0", "localhost", "::", "192.168.1.2"):
            with self.subTest(host=bad_host):
                proc = run_cli("--host", bad_host, "--print-manifest")
                self.assertEqual(proc.returncode, 2, msg=proc.stderr)

    def test_cli_fails_closed_for_invalid_timeout_or_port(self) -> None:
        for bad_args in (
            ("--timeout", "3.3"),
            ("--timeout", "0"),
            ("--timeout", "-1"),
            ("--timeout", "nan"),
            ("--timeout", "inf"),
            ("--port", "-1"),
            ("--port", "65536"),
        ):
            with self.subTest(args=bad_args):
                proc = run_cli(*bad_args, "--print-manifest")
                self.assertEqual(proc.returncode, 2, msg=proc.stderr)

    def test_freshness_file_cli_alias_sets_ledger_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "custom-freshness.json"
            parsed = bridge._build_arg_parser().parse_args(["--freshness-file", str(ledger_path)])
            self.assertEqual(parsed.ledger, str(ledger_path))
            proc = run_cli("--freshness-file", str(ledger_path), "--print-manifest")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(json.loads(proc.stdout), EXPECTED_DEFAULT_MANIFEST)

    def test_no_tun_fake_ip_cli_flag_disables_tun_fake_ip_in_server(self) -> None:
        self.assertFalse(bridge._build_arg_parser().parse_args([]).no_tun_fake_ip)
        self.assertTrue(bridge._build_arg_parser().parse_args(["--no-tun-fake-ip"]).no_tun_fake_ip)
        proc = run_cli("--no-tun-fake-ip", "--print-manifest")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "ledger.json"
            srv = bridge.create_server(
                host="127.0.0.1",
                port=0,
                ledger_path=ledger_path,
                allow_tun_fake_ip=False,
            )
            th = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.02), daemon=True)
            th.start()
            try:
                with mock.patch.object(
                    bridge, "_default_resolver", side_effect=_fake_resolver(["198.18.0.42"])
                ):
                    status, data = _post_search(
                        srv.server_address[1],
                        {"id": "bridge:hn_algolia", "query": "rust", "limit": 1},
                    )
                    fs, freshness = _http_req(srv.server_address[1], "GET", "/v1/freshness")
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 502)
        self.assertEqual(data, {"error": "ssrf_blocked"})
        self.assertEqual(fs, 200)
        self.assertEqual(freshness["bridge:hn_algolia"]["last_outcome"], "ssrf_blocked")


class _FakeSock:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, t: float) -> None:
        self.timeouts.append(t)


class _FakeHttpResponse:
    def __init__(
        self,
        status: int,
        body: bytes,
        headers: dict[str, str] | None = None,
        on_read=None,
    ) -> None:
        self.status = status
        self._buf = io.BytesIO(body)
        self._headers = {k.lower(): v for k, v in (headers or {}).items()}
        self._on_read = on_read

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers.items())

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self._headers.get(name.lower(), default)

    def read(self, amt: int = -1) -> bytes:
        if self._on_read is not None:
            self._on_read()
        return self._buf.read(amt)


class _FakeConnection:
    def __init__(
        self,
        host: str,
        resolved_ip: str,
        port: int,
        timeout: float,
        response: _FakeHttpResponse | None = None,
        exc: Exception | None = None,
    ) -> None:
        self.host = host
        self.resolved_ip = resolved_ip
        self.port = port
        self.timeout = timeout
        self.sock = _FakeSock()
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.closed = False
        self._response = response
        self._exc = exc
        self._pending_method: str | None = None
        self._pending_target: str | None = None
        self._pending_headers: dict[str, str] = {}

    def putrequest(
        self,
        method: str,
        target: str,
        skip_host: bool = False,
        skip_accept_encoding: bool = False,
    ) -> None:
        self._pending_method = method
        self._pending_target = target
        self._pending_headers = {}

    def putheader(self, name: str, value: str) -> None:
        self._pending_headers[name] = value

    def endheaders(self) -> None:
        assert self._pending_method is not None and self._pending_target is not None
        self.requests.append((self._pending_method, self._pending_target, dict(self._pending_headers)))
        if self._exc is not None:
            raise self._exc

    def getresponse(self) -> _FakeHttpResponse:
        assert self._response is not None
        return self._response

    def close(self) -> None:
        self.closed = True


def _fake_resolver(ips: list[str]):
    def resolve(host: str, port: int):
        out = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out

    return resolve


class DirectHttpsTransportTests(unittest.TestCase):
    def test_blocks_all_non_global_ssrf_ips_before_connect(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ]
        for bad_ip in blocked_ips:
            with self.subTest(ip=bad_ip):
                connects = []

                def factory(host, ip, port, timeout, ssl_context):
                    connects.append((host, ip, port, timeout))
                    raise AssertionError("must not connect to blocked IP")

                transport = bridge.DirectHttpsTransport(
                    resolver=_fake_resolver([bad_ip]),
                    connection_factory=factory,
                )
                with self.assertRaises(bridge.SsrfBlockedError):
                    transport.fetch(
                        "https://api.example.com/search?q=test",
                        allowed_hosts=frozenset({"api.example.com"}),
                        timeout=2.0,
                    )
                self.assertEqual(connects, [])

    def test_blocks_mixed_dns_answer_and_empty_dns(self) -> None:
        for ips in ([], ["93.184.216.34", "10.0.0.5"]):
            with self.subTest(ips=ips):
                connects = []
                transport = bridge.DirectHttpsTransport(
                    resolver=_fake_resolver(ips),
                    connection_factory=lambda *a, **k: connects.append(a),
                )
                with self.assertRaises(bridge.SsrfBlockedError):
                    transport.fetch(
                        "https://api.example.com/search?q=test",
                        allowed_hosts=frozenset({"api.example.com"}),
                        timeout=2.0,
                    )
                self.assertEqual(connects, [])

    def test_blocks_bad_scheme_userinfo_disallowed_host_and_port(self) -> None:
        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not connect")),
        )
        for bad_url in (
            "http://api.example.com/a",
            "https://user:pass@api.example.com/a",
            "https://evil.example.org/a",
            "https://api.example.com:8443/a",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(bridge.SsrfBlockedError):
                    transport.fetch(
                        bad_url,
                        allowed_hosts=frozenset({"api.example.com"}),
                        timeout=2.0,
                    )

    def test_ignores_proxy_env_vars_and_pins_resolved_ip_with_host_header(self) -> None:
        conns: list[_FakeConnection] = []

        def factory(host, ip, port, timeout, ssl_context):
            c = _FakeConnection(
                host,
                ip,
                port,
                timeout,
                response=_FakeHttpResponse(200, b'{"ok":true}', {"Content-Type": "application/json"}),
            )
            conns.append(c)
            return c

        proxy_env = {
            "HTTP_PROXY": "http://127.0.0.1:9999",
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "ALL_PROXY": "socks5://127.0.0.1:9999",
            "http_proxy": "http://127.0.0.1:9999",
            "https_proxy": "http://127.0.0.1:9999",
            "all_proxy": "socks5://127.0.0.1:9999",
        }
        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=factory,
        )
        with mock.patch.dict(os.environ, proxy_env, clear=False):
            resp = transport.fetch(
                "https://api.example.com/v1?q=rust",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.body, b'{"ok":true}')
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0].resolved_ip, "93.184.216.34")
        self.assertEqual(conns[0].port, 443)
        self.assertEqual(conns[0].requests[0][2]["Host"], "api.example.com")
        self.assertTrue(conns[0].closed)

    def test_blocks_301_302_307_redirects_without_following(self) -> None:
        for code in (301, 302, 307):
            with self.subTest(status=code):
                conns: list[_FakeConnection] = []

                def factory(host, ip, port, timeout, ssl_context):
                    c = _FakeConnection(
                        host,
                        ip,
                        port,
                        timeout,
                        response=_FakeHttpResponse(code, b"", {"Location": "https://consent.youtube.com/"}),
                    )
                    conns.append(c)
                    return c

                transport = bridge.DirectHttpsTransport(
                    resolver=_fake_resolver(["93.184.216.34"]),
                    connection_factory=factory,
                )
                with self.assertRaises(bridge.RedirectBlockedError) as ctx:
                    transport.fetch(
                        "https://www.youtube.com/results?search_query=rust",
                        allowed_hosts=frozenset({"www.youtube.com"}),
                        timeout=2.0,
                    )
                self.assertEqual(ctx.exception.http_status, 502)
                self.assertEqual(ctx.exception.code, "redirect_blocked")
                self.assertEqual(len(conns), 1)

    def test_enforces_hard_capped_timeout_and_maps_to_504(self) -> None:
        seen_timeouts: list[float] = []

        def factory(host, ip, port, timeout, ssl_context):
            seen_timeouts.append(timeout)
            return _FakeConnection(host, ip, port, timeout, exc=TimeoutError("timed out"))

        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=factory,
        )
        with self.assertRaises(bridge.UpstreamTimeoutError) as ctx:
            transport.fetch(
                "https://api.example.com/slow",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=9.0,
            )
        self.assertEqual(ctx.exception.http_status, 504)
        self.assertLessEqual(seen_timeouts[0], 3.2)

    def test_decompresses_valid_gzip_and_blocks_gzip_bomb_and_oversized_body(self) -> None:
        plain = b'{"pages":[]}'
        gz = gzip.compress(plain)

        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=lambda h, ip, p, t, s: _FakeConnection(
                h, ip, p, t, response=_FakeHttpResponse(200, gz, {"Content-Encoding": "gzip"})
            ),
        )
        resp = transport.fetch(
            "https://api.example.com/gz",
            allowed_hosts=frozenset({"api.example.com"}),
            timeout=2.0,
        )
        self.assertEqual(resp.body, plain)

        bomb = gzip.compress(b"A" * (3 * 1024 * 1024))
        self.assertLess(len(bomb), 512 * 1024)
        bomb_transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=lambda h, ip, p, t, s: _FakeConnection(
                h, ip, p, t, response=_FakeHttpResponse(200, bomb, {"Content-Encoding": "gzip"})
            ),
        )
        with self.assertRaises(bridge.UpstreamResponseError) as ctx:
            bomb_transport.fetch(
                "https://api.example.com/bomb",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.0,
            )
        self.assertEqual(ctx.exception.http_status, 502)

        big = b"x" * (512 * 1024 + 1)
        big_transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=lambda h, ip, p, t, s: _FakeConnection(
                h, ip, p, t, response=_FakeHttpResponse(200, big)
            ),
        )
        with self.assertRaises(bridge.UpstreamResponseError):
            big_transport.fetch(
                "https://api.example.com/big",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.0,
            )

        yt_body = b"y" * (1024 * 1024)
        yt_transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            connection_factory=lambda h, ip, p, t, s: _FakeConnection(
                h, ip, p, t, response=_FakeHttpResponse(200, yt_body)
            ),
        )
        yt_resp = yt_transport.fetch(
            "https://www.youtube.com/results?search_query=ok",
            allowed_hosts=frozenset({"www.youtube.com"}),
            timeout=2.0,
            max_body_bytes=4 * 1024 * 1024,
            max_decompressed_bytes=4 * 1024 * 1024,
        )
        self.assertEqual(len(yt_resp.body), len(yt_body))

    def test_real_pinned_https_connection_wire_format_and_proxy_immunity(self) -> None:
        received_wire: list[bytes] = []
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(1)
        ephemeral_port = server_sock.getsockname()[1]

        def serve_once() -> None:
            conn, _ = server_sock.accept()
            try:
                conn.settimeout(2.0)
                data = conn.recv(4096)
                received_wire.append(data)
                body = b'{"ok":true}'
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                conn.sendall(resp)
            finally:
                conn.close()
                server_sock.close()

        thread = threading.Thread(target=serve_once, daemon=True)
        thread.start()

        sni_seen: list[str] = []
        connect_seen: list[tuple[str, int]] = []

        class _PassthroughSslContext:
            def wrap_socket(self, sock: socket.socket, server_hostname: str | None = None) -> socket.socket:
                assert server_hostname is not None
                sni_seen.append(server_hostname)
                return sock

        real_create_connection = socket.create_connection

        def redirect_create_connection(address, timeout=None, *args, **kwargs):
            connect_seen.append(address)
            self.assertEqual(address, ("93.184.216.34", 443))
            return real_create_connection(("127.0.0.1", ephemeral_port), timeout=timeout)

        proxy_env = {
            "HTTP_PROXY": "http://127.0.0.1:9999",
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "ALL_PROXY": "socks5://127.0.0.1:9999",
            "http_proxy": "http://127.0.0.1:9999",
            "https_proxy": "http://127.0.0.1:9999",
            "all_proxy": "socks5://127.0.0.1:9999",
        }
        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["93.184.216.34"]),
            ssl_context=_PassthroughSslContext(),
        )
        with (
            mock.patch.dict(os.environ, proxy_env, clear=False),
            mock.patch.object(bridge.socket, "create_connection", side_effect=redirect_create_connection),
        ):
            resp = transport.fetch(
                "https://api.example.com/v1?q=rust",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        thread.join(timeout=3.0)

        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.body, b'{"ok":true}')
        self.assertEqual(connect_seen, [("93.184.216.34", 443)])
        self.assertEqual(sni_seen, ["api.example.com"])
        wire_text = received_wire[0].decode("ascii")
        self.assertTrue(wire_text.startswith("GET /v1?q=rust HTTP/1.1\r\n"))
        self.assertIn("\r\nHost: api.example.com\r\n", wire_text)

    def test_dual_stack_ipv6_connect_oserror_falls_back_to_ipv4_and_deduplicates(self) -> None:
        conns: list[_FakeConnection] = []

        def factory(host, ip, port, timeout, ssl_context):
            if ":" in ip:
                c = _FakeConnection(
                    host,
                    ip,
                    port,
                    timeout,
                    exc=OSError(errno.ENETUNREACH, "Network is unreachable"),
                )
            else:
                c = _FakeConnection(
                    host,
                    ip,
                    port,
                    timeout,
                    response=_FakeHttpResponse(200, b'{"ok":true}', {"Content-Type": "application/json"}),
                )
            conns.append(c)
            return c

        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(
                [
                    "2606:2800:220:1:248:1893:25c8:1946",
                    "2606:2800:220:1:248:1893:25c8:1946",
                    "93.184.216.34",
                ]
            ),
            connection_factory=factory,
        )
        resp = transport.fetch(
            "https://api.example.com/v1?q=rust",
            allowed_hosts=frozenset({"api.example.com"}),
            timeout=2.5,
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.body, b'{"ok":true}')
        self.assertEqual(
            [c.resolved_ip for c in conns],
            ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"],
        )
        self.assertTrue(conns[0].closed)
        self.assertTrue(conns[1].closed)

    def test_no_retry_after_getresponse_entered(self) -> None:
        conns: list[_FakeConnection] = []

        class _FailGetResponseConn(_FakeConnection):
            def getresponse(self) -> _FakeHttpResponse:
                raise OSError("Connection reset by peer")

        def factory(host, ip, port, timeout, ssl_context):
            c = _FailGetResponseConn(host, ip, port, timeout)
            conns.append(c)
            return c

        transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]),
            connection_factory=factory,
        )
        with self.assertRaises(bridge.UpstreamTransportError) as ctx:
            transport.fetch(
                "https://api.example.com/v1",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        self.assertIsInstance(ctx.exception, bridge.UpstreamResponseError)
        self.assertEqual(ctx.exception.http_status, 502)
        self.assertEqual(len(conns), 1)
        self.assertTrue(conns[0].closed)

    def test_all_ips_fail_raises_transport_error_or_timeout_on_deadline(self) -> None:
        # (a) all global IPs fail with OSError within deadline -> UpstreamTransportError (502)
        conns_a: list[_FakeConnection] = []

        def factory_a(host, ip, port, timeout, ssl_context):
            c = _FakeConnection(host, ip, port, timeout, exc=OSError(errno.ECONNREFUSED, "refused"))
            conns_a.append(c)
            return c

        transport_a = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]),
            connection_factory=factory_a,
        )
        with self.assertRaises(bridge.UpstreamTransportError) as ctx_a:
            transport_a.fetch(
                "https://api.example.com/v1",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        self.assertEqual(ctx_a.exception.http_status, 502)
        self.assertEqual(len(conns_a), 2)
        self.assertTrue(all(c.closed for c in conns_a))

        # (b) deadline expires after first IP fails -> second IP not tried, UpstreamTimeoutError (504)
        now = [0.0]
        conns_b: list[_FakeConnection] = []

        def factory_b(host, ip, port, timeout, ssl_context):
            now[0] = 3.0
            c = _FakeConnection(host, ip, port, timeout, exc=OSError(errno.ENETUNREACH, "unreachable"))
            conns_b.append(c)
            return c

        transport_b = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]),
            connection_factory=factory_b,
            clock=lambda: now[0],
        )
        with self.assertRaises(bridge.UpstreamTimeoutError) as ctx_b:
            transport_b.fetch(
                "https://api.example.com/v1",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        self.assertEqual(ctx_b.exception.http_status, 504)
        self.assertEqual(len(conns_b), 1)
        self.assertTrue(conns_b[0].closed)

        # (c) mixed global IPv6 + private IPv4 still rejected upfront with 0 connects
        connects_c: list[tuple] = []
        transport_c = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["2606:2800:220:1:248:1893:25c8:1946", "10.0.0.1"]),
            connection_factory=lambda *a, **k: connects_c.append(a),
        )
        with self.assertRaises(bridge.SsrfBlockedError):
            transport_c.fetch(
                "https://api.example.com/v1",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        self.assertEqual(connects_c, [])

    def test_tun_fake_ipv4_resolved_policy_and_literal_rejection(self) -> None:
        # validate_global_ip stays strict on 198.18.0.0/15
        for ip in ("198.18.0.42", "198.19.255.10"):
            with self.subTest(strict_global=ip):
                with self.assertRaises(bridge.SsrfBlockedError):
                    bridge.validate_global_ip(ip)

        # Default allow_tun_fake_ip=True accepts DNS-resolved pure IPv4 in 198.18.0.0/15 for dotted host
        for fake_ip in ("198.18.249.189", "198.19.6.240"):
            with self.subTest(allowed_tun=fake_ip):
                conns: list[_FakeConnection] = []

                def factory(host, ip, port, timeout, ssl_context):
                    c = _FakeConnection(
                        host,
                        ip,
                        port,
                        timeout,
                        response=_FakeHttpResponse(200, b'{"ok":true}', {"Content-Type": "application/json"}),
                    )
                    conns.append(c)
                    return c

                transport = bridge.DirectHttpsTransport(
                    resolver=_fake_resolver([fake_ip]),
                    connection_factory=factory,
                )
                resp = transport.fetch(
                    "https://api.bilibili.com/x/web-interface/search/type?keyword=test",
                    allowed_hosts=frozenset({"api.bilibili.com"}),
                    timeout=2.5,
                )
                self.assertEqual(resp.status, 200)
                self.assertEqual(len(conns), 1)
                self.assertEqual(conns[0].host, "api.bilibili.com")
                self.assertEqual(conns[0].resolved_ip, fake_ip)
                self.assertEqual(conns[0].requests[0][2]["Host"], "api.bilibili.com")

        # Literal IP hostnames rejected even when in allowed_hosts
        for lit_url, lit_host in (
            ("https://198.18.0.1/search", "198.18.0.1"),
            ("https://[2606:2800:220:1:248:1893:25c8:1946]/search", "2606:2800:220:1:248:1893:25c8:1946"),
        ):
            with self.subTest(literal_host=lit_host):
                connects: list[tuple] = []
                transport = bridge.DirectHttpsTransport(
                    resolver=_fake_resolver([lit_host]),
                    connection_factory=lambda *a, **k: connects.append(a),
                )
                with self.assertRaises(bridge.SsrfBlockedError):
                    transport.fetch(lit_url, allowed_hosts=frozenset({lit_host}), timeout=2.5)
                self.assertEqual(connects, [])

        # IPv4-mapped, mixed, and all non-global ranges remain strictly blocked
        for bad_ips in (
            ["::ffff:198.18.0.1"],
            ["198.18.0.42", "127.0.0.1"],
            ["10.0.0.1"],
            ["192.168.1.1"],
            ["127.0.0.1"],
            ["::1"],
            ["169.254.169.254"],
            ["100.64.0.1"],
            ["fc00::1"],
            ["224.0.0.1"],
        ):
            with self.subTest(blocked_ips=bad_ips):
                connects = []
                transport = bridge.DirectHttpsTransport(
                    resolver=_fake_resolver(bad_ips),
                    connection_factory=lambda *a, **k: connects.append(a),
                )
                with self.assertRaises(bridge.SsrfBlockedError):
                    transport.fetch(
                        "https://api.example.com/v1",
                        allowed_hosts=frozenset({"api.example.com"}),
                        timeout=2.5,
                    )
                self.assertEqual(connects, [])

        # allow_tun_fake_ip=False blocks DNS-resolved 198.18.0.42
        connects_disabled: list[tuple] = []
        strict_transport = bridge.DirectHttpsTransport(
            resolver=_fake_resolver(["198.18.0.42"]),
            connection_factory=lambda *a, **k: connects_disabled.append(a),
            allow_tun_fake_ip=False,
        )
        with self.assertRaises(bridge.SsrfBlockedError):
            strict_transport.fetch(
                "https://api.example.com/v1",
                allowed_hosts=frozenset({"api.example.com"}),
                timeout=2.5,
            )
        self.assertEqual(connects_disabled, [])


class _MockTransport:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[dict] = []

    def fetch(
        self,
        url: str,
        *,
        allowed_hosts: frozenset[str],
        timeout: float,
        headers: dict[str, str] | None = None,
        max_body_bytes: int = 512 * 1024,
        max_decompressed_bytes: int = 2_097_152,
    ):
        rec = {
            "url": url,
            "allowed_hosts": allowed_hosts,
            "timeout": timeout,
            "headers": dict(headers or {}),
            "max_body_bytes": max_body_bytes,
            "max_decompressed_bytes": max_decompressed_bytes,
        }
        self.calls.append(rec)
        return self._handler(rec)


def _start_test_server(transport, ledger_path: Path, *, timeout: float = 3.0, extra_adapters=None):
    srv = bridge.create_server(
        host="127.0.0.1",
        port=0,
        timeout=timeout,
        ledger_path=ledger_path,
        transport=transport,
        extra_adapters=extra_adapters,
    )
    thread = threading.Thread(
        target=lambda: srv.serve_forever(poll_interval=0.02),
        daemon=True,
    )
    thread.start()
    return srv, thread


def _stop_test_server(srv, thread: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=3.0)


def _http_req(port: int, method: str, path: str, body: bytes | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _post_search(port: int, payload: dict) -> tuple[int, dict]:
    raw = json.dumps(payload).encode("utf-8")
    return _http_req(port, "POST", "/v1/search", body=raw)


class HttpServerAndCoreAdaptersTests(unittest.TestCase):
    def test_health_endpoint_lists_five_default_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(_MockTransport(lambda r: None), Path(tmp) / "ledger.json")
            try:
                status, data = _http_req(srv.server_address[1], "GET", "/v1/health")
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(data["ok"], True)
        self.assertEqual(data["host"], "127.0.0.1")
        self.assertEqual(
            data["adapters"],
            [e["id"] for e in EXPECTED_DEFAULT_MANIFEST],
        )

    def test_request_validation_rejects_bad_payloads_and_unknown_sources(self) -> None:
        transport = _MockTransport(lambda r: (_ for _ in ()).throw(AssertionError("unexpected fetch")))
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            port = srv.server_address[1]
            try:
                cases = [
                    (b"{bad json", 400),
                    (json.dumps({"id": "bridge:hn_algolia", "query": "ok", "limit": 1, "extra": 1}).encode(), 400),
                    (json.dumps({"id": "bridge:hn_algolia", "query": "ok", "limit": 0}).encode(), 400),
                    (json.dumps({"id": "bridge:hn_algolia", "query": "ok", "limit": 9}).encode(), 400),
                    (json.dumps({"id": "bridge:hn_algolia", "query": "ok", "limit": True}).encode(), 400),
                    (json.dumps({"id": "bridge:hn_algolia", "query": "a" * 8193, "limit": 1}).encode(), 400),
                    (json.dumps({"id": "bridge:hn_algolia", "query": "a" * 33000, "limit": 1}).encode(), 400),
                    (json.dumps({"id": "bridge:missing", "query": "ok", "limit": 1}).encode(), 404),
                ]
                for raw_body, expected_status in cases:
                    with self.subTest(expected=expected_status, size=len(raw_body)):
                        status, _ = _http_req(port, "POST", "/v1/search", body=raw_body)
                        self.assertEqual(status, expected_status)
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(transport.calls, [])

    def test_status_and_challenge_mappings_with_zero_retries(self) -> None:
        scenarios = [
            ("http_429", lambda r: bridge.UpstreamResponse(429, {}, b""), 429),
            ("http_402", lambda r: bridge.UpstreamResponse(402, {}, b""), 432),
            ("http_432", lambda r: bridge.UpstreamResponse(432, {}, b""), 432),
            ("http_401", lambda r: bridge.UpstreamResponse(401, {}, b"unauth"), 502),
            ("http_403", lambda r: bridge.UpstreamResponse(403, {}, b"forbidden"), 502),
            ("http_500", lambda r: bridge.UpstreamResponse(500, {}, b"err"), 502),
            ("cf_mitigated", lambda r: bridge.UpstreamResponse(403, {"cf-mitigated": "challenge"}, b""), 502),
            ("captcha_html", lambda r: bridge.UpstreamResponse(200, {"content-type": "text/html"}, b"<html>Please verify you are human captcha</html>"), 502),
            ("timeout", lambda r: (_ for _ in ()).throw(bridge.UpstreamTimeoutError()), 504),
        ]
        for label, handler, expected_status in scenarios:
            with self.subTest(scenario=label):
                transport = _MockTransport(handler)
                with tempfile.TemporaryDirectory() as tmp:
                    srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
                    try:
                        status, _ = _post_search(
                            srv.server_address[1],
                            {"id": "bridge:hn_algolia", "query": "rust", "limit": 2},
                        )
                    finally:
                        _stop_test_server(srv, th)
                self.assertEqual(status, expected_status)
                self.assertEqual(len(transport.calls), 1)

    def test_hn_algolia_maps_urls_fallback_and_synthesized_excerpt(self) -> None:
        payload = {
            "hits": [
                {
                    "objectID": "1001",
                    "title": "Rust <b>Ownership</b> Guide",
                    "url": "https://doc.rust-lang.org/book/",
                    "story_text": "<p>Deep dive into borrowing.</p>",
                },
                {
                    "objectID": "2002",
                    "story_title": "Ask HN: Best local LLM?",
                    "url": "http://insecure.example.com",
                    "author": "alice",
                    "points": 42,
                    "num_comments": 15,
                    "created_at": "2026-12-20T01:02:03Z",
                },
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:hn_algolia", "query": "rust ownership", "limit": 2},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(set(data.keys()), {"id", "items"})
        self.assertEqual(data["id"], "bridge:hn_algolia")
        self.assertEqual(len(data["items"]), 2)
        self.assertEqual(data["items"][0]["url"], "https://doc.rust-lang.org/book/")
        self.assertEqual(data["items"][0]["title"], "Rust Ownership Guide")
        self.assertEqual(data["items"][0]["excerpt"], "Deep dive into borrowing.")
        self.assertEqual(data["items"][1]["url"], "https://news.ycombinator.com/item?id=2002")
        self.assertIn("alice", data["items"][1]["excerpt"])
        self.assertIn("points: 42", data["items"][1]["excerpt"])
        self.assertIn("comments: 15", data["items"][1]["excerpt"])
        self.assertIn("2026-12-20", data["items"][1]["excerpt"])
        self.assertIn("item?id=2002", data["items"][1]["excerpt"])
        self.assertIn("WRR-FetchBridge", transport.calls[0]["headers"]["User-Agent"])

    def test_wiki_zh_and_wiki_en_rest_v1_parsing_and_ua(self) -> None:
        zh_payload = {
            "pages": [
                {
                    "key": "Rust_(编程语言)",
                    "title": "Rust",
                    "excerpt": '<span class="searchmatch">Rust</span> 是一门系统编程语言。',
                    "description": "编程语言",
                },
                {
                    "key": "Cargo",
                    "title": "Cargo",
                    "excerpt": "",
                    "description": "Rust 的构建系统与包管理器",
                },
            ]
        }
        en_payload = {
            "pages": [
                {
                    "key": "Rust_(programming_language)",
                    "title": "Rust (programming language)",
                    "excerpt": '<span class="searchmatch">Rust</span> is a general-purpose language.',
                    "description": "Multi-paradigm language",
                }
            ]
        }

        def handler(rec):
            if "zh.wikipedia.org" in rec["url"]:
                body = json.dumps(zh_payload).encode("utf-8")
            else:
                body = json.dumps(en_payload).encode("utf-8")
            return bridge.UpstreamResponse(200, {"content-type": "application/json"}, body)

        transport = _MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            port = srv.server_address[1]
            try:
                sz, dz = _post_search(port, {"id": "bridge:wiki_zh", "query": "Rust", "limit": 2})
                se, de = _post_search(port, {"id": "bridge:wiki_en", "query": "Rust", "limit": 2})
            finally:
                _stop_test_server(srv, th)

        self.assertEqual(sz, 200)
        self.assertEqual(dz["items"][0]["excerpt"], "Rust 是一门系统编程语言。")
        self.assertEqual(dz["items"][1]["excerpt"], "Rust 的构建系统与包管理器")
        self.assertTrue(dz["items"][0]["url"].startswith("https://zh.wikipedia.org/wiki/"))
        self.assertEqual(se, 200)
        self.assertEqual(de["items"][0]["url"], "https://en.wikipedia.org/wiki/Rust_(programming_language)")
        self.assertEqual(de["items"][0]["excerpt"], "Rust is a general-purpose language.")
        for call in transport.calls:
            self.assertIn("WRR-FetchBridge", call["headers"]["User-Agent"])
            self.assertIn("/w/rest.php/v1/search/page", call["url"])


class BilibiliAndYouTubeAdaptersTests(unittest.TestCase):
    def test_bilibili_maps_valid_videos_filters_bad_bvid_and_synthesizes_excerpt(self) -> None:
        search_payload = {
            "code": 0,
            "data": {
                "result": [
                    {
                        "bvid": "BV1xx411c7mD",
                        "title": '<em class="keyword">Rust</em> 实战教程',
                        "description": "<p>从零学习 Rust 所有权。</p>",
                        "author": "up1",
                        "play": 1234,
                        "duration": "12:34",
                        "pubdate": 1700000000,
                    },
                    {
                        "bvid": "av12345",
                        "title": "Invalid non-bvid card",
                        "description": "Should be filtered out",
                    },
                    {
                        "bvid": "BV1ab411c7Xy",
                        "title": "无简介视频",
                        "description": "   ",
                        "author": "bob",
                        "play": 5678,
                        "duration": "05:20",
                        "pubdate": 1700000000,
                    },
                ]
            },
        }
        spi_payload = {"code": 0, "data": {"b_3": "SPI-B3-CANARY", "b_4": "SPI-B4-CANARY"}}

        def handler(rec):
            if "/x/frontend/finger/spi" in rec["url"]:
                return bridge.UpstreamResponse(
                    200, {"content-type": "application/json"}, json.dumps(spi_payload).encode("utf-8")
                )
            return bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(search_payload).encode("utf-8")
            )

        transport = _MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "ledger.json"
            srv, th = _start_test_server(transport, ledger_path)
            port = srv.server_address[1]
            try:
                now = [1000.0]
                with mock.patch.object(bridge.time, "monotonic", side_effect=lambda: now[0]):
                    s1, d1 = _post_search(port, {"id": "bridge:bilibili_search", "query": "Rust", "limit": 3})
                    # Within 6h TTL: SPI must be reused from RAM, no second SPI fetch
                    now[0] = 1000.0 + 3600.0
                    s2, _ = _post_search(port, {"id": "bridge:bilibili_search", "query": "Rust", "limit": 2})
                    # After 6h TTL: SPI refreshes
                    now[0] = 1000.0 + 21601.0
                    s3, _ = _post_search(port, {"id": "bridge:bilibili_search", "query": "Rust", "limit": 2})
            finally:
                _stop_test_server(srv, th)
            if ledger_path.exists():
                ledger_text = ledger_path.read_text(encoding="utf-8")
                self.assertNotIn("SPI-B3-CANARY", ledger_text)
                self.assertNotIn("SPI-B4-CANARY", ledger_text)

        self.assertEqual((s1, s2, s3), (200, 200, 200))
        self.assertEqual(len(d1["items"]), 2)
        self.assertEqual(d1["items"][0]["url"], "https://www.bilibili.com/video/BV1xx411c7mD")
        self.assertEqual(d1["items"][0]["title"], "Rust 实战教程")
        self.assertEqual(d1["items"][0]["excerpt"], "从零学习 Rust 所有权。")
        self.assertEqual(d1["items"][1]["url"], "https://www.bilibili.com/video/BV1ab411c7Xy")
        self.assertIn("UP: bob", d1["items"][1]["excerpt"])
        self.assertIn("播放: 5678", d1["items"][1]["excerpt"])
        self.assertIn("时长: 05:20", d1["items"][1]["excerpt"])
        self.assertIn("发布: 2023-11-14", d1["items"][1]["excerpt"])

        spi_calls = [c for c in transport.calls if "/x/frontend/finger/spi" in c["url"]]
        search_calls = [c for c in transport.calls if "/x/web-interface/search/type" in c["url"]]
        self.assertEqual(len(spi_calls), 2)
        self.assertEqual(len(search_calls), 3)
        for sc in search_calls:
            self.assertEqual(sc["headers"]["Referer"], "https://search.bilibili.com/")
            self.assertEqual(sc["headers"]["Cookie"], "buvid3=SPI-B3-CANARY; buvid4=SPI-B4-CANARY")
            self.assertLessEqual(sc["timeout"], 2.5)

    def test_bilibili_gracefully_falls_back_without_cookie_when_spi_fails(self) -> None:
        search_payload = {
            "code": 0,
            "data": {"result": [{"bvid": "BV1xx411c7mD", "title": "Hello", "description": "World"}]},
        }

        def handler(rec):
            if "/x/frontend/finger/spi" in rec["url"]:
                return bridge.UpstreamResponse(500, {}, b"err")
            return bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(search_payload).encode("utf-8")
            )

        transport = _MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:bilibili_search", "query": "hello", "limit": 1},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 1)
        search_call = [c for c in transport.calls if "/x/web-interface/search/type" in c["url"]][0]
        self.assertNotIn("Cookie", search_call["headers"])

    def test_bilibili_maps_nonzero_code_v_voucher_and_non_200_to_429(self) -> None:
        cases = [
            ("code_neg_412", bridge.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps({"code": -412, "message": "blocked"}).encode()), 429),
            ("code_neg_352", bridge.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps({"code": -352}).encode()), 429),
            ("v_voucher_top", bridge.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps({"code": 0, "v_voucher": "v1"}).encode()), 429),
            ("v_voucher_data", bridge.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps({"code": 0, "data": {"v_voucher": "v2", "result": []}}).encode()), 429),
            ("http_412", bridge.UpstreamResponse(412, {}, b""), 429),
            ("http_402", bridge.UpstreamResponse(402, {}, b""), 432),
        ]
        for label, resp, expected in cases:
            with self.subTest(case=label):
                def handler(rec, r=resp):
                    if "/x/frontend/finger/spi" in rec["url"]:
                        return bridge.UpstreamResponse(500, {}, b"")
                    return r

                transport = _MockTransport(handler)
                with tempfile.TemporaryDirectory() as tmp:
                    srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
                    try:
                        status, _ = _post_search(
                            srv.server_address[1],
                            {"id": "bridge:bilibili_search", "query": "test", "limit": 2},
                        )
                    finally:
                        _stop_test_server(srv, th)
                self.assertEqual(status, expected)

    def test_bilibili_ignores_empty_or_whitespace_v_voucher_and_blocks_nonempty(self) -> None:
        valid_card = {"bvid": "BV1xx411c7mD", "title": "LLM Intro", "description": "Valid desc"}
        ok_cases = [
            ("empty_str", {"code": 0, "v_voucher": "", "data": {"v_voucher": "", "result": [valid_card]}}),
            ("whitespace", {"code": 0, "v_voucher": "   ", "data": {"v_voucher": "  \t ", "result": [valid_card]}}),
            ("empty_containers", {"code": 0, "v_voucher": [], "data": {"v_voucher": {}, "result": [valid_card]}}),
            ("null_and_false", {"code": 0, "v_voucher": None, "data": {"v_voucher": False, "result": [valid_card]}}),
        ]
        for label, payload in ok_cases:
            with self.subTest(ok_case=label):
                def handler(rec, p=payload):
                    if "/x/frontend/finger/spi" in rec["url"]:
                        return bridge.UpstreamResponse(500, {}, b"")
                    return bridge.UpstreamResponse(
                        200, {"content-type": "application/json"}, json.dumps(p).encode("utf-8")
                    )

                transport = _MockTransport(handler)
                with tempfile.TemporaryDirectory() as tmp:
                    srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
                    try:
                        status, data = _post_search(
                            srv.server_address[1],
                            {"id": "bridge:bilibili_search", "query": "llm", "limit": 2},
                        )
                    finally:
                        _stop_test_server(srv, th)
                self.assertEqual(status, 200)
                self.assertEqual(len(data["items"]), 1)

        block_cases = [
            ("top_str", {"code": 0, "v_voucher": "v_abc", "data": {"result": [valid_card]}}),
            ("data_str", {"code": 0, "data": {"v_voucher": "v_xyz", "result": [valid_card]}}),
            ("top_dict", {"code": 0, "v_voucher": {"token": 1}, "data": {"result": [valid_card]}}),
            ("data_list", {"code": 0, "data": {"v_voucher": ["v"], "result": [valid_card]}}),
        ]
        for label, payload in block_cases:
            with self.subTest(block_case=label):
                def handler(rec, p=payload):
                    if "/x/frontend/finger/spi" in rec["url"]:
                        return bridge.UpstreamResponse(500, {}, b"")
                    return bridge.UpstreamResponse(
                        200, {"content-type": "application/json"}, json.dumps(p).encode("utf-8")
                    )

                transport = _MockTransport(handler)
                with tempfile.TemporaryDirectory() as tmp:
                    srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
                    try:
                        status, _ = _post_search(
                            srv.server_address[1],
                            {"id": "bridge:bilibili_search", "query": "llm", "limit": 2},
                        )
                    finally:
                        _stop_test_server(srv, th)
                self.assertEqual(status, 429)

    def test_youtube_extracts_yt_initial_data_iteratively_with_fallback_and_no_cookie(self) -> None:
        yt_data = {
            "contents": {
                "twoColumnSearchResultsRenderer": {
                    "primaryContents": {
                        "sectionListRenderer": {
                            "contents": [
                                {
                                    "itemSectionRenderer": {
                                        "contents": [
                                            {
                                                "videoRenderer": {
                                                    "videoId": "dQw4w9WgXcQ",
                                                    "title": {"runs": [{"text": "Rust Async Deep Dive"}]},
                                                    "detailedMetadataSnippets": [
                                                        {
                                                            "snippetText": {
                                                                "runs": [
                                                                    {"text": "Learn "},
                                                                    {"text": "async Rust."},
                                                                ]
                                                            }
                                                        }
                                                    ],
                                                }
                                            },
                                            {
                                                "videoRenderer": {
                                                    "videoId": "abcDEF12345",
                                                    "title": {"simpleText": "Fallback Video"},
                                                    "ownerText": {"runs": [{"text": "DevChannel"}]},
                                                    "publishedTimeText": {"simpleText": "2 days ago"},
                                                    "viewCountText": {"simpleText": "12K views"},
                                                }
                                            },
                                            {
                                                "videoRenderer": {
                                                    "videoId": "bad",
                                                    "title": {"simpleText": "Too short id"},
                                                }
                                            },
                                        ]
                                    }
                                }
                            ]
                        }
                    }
                }
            }
        }
        html_doc = (
            "<!doctype html><html><body><script>"
            "var ytInitialData = "
            + json.dumps(yt_data)
            + ";</script></body></html>"
        ).encode("utf-8")
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(200, {"content-type": "text/html; charset=utf-8"}, html_doc)
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:youtube_search", "query": "rust async", "limit": 4},
                )
            finally:
                _stop_test_server(srv, th)

        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 2)
        self.assertEqual(data["items"][0]["url"], "https://www.youtube.com/watch?v=dQw4w9WgXcQ")
        self.assertEqual(data["items"][0]["title"], "Rust Async Deep Dive")
        self.assertEqual(data["items"][0]["excerpt"], "Learn async Rust.")
        self.assertEqual(data["items"][1]["url"], "https://www.youtube.com/watch?v=abcDEF12345")
        self.assertEqual(data["items"][1]["excerpt"], "DevChannel | 2 days ago | 12K views")
        call = transport.calls[0]
        self.assertNotIn("Cookie", call["headers"])
        self.assertEqual(call["max_body_bytes"], 4 * 1024 * 1024)
        self.assertEqual(call["max_decompressed_bytes"], 4 * 1024 * 1024)
        self.assertLessEqual(call["timeout"], 3.0)

    def test_youtube_fails_closed_on_consent_redirect_login_wall_and_oversized_cap(self) -> None:
        scenarios = [
            ("consent_redirect", lambda r: (_ for _ in ()).throw(bridge.RedirectBlockedError(302)), 502),
            ("login_wall", lambda r: bridge.UpstreamResponse(200, {"content-type": "text/html"}, b"<html>Sign in to confirm you're not a bot</html>"), 502),
            ("consent_wall", lambda r: bridge.UpstreamResponse(200, {"content-type": "text/html"}, b"<html>Before you continue to YouTube consent.youtube.com</html>"), 502),
            ("oversized_4mib", lambda r: (_ for _ in ()).throw(bridge.UpstreamResponseError("upstream_body_too_large")), 502),
        ]
        for label, handler, expected in scenarios:
            with self.subTest(case=label):
                transport = _MockTransport(handler)
                with tempfile.TemporaryDirectory() as tmp:
                    srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
                    try:
                        status, _ = _post_search(
                            srv.server_address[1],
                            {"id": "bridge:youtube_search", "query": "rust", "limit": 2},
                        )
                    finally:
                        _stop_test_server(srv, th)
                self.assertEqual(status, expected)


class AntiPoisoningAndExtraAdaptersTests(unittest.TestCase):
    def test_mixed_bad_and_valid_hits_do_not_poison_batch(self) -> None:
        long_url = "https://example.org/" + ("a" * 2040)
        payload = {
            "hits": [
                {"title": "HTTP only", "url": "http://example.org/1", "story_text": "bad scheme"},
                {"title": "Userinfo", "url": "https://user:pw@example.org/2", "story_text": "bad userinfo"},
                {"title": "Oversized URL", "url": long_url, "story_text": "too long"},
                {"title": "   ", "url": "https://example.org/4", "story_text": "empty title"},
                {"title": "Good Hit", "url": "https://example.org/good", "story_text": "valid excerpt"},
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:hn_algolia", "query": "test", "limit": 8},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["url"], "https://example.org/good")

    def test_empty_excerpt_hit_dropped_without_poisoning_sibling(self) -> None:
        payload = {
            "pages": [
                {"key": "Empty", "title": "Empty", "excerpt": "  ", "description": "  "},
                {"key": "Valid", "title": "Valid", "excerpt": "Useful text", "description": ""},
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:wiki_en", "query": "valid", "limit": 4},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["title"], "Valid")

    def test_lone_utf16_surrogates_sanitized_without_poisoning_siblings(self) -> None:
        raw_body = (
            b'{"hits":['
            b'{"objectID":"10","title":"Lead \\ud83d Title","url":"https://example.org/ok1","story_text":"Body \\udc00 Text"},'
            b'{"title":"Bad URL Hit","url":"https://example.org/\\ud800","story_text":"drop only me"},'
            b'{"objectID":"11","title":"Clean Sibling","url":"https://example.org/ok2","story_text":"Clean excerpt"}'
            b']}'
        )
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(200, {"content-type": "application/json"}, raw_body)
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:hn_algolia", "query": "surrogate", "limit": 8},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 2)
        self.assertEqual(data["items"][0]["url"], "https://example.org/ok1")
        self.assertEqual(data["items"][0]["title"], "Lead  Title")
        self.assertEqual(data["items"][0]["excerpt"], "Body  Text")
        self.assertEqual(data["items"][1]["url"], "https://example.org/ok2")

        serialized = bridge._serialize_search_response(
            "bridge:hn_algolia",
            [{"url": "https://example.org/1", "title": "A\ud83dB", "excerpt": "C\udc00D"}],
        )
        parsed = json.loads(serialized.decode("utf-8"))
        self.assertEqual(parsed["items"][0]["title"], "AB")
        self.assertEqual(parsed["items"][0]["excerpt"], "CD")
        self.assertIsNone(bridge.validate_output_url("https://example.org/\ud800"))

    def test_cjk_byte_truncation_and_128k_response_cap(self) -> None:
        cjk_title = "中" * 300  # 900 UTF-8 bytes
        cjk_excerpt = "文" * 3500  # 10500 UTF-8 bytes
        payload = {
            "hits": [
                {
                    "objectID": str(1000 + i),
                    "title": cjk_title,
                    "url": f"https://example.org/item/{i}",
                    "story_text": cjk_excerpt,
                }
                for i in range(8)
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:hn_algolia", "query": "cjk", "limit": 8},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        for item in data["items"]:
            self.assertLessEqual(len(item["title"].encode("utf-8")), 512)
            self.assertLessEqual(len(item["excerpt"].encode("utf-8")), 8192)
            item["title"].encode("utf-8").decode("utf-8")
            item["excerpt"].encode("utf-8").decode("utf-8")
        encoded = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(encoded), 131072)

    def test_128k_response_cap_trims_trailing_items(self) -> None:
        escaped_title = '"' * 512
        escaped_excerpt = '"' * 8192
        payload = {
            "hits": [
                {
                    "objectID": str(2000 + i),
                    "title": escaped_title,
                    "url": f"https://example.org/huge/{i}",
                    "story_text": escaped_excerpt,
                }
                for i in range(8)
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json")
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:hn_algolia", "query": "huge", "limit": 8},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(data["items"]), 1)
        self.assertLess(len(data["items"]), 8)
        encoded = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(encoded), 131072)

    def test_extra_adapters_valid_declarative_json_and_manifest(self) -> None:
        extra_cfg = [
            {
                "id": "bridge:custom_docs",
                "cost": "self_hosted",
                "quota_group": "custom_docs",
                "tags": ["docs", "search"],
                "allowed_hosts": ["docs.example.org"],
                "url_template": "https://docs.example.org/api/search?q={query}&n={limit}",
                "items_path": "data.results",
                "url_field": "meta.slug",
                "title_field": "title",
                "excerpt_field": "snippet",
                "url_prefix": "https://docs.example.org/page/",
                "extra_headers": {"Accept": "application/json"},
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "extra.json"
            cfg_path.write_text(json.dumps(extra_cfg), encoding="utf-8")

            proc = run_cli("--extra-adapters", str(cfg_path), "--print-manifest")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            manifest = json.loads(proc.stdout)
            self.assertEqual(len(manifest), 6)
            self.assertEqual(manifest[-1]["id"], "bridge:custom_docs")
            self.assertEqual(manifest[-1]["cost"], "self_hosted")

            loaded = bridge.load_extra_adapters(cfg_path, existing_ids={e["id"] for e in EXPECTED_DEFAULT_MANIFEST})
            upstream_body = json.dumps(
                {
                    "data": {
                        "results": [
                            {
                                "meta": {"slug": "intro"},
                                "title": "<b>Intro</b>",
                                "snippet": "Getting started guide.",
                            },
                            {
                                "meta": {"slug": "http://evil.example/x"},
                                "title": "Injected HTTP",
                                "snippet": "Must be dropped, not prefixed.",
                            },
                        ]
                    }
                }
            ).encode("utf-8")
            transport = _MockTransport(
                lambda r: bridge.UpstreamResponse(200, {"content-type": "application/json"}, upstream_body)
            )
            srv, th = _start_test_server(transport, Path(tmp) / "ledger.json", extra_adapters=loaded)
            try:
                status, data = _post_search(
                    srv.server_address[1],
                    {"id": "bridge:custom_docs", "query": "intro", "limit": 2},
                )
            finally:
                _stop_test_server(srv, th)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["url"], "https://docs.example.org/page/intro")
        self.assertEqual(data["items"][0]["title"], "Intro")
        self.assertEqual(data["items"][0]["excerpt"], "Getting started guide.")

    def test_extra_adapters_rejects_invalid_definitions(self) -> None:
        base = {
            "id": "bridge:custom_docs",
            "cost": "free_capped",
            "quota_group": "custom_docs",
            "tags": ["docs"],
            "allowed_hosts": ["docs.example.org"],
            "url_template": "https://docs.example.org/search?q={query}&n={limit}",
            "items_path": "results",
            "url_field": "url",
            "title_field": "title",
            "excerpt_field": "excerpt",
        }
        mutations = [
            ("non_https", {**base, "url_template": "http://docs.example.org/search?q={query}&n={limit}"}),
            ("host_mismatch", {**base, "url_template": "https://evil.example.org/search?q={query}&n={limit}"}),
            ("unknown_key", {**base, "exec": "evil"}),
            ("bad_slug", {**base, "id": "bridge:BAD_SLUG"}),
            ("duplicate_builtin", {**base, "id": "bridge:hn_algolia"}),
            ("ip_literal_host", {**base, "allowed_hosts": ["93.184.216.34"], "url_template": "https://93.184.216.34/s?q={query}&n={limit}"}),
            ("tun_fake_ip_literal_host", {**base, "allowed_hosts": ["198.18.0.1"], "url_template": "https://198.18.0.1/s?q={query}&n={limit}"}),
            ("ipv6_literal_host", {**base, "allowed_hosts": ["2001:db8::1"], "url_template": "https://[2001:db8::1]/s?q={query}&n={limit}"}),
            ("missing_limit", {**base, "url_template": "https://docs.example.org/search?q={query}"}),
            ("forbidden_header", {**base, "extra_headers": {"Proxy-Authorization": "x"}}),
            ("bad_cost", {**base, "cost": "unlimited"}),
            ("bad_url_prefix", {**base, "url_prefix": "http://docs.example.org/"}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for label, item in mutations:
                with self.subTest(case=label):
                    cfg_path = Path(tmp) / f"{label}.json"
                    cfg_path.write_text(json.dumps([item]), encoding="utf-8")
                    proc = run_cli("--extra-adapters", str(cfg_path), "--print-manifest")
                    self.assertEqual(proc.returncode, 2, msg=f"{label}: {proc.stdout} {proc.stderr}")


class FreshnessLedgerAndConfigValidatorTests(unittest.TestCase):
    EXPECTED_LEDGER_KEYS = {
        "last_checked_at",
        "last_http_status",
        "last_latency_ms",
        "top_level_schema_hash",
        "baseline_schema_hash",
        "non_empty_field_rate",
        "last_item_count",
        "total_requests",
        "success_count",
        "empty_shell_200_count",
        "consecutive_empty_200",
        "error_count",
        "empty_shell_200",
        "stale",
        "last_outcome",
    }

    def test_empty_shell_200_on_missing_core_structure_for_all_adapters(self) -> None:
        cases = [
            ("bridge:bilibili_search", b'{"code":0,"data":{}}'),
            ("bridge:hn_algolia", b'{"results":[]}'),
            ("bridge:wiki_zh", b'{"items":[]}'),
            ("bridge:wiki_en", b'{"items":[]}'),
            ("bridge:youtube_search", b"<html><body>no initial data</body></html>"),
        ]
        for adapter_id, body in cases:
            with self.subTest(adapter=adapter_id):
                def handler(rec, payload=body):
                    if "/x/frontend/finger/spi" in rec["url"]:
                        return bridge.UpstreamResponse(500, {}, b"")
                    ct = "text/html" if adapter_id == "bridge:youtube_search" else "application/json"
                    return bridge.UpstreamResponse(200, {"content-type": ct}, payload)

                transport = _MockTransport(handler)
                with tempfile.TemporaryDirectory() as tmp:
                    ledger_path = Path(tmp) / "freshness.json"
                    srv, th = _start_test_server(transport, ledger_path)
                    try:
                        status, data = _post_search(
                            srv.server_address[1],
                            {"id": adapter_id, "query": "probe", "limit": 2},
                        )
                        fs, fd = _http_req(srv.server_address[1], "GET", "/v1/freshness")
                    finally:
                        _stop_test_server(srv, th)
                    self.assertEqual(status, 200)
                    self.assertEqual(data["items"], [])
                    self.assertEqual(fs, 200)
                    rec = fd[adapter_id]
                    self.assertEqual(set(rec.keys()), self.EXPECTED_LEDGER_KEYS)
                    self.assertTrue(rec["empty_shell_200"])
                    self.assertEqual(rec["last_outcome"], "empty_shell_200")
                    self.assertEqual(rec["last_item_count"], 0)
                    self.assertEqual(rec["non_empty_field_rate"], 0.0)

    def test_stale_after_three_consecutive_empty_200_and_immediate_on_schema_drift(self) -> None:
        responses = [
            b'{"hits":[{"objectID":"1","title":"T1","url":"https://example.org/1","story_text":"E1"}]}',
            b'{"hits":[{"objectID":"1"}]}',
            b'{"hits":[{"objectID":"1"}]}',
            b'{"hits":[{"objectID":"1"}]}',
        ]
        idx = [0]

        def handler(rec):
            body = responses[idx[0]]
            idx[0] += 1
            return bridge.UpstreamResponse(200, {"content-type": "application/json"}, body)

        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "freshness.json"
            srv, th = _start_test_server(_MockTransport(handler), ledger_path)
            port = srv.server_address[1]
            try:
                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f0 = _http_req(port, "GET", "/v1/freshness")
                self.assertFalse(f0["bridge:hn_algolia"]["stale"])
                self.assertIsNotNone(f0["bridge:hn_algolia"]["baseline_schema_hash"])

                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f1 = _http_req(port, "GET", "/v1/freshness")
                self.assertTrue(f1["bridge:hn_algolia"]["empty_shell_200"])
                self.assertFalse(f1["bridge:hn_algolia"]["stale"])
                self.assertEqual(f1["bridge:hn_algolia"]["consecutive_empty_200"], 1)
                self.assertEqual(f1["bridge:hn_algolia"]["last_outcome"], "empty_shell_200")

                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f2 = _http_req(port, "GET", "/v1/freshness")
                self.assertTrue(f2["bridge:hn_algolia"]["empty_shell_200"])
                self.assertFalse(f2["bridge:hn_algolia"]["stale"])
                self.assertEqual(f2["bridge:hn_algolia"]["consecutive_empty_200"], 2)
                self.assertEqual(f2["bridge:hn_algolia"]["last_outcome"], "empty_shell_200")

                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f3 = _http_req(port, "GET", "/v1/freshness")
                self.assertTrue(f3["bridge:hn_algolia"]["empty_shell_200"])
                self.assertTrue(f3["bridge:hn_algolia"]["stale"])
                self.assertEqual(f3["bridge:hn_algolia"]["consecutive_empty_200"], 3)
                self.assertEqual(f3["bridge:hn_algolia"]["last_outcome"], "empty_shell_200")
            finally:
                _stop_test_server(srv, th)

        # Schema drift + empty 200 triggers stale immediately on first empty
        drift_resps = [
            b'{"hits":[{"objectID":"1","title":"T1","url":"https://example.org/1","story_text":"E1"}]}',
            b'{"renamed_hits":[]}',
        ]
        d_idx = [0]

        def drift_handler(rec):
            body = drift_resps[d_idx[0]]
            d_idx[0] += 1
            return bridge.UpstreamResponse(200, {"content-type": "application/json"}, body)

        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "drift.json"
            srv, th = _start_test_server(_MockTransport(drift_handler), ledger_path)
            port = srv.server_address[1]
            try:
                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, fd = _http_req(port, "GET", "/v1/freshness")
            finally:
                _stop_test_server(srv, th)
        self.assertTrue(fd["bridge:hn_algolia"]["empty_shell_200"])
        self.assertTrue(fd["bridge:hn_algolia"]["stale"])
        self.assertEqual(fd["bridge:hn_algolia"]["consecutive_empty_200"], 1)

    def test_valid_zero_hit_structured_200_not_empty_shell_or_stale(self) -> None:
        cases = [
            ("bridge:wiki_en", b'{"pages":[]}', None),
            ("bridge:wiki_zh", b'{"pages":[]}', None),
            ("bridge:hn_algolia", b'{"hits":[]}', None),
            (
                "bridge:wiki_en",
                b'{"pages":[]}',
                b'{"pages":[{"key":"Rust","title":"Rust","excerpt":"Systems language."}]}',
            ),
        ]
        for adapter_id, empty_body, seed_body in cases:
            with self.subTest(adapter=adapter_id, seeded=seed_body is not None):
                bodies = ([seed_body] if seed_body is not None else []) + [empty_body] * 4
                idx = [0]

                def handler(rec, payloads=bodies, counter=idx):
                    body = payloads[counter[0]]
                    counter[0] += 1
                    return bridge.UpstreamResponse(200, {"content-type": "application/json"}, body)

                with tempfile.TemporaryDirectory() as tmp:
                    ledger_path = Path(tmp) / "zero_hit.json"
                    srv, th = _start_test_server(_MockTransport(handler), ledger_path)
                    port = srv.server_address[1]
                    try:
                        for _ in bodies:
                            status, _ = _post_search(
                                port,
                                {"id": adapter_id, "query": "nonexistent_term", "limit": 2},
                            )
                            self.assertEqual(status, 200)
                        fs, freshness = _http_req(port, "GET", "/v1/freshness")
                    finally:
                        _stop_test_server(srv, th)
                    self.assertEqual(fs, 200)
                    rec = freshness[adapter_id]
                    self.assertEqual(set(rec.keys()), self.EXPECTED_LEDGER_KEYS)
                    self.assertFalse(rec["empty_shell_200"])
                    self.assertFalse(rec["stale"])
                    self.assertEqual(rec["consecutive_empty_200"], 0)
                    self.assertEqual(rec["empty_shell_200_count"], 0)
                    self.assertEqual(rec["last_outcome"], "ok_empty")
                    self.assertEqual(rec["success_count"], len(bodies))

    def test_cold_start_degraded_empty_shell_does_not_poison_baseline_schema_hash(self) -> None:
        responses = [
            b'{"hits":[{"objectID":"1"}],"degraded":true}',
            b'{"hits":[{"objectID":"1","title":"T1","url":"https://example.org/1","story_text":"E1"}]}',
            b'{"hits":[]}',
        ]
        idx = [0]

        def handler(rec):
            body = responses[idx[0]]
            idx[0] += 1
            return bridge.UpstreamResponse(200, {"content-type": "application/json"}, body)

        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "cold_start.json"
            srv, th = _start_test_server(_MockTransport(handler), ledger_path)
            port = srv.server_address[1]
            try:
                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f1 = _http_req(port, "GET", "/v1/freshness")
                r1 = f1["bridge:hn_algolia"]
                self.assertEqual(set(r1.keys()), self.EXPECTED_LEDGER_KEYS)
                self.assertTrue(r1["empty_shell_200"])
                self.assertIsNone(r1["baseline_schema_hash"])
                self.assertEqual(r1["last_outcome"], "empty_shell_200")

                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f2 = _http_req(port, "GET", "/v1/freshness")
                r2 = f2["bridge:hn_algolia"]
                self.assertFalse(r2["empty_shell_200"])
                self.assertFalse(r2["stale"])
                self.assertIsNotNone(r2["baseline_schema_hash"])
                self.assertEqual(r2["last_outcome"], "ok")

                _post_search(port, {"id": "bridge:hn_algolia", "query": "q", "limit": 2})
                _, f3 = _http_req(port, "GET", "/v1/freshness")
                r3 = f3["bridge:hn_algolia"]
                self.assertFalse(r3["empty_shell_200"])
                self.assertFalse(r3["stale"])
                self.assertEqual(r3["consecutive_empty_200"], 0)
                self.assertEqual(r3["last_outcome"], "ok_empty")
            finally:
                _stop_test_server(srv, th)

    def test_zero_privacy_ledger_mode_0600_and_no_canary_in_ledger_freshness_or_stderr(self) -> None:
        query_canary = "CANARY_QUERY_7f9a"
        title_canary = "CANARY_TITLE_2c4d"
        excerpt_canary = "CANARY_EXCERPT_8e1b"
        url_canary = "https://example.org/CANARY_URL_5a3c"
        payload = {
            "hits": [
                {
                    "objectID": "99",
                    "title": title_canary,
                    "url": url_canary,
                    "story_text": excerpt_canary,
                }
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        stderr_buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "ledger.json"
            srv, th = _start_test_server(transport, ledger_path)
            port = srv.server_address[1]
            try:
                with mock.patch.object(sys, "stderr", stderr_buf):
                    status, _ = _post_search(
                        port,
                        {"id": "bridge:hn_algolia", "query": query_canary, "limit": 2},
                    )
                    fs, freshness = _http_req(port, "GET", "/v1/freshness")
            finally:
                _stop_test_server(srv, th)
            self.assertEqual(status, 200)
            self.assertEqual(fs, 200)
            self.assertTrue(ledger_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(ledger_path.stat().st_mode), 0o600)
            ledger_text = ledger_path.read_text(encoding="utf-8")
            freshness_text = json.dumps(freshness)
            stderr_text = stderr_buf.getvalue()
            for canary in (query_canary, title_canary, excerpt_canary, url_canary):
                self.assertNotIn(canary, ledger_text)
                self.assertNotIn(canary, freshness_text)
                self.assertNotIn(canary, stderr_text)

    def test_age_based_staleness_after_86400_seconds(self) -> None:
        payload = {
            "hits": [
                {"objectID": "1", "title": "T1", "url": "https://example.org/1", "story_text": "E1"}
            ]
        }
        transport = _MockTransport(
            lambda r: bridge.UpstreamResponse(
                200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")
            )
        )
        t0 = 1_700_000_000.0
        now = [t0]
        with tempfile.TemporaryDirectory() as tmp:
            srv, th = _start_test_server(transport, Path(tmp) / "age.json")
            port = srv.server_address[1]
            try:
                with mock.patch.object(bridge.time, "time", side_effect=lambda: now[0]):
                    _post_search(port, {"id": "bridge:hn_algolia", "query": "age", "limit": 1})
                    _, fresh = _http_req(port, "GET", "/v1/freshness")
                    self.assertFalse(fresh["bridge:hn_algolia"]["stale"])
                    now[0] = t0 + 86401.0
                    _, aged = _http_req(port, "GET", "/v1/freshness")
                    self.assertTrue(aged["bridge:hn_algolia"]["stale"])
            finally:
                _stop_test_server(srv, th)

    def test_print_profile_snippet_and_validate_config(self) -> None:
        secret_canary = "_".join(["DUMMY", "SECRET", "CANARY", "987654"])
        with tempfile.TemporaryDirectory() as tmp:
            missing_manifest_path = (Path(tmp) / "not_created_yet.json").resolve()
            pre_snip = run_cli(
                "--print-profile-snippet",
                "--port",
                "18995",
                "--manifest",
                str(missing_manifest_path),
            )
            self.assertEqual(pre_snip.returncode, 0, msg=pre_snip.stderr)
            self.assertEqual(
                json.loads(pre_snip.stdout),
                {
                    "fetch_bridge": {
                        "port": 18995,
                        "manifest": str(missing_manifest_path),
                        "grants": EXPECTED_DEFAULT_MANIFEST,
                    }
                },
            )

            manifest_path = (Path(tmp) / "manifest.json").resolve()
            manifest_path.write_text(json.dumps(EXPECTED_DEFAULT_MANIFEST, indent=2), encoding="utf-8")

            snip_proc = run_cli(
                "--print-profile-snippet",
                "--port",
                "18995",
                "--manifest",
                str(manifest_path),
            )
            self.assertEqual(snip_proc.returncode, 0, msg=snip_proc.stderr)
            snippet = json.loads(snip_proc.stdout)
            self.assertEqual(
                snippet,
                {
                    "fetch_bridge": {
                        "port": 18995,
                        "manifest": str(manifest_path),
                        "grants": EXPECTED_DEFAULT_MANIFEST,
                    }
                },
            )

            # Valid profile with unrelated secret key
            good_profile = Path(tmp) / "good_profile.json"
            good_profile.write_text(
                json.dumps({**snippet, "tavily_api_key": secret_canary}),
                encoding="utf-8",
            )
            ok_proc = run_cli(
                "--validate-config",
                "--manifest",
                str(manifest_path),
                "--profile",
                str(good_profile),
            )
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
            self.assertNotIn(secret_canary, ok_proc.stdout + ok_proc.stderr)

            # Disabled entry may be omitted from grants cleanly
            disabled_grants = [e for e in EXPECTED_DEFAULT_MANIFEST if e["id"] != "bridge:youtube_search"]
            disabled_profile = Path(tmp) / "disabled_profile.json"
            disabled_profile.write_text(
                json.dumps(
                    {
                        "disabled_sources": ["bridge:youtube_search"],
                        "fetch_bridge": {
                            "port": 18995,
                            "manifest": str(manifest_path),
                            "grants": disabled_grants,
                        },
                    }
                ),
                encoding="utf-8",
            )
            dis_proc = run_cli(
                "--validate-config",
                "--manifest",
                str(manifest_path),
                "--profile",
                str(disabled_profile),
            )
            self.assertEqual(dis_proc.returncode, 0, msg=dis_proc.stderr)

            # Drifted grant field
            drifted = json.loads(json.dumps(EXPECTED_DEFAULT_MANIFEST))
            drifted[0]["quota_group"] = "wrong_pool"
            drifted_profile = Path(tmp) / "drifted.json"
            drifted_profile.write_text(
                json.dumps(
                    {
                        "tavily_api_key": secret_canary,
                        "fetch_bridge": {"port": 18995, "manifest": str(manifest_path), "grants": drifted},
                    }
                ),
                encoding="utf-8",
            )
            dp = run_cli("--validate-config", "--manifest", str(manifest_path), "--profile", str(drifted_profile))
            self.assertEqual(dp.returncode, 1)
            self.assertNotIn(secret_canary, dp.stdout + dp.stderr)

            # Missing grant
            missing_profile = Path(tmp) / "missing.json"
            missing_profile.write_text(
                json.dumps(
                    {
                        "tavily_api_key": secret_canary,
                        "fetch_bridge": {
                            "port": 18995,
                            "manifest": str(manifest_path),
                            "grants": EXPECTED_DEFAULT_MANIFEST[:-1],
                        },
                    }
                ),
                encoding="utf-8",
            )
            mp = run_cli("--validate-config", "--manifest", str(manifest_path), "--profile", str(missing_profile))
            self.assertEqual(mp.returncode, 1)
            self.assertNotIn(secret_canary, mp.stdout + mp.stderr)

            # Duplicate grant
            dup_profile = Path(tmp) / "dup.json"
            dup_profile.write_text(
                json.dumps(
                    {
                        "tavily_api_key": secret_canary,
                        "fetch_bridge": {
                            "port": 18995,
                            "manifest": str(manifest_path),
                            "grants": EXPECTED_DEFAULT_MANIFEST + [EXPECTED_DEFAULT_MANIFEST[0]],
                        },
                    }
                ),
                encoding="utf-8",
            )
            dup_p = run_cli("--validate-config", "--manifest", str(manifest_path), "--profile", str(dup_profile))
            self.assertEqual(dup_p.returncode, 1)
            self.assertNotIn(secret_canary, dup_p.stdout + dup_p.stderr)

            # Bad slug in manifest
            bad_manifest = Path(tmp) / "bad_manifest.json"
            bad_entries = json.loads(json.dumps(EXPECTED_DEFAULT_MANIFEST))
            bad_entries[0]["id"] = "bridge:INVALID_SLUG"
            bad_manifest.write_text(json.dumps(bad_entries), encoding="utf-8")
            bm_proc = run_cli("--validate-config", "--manifest", str(bad_manifest), "--profile", str(good_profile))
            self.assertEqual(bm_proc.returncode, 1)
            self.assertNotIn(secret_canary, bm_proc.stdout + bm_proc.stderr)

            # Different absolute manifest path with identical contents must fail parity check
            other_manifest = (Path(tmp) / "other_manifest.json").resolve()
            other_manifest.write_text(json.dumps(EXPECTED_DEFAULT_MANIFEST, indent=2), encoding="utf-8")
            mismatch_profile = Path(tmp) / "mismatch_manifest_profile.json"
            mismatch_profile.write_text(
                json.dumps(
                    {
                        "tavily_api_key": secret_canary,
                        "fetch_bridge": {
                            "port": 18995,
                            "manifest": str(other_manifest),
                            "grants": EXPECTED_DEFAULT_MANIFEST,
                        },
                    }
                ),
                encoding="utf-8",
            )
            mm_proc = run_cli(
                "--validate-config",
                "--manifest",
                str(manifest_path),
                "--profile",
                str(mismatch_profile),
            )
            self.assertEqual(mm_proc.returncode, 1)
            self.assertIn("profile.fetch_bridge.manifest: path does not match --manifest", mm_proc.stderr)
            self.assertNotIn(secret_canary, mm_proc.stdout + mm_proc.stderr)

            # Unnormalized path resolving to the same manifest must pass parity check
            unnorm_manifest = str(manifest_path.parent / "." / manifest_path.name)
            unnorm_profile = Path(tmp) / "unnorm_profile.json"
            unnorm_profile.write_text(
                json.dumps(
                    {
                        "fetch_bridge": {
                            "port": 18995,
                            "manifest": unnorm_manifest,
                            "grants": EXPECTED_DEFAULT_MANIFEST,
                        }
                    }
                ),
                encoding="utf-8",
            )
            un_proc = run_cli(
                "--validate-config",
                "--manifest",
                str(manifest_path),
                "--profile",
                str(unnorm_profile),
            )
            self.assertEqual(un_proc.returncode, 0, msg=un_proc.stderr)


if __name__ == "__main__":
    unittest.main()
