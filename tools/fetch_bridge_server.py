#!/usr/bin/env python3
"""Controlled loopback fetch bridge server for wrr (W1.4).

Pure Python 3 standard library. Exposes only 127.0.0.1 HTTP endpoints aligned
with src/sources/bridge.rs and enforces strict SSRF, redirect, proxy, timeout,
anti-bot, batch-poisoning, and zero-privacy freshness-ledger invariants.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import html.parser
import http.client
import http.server
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import string
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

SLUG_RE = re.compile(r"^[a-z0-9_-]{1,48}$", re.ASCII)
ALLOWED_COSTS = frozenset({"free_capped", "self_hosted", "paid_explicit"})
ENTRY_KEYS = frozenset({"id", "cost", "quota_group", "capabilities", "tags"})

MAX_MANIFEST_BYTES = 65536
MAX_MANIFEST_ENTRIES = 128
MAX_REQUEST_BODY_BYTES = 32768
MAX_QUERY_BYTES = 8192
MIN_LIMIT = 1
MAX_LIMIT = 8
MAX_RESPONSE_BYTES = 131072
MAX_URL_BYTES = 2048
MAX_TITLE_BYTES = 512
MAX_EXCERPT_BYTES = 8192
MAX_UPSTREAM_TIMEOUT = 3.2
DEFAULT_UPSTREAM_BODY_BYTES = 512 * 1024
DEFAULT_MAX_DECOMPRESSED_BYTES = 2_097_152
YOUTUBE_UPSTREAM_BODY_BYTES = 4 * 1024 * 1024
DEFAULT_PORT = 18995
DEFAULT_HOST = "127.0.0.1"
DEFAULT_TIMEOUT = 3.0

_BLOCKED_IPV4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_BLOCKED_IPV6_NETS = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
)


class BridgeError(Exception):
    def __init__(
        self,
        code: str,
        http_status: int,
        outcome: str,
        upstream_status: int | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.http_status = http_status
        self.outcome = outcome
        self.upstream_status = upstream_status


class InvalidRequestError(BridgeError):
    def __init__(self, code: str = "invalid_request") -> None:
        super().__init__(code, 400, "upstream_error")


class UnknownSourceError(BridgeError):
    def __init__(self, code: str = "unknown_source") -> None:
        super().__init__(code, 404, "upstream_error")


class SsrfBlockedError(BridgeError):
    def __init__(self, code: str = "ssrf_blocked") -> None:
        super().__init__(code, 502, "ssrf_blocked")


class RedirectBlockedError(BridgeError):
    def __init__(self, upstream_status: int | None = None) -> None:
        super().__init__("redirect_blocked", 502, "redirect_blocked", upstream_status)


class UpstreamTimeoutError(BridgeError):
    def __init__(self, code: str = "timeout") -> None:
        super().__init__(code, 504, "timeout")


class UpstreamRateLimitedError(BridgeError):
    def __init__(self, upstream_status: int | None = 429) -> None:
        super().__init__("rate_limited", 429, "rate_limited", upstream_status)


class UpstreamQuotaExhaustedError(BridgeError):
    def __init__(self, upstream_status: int | None = 432) -> None:
        super().__init__("quota_exhausted", 432, "quota_exhausted", upstream_status)


class UpstreamAuthRejectedError(BridgeError):
    def __init__(self, code: str = "upstream_403", upstream_status: int | None = 403) -> None:
        super().__init__(code, 502, "auth_rejected", upstream_status)


class UpstreamChallengeError(BridgeError):
    def __init__(self, upstream_status: int | None = None) -> None:
        super().__init__("challenge_required", 502, "challenge_required", upstream_status)


class UpstreamResponseError(BridgeError):
    def __init__(self, code: str = "upstream_error", upstream_status: int | None = None) -> None:
        super().__init__(code, 502, "upstream_error", upstream_status)


class UpstreamTransportError(UpstreamResponseError):
    def __init__(self, code: str = "upstream_transport_error") -> None:
        super().__init__(code, None)


@dataclasses.dataclass(frozen=True)
class UpstreamResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def _has_control_or_space(value: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)


def _has_crlf(value: str) -> bool:
    return "\r" in value or "\n" in value or "\x00" in value


def validate_global_ip(ip_str: str) -> str:
    """Validate that an IP literal is globally routable (no SSRF targets)."""
    if not isinstance(ip_str, str) or not ip_str or "%" in ip_str:
        raise SsrfBlockedError("ssrf_blocked")
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise SsrfBlockedError("ssrf_blocked") from exc

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            validate_global_ip(str(addr.ipv4_mapped))
            raise SsrfBlockedError("ssrf_blocked")
        if addr.sixtofour is not None:
            validate_global_ip(str(addr.sixtofour))
        if addr.teredo is not None:
            validate_global_ip(str(addr.teredo[0]))
            validate_global_ip(str(addr.teredo[1]))
        for net in _BLOCKED_IPV6_NETS:
            if addr in net:
                raise SsrfBlockedError("ssrf_blocked")
    elif isinstance(addr, ipaddress.IPv4Address):
        for net in _BLOCKED_IPV4_NETS:
            if addr in net:
                raise SsrfBlockedError("ssrf_blocked")

    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise SsrfBlockedError("ssrf_blocked")
    return str(addr)


_TUN_FAKE_IPV4_NET = ipaddress.IPv4Network("198.18.0.0/15")


def is_tun_fake_ipv4(ip_str: str) -> bool:
    """Return True only for pure IPv4 addresses in RFC 2544 198.18.0.0/15 (TUN fake-IP)."""
    if not isinstance(ip_str, str) or not ip_str or "%" in ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in _TUN_FAKE_IPV4_NET


def validate_resolved_ip(ip_str: str, allow_tun_fake_ip: bool = True) -> str:
    """Validate DNS-resolved IP; allow pure IPv4 198.18.0.0/15 only when allow_tun_fake_ip=True."""
    if allow_tun_fake_ip and is_tun_fake_ipv4(ip_str):
        return str(ipaddress.ip_address(ip_str))
    return validate_global_ip(ip_str)


def validate_target_url(url: str, allowed_hosts: frozenset[str]) -> tuple[str, str]:
    """Verify upstream target URL is HTTPS, host-allowlisted, port 443, no userinfo."""
    if not isinstance(url, str) or not url.startswith("https://") or _has_control_or_space(url):
        raise SsrfBlockedError("ssrf_blocked")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise SsrfBlockedError("ssrf_blocked") from exc
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
        or port not in (None, 443)
    ):
        raise SsrfBlockedError("ssrf_blocked")
    host = (parsed.hostname or "").lower()
    if not host or host not in allowed_hosts:
        raise SsrfBlockedError("ssrf_blocked")
    host_clean = host.rstrip(".")
    if not host_clean or "." not in host_clean:
        raise SsrfBlockedError("ssrf_blocked")
    try:
        ipaddress.ip_address(host_clean)
    except ValueError:
        pass
    else:
        raise SsrfBlockedError("ssrf_blocked")
    path = parsed.path or "/"
    target = f"{path}?{parsed.query}" if parsed.query else path
    if _has_crlf(target):
        raise SsrfBlockedError("ssrf_blocked")
    return host, target


class _PinnedHTTPSConnection(http.client.HTTPConnection):
    """HTTPS connection pinned to a pre-validated IP literal; ignores env proxies."""

    def __init__(
        self,
        target_host: str,
        resolved_ip: str,
        port: int = 443,
        timeout: float = DEFAULT_TIMEOUT,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(resolved_ip, port=port, timeout=timeout)
        self._target_host = target_host
        self._resolved_ip = resolved_ip
        self._ssl_context = ssl_context or ssl.create_default_context()

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._resolved_ip, self.port), timeout=self.timeout)
        try:
            self.sock = self._ssl_context.wrap_socket(raw_sock, server_hostname=self._target_host)
        except Exception:
            raw_sock.close()
            raise


class UpstreamTransport:
    def fetch(
        self,
        url: str,
        *,
        allowed_hosts: frozenset[str],
        timeout: float,
        headers: dict[str, str] | None = None,
        max_body_bytes: int = DEFAULT_UPSTREAM_BODY_BYTES,
        max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    ) -> UpstreamResponse:
        raise NotImplementedError


def _default_resolver(host: str, port: int) -> list[Any]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _decompress_gzip_bounded(raw: bytes, max_decompressed_bytes: int) -> bytes:
    if not raw:
        return b""
    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = decomp.decompress(raw, max_decompressed_bytes)
        if decomp.unconsumed_tail:
            raise UpstreamResponseError("upstream_decompressed_too_large")
        remaining = max_decompressed_bytes - len(out)
        tail = decomp.flush(max(1, remaining + 1))
        if len(out) + len(tail) > max_decompressed_bytes or decomp.unconsumed_tail or not decomp.eof:
            raise UpstreamResponseError("upstream_decompressed_too_large")
        return out + tail
    except zlib.error as exc:
        raise UpstreamResponseError("invalid_gzip") from exc


def _is_timeout_exc(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, ssl.SSLError) and "timed out" in str(exc).lower():
        return True
    return False


class DirectHttpsTransport(UpstreamTransport):
    """Direct DNS-validated HTTPS GET transport without proxies or redirects."""

    def __init__(
        self,
        *,
        resolver: Callable[[str, int], list[Any]] | None = None,
        connection_factory: Callable[..., Any] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        clock: Callable[[], float] = time.monotonic,
        allow_tun_fake_ip: bool = True,
    ) -> None:
        self._resolver = resolver or _default_resolver
        self._connection_factory = connection_factory or _PinnedHTTPSConnection
        self._ssl_context = ssl_context
        self._clock = clock
        self._allow_tun_fake_ip = allow_tun_fake_ip

    def fetch(
        self,
        url: str,
        *,
        allowed_hosts: frozenset[str],
        timeout: float,
        headers: dict[str, str] | None = None,
        max_body_bytes: int = DEFAULT_UPSTREAM_BODY_BYTES,
        max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    ) -> UpstreamResponse:
        if not math.isfinite(timeout) or timeout <= 0.0:
            raise UpstreamTimeoutError("invalid_timeout")
        eff_timeout = min(timeout, MAX_UPSTREAM_TIMEOUT)
        deadline = self._clock() + eff_timeout
        host, request_target = validate_target_url(url, allowed_hosts)

        try:
            infos = self._resolver(host, 443)
        except OSError as exc:
            if _is_timeout_exc(exc):
                raise UpstreamTimeoutError() from exc
            raise SsrfBlockedError("dns_resolution_failed") from exc

        if not infos:
            raise SsrfBlockedError("dns_empty")
        validated_ips: list[str] = []
        seen_ips: set[str] = set()
        for info in infos:
            try:
                ip_raw = info[4][0]
            except (IndexError, TypeError) as exc:
                raise SsrfBlockedError("dns_invalid") from exc
            validated_ip = validate_resolved_ip(ip_raw, allow_tun_fake_ip=self._allow_tun_fake_ip)
            if validated_ip not in seen_ips:
                seen_ips.add(validated_ip)
                validated_ips.append(validated_ip)

        req_headers: dict[str, str] = {
            "Host": host,
            "Connection": "close",
            "Accept-Encoding": "gzip",
        }
        for key, value in (headers or {}).items():
            if _has_crlf(key) or _has_crlf(value):
                raise InvalidRequestError("invalid_header")
            if key.lower() in {"host", "connection"}:
                continue
            req_headers[key] = value

        ssl_ctx = self._ssl_context
        if ssl_ctx is None and self._connection_factory is _PinnedHTTPSConnection:
            ssl_ctx = ssl.create_default_context()

        conn = None
        last_os_exc: OSError | None = None
        for pinned_ip in validated_ips:
            remaining = deadline - self._clock()
            if remaining <= 0.0:
                raise UpstreamTimeoutError()
            attempt_conn = None
            try:
                attempt_conn = self._connection_factory(
                    host,
                    pinned_ip,
                    443,
                    min(remaining, MAX_UPSTREAM_TIMEOUT),
                    ssl_ctx,
                )
                attempt_conn.putrequest("GET", request_target, skip_host=True, skip_accept_encoding=True)
                for hk, hv in req_headers.items():
                    attempt_conn.putheader(hk, hv)
                attempt_conn.endheaders()
            except BridgeError:
                if attempt_conn is not None:
                    try:
                        attempt_conn.close()
                    except Exception:
                        pass
                raise
            except OSError as exc:
                if attempt_conn is not None:
                    try:
                        attempt_conn.close()
                    except Exception:
                        pass
                if _is_timeout_exc(exc):
                    raise UpstreamTimeoutError() from exc
                last_os_exc = exc
                continue
            except Exception as exc:
                if attempt_conn is not None:
                    try:
                        attempt_conn.close()
                    except Exception:
                        pass
                if _is_timeout_exc(exc):
                    raise UpstreamTimeoutError() from exc
                raise UpstreamTransportError() from exc
            conn = attempt_conn
            break

        if conn is None:
            if deadline - self._clock() <= 0.0:
                raise UpstreamTimeoutError() from last_os_exc
            raise UpstreamTransportError() from last_os_exc

        try:
            if getattr(conn, "sock", None) is not None:
                rem = deadline - self._clock()
                if rem <= 0.0:
                    raise UpstreamTimeoutError()
                conn.sock.settimeout(rem)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if 300 <= status <= 399:
                raise RedirectBlockedError(upstream_status=status)

            content_length = resp_headers.get("content-length")
            if content_length is not None:
                try:
                    if int(content_length) > max_body_bytes:
                        raise UpstreamResponseError("upstream_body_too_large", status)
                except ValueError:
                    raise UpstreamResponseError("invalid_content_length", status)

            chunks: list[bytes] = []
            total = 0
            while True:
                rem = deadline - self._clock()
                if rem <= 0.0:
                    raise UpstreamTimeoutError()
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(rem)
                chunk = resp.read(16384)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_body_bytes:
                    raise UpstreamResponseError("upstream_body_too_large", status)
                chunks.append(chunk)
            raw_body = b"".join(chunks)
        except BridgeError:
            raise
        except Exception as exc:
            if _is_timeout_exc(exc):
                raise UpstreamTimeoutError() from exc
            raise UpstreamTransportError() from exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        encoding = resp_headers.get("content-encoding", "").strip().lower()
        if encoding in ("", "identity"):
            body = raw_body
        elif encoding in ("gzip", "x-gzip"):
            body = _decompress_gzip_bounded(raw_body, max_decompressed_bytes)
        else:
            raise UpstreamResponseError("unsupported_content_encoding", status)
        return UpstreamResponse(status=status, headers=resp_headers, body=body)

BVID_RE = re.compile(r"^BV[0-9A-Za-z]+$", re.ASCII)
VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,32}$", re.ASCII)
OBJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$", re.ASCII)
SPI_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:%/+=-]{1,256}$", re.ASCII)
DOT_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]{1,64}){0,7}$", re.ASCII)
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.ASCII,
)
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$", re.ASCII)
_EXTRA_REQUIRED_KEYS = frozenset(
    {
        "id",
        "cost",
        "quota_group",
        "tags",
        "allowed_hosts",
        "url_template",
        "items_path",
        "url_field",
        "title_field",
        "excerpt_field",
    }
)
_EXTRA_OPTIONAL_KEYS = frozenset({"url_prefix", "extra_headers"})
_FORBIDDEN_HEADER_NAMES = frozenset({"host", "content-length", "transfer-encoding", "connection"})

_BILIBILI_SPI_TTL_SECS = 21600.0
_MAX_YT_WALK_NODES = 100_000
_YT_WALL_MARKERS = (
    "sign in to confirm",
    "unusual traffic",
    "before you continue to youtube",
    "consent.youtube.com",
    "accounts.google.com/servicelogin",
    "login required",
    "please sign in",
)
_YT_INITIAL_DATA_ANCHORS = (
    "var ytInitialData =",
    "window[\"ytInitialData\"] =",
    "window['ytInitialData'] =",
    "ytInitialData =",
)

WRR_UA = "WRR-FetchBridge/0.1 (+https://github.com/Loveacup/wrr)"
DESKTOP_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_CHALLENGE_MARKERS = (
    "just a moment",
    "attention required",
    "captcha",
    "turnstile",
    "verify you are human",
    "hcaptcha",
    "recaptcha",
)
_BLOCK_TAGS = frozenset(
    {"p", "br", "div", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre"}
)


class _TextExtractor(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in ("script", "style"):
            self._skip_depth += 1
        elif lower in _BLOCK_TAGS:
            self._parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif lower in _BLOCK_TAGS:
            self._parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        return " ".join("".join(self._parts).split())


def clean_html(value: Any) -> str:
    """Strip HTML tags via html.parser and collapse whitespace (no regex)."""
    if not isinstance(value, str) or not value:
        return ""
    parser = _TextExtractor()
    parser.feed(value)
    parser.close()
    return parser.get_text()


def _strip_surrogates(s: str) -> str:
    return s.encode("utf-8", errors="ignore").decode("utf-8")


def truncate_utf8_bytes(s: str, max_bytes: int) -> str:
    """Truncate string on UTF-8 code-point boundaries to <= max_bytes."""
    encoded = s.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8")
    return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def validate_output_url(url: Any) -> str | None:
    """Validate an output hit URL against src/sources/bridge.rs rules."""
    if not isinstance(url, str) or not url.startswith("https://"):
        return None
    if _has_control_or_space(url):
        return None
    try:
        url_bytes = url.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(url_bytes) > MAX_URL_BYTES:
        return None
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
    ):
        return None
    return url


def _has_challenge_header(headers: dict[str, str]) -> bool:
    return bool(headers.get("cf-mitigated", "").strip())


def _has_challenge_body(body_text: str, extra_markers: tuple[str, ...] = ()) -> bool:
    lower = body_text.lower()
    if any(marker in lower for marker in _CHALLENGE_MARKERS):
        return True
    if extra_markers and any(marker in lower for marker in extra_markers):
        return True
    return False


def _decode_body_text(body: bytes) -> str:
    return body.decode("utf-8", errors="replace")


def _check_standard_json_response(resp: UpstreamResponse) -> Any:
    if resp.status == 429:
        raise UpstreamRateLimitedError(429)
    if resp.status in (402, 432):
        raise UpstreamQuotaExhaustedError(resp.status)
    if _has_challenge_header(resp.headers):
        raise UpstreamChallengeError(resp.status)
    text = _decode_body_text(resp.body)
    if resp.status == 401:
        raise UpstreamAuthRejectedError("upstream_401", 401)
    if resp.status == 403:
        if _has_challenge_body(text):
            raise UpstreamChallengeError(403)
        raise UpstreamAuthRejectedError("upstream_403", 403)
    if resp.status != 200:
        if _has_challenge_body(text):
            raise UpstreamChallengeError(resp.status)
        raise UpstreamResponseError(f"upstream_{resp.status}", resp.status)
    content_type = resp.headers.get("content-type", "").lower()
    if "text/html" in content_type:
        if _has_challenge_body(text):
            raise UpstreamChallengeError(200)
        raise UpstreamResponseError("unexpected_html", 200)
    try:
        return json.loads(text)
    except ValueError as exc:
        if _has_challenge_body(text):
            raise UpstreamChallengeError(200) from exc
        raise UpstreamResponseError("invalid_json", 200) from exc


def _normalize_hit(url_raw: Any, title_raw: Any, excerpt_raw: Any) -> dict[str, str] | None:
    url = validate_output_url(url_raw)
    if url is None:
        return None
    title = truncate_utf8_bytes(clean_html(title_raw), MAX_TITLE_BYTES)
    if not title:
        return None
    excerpt = truncate_utf8_bytes(clean_html(excerpt_raw), MAX_EXCERPT_BYTES)
    if not excerpt:
        return None
    return {"url": url, "title": title, "excerpt": excerpt}


def _record_raw_field_stats(
    url_present: bool, title_present: bool, excerpt_present: bool
) -> tuple[int, int]:
    return (int(url_present) + int(title_present) + int(excerpt_present), 3)


@dataclasses.dataclass
class AdapterResult:
    items: list[dict[str, str]]
    http_status: int
    core_structure_ok: bool
    schema_data: Any
    non_empty_slots: int = 0
    total_slots: int = 0


class Adapter:
    id: str
    cost: str
    quota_group: str
    tags: tuple[str, ...]
    allowed_hosts: frozenset[str]
    adapter_timeout: float = DEFAULT_TIMEOUT
    max_body_bytes: int = DEFAULT_UPSTREAM_BODY_BYTES
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES

    def manifest_entry(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "cost": self.cost,
            "quota_group": self.quota_group,
            "capabilities": ["search"],
            "tags": list(self.tags),
        }

    def search(
        self,
        query: str,
        limit: int,
        transport: UpstreamTransport,
        timeout: float,
    ) -> AdapterResult:
        raise NotImplementedError


class HnAlgoliaAdapter(Adapter):
    id = "bridge:hn_algolia"
    cost = "free_capped"
    quota_group = "hn_algolia"
    tags = ("tech", "community", "en", "news")
    allowed_hosts = frozenset({"hn.algolia.com"})
    adapter_timeout = 2.8

    def search(
        self,
        query: str,
        limit: int,
        transport: UpstreamTransport,
        timeout: float,
    ) -> AdapterResult:
        eff_timeout = min(timeout, self.adapter_timeout, MAX_UPSTREAM_TIMEOUT)
        url = (
            "https://hn.algolia.com/api/v1/search"
            f"?query={quote(query, safe='')}&hitsPerPage={min(limit, MAX_LIMIT)}"
        )
        resp = transport.fetch(
            url,
            allowed_hosts=self.allowed_hosts,
            timeout=eff_timeout,
            headers={"User-Agent": WRR_UA, "Accept": "application/json"},
            max_body_bytes=self.max_body_bytes,
            max_decompressed_bytes=self.max_decompressed_bytes,
        )
        payload = _check_standard_json_response(resp)
        if not isinstance(payload, dict) or not isinstance(payload.get("hits"), list):
            if _has_challenge_body(_decode_body_text(resp.body)):
                raise UpstreamChallengeError(200)
            return AdapterResult([], 200, False, payload)

        items: list[dict[str, str]] = []
        non_empty_slots = 0
        total_slots = 0
        for h in payload["hits"]:
            if not isinstance(h, dict):
                continue
            obj_id_raw = h.get("objectID")
            obj_id = (
                str(obj_id_raw)
                if isinstance(obj_id_raw, (str, int))
                and not isinstance(obj_id_raw, bool)
                and OBJECT_ID_RE.fullmatch(str(obj_id_raw))
                else ""
            )
            url_candidate = validate_output_url(h.get("url"))
            if url_candidate is None and obj_id:
                url_candidate = f"https://news.ycombinator.com/item?id={obj_id}"

            title_raw = h.get("title") or h.get("story_title")
            excerpt_raw = clean_html(h.get("story_text") or h.get("comment_text"))
            if not excerpt_raw:
                author = clean_html(h.get("author")) or "unknown"
                points = h.get("points")
                points_s = str(points) if type(points) is int else "0"
                comments = h.get("num_comments")
                comments_s = str(comments) if type(comments) is int else "0"
                created_raw = h.get("created_at")
                created_s = created_raw[:10] if isinstance(created_raw, str) and len(created_raw) >= 10 else ""
                parts = [f"HN discussion by {author}", f"points: {points_s}", f"comments: {comments_s}"]
                if created_s:
                    parts.append(created_s)
                if obj_id:
                    parts.append(f"item?id={obj_id}")
                excerpt_raw = " | ".join(parts)

            hit = _normalize_hit(url_candidate, title_raw, excerpt_raw)
            ne, tot = _record_raw_field_stats(
                url_candidate is not None,
                bool(clean_html(title_raw)),
                bool(clean_html(excerpt_raw)),
            )
            non_empty_slots += ne
            total_slots += tot
            if hit is not None and len(items) < limit:
                items.append(hit)

        if not items and _has_challenge_body(_decode_body_text(resp.body)):
            raise UpstreamChallengeError(200)
        return AdapterResult(items, 200, True, payload, non_empty_slots, total_slots)


class WikiRestAdapter(Adapter):
    cost = "free_capped"
    quota_group = "wikimedia"
    adapter_timeout = 2.5

    def __init__(self, adapter_id: str, host: str, tags: tuple[str, ...]) -> None:
        self.id = adapter_id
        self._host = host
        self.tags = tags
        self.allowed_hosts = frozenset({host})

    def search(
        self,
        query: str,
        limit: int,
        transport: UpstreamTransport,
        timeout: float,
    ) -> AdapterResult:
        eff_timeout = min(timeout, self.adapter_timeout, MAX_UPSTREAM_TIMEOUT)
        url = (
            f"https://{self._host}/w/rest.php/v1/search/page"
            f"?q={quote(query, safe='')}&limit={min(limit, MAX_LIMIT)}"
        )
        resp = transport.fetch(
            url,
            allowed_hosts=self.allowed_hosts,
            timeout=eff_timeout,
            headers={"User-Agent": WRR_UA, "Accept": "application/json"},
            max_body_bytes=self.max_body_bytes,
            max_decompressed_bytes=self.max_decompressed_bytes,
        )
        payload = _check_standard_json_response(resp)
        if not isinstance(payload, dict) or not isinstance(payload.get("pages"), list):
            if _has_challenge_body(_decode_body_text(resp.body)):
                raise UpstreamChallengeError(200)
            return AdapterResult([], 200, False, payload)

        items: list[dict[str, str]] = []
        non_empty_slots = 0
        total_slots = 0
        for p in payload["pages"]:
            if not isinstance(p, dict):
                continue
            key = p.get("key")
            url_candidate = (
                f"https://{self._host}/wiki/{quote(key, safe=':_()-')}"
                if isinstance(key, str) and key.strip()
                else None
            )
            title_raw = p.get("title")
            excerpt_raw = clean_html(p.get("excerpt")) or clean_html(p.get("description"))
            hit = _normalize_hit(url_candidate, title_raw, excerpt_raw)
            ne, tot = _record_raw_field_stats(
                validate_output_url(url_candidate) is not None,
                bool(clean_html(title_raw)),
                bool(excerpt_raw),
            )
            non_empty_slots += ne
            total_slots += tot
            if hit is not None and len(items) < limit:
                items.append(hit)

        if not items and _has_challenge_body(_decode_body_text(resp.body)):
            raise UpstreamChallengeError(200)
        return AdapterResult(items, 200, True, payload, non_empty_slots, total_slots)


def _runs_text(node: Any) -> str:
    if isinstance(node, str):
        return " ".join(node.split())
    if not isinstance(node, dict):
        return ""
    simple = node.get("simpleText")
    if isinstance(simple, str) and simple.strip():
        return " ".join(simple.split())
    runs = node.get("runs")
    if isinstance(runs, list):
        parts = [r.get("text", "") for r in runs if isinstance(r, dict) and isinstance(r.get("text"), str)]
        return " ".join("".join(parts).split())
    return ""


def _extract_yt_initial_data(html_text: str) -> dict[str, Any] | None:
    decoder = json.JSONDecoder()
    for anchor in _YT_INITIAL_DATA_ANCHORS:
        pos = 0
        while True:
            idx = html_text.find(anchor, pos)
            if idx == -1:
                break
            start = idx + len(anchor)
            while start < len(html_text) and html_text[start] in " \t\r\n":
                start += 1
            if start < len(html_text) and html_text[start] == "{":
                try:
                    obj, _ = decoder.raw_decode(html_text, start)
                    if isinstance(obj, dict):
                        return obj
                except ValueError:
                    pass
            pos = idx + len(anchor)
    return None


def _collect_video_renderers(root: dict[str, Any], limit: int) -> tuple[list[dict[str, Any]], int, int]:
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    non_empty_slots = 0
    total_slots = 0
    stack: list[Any] = [root]
    visited = 0

    while stack and visited < _MAX_YT_WALK_NODES:
        node = stack.pop()
        visited += 1
        if isinstance(node, dict):
            vr = node.get("videoRenderer")
            if isinstance(vr, dict):
                vid = vr.get("videoId")
                valid_id = isinstance(vid, str) and bool(VIDEO_ID_RE.fullmatch(vid))
                url_candidate = f"https://www.youtube.com/watch?v={vid}" if valid_id else None
                title_raw = _runs_text(vr.get("title"))

                snippet_parts: list[str] = []
                detailed = vr.get("detailedMetadataSnippets")
                if isinstance(detailed, list):
                    for entry in detailed:
                        if isinstance(entry, dict):
                            txt = _runs_text(entry.get("snippetText"))
                            if txt:
                                snippet_parts.append(txt)
                excerpt_raw = " ".join(snippet_parts).strip()
                if not excerpt_raw:
                    excerpt_raw = _runs_text(vr.get("descriptionSnippet"))
                if not excerpt_raw:
                    owner = (
                        _runs_text(vr.get("ownerText"))
                        or _runs_text(vr.get("longBylineText"))
                        or _runs_text(vr.get("shortBylineText"))
                    )
                    published = _runs_text(vr.get("publishedTimeText"))
                    views = _runs_text(vr.get("viewCountText")) or _runs_text(vr.get("shortViewCountText"))
                    meta_parts = [p for p in (owner, published, views) if p]
                    if meta_parts:
                        excerpt_raw = " | ".join(meta_parts)
                if not excerpt_raw and valid_id:
                    excerpt_raw = f"YouTube video {vid}"

                ne, tot = _record_raw_field_stats(url_candidate is not None, bool(title_raw), bool(excerpt_raw))
                non_empty_slots += ne
                total_slots += tot
                if valid_id and vid not in seen_ids:
                    hit = _normalize_hit(url_candidate, title_raw, excerpt_raw)
                    if hit is not None:
                        seen_ids.add(vid)
                        if len(items) < limit:
                            items.append(hit)
                continue
            children = list(node.values())
            for child in reversed(children):
                if isinstance(child, (dict, list)):
                    stack.append(child)
        elif isinstance(node, list):
            for child in reversed(node):
                if isinstance(child, (dict, list)):
                    stack.append(child)
    return items, non_empty_slots, total_slots


def _has_nonempty_voucher(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return True


class BilibiliSearchAdapter(Adapter):
    id = "bridge:bilibili_search"
    cost = "free_capped"
    quota_group = "bilibili_anon"
    tags = ("video", "zh", "bilibili", "tech")
    allowed_hosts = frozenset({"api.bilibili.com"})
    adapter_timeout = 2.5

    def __init__(self) -> None:
        self._spi_lock = threading.Lock()
        self._spi_cookie: str | None = None
        self._spi_expires_at = 0.0

    def _get_or_refresh_spi_cookie(self, transport: UpstreamTransport, remaining: float) -> str | None:
        now = time.monotonic()
        with self._spi_lock:
            if self._spi_cookie is not None and now < self._spi_expires_at:
                return self._spi_cookie
        spi_timeout = min(remaining * 0.35, 0.8)
        if spi_timeout <= 0.05:
            return None
        try:
            resp = transport.fetch(
                "https://api.bilibili.com/x/frontend/finger/spi",
                allowed_hosts=self.allowed_hosts,
                timeout=spi_timeout,
                headers={
                    "User-Agent": DESKTOP_UA,
                    "Referer": "https://search.bilibili.com/",
                    "Accept": "application/json",
                },
                max_body_bytes=self.max_body_bytes,
                max_decompressed_bytes=self.max_decompressed_bytes,
            )
        except (SsrfBlockedError, RedirectBlockedError):
            raise
        except Exception:
            return None
        if resp.status != 200:
            return None
        try:
            payload = json.loads(_decode_body_text(resp.body))
        except ValueError:
            return None
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            return None
        b_3 = data.get("b_3")
        b_4 = data.get("b_4")
        if not (
            isinstance(b_3, str)
            and isinstance(b_4, str)
            and SPI_TOKEN_RE.fullmatch(b_3)
            and SPI_TOKEN_RE.fullmatch(b_4)
        ):
            return None
        cookie = f"buvid3={b_3}; buvid4={b_4}"
        with self._spi_lock:
            self._spi_cookie = cookie
            self._spi_expires_at = time.monotonic() + _BILIBILI_SPI_TTL_SECS
        return cookie

    def search(
        self,
        query: str,
        limit: int,
        transport: UpstreamTransport,
        timeout: float,
    ) -> AdapterResult:
        eff_timeout = min(timeout, self.adapter_timeout, MAX_UPSTREAM_TIMEOUT)
        start = time.monotonic()
        cookie = self._get_or_refresh_spi_cookie(transport, eff_timeout)
        remaining = eff_timeout - (time.monotonic() - start)
        if remaining <= 0.0:
            raise UpstreamTimeoutError()

        headers = {
            "User-Agent": DESKTOP_UA,
            "Referer": "https://search.bilibili.com/",
            "Accept": "application/json",
        }
        if cookie is not None:
            headers["Cookie"] = cookie

        url = (
            "https://api.bilibili.com/x/web-interface/search/type"
            f"?search_type=video&keyword={quote(query, safe='')}&page=1&page_size=8"
        )
        resp = transport.fetch(
            url,
            allowed_hosts=self.allowed_hosts,
            timeout=remaining,
            headers=headers,
            max_body_bytes=self.max_body_bytes,
            max_decompressed_bytes=self.max_decompressed_bytes,
        )
        if resp.status in (402, 432):
            raise UpstreamQuotaExhaustedError(resp.status)
        if resp.status != 200:
            raise UpstreamRateLimitedError(resp.status)

        text = _decode_body_text(resp.body)
        try:
            payload = json.loads(text)
        except ValueError as exc:
            if _has_challenge_body(text):
                raise UpstreamChallengeError(200) from exc
            raise UpstreamResponseError("invalid_json", 200) from exc

        if isinstance(payload, dict):
            data_node = payload.get("data")
            if _has_nonempty_voucher(payload.get("v_voucher")) or (
                isinstance(data_node, dict) and _has_nonempty_voucher(data_node.get("v_voucher"))
            ):
                raise UpstreamRateLimitedError(200)
            if "code" in payload and payload["code"] != 0:
                raise UpstreamRateLimitedError(200)

        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("data"), dict)
            or not isinstance(payload["data"].get("result"), list)
        ):
            if _has_challenge_body(text):
                raise UpstreamChallengeError(200)
            return AdapterResult([], 200, False, payload)

        items: list[dict[str, str]] = []
        non_empty_slots = 0
        total_slots = 0
        for card in payload["data"]["result"]:
            if not isinstance(card, dict):
                continue
            bvid = card.get("bvid")
            valid_bvid = isinstance(bvid, str) and bool(BVID_RE.fullmatch(bvid))
            url_candidate = f"https://www.bilibili.com/video/{bvid}" if valid_bvid else None
            title_raw = card.get("title")
            excerpt_raw = clean_html(card.get("description"))
            if not excerpt_raw:
                parts: list[str] = []
                author = clean_html(card.get("author"))
                if author:
                    parts.append(f"UP: {author}")
                play = card.get("play")
                if isinstance(play, (int, str)) and not isinstance(play, bool) and str(play).strip():
                    parts.append(f"播放: {str(play).strip()}")
                duration = clean_html(card.get("duration"))
                if duration:
                    parts.append(f"时长: {duration}")
                pubdate = card.get("pubdate")
                if type(pubdate) is int and 0 <= pubdate <= 32535215999:
                    dt = datetime.datetime.fromtimestamp(pubdate, tz=datetime.timezone.utc)
                    parts.append(f"发布: {dt.strftime('%Y-%m-%d')}")
                if parts:
                    excerpt_raw = " | ".join(parts)
                elif valid_bvid:
                    excerpt_raw = f"Bilibili video {bvid}"

            ne, tot = _record_raw_field_stats(
                url_candidate is not None,
                bool(clean_html(title_raw)),
                bool(clean_html(excerpt_raw)),
            )
            non_empty_slots += ne
            total_slots += tot
            hit = _normalize_hit(url_candidate, title_raw, excerpt_raw)
            if hit is not None and len(items) < limit:
                items.append(hit)

        if not items and _has_challenge_body(text):
            raise UpstreamChallengeError(200)
        return AdapterResult(items, 200, True, payload, non_empty_slots, total_slots)


class YouTubeSearchAdapter(Adapter):
    id = "bridge:youtube_search"
    cost = "free_capped"
    quota_group = "youtube_web"
    tags = ("video", "en", "zh", "youtube")
    allowed_hosts = frozenset({"www.youtube.com"})
    adapter_timeout = 3.0
    max_body_bytes = YOUTUBE_UPSTREAM_BODY_BYTES
    max_decompressed_bytes = YOUTUBE_UPSTREAM_BODY_BYTES

    def search(
        self,
        query: str,
        limit: int,
        transport: UpstreamTransport,
        timeout: float,
    ) -> AdapterResult:
        eff_timeout = min(timeout, self.adapter_timeout, MAX_UPSTREAM_TIMEOUT)
        url = f"https://www.youtube.com/results?search_query={quote(query, safe='')}"
        resp = transport.fetch(
            url,
            allowed_hosts=self.allowed_hosts,
            timeout=eff_timeout,
            headers={
                "User-Agent": DESKTOP_UA,
                "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8",
                "Accept": "text/html,application/xhtml+xml",
            },
            max_body_bytes=self.max_body_bytes,
            max_decompressed_bytes=self.max_decompressed_bytes,
        )
        if resp.status == 429:
            raise UpstreamRateLimitedError(429)
        if resp.status in (402, 432):
            raise UpstreamQuotaExhaustedError(resp.status)
        if _has_challenge_header(resp.headers):
            raise UpstreamChallengeError(resp.status)
        text = _decode_body_text(resp.body)
        if resp.status == 401:
            raise UpstreamAuthRejectedError("upstream_401", 401)
        if resp.status == 403:
            if _has_challenge_body(text, _YT_WALL_MARKERS):
                raise UpstreamChallengeError(403)
            raise UpstreamAuthRejectedError("upstream_403", 403)
        if resp.status != 200:
            if _has_challenge_body(text, _YT_WALL_MARKERS):
                raise UpstreamChallengeError(resp.status)
            raise UpstreamResponseError(f"upstream_{resp.status}", resp.status)

        yt_data = _extract_yt_initial_data(text)
        if yt_data is None:
            if _has_challenge_body(text, _YT_WALL_MARKERS):
                raise UpstreamChallengeError(200)
            return AdapterResult([], 200, False, None)

        items, non_empty_slots, total_slots = _collect_video_renderers(yt_data, limit)
        return AdapterResult(items, 200, True, yt_data, non_empty_slots, total_slots)


def _resolve_dot_path(obj: Any, dot_path: str) -> Any:
    current = obj
    for part in dot_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _is_safe_dns_hostname(host: str) -> bool:
    if not host or not HOSTNAME_RE.fullmatch(host):
        return False
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def _validate_extra_adapter_def(defn: Any, existing_ids: set[str]) -> Adapter:
    if not isinstance(defn, dict):
        raise ValueError("extra adapter entry must be a JSON object")
    keys = set(defn.keys())
    missing = _EXTRA_REQUIRED_KEYS - keys
    unknown = keys - (_EXTRA_REQUIRED_KEYS | _EXTRA_OPTIONAL_KEYS)
    if missing or unknown:
        raise ValueError("extra adapter has missing or unknown keys")

    adapter_id = defn["id"]
    if (
        not isinstance(adapter_id, str)
        or not adapter_id.startswith("bridge:")
        or not SLUG_RE.fullmatch(adapter_id[7:])
    ):
        raise ValueError("invalid extra adapter id")
    if adapter_id in existing_ids:
        raise ValueError("duplicate extra adapter id")

    cost = defn["cost"]
    if not isinstance(cost, str) or cost not in ALLOWED_COSTS:
        raise ValueError("invalid extra adapter cost")

    quota_group = defn["quota_group"]
    if not isinstance(quota_group, str) or not SLUG_RE.fullmatch(quota_group):
        raise ValueError("invalid extra adapter quota_group")

    tags = defn["tags"]
    if not isinstance(tags, list) or not all(isinstance(t, str) and SLUG_RE.fullmatch(t) for t in tags):
        raise ValueError("invalid extra adapter tags")

    allowed_hosts_raw = defn["allowed_hosts"]
    if not isinstance(allowed_hosts_raw, list) or not allowed_hosts_raw:
        raise ValueError("invalid extra adapter allowed_hosts")
    allowed_hosts_set: set[str] = set()
    for host in allowed_hosts_raw:
        if not isinstance(host, str):
            raise ValueError("invalid extra adapter host")
        low = host.lower()
        if not _is_safe_dns_hostname(low):
            raise ValueError("unsafe extra adapter host")
        allowed_hosts_set.add(low)
    allowed_hosts = frozenset(allowed_hosts_set)

    url_template = defn["url_template"]
    if not isinstance(url_template, str) or not url_template.startswith("https://") or _has_control_or_space(url_template):
        raise ValueError("invalid extra adapter url_template")
    seen_fields: set[str] = set()
    try:
        for _, field_name, format_spec, conversion in string.Formatter().parse(url_template):
            if field_name is None:
                continue
            if field_name not in ("query", "limit") or format_spec or conversion:
                raise ValueError("invalid template placeholder")
            seen_fields.add(field_name)
    except ValueError as exc:
        raise ValueError("invalid template syntax") from exc
    if seen_fields != {"query", "limit"}:
        raise ValueError("url_template must contain both {query} and {limit}")

    parsed_tpl = urlsplit(url_template)
    if "{" in parsed_tpl.scheme or "{" in parsed_tpl.netloc or "}" in parsed_tpl.netloc:
        raise ValueError("placeholders forbidden in scheme or host")
    rendered = url_template.format(query="probe", limit=1)
    try:
        validate_target_url(rendered, allowed_hosts)
    except SsrfBlockedError as exc:
        raise ValueError("url_template host not allowlisted or unsafe") from exc

    for path_key in ("items_path", "url_field", "title_field", "excerpt_field"):
        val = defn[path_key]
        if not isinstance(val, str) or not DOT_PATH_RE.fullmatch(val):
            raise ValueError(f"invalid {path_key}")

    url_prefix: str | None = None
    if "url_prefix" in defn:
        prefix = defn["url_prefix"]
        if validate_output_url(prefix) is None:
            raise ValueError("invalid url_prefix")
        prefix_host = (urlsplit(prefix).hostname or "").lower()
        if not _is_safe_dns_hostname(prefix_host):
            raise ValueError("unsafe url_prefix host")
        url_prefix = prefix

    extra_headers: dict[str, str] = {}
    if "extra_headers" in defn:
        hdrs = defn["extra_headers"]
        if not isinstance(hdrs, dict):
            raise ValueError("invalid extra_headers")
        for hk, hv in hdrs.items():
            if not isinstance(hk, str) or not isinstance(hv, str):
                raise ValueError("invalid extra_headers entry")
            if not HEADER_NAME_RE.fullmatch(hk) or _has_crlf(hv):
                raise ValueError("unsafe extra header")
            low_hk = hk.lower()
            if low_hk in _FORBIDDEN_HEADER_NAMES or low_hk.startswith("proxy-"):
                raise ValueError("forbidden extra header")
            extra_headers[hk] = hv

    existing_ids.add(adapter_id)
    return DeclarativeJsonAdapter(
        adapter_id=adapter_id,
        cost=cost,
        quota_group=quota_group,
        tags=tuple(tags),
        allowed_hosts=allowed_hosts,
        url_template=url_template,
        items_path=defn["items_path"],
        url_field=defn["url_field"],
        title_field=defn["title_field"],
        excerpt_field=defn["excerpt_field"],
        url_prefix=url_prefix,
        extra_headers=extra_headers,
    )


class DeclarativeJsonAdapter(Adapter):
    """Read-only declarative JSON GET adapter loaded via --extra-adapters."""

    def __init__(
        self,
        *,
        adapter_id: str,
        cost: str,
        quota_group: str,
        tags: tuple[str, ...],
        allowed_hosts: frozenset[str],
        url_template: str,
        items_path: str,
        url_field: str,
        title_field: str,
        excerpt_field: str,
        url_prefix: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.id = adapter_id
        self.cost = cost
        self.quota_group = quota_group
        self.tags = tags
        self.allowed_hosts = allowed_hosts
        self._url_template = url_template
        self._items_path = items_path
        self._url_field = url_field
        self._title_field = title_field
        self._excerpt_field = excerpt_field
        self._url_prefix = url_prefix
        self._extra_headers = dict(extra_headers or {})

    def search(
        self,
        query: str,
        limit: int,
        transport: UpstreamTransport,
        timeout: float,
    ) -> AdapterResult:
        eff_timeout = min(timeout, self.adapter_timeout, MAX_UPSTREAM_TIMEOUT)
        url = self._url_template.format(query=quote(query, safe=""), limit=min(limit, MAX_LIMIT))
        headers = {"User-Agent": WRR_UA, "Accept": "application/json"}
        headers.update(self._extra_headers)
        resp = transport.fetch(
            url,
            allowed_hosts=self.allowed_hosts,
            timeout=eff_timeout,
            headers=headers,
            max_body_bytes=self.max_body_bytes,
            max_decompressed_bytes=self.max_decompressed_bytes,
        )
        payload = _check_standard_json_response(resp)
        raw_items = _resolve_dot_path(payload, self._items_path)
        if not isinstance(raw_items, list):
            if _has_challenge_body(_decode_body_text(resp.body)):
                raise UpstreamChallengeError(200)
            return AdapterResult([], 200, False, payload)

        items: list[dict[str, str]] = []
        non_empty_slots = 0
        total_slots = 0
        for row in raw_items:
            if not isinstance(row, dict):
                continue
            url_val = _resolve_dot_path(row, self._url_field)
            if (
                isinstance(url_val, str)
                and self._url_prefix is not None
                and url_val.strip()
                and "://" not in url_val
                and not url_val.startswith("//")
                and not url_val.lower().startswith(("javascript:", "data:"))
            ):
                if self._url_prefix.endswith("/"):
                    url_candidate: Any = self._url_prefix + url_val.lstrip("/")
                elif self._url_prefix.endswith(("=", "?")):
                    url_candidate = self._url_prefix + url_val
                else:
                    url_candidate = self._url_prefix + "/" + url_val.lstrip("/")
            else:
                url_candidate = url_val
            title_raw = _resolve_dot_path(row, self._title_field)
            excerpt_raw = _resolve_dot_path(row, self._excerpt_field)
            ne, tot = _record_raw_field_stats(
                validate_output_url(url_candidate) is not None,
                bool(clean_html(title_raw)),
                bool(clean_html(excerpt_raw)),
            )
            non_empty_slots += ne
            total_slots += tot
            hit = _normalize_hit(url_candidate, title_raw, excerpt_raw)
            if hit is not None and len(items) < limit:
                items.append(hit)

        if not items and _has_challenge_body(_decode_body_text(resp.body)):
            raise UpstreamChallengeError(200)
        return AdapterResult(items, 200, True, payload, non_empty_slots, total_slots)


def load_extra_adapters(path: Path, existing_ids: set[str] | None = None) -> list[Adapter]:
    raw = path.read_bytes()
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("extra-adapters file exceeds 65536 bytes")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("extra-adapters JSON must be an array")
    seen = set(existing_ids or ())
    if len(seen) + len(data) > MAX_MANIFEST_ENTRIES:
        raise ValueError("total adapters exceed 128 entries")
    return [_validate_extra_adapter_def(item, seen) for item in data]


def build_default_adapters() -> list[Adapter]:
    return [
        BilibiliSearchAdapter(),
        HnAlgoliaAdapter(),
        WikiRestAdapter("bridge:wiki_zh", "zh.wikipedia.org", ("encyclopedia", "zh", "reference")),
        WikiRestAdapter("bridge:wiki_en", "en.wikipedia.org", ("encyclopedia", "en", "reference")),
        YouTubeSearchAdapter(),
    ]


def _serialize_search_response(adapter_id: str, items: list[dict[str, str]]) -> bytes:
    trimmed = [
        {
            **item,
            "title": _strip_surrogates(item["title"]) if isinstance(item.get("title"), str) else item.get("title", ""),
            "excerpt": _strip_surrogates(item["excerpt"]) if isinstance(item.get("excerpt"), str) else item.get("excerpt", ""),
        }
        for item in items
    ]
    while True:
        encoded = json.dumps(
            {"id": adapter_id, "items": trimmed},
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        if len(encoded) <= MAX_RESPONSE_BYTES or not trimmed:
            return encoded
        trimmed.pop()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _parse_search_request(raw: bytes) -> tuple[str, str, int]:
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise InvalidRequestError("malformed_json") from exc
    if not isinstance(data, dict):
        raise InvalidRequestError("expected_object")
    if set(data.keys()) != {"id", "query", "limit"}:
        raise InvalidRequestError("invalid_fields")
    req_id = data["id"]
    query = data["query"]
    limit = data["limit"]
    if not isinstance(req_id, str) or not req_id.startswith("bridge:") or not SLUG_RE.fullmatch(req_id[7:]):
        raise InvalidRequestError("invalid_id")
    if not isinstance(query, str) or len(query.encode("utf-8")) > MAX_QUERY_BYTES:
        raise InvalidRequestError("invalid_query")
    if type(limit) is not int or limit < MIN_LIMIT or limit > MAX_LIMIT:
        raise InvalidRequestError("invalid_limit")
    return req_id, query, limit


_MAX_SCHEMA_DEPTH = 8
_DEFAULT_STALE_AFTER_SECS = 86400.0


def _schema_skeleton(value: Any, depth: int = 0) -> Any:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        if depth >= _MAX_SCHEMA_DEPTH:
            return "object"
        return {str(k): _schema_skeleton(value[k], depth + 1) for k in sorted(value.keys(), key=str)}
    return "other"


def compute_schema_hash(data: Any) -> str | None:
    """SHA-256 hex digest of deterministic key/type skeleton with all values stripped."""
    if data is None:
        return None
    skeleton = _schema_skeleton(data, 0)
    canonical = json.dumps(skeleton, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _utc_rfc3339(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_rfc3339_epoch(ts: Any) -> float | None:
    if not isinstance(ts, str):
        return None
    try:
        dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


class FreshnessLedger:
    """Thread-safe zero-privacy freshness ledger persisted atomically with mode 0600."""

    def __init__(self, path: Path, *, stale_after_secs: float = _DEFAULT_STALE_AFTER_SECS) -> None:
        self._path = path
        self._stale_after_secs = stale_after_secs
        self._lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = self._load_existing()

    def _load_existing(self) -> dict[str, dict[str, Any]]:
        if not self._path.is_file():
            return {}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}

    def _persist_locked(self) -> None:
        text = json.dumps(self._records, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        atomic_write_text_0600(self._path, text)

    def _is_age_stale(self, last_checked_at: Any, now_epoch: float) -> bool:
        checked = _parse_rfc3339_epoch(last_checked_at)
        if checked is None:
            return True
        return (now_epoch - checked) > self._stale_after_secs

    def record_success(
        self,
        adapter_id: str,
        *,
        http_status: int,
        latency_ms: int,
        core_structure_ok: bool,
        usable_item_count: int,
        schema_data: Any,
        non_empty_slots: int,
        total_slots: int,
    ) -> None:
        now_epoch = time.time()
        schema_hash = compute_schema_hash(schema_data)

        with self._lock:
            prev = self._records.get(adapter_id, {})
            baseline = prev.get("baseline_schema_hash")
            schema_drifted = baseline is not None and schema_hash != baseline

            empty_shell_200 = http_status == 200 and (
                (not core_structure_ok)
                or (total_slots > 0 and usable_item_count == 0)
                or (schema_drifted and usable_item_count == 0)
            )
            if not empty_shell_200 and core_structure_ok and schema_hash is not None and baseline is None:
                baseline = schema_hash
            field_rate = (
                0.0
                if empty_shell_200 or total_slots <= 0
                else round(min(1.0, max(0.0, non_empty_slots / total_slots)), 4)
            )

            total_requests = int(prev.get("total_requests", 0)) + 1
            success_count = int(prev.get("success_count", 0))
            empty_count = int(prev.get("empty_shell_200_count", 0))
            consecutive_empty = int(prev.get("consecutive_empty_200", 0))
            error_count = int(prev.get("error_count", 0))

            if empty_shell_200:
                empty_count += 1
                consecutive_empty += 1
                outcome = "empty_shell_200"
                stale = (consecutive_empty >= 3) or schema_drifted
            else:
                success_count += 1
                consecutive_empty = 0
                outcome = "ok_empty" if (http_status == 200 and usable_item_count == 0) else "ok"
                stale = False
            self._records[adapter_id] = {
                "last_checked_at": _utc_rfc3339(now_epoch),
                "last_http_status": http_status,
                "last_latency_ms": max(0, int(latency_ms)),
                "top_level_schema_hash": schema_hash,
                "baseline_schema_hash": baseline,
                "non_empty_field_rate": field_rate,
                "last_item_count": max(0, int(usable_item_count)),
                "total_requests": total_requests,
                "success_count": success_count,
                "empty_shell_200_count": empty_count,
                "consecutive_empty_200": consecutive_empty,
                "error_count": error_count,
                "empty_shell_200": empty_shell_200,
                "stale": stale,
                "last_outcome": outcome,
            }
            self._persist_locked()

    def record_error(
        self,
        adapter_id: str,
        *,
        http_status: int | None,
        latency_ms: int,
        outcome: str,
    ) -> None:
        now_epoch = time.time()
        with self._lock:
            prev = self._records.get(adapter_id, {})
            self._records[adapter_id] = {
                "last_checked_at": _utc_rfc3339(now_epoch),
                "last_http_status": http_status,
                "last_latency_ms": max(0, int(latency_ms)),
                "top_level_schema_hash": prev.get("top_level_schema_hash"),
                "baseline_schema_hash": prev.get("baseline_schema_hash"),
                "non_empty_field_rate": 0.0,
                "last_item_count": 0,
                "total_requests": int(prev.get("total_requests", 0)) + 1,
                "success_count": int(prev.get("success_count", 0)),
                "empty_shell_200_count": int(prev.get("empty_shell_200_count", 0)),
                "consecutive_empty_200": int(prev.get("consecutive_empty_200", 0)),
                "error_count": int(prev.get("error_count", 0)) + 1,
                "empty_shell_200": False,
                "stale": bool(prev.get("stale", False)),
                "last_outcome": outcome,
            }
            self._persist_locked()

    def snapshot(self) -> dict[str, dict[str, Any]]:
        now_epoch = time.time()
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for aid, rec in self._records.items():
                copied = dict(rec)
                if self._is_age_stale(copied.get("last_checked_at"), now_epoch):
                    copied["stale"] = True
                out[aid] = copied
            return out


class _BridgeHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = os.name == "posix"
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        *,
        adapters: dict[str, Adapter],
        adapter_order: list[str],
        transport: UpstreamTransport,
        timeout: float,
        ledger_path: Path,
    ) -> None:
        self.adapters = adapters
        self.adapter_order = adapter_order
        self.transport = transport
        self.timeout = min(timeout, MAX_UPSTREAM_TIMEOUT)
        self.ledger_path = ledger_path
        self.ledger = FreshnessLedger(ledger_path)
        super().__init__(server_address, handler_cls)


class _BridgeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json_bytes(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_json_bytes(status, body)

    def do_GET(self) -> None:  # noqa: N802
        srv: _BridgeHTTPServer = self.server  # type: ignore[assignment]
        if self.path == "/v1/health":
            self._send_json(
                200,
                {"ok": True, "adapters": list(srv.adapter_order), "host": "127.0.0.1"},
            )
            return
        if self.path == "/v1/freshness":
            self._send_json(200, srv.ledger.snapshot())
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        srv: _BridgeHTTPServer = self.server  # type: ignore[assignment]
        if self.path != "/v1/search":
            self._send_json(404, {"error": "not_found"})
            return
        cl_header = self.headers.get("Content-Length")
        if cl_header is None:
            self._send_json(400, {"error": "missing_content_length"})
            return
        try:
            content_length = int(cl_header)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if content_length < 0 or content_length > MAX_REQUEST_BODY_BYTES:
            self._send_json(400, {"error": "request_too_large"})
            return
        raw = self.rfile.read(content_length)
        if len(raw) != content_length:
            self._send_json(400, {"error": "truncated_body"})
            return

        try:
            req_id, query, limit = _parse_search_request(raw)
        except BridgeError as err:
            self._send_json(err.http_status, {"error": err.code})
            return

        adapter = srv.adapters.get(req_id)
        if adapter is None:
            self._send_json(404, {"error": "unknown_source"})
            return

        started = time.monotonic()
        try:
            result = adapter.search(query, limit, srv.transport, srv.timeout)
        except BridgeError as err:
            latency_ms = int((time.monotonic() - started) * 1000)
            srv.ledger.record_error(
                adapter.id,
                http_status=err.upstream_status,
                latency_ms=latency_ms,
                outcome=err.outcome,
            )
            self._send_json(err.http_status, {"error": err.code})
            return
        except Exception:
            latency_ms = int((time.monotonic() - started) * 1000)
            srv.ledger.record_error(
                adapter.id,
                http_status=None,
                latency_ms=latency_ms,
                outcome="upstream_error",
            )
            self._send_json(502, {"error": "upstream_error"})
            return

        latency_ms = int((time.monotonic() - started) * 1000)
        trimmed_items = result.items[:limit]
        body = _serialize_search_response(adapter.id, trimmed_items)
        emitted_count = len(json.loads(body.decode("utf-8"))["items"])
        srv.ledger.record_success(
            adapter.id,
            http_status=result.http_status,
            latency_ms=latency_ms,
            core_structure_ok=result.core_structure_ok,
            usable_item_count=emitted_count,
            schema_data=result.schema_data,
            non_empty_slots=result.non_empty_slots,
            total_slots=result.total_slots,
        )
        self._send_json_bytes(200, body)


def create_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    timeout: float = DEFAULT_TIMEOUT,
    ledger_path: Path | None = None,
    transport: UpstreamTransport | None = None,
    extra_adapters: list[Adapter] | None = None,
    allow_tun_fake_ip: bool = True,
) -> _BridgeHTTPServer:
    if host != "127.0.0.1":
        raise ValueError("--host must be strictly 127.0.0.1")
    if port < 0 or port > 65535:
        raise ValueError("--port must be in 0..65535")
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > MAX_UPSTREAM_TIMEOUT:
        raise ValueError(f"--timeout must be in (0, {MAX_UPSTREAM_TIMEOUT}]")
    all_adapters = build_default_adapters() + list(extra_adapters or [])
    adapters_map = {a.id: a for a in all_adapters}
    adapter_order = [a.id for a in all_adapters]
    return _BridgeHTTPServer(
        (host, port),
        _BridgeHandler,
        adapters=adapters_map,
        adapter_order=adapter_order,
        transport=transport or DirectHttpsTransport(allow_tun_fake_ip=allow_tun_fake_ip),
        timeout=timeout,
        ledger_path=ledger_path or default_ledger_path(),
    )


DEFAULT_MANIFEST: tuple[dict[str, Any], ...] = (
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
)


def default_ledger_path() -> Path:
    return Path.home() / ".local" / "state" / "wrr" / "bridge-freshness.json"


def atomic_write_text_0600(path: Path, content: str) -> None:
    """Atomically write UTF-8 text with 0600 permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            if os.name == "posix":
                os.fchmod(tf.fileno(), 0o600)
            tf.write(content)
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def build_manifest(entries: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    source = list(DEFAULT_MANIFEST) if entries is None else entries
    return [
        {
            "id": e["id"],
            "cost": e["cost"],
            "quota_group": e["quota_group"],
            "capabilities": list(e["capabilities"]),
            "tags": list(e["tags"]),
        }
        for e in source
    ]


def serialize_manifest(entries: list[dict[str, Any]]) -> str:
    text = json.dumps(entries, indent=2, ensure_ascii=False) + "\n"
    if len(text.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest exceeds 65536 bytes")
    if len(entries) > MAX_MANIFEST_ENTRIES:
        raise ValueError("manifest exceeds 128 entries")
    return text


def _is_source_disabled_in(disabled: list[str], source_id: str) -> bool:
    """Mirror src/profile.rs is_source_disabled_in semantics."""
    needle = source_id.strip().lower()
    for raw in disabled:
        if not isinstance(raw, str):
            continue
        item = raw.strip().lower()
        base = item[:-2] if item.endswith(":*") else item
        if needle == base or (needle.startswith(base) and needle[len(base) : len(base) + 1] == ":"):
            return True
    return False


def _validate_entry(entry: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(entry, dict):
        return [f"{label}: expected object"]
    keys = set(entry.keys())
    unknown = sorted(keys - ENTRY_KEYS)
    missing = sorted(ENTRY_KEYS - keys)
    if missing:
        errors.append(f"{label}: missing fields {','.join(missing)}")
    if unknown:
        errors.append(f"{label}: unknown fields {','.join(unknown)}")
    eid = entry.get("id")
    if not isinstance(eid, str) or not eid.startswith("bridge:") or not SLUG_RE.fullmatch(eid[7:]):
        errors.append(f"{label}: invalid field id")
    cost = entry.get("cost")
    if not isinstance(cost, str) or cost not in ALLOWED_COSTS:
        errors.append(f"{label}: invalid field cost")
    qg = entry.get("quota_group")
    if not isinstance(qg, str) or not SLUG_RE.fullmatch(qg):
        errors.append(f"{label}: invalid field quota_group")
    caps = entry.get("capabilities")
    if (
        not isinstance(caps, list)
        or not all(isinstance(c, str) and SLUG_RE.fullmatch(c) for c in caps)
        or "search" not in caps
    ):
        errors.append(f"{label}: invalid field capabilities")
    tags = entry.get("tags")
    if not isinstance(tags, list) or not all(isinstance(t, str) and SLUG_RE.fullmatch(t) for t in tags):
        errors.append(f"{label}: invalid field tags")
    return errors


def _load_and_validate_manifest_file(manifest_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    try:
        raw = manifest_path.read_bytes()
    except OSError:
        return [], ["manifest: unreadable"]
    if len(raw) > MAX_MANIFEST_BYTES:
        return [], ["manifest: exceeds 65536 bytes"]
    try:
        entries = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return [], ["manifest: invalid JSON"]
    if not isinstance(entries, list):
        return [], ["manifest: expected array"]
    if len(entries) > MAX_MANIFEST_ENTRIES:
        errors.append("manifest: exceeds 128 entries")
    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        entry_id = entry.get("id") if isinstance(entry, dict) and isinstance(entry.get("id"), str) else f"index_{idx}"
        entry_errs = _validate_entry(entry, f"manifest[{entry_id}]")
        errors.extend(entry_errs)
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            if entry["id"] in seen:
                errors.append(f"manifest[{entry['id']}]: duplicate id")
            seen.add(entry["id"])
    return entries, errors


def validate_config_files(manifest_path: Path, profile_path: Path) -> list[str]:
    """Validate manifest + profile.fetch_bridge contract without leaking profile secrets."""
    entries, errors = _load_and_validate_manifest_file(manifest_path)
    try:
        profile_raw = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return errors + ["profile: unreadable or invalid JSON"]
    if not isinstance(profile_raw, dict):
        return errors + ["profile: expected object"]

    # Read ONLY fetch_bridge and disabled_sources; never inspect/print unrelated keys.
    fb = profile_raw.get("fetch_bridge")
    if not isinstance(fb, dict):
        return errors + ["profile.fetch_bridge: missing or invalid object"]
    fb_keys = set(fb.keys())
    req_fb_keys = {"port", "manifest", "grants"}
    if fb_keys != req_fb_keys:
        missing = sorted(req_fb_keys - fb_keys)
        unknown = sorted(fb_keys - req_fb_keys)
        if missing:
            errors.append(f"profile.fetch_bridge: missing fields {','.join(missing)}")
        if unknown:
            errors.append(f"profile.fetch_bridge: unknown fields {','.join(unknown)}")

    port = fb.get("port")
    if type(port) is not int or port < 1 or port > 65535:
        errors.append("profile.fetch_bridge.port: must be integer in 1..65535")
    fb_manifest = fb.get("manifest")
    if not isinstance(fb_manifest, str) or not Path(fb_manifest).is_absolute():
        errors.append("profile.fetch_bridge.manifest: must be absolute path")
    elif Path(fb_manifest).expanduser().resolve() != Path(manifest_path).expanduser().resolve():
        errors.append("profile.fetch_bridge.manifest: path does not match --manifest")

    disabled_raw = profile_raw.get("disabled_sources", [])
    disabled_list = (
        [d for d in disabled_raw if isinstance(d, str)] if isinstance(disabled_raw, list) else []
    )
    bridge_disabled = _is_source_disabled_in(disabled_list, "bridge")

    grants = fb.get("grants")
    if not isinstance(grants, list):
        return errors + ["profile.fetch_bridge.grants: expected array"]

    grants_by_id: dict[str, dict[str, Any]] = {}
    for idx, grant in enumerate(grants):
        gid = grant.get("id") if isinstance(grant, dict) and isinstance(grant.get("id"), str) else f"index_{idx}"
        g_errs = _validate_entry(grant, f"grant[{gid}]")
        errors.extend(g_errs)
        if isinstance(grant, dict) and isinstance(grant.get("id"), str):
            if grant["id"] in grants_by_id:
                errors.append(f"grant[{grant['id']}]: duplicate id")
            else:
                grants_by_id[grant["id"]] = grant

    if errors:
        return errors

    manifest_by_id = {e["id"]: e for e in entries}
    for eid, entry in manifest_by_id.items():
        if bridge_disabled or _is_source_disabled_in(disabled_list, eid):
            continue
        grant = grants_by_id.get(eid)
        if grant is None:
            errors.append(f"grant[{eid}]: missing grant for enabled manifest entry")
            continue
        for field in ("cost", "quota_group", "capabilities", "tags"):
            if grant[field] != entry[field]:
                errors.append(f"grant[{eid}]: field mismatch on {field}")

    for gid in sorted(grants_by_id.keys()):
        if gid not in manifest_by_id:
            errors.append(f"grant[{gid}]: not present in manifest")

    return errors


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fetch_bridge_server.py",
        description="Controlled loopback fetch bridge server for wrr (W1.4).",
    )
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--ledger", "--freshness-file", dest="ledger", default=str(default_ledger_path()))
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--extra-adapters", default=None)
    parser.add_argument("--no-tun-fake-ip", action="store_true")
    parser.add_argument("--print-manifest", action="store_true")
    parser.add_argument("--write-manifest", default=None)
    parser.add_argument("--print-profile-snippet", action="store_true")
    parser.add_argument("--validate-config", action="store_true")
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--profile", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.host != "127.0.0.1":
        sys.stderr.write("error: --host must be strictly 127.0.0.1\n")
        return 2
    if args.port < 0 or args.port > 65535:
        sys.stderr.write("error: --port must be in 0..65535\n")
        return 2
    if not math.isfinite(args.timeout) or args.timeout <= 0.0 or args.timeout > MAX_UPSTREAM_TIMEOUT:
        sys.stderr.write(f"error: --timeout must be in (0, {MAX_UPSTREAM_TIMEOUT}]\n")
        return 2

    if args.validate_config:
        if not args.manifest or not args.profile:
            sys.stderr.write("error: --validate-config requires --manifest and --profile\n")
            return 2
        errors = validate_config_files(Path(args.manifest), Path(args.profile))
        if errors:
            for line in errors:
                sys.stderr.write(f"mismatch: {line}\n")
            return 1
        sys.stdout.write("config ok\n")
        return 0

    if args.print_profile_snippet:
        if not args.manifest or not Path(args.manifest).is_absolute():
            sys.stderr.write("error: --print-profile-snippet requires absolute --manifest\n")
            return 2
        if args.port < 1 or args.port > 65535:
            sys.stderr.write("error: --print-profile-snippet requires --port in 1..65535\n")
            return 2
        manifest_file = Path(args.manifest)
        if manifest_file.exists():
            entries, errors = _load_and_validate_manifest_file(manifest_file)
            if errors:
                for line in errors:
                    sys.stderr.write(f"error: {line}\n")
                return 1
        else:
            snippet_extras: list[Adapter] = []
            if args.extra_adapters is not None:
                try:
                    snippet_extras = load_extra_adapters(
                        Path(args.extra_adapters),
                        existing_ids={e["id"] for e in DEFAULT_MANIFEST},
                    )
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    sys.stderr.write(f"error: invalid --extra-adapters: {exc}\n")
                    return 2
            entries = build_manifest(
                [a.manifest_entry() for a in build_default_adapters() + snippet_extras]
            )
        snippet = {
            "fetch_bridge": {
                "port": args.port,
                "manifest": args.manifest,
                "grants": entries,
            }
        }
        sys.stdout.write(json.dumps(snippet, indent=2, ensure_ascii=False) + "\n")
        return 0

    extra_adapters: list[Adapter] = []
    if args.extra_adapters is not None:
        try:
            extra_adapters = load_extra_adapters(
                Path(args.extra_adapters),
                existing_ids={e["id"] for e in DEFAULT_MANIFEST},
            )
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            sys.stderr.write(f"error: invalid --extra-adapters: {exc}\n")
            return 2

    manifest = build_manifest(
        [a.manifest_entry() for a in build_default_adapters() + extra_adapters]
    )
    if args.print_manifest:
        sys.stdout.write(serialize_manifest(manifest))
        return 0
    if args.write_manifest is not None:
        atomic_write_text_0600(Path(args.write_manifest), serialize_manifest(manifest))
        return 0

    server = create_server(
        host=args.host,
        port=args.port,
        timeout=args.timeout,
        ledger_path=Path(args.ledger),
        extra_adapters=extra_adapters,
        allow_tun_fake_ip=not args.no_tun_fake_ip,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
