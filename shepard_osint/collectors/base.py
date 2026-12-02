"""Collector plugin interface and a hardened stdlib HTTP helper."""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..models import EntityType, Hit, Result

USER_AGENT = "SHEPARD-OSINT/0.4"
# API keys collectors read from the environment. Subprocess tools never get them.
SECRET_ENV = ("HIBP_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "BRAVE_API_KEY", "PDL_API_KEY",
              "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "SHEPARD_OSINT_PASSPHRASE")
MAX_BODY = 50 * 1024 * 1024  # refuse to buffer more than 50 MB from one response


@dataclass
class HttpResponse:
    status: int
    body: bytes
    url: str
    headers: dict | None = None

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", errors="replace"))
        except ValueError as e:
            ctype = (self.headers or {}).get("content-type", "?")
            snippet = self.body[:200].decode("utf-8", errors="replace")
            raise ValueError(f"non-JSON response (HTTP {self.status}, {ctype}): {snippet!r}") from e


@dataclass
class CollectorContext:
    """What the engine shares with collectors that need more than (type, value):
    LLM collectors read stored page evidence and the principal's name."""

    store: Any
    evidence: Any
    principal: str
    llm: Any = None
    # url -> fetched page, shared by the page fetcher and the LLM extractor within one run
    pages: dict = field(default_factory=dict)


class Collector:
    """Subclass and set `name`, `consumes`, and implement `run`.

    `run` returns a list of Hits or a `Result` (hits + warnings + stats). Raise on
    failure; never return [] for "the source didn't answer properly".
    `cost_usd` is charged against the engagement budget each time the collector runs.
    `min_interval` is a per-collector politeness delay between requests (seconds).
    `allowed_hosts` pins which hosts `http_get` may contact (https only).
    Policy knobs (see engine.py): `min_confidence` lowers/raises the confidence floor
    for this collector (None = the run's threshold); `requires_corroboration=False`
    lets it run on single-source weak selectors (cheap, read-only lookups such as
    fetching a page); `value` scales its queue priority (expected yield).
    """

    name: str = "base"
    consumes: set[EntityType] = set()
    cost_usd: float = 0.0
    min_interval: float = 1.0
    allowed_hosts: set[str] = set()
    follow_redirects: bool = True  # set False for collectors that send API keys
    min_confidence: float | None = None
    requires_corroboration: bool = True
    value: float = 1.0
    unverified_output: bool = False   # hits come from scraped content (pages, search, LLM reads)
    acts_on_unverified: bool = False  # passive enough to run on content-only leads (page/image fetch)
    ctx: CollectorContext | None = None

    # Transient failures are retried with exponential backoff and jitter.
    retry_statuses: set[int] = {429, 500, 502, 503, 504}
    retries: int = 3
    backoff: float = 2.0
    max_retry_after: float = 60.0

    def __init__(self):
        self._last = 0.0
        self._lock = asyncio.Lock()

    def available(self) -> tuple[bool, str]:
        """Return (False, reason) if a key or binary is missing."""
        return True, ""

    def bind(self, ctx: CollectorContext) -> None:
        self.ctx = ctx

    def limitations(self) -> list[str]:
        """Capabilities this collector is running without (shown in the report's coverage)."""
        return []

    def floor(self, etype: EntityType) -> float | None:
        """Confidence floor for this collector on this type (None = the run's threshold)."""
        return self.min_confidence

    def accepts(self, etype: EntityType, value: str) -> bool:
        """Finer filter than `consumes`, e.g. only http(s) image URLs, not content hashes."""
        return True

    async def run(self, etype: EntityType, value: str) -> list[Hit] | Result:
        raise NotImplementedError

    async def http_get(self, url: str, headers: dict | None = None, timeout: float = 30) -> HttpResponse:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise ValueError(f"{self.name}: refusing non-https URL")
        if self.allowed_hosts and parts.hostname not in self.allowed_hosts:
            raise ValueError(f"{self.name}: host {parts.hostname} not in allow-list")
        last_err: Exception | None = None
        delay = 0.0
        for attempt in range(self.retries + 1):
            if attempt:
                await asyncio.sleep(delay or self.backoff * 2 ** (attempt - 1) * (0.5 + random.random()))
            delay = 0.0
            async with self._lock:
                wait = self.min_interval - (time.monotonic() - self._last)
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last = time.monotonic()
            try:
                resp = await asyncio.to_thread(_get, url, headers or {}, timeout, self.follow_redirects)
            except (TimeoutError, urllib.error.URLError, ConnectionError, http.client.HTTPException) as e:
                last_err = e
                continue
            if resp.status not in self.retry_statuses:
                return resp
            last_err = RuntimeError(f"HTTP {resp.status}")
            retry_after = (resp.headers or {}).get("retry-after", "")
            if retry_after.isdigit():
                delay = min(float(retry_after), self.max_retry_after)
        raise RuntimeError(f"{self.name}: gave up after {self.retries + 1} attempts: {last_err}")


    async def fetch_public(self, url: str, accept: tuple[str, ...], max_bytes: int,
                           timeout: float = 30, max_redirects: int = 5) -> HttpResponse:
        """Fetch an arbitrary public web page/file (URLs found in scraped data).

        SSRF guard: http(s) only; each hop's host is resolved once, every address must be
        public, and the connection is made to that checked address (no second lookup, so
        DNS rebinding cannot swap in a private address, and no environment proxy is used).
        Redirects are followed manually and each hop is re-checked; the body is capped,
        the whole fetch has a deadline, and only expected content types are accepted.
        """
        for _ in range(max_redirects + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError(f"{self.name}: refusing URL {url[:100]!r}")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            ip = await asyncio.to_thread(_resolve_public, parts.hostname, port)
            async with self._lock:
                wait = self.min_interval - (time.monotonic() - self._last)
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last = time.monotonic()
            resp = await asyncio.wait_for(
                asyncio.to_thread(_get_pinned, url, ip, {"Accept": ", ".join(accept) + ", */*;q=0.1"},
                                  timeout, max_bytes), timeout * 4 + 5)
            if resp.status in (301, 302, 303, 307, 308):
                loc = (resp.headers or {}).get("location")
                if not loc:
                    raise RuntimeError(f"HTTP {resp.status} without Location")
                url = urljoin(url, loc)
                continue
            ctype = (resp.headers or {}).get("content-type", "").split(";")[0].strip().lower()
            if resp.status == 200 and not any(ctype.startswith(a.rstrip("*")) for a in accept):
                raise ValueError(f"unexpected content type {ctype or '?'} for {url[:100]}")
            resp.url = url
            return resp
        raise RuntimeError(f"too many redirects for {url[:100]}")


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _is_public(addr) -> bool:
    if not addr.is_global or addr.is_multicast:
        return False
    if addr.version == 6 and (addr.ipv4_mapped or addr.sixtofour or addr.teredo or addr in _NAT64):
        return False  # embedded IPv4 could point anywhere
    return True


def _resolve_public(host: str, port: int) -> str:
    """Resolve once and return the address to connect to; refuse if any address is non-public."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise RuntimeError(f"cannot resolve {host}: {e}") from None
    addrs = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]
    if not addrs:
        raise RuntimeError(f"cannot resolve {host}")
    for addr in addrs:
        if not _is_public(addr):
            raise ValueError(f"refusing to fetch {host}: resolves to non-public address {addr}")
    return str(addrs[0])


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a pre-checked IP, with SNI and certificate checks against the real hostname."""

    def __init__(self, host, ip, **kw):
        super().__init__(host, **kw)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, ip, **kw):
        super().__init__(host, **kw)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def _read_capped(r, max_bytes: int, deadline: float) -> bytes:
    """Read in chunks, enforcing the size cap and a total deadline (a slow-drip server
    cannot hold a worker forever just by beating the per-read socket timeout)."""
    chunks, total = [], 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("response took longer than the fetch deadline")
        chunk = r.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"response larger than {max_bytes} bytes")
    return b"".join(chunks)


def _get_pinned(url: str, ip: str, headers: dict, timeout: float, max_bytes: int) -> HttpResponse:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    cls = _PinnedHTTPS if parts.scheme == "https" else _PinnedHTTP
    conn = cls(parts.hostname, ip, port=port, timeout=timeout)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    host_header = parts.netloc.rpartition("@")[2]
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Host": host_header,
                                           "Accept-Encoding": "identity", **headers})
        r = conn.getresponse()
        body = _read_capped(r, max_bytes, time.monotonic() + timeout * 4)
        return HttpResponse(r.status, body, url, {k.lower(): v for k, v in r.getheaders()})
    finally:
        conn.close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: urllib would otherwise forward API-key headers to the new host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener()
_OPENER_NOREDIRECT = urllib.request.build_opener(_NoRedirect)


def _get(url: str, headers: dict, timeout: float, follow_redirects: bool = True,
         max_bytes: int = MAX_BODY) -> HttpResponse:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
    opener = _OPENER if follow_redirects else _OPENER_NOREDIRECT
    deadline = time.monotonic() + max(timeout * 4, 120)
    try:
        with opener.open(req, timeout=timeout) as r:
            body = _read_capped(r, max_bytes, deadline)
            if follow_redirects and urlsplit(r.geturl()).scheme != "https":
                raise ValueError("redirected to non-https URL")
            return HttpResponse(r.status, body, url, {k.lower(): v for k, v in r.headers.items()})
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
        return HttpResponse(e.code, e.read(max_bytes) or b"", url, hdrs)


_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSPHRASE|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION)", re.I)


def tool_env() -> dict[str, str]:
    """Environment for third-party CLI tools: no API keys, tokens or other secrets.
    Drops our known keys plus anything whose name looks like a credential."""
    return {k: v for k, v in os.environ.items()
            if k not in SECRET_ENV and not _SECRET_NAME.search(k) and not k.startswith(("ANTHROPIC_", "OSINT_"))}


async def kill_tree(proc) -> None:
    """Kill a tool and everything it spawned (maigret and bbot start workers of their own)."""
    if proc.returncode is not None:
        return
    try:
        if os.name == "nt":
            killer = await asyncio.create_subprocess_exec(
                "taskkill", "/T", "/F", "/PID", str(proc.pid),
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            await killer.wait()
        else:
            os.killpg(proc.pid, 9)
    except (OSError, ProcessLookupError):
        pass
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    await proc.wait()


def spawn_kwargs() -> dict:
    """Own process group on POSIX so kill_tree can take the whole tree down."""
    return {} if os.name == "nt" else {"start_new_session": True}


_TERM_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


def safe_text(b: bytes | str, limit: int = 300) -> str:
    """Tool output for logs and errors: no terminal escape or bidi control characters."""
    s = b.decode(errors="replace") if isinstance(b, bytes) else b
    return _TERM_UNSAFE.sub("?", s)[-limit:]


async def run_tool(cmd: list[str], timeout: float, cwd: str | None = None) -> tuple[int, bytes, bytes]:
    """Run a CLI tool without a shell, with a keyless environment; always reap it and its children."""
    if shutil.which(cmd[0]) is None:
        raise RuntimeError(f"{cmd[0]} not on PATH")
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, env=tool_env(), cwd=cwd, **spawn_kwargs())
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        raise RuntimeError(f"{cmd[0]} timed out after {timeout:.0f}s")
    finally:
        if proc.returncode is None:  # timeout or cancellation: never orphan the process tree
            await kill_tree(proc)
    return proc.returncode, out, err
