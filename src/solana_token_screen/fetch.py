"""SSRF-hardened JSON fetching.

The screen fetches data from three public APIs (Solana RPC, RugCheck,
Dexscreener) and optionally from a user-supplied ``--rpc-url``. A fetcher
that takes URLs and follows redirects is exactly the SSRF shape
described in ``elementalsouls/Claude-BugHunter`` (MIT), skill
``hunt-ssrf`` — built from 15 public reports (AWS/GCP/Azure metadata
SSRF, DNS rebinding, redirect-chain bypass, gopher-to-Redis RCE). The
defences applied here, as design decisions of our own (not copied code):

1. **Host allowlist.** The two fixed APIs are only ever fetched from
   their known hosts. A custom RPC URL is allowed only as an explicit
   operator choice (``--rpc-url``), never from token data.
2. **HTTPS only, no credentials in the URL.** ``http://`` and
   ``https://user:pass@host/`` are rejected outright.
3. **No encoded-IP tricks.** Hostnames that look like an IP written in
   decimal (``2130706433``), hex (``0x7f000001``), octal (``0177.0.0.1``)
   or short form (``127.1``) are rejected before any DNS lookup — these
   are the classic blocklist bypasses from the skill.
4. **Resolved IPs must be public.** Every address a hostname resolves
   to must be globally routable (``ipaddress.is_global``). Loopback,
   RFC1918, link-local (``169.254.0.0/16`` — the cloud metadata range),
   multicast and documentation ranges all fail closed. A DNS failure
   also fails closed. One documented exception: 198.18.0.0/15 (RFC 6598
   benchmarking range), which some egress proxies use to represent
   public hosts — see ``_ip_is_public``.
5. **Redirects are never followed.** ``urllib`` follows 30x by default,
   which is the allowlist-bypass vector in the skill (validate the first
   URL, follow a 302 to an internal address). Both the urllib opener and
   the curl fallback refuse redirects; a 3xx response is a failed fetch.

Residual limitation, stated honestly: validation resolves DNS *before*
the fetch, and the fetch re-resolves it. A hostile DNS server could
answer differently the second time (DNS rebinding / TOCTOU — the
Concrete CMS case in the skill). Fully closing that needs IP pinning
in a custom opener, which is out of scope for a read-only CLI; the
allowlist + public-IP check still blocks every static bypass above.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.2.0"

# The only hosts the two fixed APIs are ever fetched from.
ALLOWED_HOSTS = frozenset({
    "api.mainnet-beta.solana.com",
    "api.rugcheck.xyz",
    "api.dexscreener.com",
})

TIMEOUT = 20
USER_AGENT = "solana-token-screen/0.2.0"

# Hostnames that are an IP address written in a non-dotted-quad form.
# ipaddress.ip_address() rejects these, but the OS resolver may not, so
# they must be caught before any DNS lookup.
_ENCODED_IP = re.compile(
    r"^(?:0x[0-9a-fA-F]+|\d{5,10}|0[0-7]+(?:\.[0-7]+)*|\d+\.\d+)$"
)


def host_of(url: str) -> str | None:
    """Normalised hostname of a URL (lowercase, one trailing dot cut)."""
    try:
        host = urllib.parse.urlparse(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    return host.rstrip(".").lower()


def _ip_is_public(ip_text: str) -> bool:
    """True only for a globally routable IP literal.

    One documented exception: 198.18.0.0/15 (RFC 6598 benchmarking
    range). Some sandboxed / egress-proxy environments — including the
    VM this tool was developed on — resolve *public* hostnames into
    that range and route them through the egress proxy. The range is
    non-routable on the public internet and is never a cloud-metadata,
    loopback or RFC1918 address, so accepting it does not open a path
    to an internal service; on a normal network a connection there
    simply fails. Everything else non-global is rejected.
    """
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if ip in ipaddress.ip_network("198.18.0.0/15"):
        return True
    return ip.is_global


def validate_fetch_url(url: str, *, extra_host: str | None = None) -> str | None:
    """Check a fetch URL against the SSRF rules above.

    Returns ``None`` when the URL may be fetched, else a short reason.
    Fail-closed: anything unparseable, unresolvable or ambiguous is
    rejected.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return "unparseable URL"
    if parsed.scheme != "https":
        return "scheme must be https"
    if parsed.username is not None or parsed.password is not None:
        return "credentials in URL are not allowed"
    host = host_of(url)
    if not host:
        return "no hostname"
    if _ENCODED_IP.match(host):
        return "hostname looks like an encoded IP address"
    allowed = set(ALLOWED_HOSTS)
    if extra_host:
        extra = extra_host.rstrip(".").lower()
        if _ENCODED_IP.match(extra):
            return "custom RPC host looks like an encoded IP address"
        allowed.add(extra)
    # IP literal: must be allowlisted (as a custom RPC host) AND public
    # (blocks 127.0.0.1, 10/8, 192.168/16, 169.254/16, ::1, ...).
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if host not in allowed:
            return "IP literal is not allowlisted"
        return None if literal.is_global else "IP literal is not public"
    if host not in allowed:
        return "host is not allowlisted"
    # DNS check: every resolved address must be public. A hostname that
    # does not resolve fails closed (no fetch is attempted).
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return "hostname does not resolve"
    except OSError:
        return "DNS lookup failed"
    for info in infos:
        sockaddr = info[4]
        if not sockaddr or not _ip_is_public(str(sockaddr[0])):
            return "hostname resolves to a non-public IP"
    return None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a 3xx response becomes an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _curl_json(url: str, *, method: str = "GET", body: dict | None = None,
               timeout: int = TIMEOUT) -> dict | None:
    """curl fallback: some endpoints (Dexscreener) close stdlib-urllib
    connections outright (HTTP/2-only / TLS fingerprinting) while curl
    works fine. ``-f`` fails on HTTP errors and ``--max-redirs 0``
    refuses redirects (same SSRF rules as the urllib path). Returns None
    on any failure."""
    cmd = ["curl", "-s", "-f", "--max-redirs", "0",
           "--max-time", str(timeout), "-X", method,
           "-H", "Content-Type: application/json",
           "-H", f"User-Agent: {USER_AGENT}"]
    if body is not None:
        cmd += ["-d", json.dumps(body)]
    cmd.append(url)
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
    except (subprocess.SubprocessError, OSError):
        return None
    if out.returncode != 0 or not out.stdout:
        return None
    try:
        payload = json.loads(out.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def get_json(url: str, *, method: str = "GET", body: dict | None = None,
             timeout: int = TIMEOUT,
             extra_host: str | None = None) -> dict | None:
    """GET/POST JSON from an SSRF-validated URL.

    Returns None on any network, HTTP, parse or validation failure.
    Tries stdlib urllib first (no redirects), then falls back to curl
    (needed for endpoints that reject stdlib HTTP clients).
    """
    if validate_fetch_url(url, extra_host=extra_host) is not None:
        return None
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", USER_AGENT)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return payload if isinstance(payload, dict) else None
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            ValueError, UnicodeDecodeError, http.client.HTTPException):
        return _curl_json(url, method=method, body=body, timeout=timeout)
