#!/usr/bin/env python3
"""certwatch — check TLS certificate expiry for a list of domains before they take a service down.

Expired certificates are one of the most preventable causes of outages: the failure is
total (browsers hard-block the site, APIs refuse the handshake) and the warning signs
were visible for months. certwatch is a small, dependency-free checker you can run by
hand, in cron, or in CI so an expiry date never surprises you again.

Usage:
    python3 certwatch.py example.com github.com
    python3 certwatch.py --file domains.txt --warn-days 45
    python3 certwatch.py --file domains.txt --json
    python3 certwatch.py --file domains.txt --quiet
    python3 certwatch.py example.com --fail-on warn     # exit 1 if anything is inside the warn window
    python3 certwatch.py example.com --fail-on expired  # exit 1 only if something is already expired

Exit codes: 0 = everything outside the warn window (or failures tolerated by --fail-on),
        1 = at least one domain at the --fail-on level,
        2 = at least one domain could not be checked at all.
"""

import argparse
import base64
import ipaddress
import json
import os
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

DEFAULT_PORT = 443
DEFAULT_WARN_DAYS = 30
DEFAULT_TIMEOUT = 10


class HostnameMismatchError(Exception):
    """Raised when a certificate does not identify the requested hostname."""


def _open_tcp(host, port, timeout):
    """Open a TCP connection, honoring the standard HTTPS_PROXY env var via HTTP CONNECT.

    Plenty of corporate networks only allow egress through a proxy — a checker that
    can't run there is useless exactly where fleets are biggest. Direct connection
    is used when no proxy is configured.
    """
    proxy_url = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("ALL_PROXY")
        or os.environ.get("all_proxy")
    )
    if not proxy_url:
        return socket.create_connection((host, port), timeout=timeout)

    proxy = urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
    if not proxy.hostname:
        raise OSError("invalid proxy URL: missing hostname")

    proxy_scheme = proxy.scheme.lower()
    default_proxy_port = {
        "http": 80,
        "https": 443,
    }.get(proxy_scheme, 8080)
    sock = socket.create_connection(
        (proxy.hostname, proxy.port or default_proxy_port),
        timeout=timeout,
    )
    if proxy_scheme == "https":
        sock = ssl.create_default_context().wrap_socket(
            sock,
            server_hostname=proxy.hostname,
        )

    connect_host = f"[{host}]" if ":" in host else host
    connect = (
        f"CONNECT {connect_host}:{port} HTTP/1.1\r\n"
        f"Host: {connect_host}:{port}\r\n"
    )
    if proxy.username:
        password = proxy.password or ""
        creds = base64.b64encode(
            f"{proxy.username}:{password}".encode()
        ).decode()
        connect += f"Proxy-Authorization: Basic {creds}\r\n"
    connect += "\r\n"
    sock.sendall(connect.encode())
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk

    status_line = response.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200 " not in status_line:
        sock.close()
        raise OSError(f"proxy CONNECT failed: {status_line}")
    return sock


def normalize_domain(domain):
    """Normalize a hostname by trimming whitespace, lowercasing, and removing a final dot."""
    return domain.strip().rstrip(".").lower()


def _canonical_dns_name(name):
    """Return a lowercase IDNA ASCII DNS name, preserving a leading wildcard."""
    if not isinstance(name, str):
        return None
    name = name.strip().rstrip(".")
    if not name:
        return None
    if name.startswith("*."):
        suffix = name[2:]
        if not suffix or "*" in suffix:
            return None
        try:
            return "*." + suffix.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    if "*" in name:
        return None
    try:
        return name.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def _dns_name_matches(pattern, hostname):
    """Match exact DNS names or a wildcard covering exactly one leftmost label."""
    canonical_pattern = _canonical_dns_name(pattern)
    canonical_hostname = _canonical_dns_name(hostname)
    if canonical_pattern is None or canonical_hostname is None:
        return False
    if not canonical_pattern.startswith("*."):
        return canonical_pattern == canonical_hostname
    suffix = canonical_pattern[2:]
    suffix_with_dot = "." + suffix
    if not canonical_hostname.endswith(suffix_with_dot):
        return False
    leftmost_label = canonical_hostname[: -len(suffix_with_dot)]
    return bool(leftmost_label) and "." not in leftmost_label


def _certificate_matches_hostname(cert, hostname):
    """Verify hostname against DNS SANs, or CNs only when no DNS SAN exists."""
    try:
        host_ip = ipaddress.ip_address(hostname)
    except ValueError:
        host_ip = None
    if host_ip is not None:
        for san_type, san_value in cert.get("subjectAltName", ()):
            if san_type == "IP Address":
                try:
                    if ipaddress.ip_address(san_value) == host_ip:
                        return True
                except ValueError:
                    continue
        return False

    dns_sans = []
    has_dns_san = False
    for san_type, san_value in cert.get("subjectAltName", ()):
        if san_type == "DNS":
            has_dns_san = True
            dns_sans.append(san_value)
    if has_dns_san:
        return any(_dns_name_matches(name, hostname) for name in dns_sans)
    common_names = []
    for relative_distinguished_name in cert.get("subject", ()):
        for attribute in relative_distinguished_name:
            if len(attribute) == 2 and attribute[0] == "commonName":
                common_names.append(attribute[1])
    return any(_dns_name_matches(name, hostname) for name in common_names)


def check_domain(domain, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT):
    """Return a result dict for one domain: status, expiry, days_left, issuer, error."""
    host = normalize_domain(domain)
    result = {"domain": host, "port": port}
    try:
        ctx = ssl.create_default_context()
        # Keep certificate-chain validation, but perform hostname verification below
        # so the code does not rely on ssl.match_hostname (removed in Python 3.12).
        ctx.check_hostname = False
        with _open_tcp(host, port, timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                if not _certificate_matches_hostname(cert, host):
                    raise HostnameMismatchError(
                        f"certificate does not match {host!r}"
                    )

                not_after = cert.get("notAfter")
                if not not_after:
                    raise OSError("certificate has no notAfter field")

                expires = ssl.cert_time_to_seconds(not_after)
                expires_dt = datetime.fromtimestamp(expires, tz=timezone.utc)
                days_left = (expires_dt - datetime.now(timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", ()))

                result.update(
                    {
                        "status": "ok",
                        "expires": expires_dt.strftime("%Y-%m-%d"),
                        "days_left": days_left,
                        "issuer": issuer.get("organizationName", "unknown"),
                    }
                )
    except HostnameMismatchError as exc:
        result.update(
            {
                "status": "error",
                "error": f"hostname mismatch: {exc}",
            }
        )
    except Exception as exc:  # DNS failure, refused connection, bad cert, timeout...
        result.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
    return result


def classify(result, warn_days):
    if result["status"] == "error":
        return "ERROR"
    if result["days_left"] < 0:
        return "EXPIRED"
    if result["days_left"] <= warn_days:
        return "WARN"
    return "OK"


def load_domains(args):
    domains = list(args.domains)
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    domains.append(line)

    unique_domains = []
    seen = set()
    for domain in domains:
        normalized = normalize_domain(domain)
        if normalized and normalized not in seen:
            seen.add(normalized)
            unique_domains.append(normalized)
    return unique_domains


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check TLS certificate expiry for one or more domains."
    )
    parser.add_argument(
        "domains",
        nargs="*",
        help="Domains to check (hostnames only).",
    )
    parser.add_argument(
        "--file",
        help="Text file with one domain per line (# comments allowed).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="TLS port (default 443).",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=DEFAULT_WARN_DAYS,
        help=f"Warn when a cert expires within this many days (default {DEFAULT_WARN_DAYS}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON instead of a table.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress the human-readable table (JSON output is still shown with --json).",
    )
    parser.add_argument(
        "--fail-on",
        choices=["warn", "expired"],
        default="warn",
        help="Exit 1 when a cert is at this level or worse (default: warn).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="Per-domain timeout in seconds (default 10).",
    )

    args = parser.parse_args(argv)

    domains = load_domains(args)
    if not domains:
        parser.error("give at least one domain, or --file with domains in it")

    with ThreadPoolExecutor(max_workers=min(16, len(domains))) as pool:
        results = list(
            pool.map(
                lambda domain: check_domain(domain, args.port, args.timeout),
                domains,
            )
        )

    for result in results:
        result["level"] = classify(result, args.warn_days)

    results.sort(
        key=lambda result: (
            result.get("days_left") is None,
            result.get("days_left", 0),
        )
    )

    if args.json:
        print(json.dumps(results, indent=2))
    elif not args.quiet:
        for result in results:
            if result["status"] == "error":
                print(
                    f"{result['level']:<8} {result['domain']:<35} "
                    f"could not check — {result['error']}"
                )
            else:
                print(
                    f"{result['level']:<8} {result['domain']:<35} "
                    f"expires {result['expires']} "
                    f"{result['days_left']} days left, issuer: {result['issuer']}"
                )

    levels = {result["level"] for result in results}
    if "ERROR" in levels:
        return 2
    if "EXPIRED" in levels:
        return 1
    if args.fail_on == "warn" and "WARN" in levels:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
