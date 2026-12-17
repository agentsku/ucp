"""Pluggable SSRF and host authorization policies for UCP discovery and transport."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Protocol
from urllib.parse import ParseResult, urlparse, urlsplit

from ucp.core.errors import UCPError

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT = ipaddress.IPv6Network("::/96")
_LOCAL_DEV_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


def is_forbidden_ip(ip_str: str) -> bool:
    """True for non-global, multicast, NAT64/Teredo/6to4, or IPv4-compatible/mapped private IPs."""
    if "%" in ip_str:
        return True
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_forbidden_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None:
            return is_forbidden_ip(str(addr.sixtofour))
        if addr.teredo is not None:
            return True
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL or addr in _IPV4_COMPAT:
            return is_forbidden_ip(str(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)))
    return not addr.is_global or addr.is_multicast


def normalize_authority(authority_or_url: str, *, default_scheme: str = "https") -> str:
    """Return RFC 9110 / RFC 9421 lowercase authority with default port (:80/:443) stripped."""
    raw = authority_or_url.strip()
    parsed = urlsplit(raw) if "://" in raw else urlsplit(f"{default_scheme}://{raw}")
    scheme = (parsed.scheme or default_scheme).lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise UCPError("Invalid URL authority", code=400)
    try:
        port = parsed.port
    except ValueError as exc:
        raise UCPError("Invalid URL port", code=400) from exc
    rendered_host = f"[{host}]" if ":" in host else host
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return rendered_host
    return f"{rendered_host}:{port}"


def clean_url(raw: str, *, allow_insecure_http: bool = False) -> ParseResult:
    """Parse and validate a clean HTTPS URL (or loopback HTTP URL when explicitly enabled)."""
    try:
        parsed = urlparse(raw)
        if (
            parsed.hostname
            and parsed.username is None
            and not parsed.fragment
            and not any(ord(c) <= 32 or c in "\\#" for c in raw)
        ):
            if parsed.scheme == "https" and parsed.port in (None, 443):
                return parsed
            if allow_insecure_http and parsed.scheme == "http":
                host = parsed.hostname.lower()
                if host in _LOCAL_DEV_HOSTS:
                    return parsed
    except ValueError:
        pass
    raise UCPError("Expected clean HTTPS URL", code=400)


def validate_https_endpoint(
    endpoint: str,
    *,
    merchant_host: str,
    allowed_host: str,
    allowed_suffixes: tuple[str, ...] = (),
    allow_insecure_http: bool = False,
) -> str:
    """Validate that `endpoint` is a clean HTTPS URL within the merchant's host boundary."""
    parsed = clean_url(endpoint, allow_insecure_http=allow_insecure_http)
    if not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
        raise UCPError(f"UCP service endpoint must be a clean HTTPS URL: {endpoint!r}")

    target = parsed.hostname.lower()
    bare = allowed_host.removeprefix("www.")
    if (
        target in (allowed_host, bare)
        or (target.endswith(f".{bare}") and target != f".{bare}")
        or any(target.endswith("." + suffix.lstrip(".")) for suffix in allowed_suffixes)
    ):
        return endpoint
    raise UCPError(
        f"UCP endpoint host {target!r} is outside boundary for merchant {merchant_host!r}"
    )


def webhook_matches_caller(webhook_url: str, caller_profile_url: str) -> bool:
    """SEC-08: an order webhook must be hosted by the authenticated caller itself.

    The webhook host must equal the caller profile's host or be a subdomain of it, so a caller
    cannot make the business POST signed order events to a third party.
    """
    try:
        target = (urlsplit(webhook_url).hostname or "").rstrip(".").lower()
        caller = (urlsplit(caller_profile_url).hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    return bool(target and caller) and (target == caller or target.endswith("." + caller))


class HostPolicy(Protocol):
    """Authorizes merchant hosts and discovered UCP service endpoints."""

    def validate_merchant_host(self, host: str) -> str:
        """Normalize and authorize a merchant hostname."""

    def validate_service_endpoint(self, endpoint: str, *, merchant_host: str) -> str:
        """Authorize a discovered service endpoint URL for `merchant_host`."""


class AllowlistHostPolicy:
    """Strict HTTPS-only host allowlist preventing SSRF to internal or untrusted hosts."""

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        *,
        allowed_platform_suffixes: Iterable[str] = (),
        allow_insecure_http: bool = False,
    ) -> None:
        self._allowed = frozenset(h.strip().lower() for h in allowed_hosts if h.strip())
        self._suffixes = tuple(s.strip().lower() for s in allowed_platform_suffixes if s.strip())
        self._allow_insecure_http = allow_insecure_http

    def validate_merchant_host(self, host: str) -> str:
        """Normalize `host` and verify it is present in the allowlist."""
        raw = host.strip()
        if "://" in raw:
            parsed = clean_url(raw, allow_insecure_http=self._allow_insecure_http)
            normalized = (parsed.hostname or "").lower()
        else:
            normalized = raw.lower()
        if normalized not in self._allowed:
            raise UCPError(f"Merchant host {host!r} is not permitted by HostPolicy")
        return normalized

    def validate_service_endpoint(self, endpoint: str, *, merchant_host: str) -> str:
        """Verify `endpoint` is a clean URL within `merchant_host` or explicit platform suffixes."""
        allowed = self.validate_merchant_host(merchant_host)
        return validate_https_endpoint(
            endpoint,
            merchant_host=merchant_host,
            allowed_host=allowed,
            allowed_suffixes=self._suffixes,
            allow_insecure_http=self._allow_insecure_http,
        )


class SafeHTTPSHostPolicy:
    """Default SSRF-hardened `HostPolicy` allowing clean public HTTPS hosts (no private IPs)."""

    def __init__(self, *, allow_insecure_http: bool = False) -> None:
        self._allow_insecure_http = allow_insecure_http

    def validate_merchant_host(self, host: str) -> str:
        """Normalize `host` (or HTTPS URL) and reject localhost or non-public IP literals."""
        raw = host.strip()
        if "://" in raw:
            parsed = clean_url(raw, allow_insecure_http=self._allow_insecure_http)
            normalized = (parsed.hostname or "").lower()
        else:
            normalized = raw.lower()
        if not normalized or "/" in normalized:
            raise UCPError(f"Invalid merchant host {host!r}")
        if self._allow_insecure_http and normalized in _LOCAL_DEV_HOSTS:
            return normalized
        if ":" in normalized:
            raise UCPError(f"Invalid merchant host {host!r}")
        if normalized in ("localhost", "localhost.localdomain"):
            raise UCPError(f"Merchant host {host!r} is not permitted by HostPolicy")
        try:
            if is_forbidden_ip(normalized):
                raise UCPError(f"Merchant IP {host!r} is not permitted by HostPolicy")
        except ValueError:
            labels = normalized.split(".")
            if (
                len(normalized) > 253
                or len(labels) < 2
                or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", labels[-1])
                or any(
                    not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in labels
                )
            ):
                raise UCPError("Invalid merchant host", code=400) from None
        return normalized

    def validate_service_endpoint(self, endpoint: str, *, merchant_host: str) -> str:
        """Verify `endpoint` is a clean HTTPS URL within `merchant_host`'s boundary."""
        allowed = self.validate_merchant_host(merchant_host)
        return validate_https_endpoint(
            endpoint,
            merchant_host=merchant_host,
            allowed_host=allowed,
            allow_insecure_http=self._allow_insecure_http,
        )
