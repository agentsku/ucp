"""UCP /.well-known/ucp discovery and bidirectional capability negotiation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast, get_args
from urllib.parse import urlsplit

from ucp.core.errors import UCPError
from ucp.core.types import freeze_mapping
from ucp.jose import JOSEError, parse_jwk_set
from ucp.protocol.models import PaymentHandler
from ucp.protocol.policy import HostPolicy
from ucp.protocol.versions import DEFAULT_UCP_VERSION, SHOPPING_SERVICE

type TransportKind = Literal["mcp", "rest", "a2a", "embedded"]
_TRANSPORTS: frozenset[str] = frozenset(get_args(TransportKind.__value__))
UCP_AUTHORITY = "dev.ucp"
LEGACY_KEYS_VERSION = "2026-04-08"
"""Last UCP version whose profiles published keys as `signing_keys` (PROTO-11)."""


def namespace_authority_ok(name: str, schema_url: str) -> bool:
    """UCP namespace authority binding (PROTO-06).

    A remote `schema` URL's origin must match the authority in the entity's reverse-domain
    name: the schema host reversed (`ucp.dev` -> `dev.ucp`) must equal the name or prefix it
    at a label boundary. `https` only; `spec` URLs are not authority-bound.
    """
    try:
        parts = urlsplit(schema_url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if parts.scheme != "https" or not host or parts.username or parts.password:
        return False
    prefix = ".".join(reversed(host.split(".")))
    return name == prefix or name.startswith(prefix + ".")


_FLAT_SCHEMAS: dict[str, tuple[str, str]] = {
    "dev.ucp.common.location.search": ("common/location/search", "common/location_search.json"),
    "dev.ucp.common.location.lookup": ("common/location/lookup", "common/location_lookup.json"),
}


def canonical_entity_urls(name: str, version: str) -> dict[str, str]:
    """`spec`/`schema` URLs published at ucp.dev for a `dev.ucp.*` capability or extension.

    `dev.ucp.shopping.checkout` -> `https://ucp.dev/{version}/schemas/shopping/checkout.json`.
    Other namespaces must declare their own URLs on their own origin.

    Location search and lookup are published as one flat schema file each
    (`common/location_search.json`).
    """
    if not name.startswith(UCP_AUTHORITY + "."):
        raise ValueError(f"{name} is not in the dev.ucp namespace; declare its schema URL")
    if name in _FLAT_SCHEMAS:
        return {
            "spec": f"https://ucp.dev/{version}/specification/{_FLAT_SCHEMAS[name][0]}",
            "schema": f"https://ucp.dev/{version}/schemas/{_FLAT_SCHEMAS[name][1]}",
        }
    path = "/".join(name.removeprefix(UCP_AUTHORITY + ".").split("."))
    spec_path = path.replace("_", "-")
    return {
        "spec": f"https://ucp.dev/{version}/specification/{spec_path}",
        "schema": f"https://ucp.dev/{version}/schemas/{path}.json",
    }


def _authoritative(name: str, entry: Mapping[str, Any]) -> bool:
    """Reject entities whose declared `schema` breaks the authority binding. A missing schema
    is the publisher's conformance failure, not a provenance breach, so it is tolerated."""
    schema = entry.get("schema")
    return schema is None or (isinstance(schema, str) and namespace_authority_ok(name, schema))


@dataclass(frozen=True, slots=True)
class ServiceBinding:
    """A concrete transport binding advertised under a UCP service."""

    transport: TransportKind
    endpoint: str
    version: str
    spec: str | None = None


@dataclass(frozen=True, slots=True)
class CapabilityDescriptor:
    """A UCP capability or extension entry (reverse-domain name + YYYY-MM-DD version)."""

    name: str
    version: str
    extends: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MerchantProfile:
    """Validated /.well-known/ucp profile published by a merchant."""

    host: str
    version: str
    bindings: tuple[ServiceBinding, ...]
    capabilities: frozendict[str, tuple[CapabilityDescriptor, ...]]
    payment_handlers: tuple[PaymentHandler, ...] = ()
    signing_keys: tuple[frozendict[str, Any], ...] = ()

    def binding_for(self, transport: TransportKind) -> ServiceBinding | None:
        """Return the first advertised binding for `transport`, or None."""
        return next((b for b in self.bindings if b.transport == transport), None)

    def bindings_for(self, transport: TransportKind) -> tuple[ServiceBinding, ...]:
        """Return all advertised bindings for `transport`."""
        return tuple(b for b in self.bindings if b.transport == transport)

    def supports(self, capability: str) -> bool:
        """True if the merchant advertises `capability` (negotiation may still exclude it)."""
        return capability in self.capabilities

    def capabilities_dict(self) -> dict[str, list[dict[str, Any]]]:
        """Return capabilities in the raw UCP profile map shape for `negotiate()`."""
        out: dict[str, list[dict[str, Any]]] = {}
        for name, descs in self.capabilities.items():
            entries: list[dict[str, Any]] = []
            for d in descs:
                entry: dict[str, Any] = {"version": d.version}
                if d.extends:
                    entry["extends"] = list(d.extends) if len(d.extends) > 1 else d.extends[0]
                entries.append(entry)
            out[name] = entries
        return out


DEFAULT_AGENT_CAPABILITIES: frozenset[str] = frozenset(
    {
        "dev.ucp.shopping.catalog",
        "dev.ucp.shopping.cart",
        "dev.ucp.shopping.checkout",
        "dev.ucp.shopping.order",
    }
)
"""Core shopping capabilities an agent declares unless it registers extensions."""


@dataclass(frozen=True, slots=True)
class AgentProfile:
    """Capabilities and preferred transports declared by the calling agent platform."""

    profile_url: str
    supported_versions: tuple[str, ...] = (DEFAULT_UCP_VERSION,)
    supported_capabilities: frozenset[str] = DEFAULT_AGENT_CAPABILITIES
    preferred_transports: tuple[TransportKind, ...] = ("mcp", "rest")

    def capabilities_dict(self) -> dict[str, list[dict[str, Any]]]:
        """Return declared capabilities in UCP profile map shape for `negotiate()`."""
        versions = [{"version": v} for v in self.supported_versions]
        return {name: list(versions) for name in self.supported_capabilities}


def negotiate(
    business: Mapping[str, Sequence[Mapping[str, Any]]],
    platform: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, dict[str, Any]]:
    """Intersect business and platform capability maps and prune orphaned extensions.

    Keep capabilities both sides declare at a shared version, then repeatedly drop
    extensions whose parents are gone.
    """
    active: dict[str, dict[str, Any]] = {}
    for name, offered in business.items():
        wanted = {
            e["version"]
            for e in platform.get(name, [])
            if "version" in e and _authoritative(name, e)
        }
        match = next((dict(e) for e in offered if e.get("version") in wanted), None)
        if match is not None:
            active[name] = match

    changed = True
    while changed:
        changed = False
        for name, entry in list(active.items()):
            parents = entry.get("extends")
            if parents is None:
                continue
            if isinstance(parents, str):
                parents = [parents]
            if not any(p in active for p in parents):
                del active[name]
                changed = True
    return active


@dataclass(frozen=True, slots=True)
class NegotiatedSession:
    """Result of intersecting an AgentProfile with a MerchantProfile."""

    merchant_host: str
    version: str
    binding: ServiceBinding
    capabilities: frozendict[str, str]

    def supports(self, capability: str) -> bool:
        """True if `capability` survived negotiation."""
        return capability in self.capabilities


def _parse_extends(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str) and raw:
        return (raw,)
    if isinstance(raw, list):
        return tuple(str(p) for p in raw if isinstance(p, str) and p)
    return ()


def _parse_bindings(
    services: dict[str, Any],
    *,
    default_version: str,
    merchant_host: str,
    policy: HostPolicy,
) -> tuple[ServiceBinding, ...]:
    raw_shopping = services.get(SHOPPING_SERVICE)
    entries = raw_shopping if isinstance(raw_shopping, list) else [raw_shopping]
    bindings: list[ServiceBinding] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_version = str(entry.get("version") or default_version)
        for kind in ("mcp", "rest"):
            sub = entry.get(kind)
            if isinstance(sub, dict) and isinstance(sub.get("endpoint"), str):
                ep = policy.validate_service_endpoint(sub["endpoint"], merchant_host=merchant_host)
                bindings.append(
                    ServiceBinding(
                        transport=cast(TransportKind, kind), endpoint=ep, version=entry_version
                    )
                )
        transport = entry.get("transport")
        if transport in _TRANSPORTS and isinstance(entry.get("endpoint"), str):
            ep = policy.validate_service_endpoint(entry["endpoint"], merchant_host=merchant_host)
            bindings.append(
                ServiceBinding(
                    transport=transport,
                    endpoint=ep,
                    version=entry_version,
                    spec=str(entry["spec"]) if entry.get("spec") else None,
                )
            )
    if not bindings:
        raise UCPError(f"Merchant {merchant_host} advertises no supported UCP transport bindings")
    return tuple(bindings)


def _parse_capabilities(
    raw_caps: Any, *, default_version: str
) -> frozendict[str, tuple[CapabilityDescriptor, ...]]:
    """Parse the capability registry, dropping entities whose `schema` origin breaks namespace
    authority (PROTO-06); their schemas are never fetched.
    """
    caps_map: dict[str, tuple[CapabilityDescriptor, ...]] = {}
    if isinstance(raw_caps, dict):
        for name, items in raw_caps.items():
            descs = tuple(
                CapabilityDescriptor(
                    name=str(name),
                    version=str(item.get("version") or default_version),
                    extends=_parse_extends(item.get("extends")),
                )
                for item in (items if isinstance(items, list) else [items])
                if isinstance(item, dict) and _authoritative(str(name), item)
            )
            if descs:
                caps_map[str(name)] = descs
    elif isinstance(raw_caps, list):
        for item in raw_caps:
            if isinstance(item, dict) and item.get("name"):
                name = str(item["name"])
                desc = CapabilityDescriptor(
                    name=name,
                    version=str(item.get("version") or default_version),
                    extends=_parse_extends(item.get("extends")),
                )
                caps_map[name] = (*caps_map.get(name, ()), desc)
    return frozendict(caps_map)


def _parse_payment_handlers(
    raw_handlers: Any, *, default_version: str
) -> tuple[PaymentHandler, ...]:
    if not isinstance(raw_handlers, dict):
        return ()
    handlers: list[PaymentHandler] = []
    for name, items in raw_handlers.items():
        for item in items if isinstance(items, list) else [items]:
            if isinstance(item, dict) and item.get("id") and _authoritative(str(name), item):
                handlers.append(
                    PaymentHandler(
                        id=str(item["id"]),
                        name=str(name),
                        version=str(item.get("version") or default_version),
                        spec=str(item["spec"]) if item.get("spec") else None,
                        config=dict(item.get("config") or {}),
                    )
                )
    return tuple(handlers)


def parse_merchant_profile(
    data: dict[str, Any],
    *,
    merchant_host: str,
    policy: HostPolicy,
) -> MerchantProfile:
    """Parse and validate a merchant's /.well-known/ucp JSON document."""
    ucp = data.get("ucp")
    if not isinstance(ucp, dict):
        raise UCPError(f"Malformed UCP profile for {merchant_host}: missing 'ucp' object")

    version = str(ucp.get("version") or DEFAULT_UCP_VERSION)
    services = ucp.get("services")
    if not isinstance(services, dict):
        raise UCPError(f"Malformed UCP profile for {merchant_host}: missing 'services'")

    raw_keys = data.get("keys")
    if raw_keys is None and version <= LEGACY_KEYS_VERSION:
        raw_keys = data.get("signing_keys") or ucp.get("signing_keys")
    try:
        signing_keys = tuple(freeze_mapping(k) for k in parse_jwk_set(raw_keys or []))
    except JOSEError as exc:
        raise UCPError(
            f"Malformed UCP profile for {merchant_host}: invalid keys", reason="profile_malformed"
        ) from exc

    return MerchantProfile(
        host=merchant_host,
        version=version,
        bindings=_parse_bindings(
            services, default_version=version, merchant_host=merchant_host, policy=policy
        ),
        capabilities=_parse_capabilities(ucp.get("capabilities"), default_version=version),
        payment_handlers=_parse_payment_handlers(
            ucp.get("payment_handlers"), default_version=version
        ),
        signing_keys=signing_keys,
    )


def negotiate_session(
    agent: AgentProfile,
    merchant: MerchantProfile,
) -> NegotiatedSession:
    """Intersect agent and merchant profiles per UCP negotiation rules.

    - Transport: first agent-preferred transport with a binding at a mutually supported version;
      otherwise `version_unsupported` / no shared transport.
    - Capabilities: shared version per capability; no mutual version excludes it.
    - Extensions whose parent capabilities are all absent are pruned, repeated until stable.
    """
    agent_versions = set(agent.supported_versions)
    binding: ServiceBinding | None = None
    version_mismatch = False
    for preferred in agent.preferred_transports:
        candidates = merchant.bindings_for(preferred)
        match = next((b for b in candidates if b.version in agent_versions), None)
        if match is not None:
            binding = match
            break
        version_mismatch = version_mismatch or bool(candidates)
    if binding is None:
        if version_mismatch:
            raise UCPError(
                f"version_unsupported: {merchant.host} offers no UCP version in "
                f"{sorted(agent_versions)} for transports {agent.preferred_transports}",
                reason="version_unsupported",
            )
        raise UCPError(
            f"No shared UCP transport between agent {agent.preferred_transports} and {merchant.host}"
        )

    negotiated = negotiate(merchant.capabilities_dict(), agent.capabilities_dict())

    return NegotiatedSession(
        merchant_host=merchant.host,
        version=binding.version,
        binding=binding,
        capabilities=frozendict({k: str(v["version"]) for k, v in negotiated.items()}),
    )


def build_ucp_profile(
    *,
    version: str = DEFAULT_UCP_VERSION,
    services: Mapping[str, Any],
    capabilities: Mapping[str, Sequence[Mapping[str, Any]]],
    payment_handlers: Mapping[str, Any] | None = None,
    keys: Sequence[Mapping[str, Any]] = (),
    version_profiles: Mapping[str, str] | None = None,
    map_order: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Build a UCP 2026-08-25 `/.well-known/ucp` business profile (PROTO-02).

    `services` and `payment_handlers` are required registries and always present.
    `version_profiles` maps each *older* supported version to its self-contained profile URL
    (`supported_versions`); `map_order` is the optional preferred key order of registries.
    """
    ucp_block: dict[str, Any] = {
        "version": version,
        "services": dict(services),
        "capabilities": {k: [dict(item) for item in v] for k, v in capabilities.items()},
        "payment_handlers": dict(payment_handlers or {}),
    }
    if version_profiles:
        ucp_block["supported_versions"] = dict(version_profiles)
    if map_order:
        ucp_block["map_order"] = {k: list(v) for k, v in map_order.items()}
    doc: dict[str, Any] = {"ucp": ucp_block}
    if keys:
        doc["keys"] = [dict(k) for k in keys]
    return doc
