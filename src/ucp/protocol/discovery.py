"""UCP /.well-known/ucp discovery and bidirectional capability negotiation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast, get_args

from ucp.core.errors import UCPError
from ucp.core.types import freeze_mapping
from ucp.protocol.models import PaymentHandler
from ucp.protocol.policy import HostPolicy
from ucp.protocol.versions import DEFAULT_UCP_VERSION, SHOPPING_SERVICE

type TransportKind = Literal["mcp", "rest", "a2a", "embedded"]
_TRANSPORTS: frozenset[str] = frozenset(get_args(TransportKind.__value__))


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
        wanted = {e["version"] for e in platform.get(name, []) if "version" in e}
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
                if isinstance(item, dict)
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
            if isinstance(item, dict) and item.get("id"):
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

    raw_keys = data.get("keys") or data.get("signing_keys") or ucp.get("signing_keys") or []
    signing_keys = tuple(
        freeze_mapping(k)
        for k in (raw_keys if isinstance(raw_keys, list) else [])
        if isinstance(k, dict)
    )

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
    supported_versions: Sequence[str] | None = None,
    services: Mapping[str, Any],
    capabilities: Mapping[str, Sequence[Mapping[str, Any]]],
    payment_handlers: Mapping[str, Any] | None = None,
    keys: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build a `/.well-known/ucp` profile document for a shop."""
    ucp_block: dict[str, Any] = {
        "version": version,
        "services": dict(services),
        "capabilities": {k: [dict(item) for item in v] for k, v in capabilities.items()},
    }
    if supported_versions:
        ucp_block["supported_versions"] = list(supported_versions)
    if payment_handlers:
        ucp_block["payment_handlers"] = dict(payment_handlers)
    doc: dict[str, Any] = {"ucp": ucp_block}
    if keys:
        doc["keys"] = [dict(k) for k in keys]
    return doc
