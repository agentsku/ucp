"""What a merchant server publishes about itself: its capabilities, `/.well-known/ucp`, and the
`ucp` envelope of each response."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from ucp.core.context import RequestContext
from ucp.jose import published_jwks
from ucp.protocol.discovery import build_ucp_profile, canonical_entity_urls, namespace_authority_ok
from ucp.protocol.versions import COMMON_SERVICE, DEFAULT_UCP_VERSION, SHOPPING_SERVICE
from ucp.server.extensions import CheckoutExtension
from ucp.server.shop_ports import ShopPorts
from ucp.transports.embedded import embedded_service_entry

CHECKOUT = "dev.ucp.shopping.checkout"

_PORT_CAPABILITIES = (
    ("dev.ucp.shopping.catalog", "catalog"),
    ("dev.ucp.shopping.cart", "cart"),
    ("dev.ucp.shopping.checkout", "checkout"),
    ("dev.ucp.shopping.order", "order"),
    ("dev.ucp.common.location.search", "location"),
    ("dev.ucp.common.location.lookup", "location"),
    ("dev.ucp.common.ask", "ask"),
)
"""Each capability a port backs, by the `ShopPorts` field that holds it."""


def extension_urls(ext: CheckoutExtension) -> Callable[[str], dict[str, str]]:
    """Per-version `spec`/`schema` URLs: declared by the extension, else canonical ucp.dev."""
    schema = getattr(ext, "schema", None)
    if schema is not None:
        if not namespace_authority_ok(ext.name, schema):
            raise ValueError(f"Extension {ext.name} schema must be served from its namespace")
        spec = getattr(ext, "spec", None)
        urls = {"schema": schema, **({"spec": spec} if spec else {})}
        return lambda _version: dict(urls)
    try:
        canonical_entity_urls(ext.name, DEFAULT_UCP_VERSION)
    except ValueError as exc:
        raise ValueError(f"Extension {ext.name} must declare a `schema` URL") from exc
    return lambda version: canonical_entity_urls(ext.name, version)


def _parents(entries: Sequence[Mapping[str, Any]]) -> set[str]:
    """The capabilities the advertised `entries` extend."""
    parents: set[str] = set()
    for entry in entries:
        ext = entry.get("extends")
        parents.update([ext] if isinstance(ext, str) else ext or ())
    return parents


def _transport_entries(
    versions: Sequence[str], mcp_endpoint: str | None, rest_endpoint: str | None
) -> list[dict[str, Any]]:
    """The shopping service's MCP and REST bindings for each version."""
    entries: list[dict[str, Any]] = []
    for v in versions:
        spec = f"https://ucp.dev/{v}/specification/overview/"
        for transport, endpoint, schema in (
            ("mcp", mcp_endpoint, "mcp.openrpc.json"),
            ("rest", rest_endpoint, "rest.openapi.json"),
        ):
            if endpoint:
                entries.append(
                    {
                        "version": v,
                        "spec": spec,
                        "schema": f"https://ucp.dev/{v}/services/shopping/{schema}",
                        "transport": transport,
                        "endpoint": endpoint,
                    }
                )
    return entries


class ProfilePublisher:
    """Builds the merchant's profile and response envelopes from its configured ports, versions
    and extensions: only capabilities backed by a port are advertised."""

    def __init__(
        self,
        ports: ShopPorts,
        *,
        base_profile: Mapping[str, Any],
        supported_versions: Sequence[str],
        extensions: Sequence[CheckoutExtension],
        version_profiles: Mapping[str, str],
        embedded_delegate: tuple[str, ...] | None,
    ) -> None:
        """Publish for `ports`; `embedded_delegate` None turns embedded checkout off."""
        self._ports = ports
        self._base = dict(base_profile)
        self.supported_versions = tuple(supported_versions)
        self._extensions = tuple(extensions)
        self._extension_urls = {ext.name: extension_urls(ext) for ext in extensions}
        self.version_profiles = dict(version_profiles)
        self.embedded_delegate = embedded_delegate

    @property
    def payment_handlers(self) -> dict[str, Any]:
        """The payment handlers the base profile declares."""
        return dict((self._base.get("ucp") or {}).get("payment_handlers") or {})

    def capabilities(self) -> dict[str, list[dict[str, Any]]]:
        """Only advertise capabilities backed by a configured port, and extensions of them."""
        caps: dict[str, list[dict[str, Any]]] = {}
        for name, field in _PORT_CAPABILITIES:
            if getattr(self._ports, field) is not None:
                caps[name] = [
                    {"version": v, **canonical_entity_urls(name, v)}
                    for v in self.supported_versions
                ]
        for ext in self._extensions:
            if ext.extends in caps:
                caps[ext.name] = [
                    {"version": v, **self._extension_urls[ext.name](v), "extends": ext.extends}
                    for v in self.supported_versions
                ]
        return caps

    async def document(
        self, *, mcp_endpoint: str | None = None, rest_endpoint: str | None = None
    ) -> dict[str, Any]:
        """The live `/.well-known/ucp` JSON including public JWKs.

        Location and Ask are advertised under the `dev.ucp.common` service on the same endpoints.
        """
        ucp_meta = self._base.get("ucp") or {}
        services: dict[str, Any] = dict(ucp_meta.get("services") or {})
        if mcp_endpoint or rest_endpoint:
            entries = _transport_entries(self.supported_versions, mcp_endpoint, rest_endpoint)
            if self.embedded_delegate is not None:
                entries += [embedded_service_entry(v) for v in self.supported_versions]
            services[SHOPPING_SERVICE] = entries
            if self._ports.location is not None or self._ports.ask is not None:
                services[COMMON_SERVICE] = [
                    {**e, "schema": e["schema"].replace("/services/shopping/", "/services/common/")}
                    for e in entries
                ]
        keys = self._ports.keys
        return build_ucp_profile(
            version=self.supported_versions[0] if self.supported_versions else DEFAULT_UCP_VERSION,
            version_profiles=self.version_profiles,
            services=services,
            capabilities=self.capabilities(),
            payment_handlers=ucp_meta.get("payment_handlers"),
            keys=published_jwks(keys) if keys is not None else [],
        )

    def envelope(self, root: str, ctx: RequestContext, existing: Any = None) -> dict[str, Any]:
        """PROTO-01 response envelope: the protocol version and only the active capabilities
        relevant to the response (`root` plus negotiated extensions of it).

        With no negotiated capabilities (development without a profile fetcher) the shop's
        own advertised capabilities stand in. Checkout envelopes also name the payment handlers
        on offer and, when embedded checkout is enabled, the per-session ECP binding.
        """
        offered = self.capabilities()
        active = dict(ctx.negotiated_capabilities) or {
            k: v[0]["version"] for k, v in offered.items()
        }
        relevant = {
            name: [{"version": version}]
            for name, version in active.items()
            if name == root or root in _parents(offered.get(name, ()))
        }
        block = dict(existing) if isinstance(existing, Mapping) else {}
        block.pop("status", None)
        if root == CHECKOUT:
            block.setdefault("payment_handlers", self.payment_handlers)
            if self.embedded_delegate is not None:
                block["services"] = {
                    SHOPPING_SERVICE: [
                        embedded_service_entry(
                            ctx.protocol_version, delegate=self.embedded_delegate
                        )
                    ]
                }
        return {**block, "version": ctx.protocol_version, "capabilities": relevant}
