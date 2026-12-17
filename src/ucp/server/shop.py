"""MerchantServer facade orchestrating ports, ownership checks, state guards, extensions, and payments."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from ucp_sdk.models import Order as WireOrder

from ucp.core.clock import Clock, SystemClock
from ucp.core.context import RequestContext
from ucp.core.errors import ConflictError, IllegalTransitionError, UCPError
from ucp.core.ids import new_id
from ucp.jose import Signer, published_jwks
from ucp.protocol.checkout import (
    checkout_expired,
    guard_checkout_mutable,
    handoff_checkout,
    payment_total,
    transition,
    verify_totals_unchanged,
)
from ucp.protocol.discovery import (
    build_ucp_profile,
    canonical_entity_urls,
    namespace_authority_ok,
)
from ucp.protocol.operations import validate_patch, validate_read
from ucp.protocol.versions import COMMON_SERVICE, DEFAULT_UCP_VERSION, SHOPPING_SERVICE
from ucp.server.extensions import Authorizer, CheckoutExtension
from ucp.server.ports import (
    AskPort,
    AuditStore,
    CartPort,
    CatalogPort,
    CheckoutPort,
    CheckoutRecord,
    IdempotencyStore,
    LocationPort,
    OrderPort,
    OutboxEvent,
    OutboxStore,
    PaymentPort,
    ProfileFetcher,
    RateLimiter,
)
from ucp.transports.embedded import delegation_method, embedded_service_entry

if TYPE_CHECKING:
    from ucp.server.pipeline import PipelineConfig, RequestPipeline
    from ucp.transports._asgi import ASGIApp


def _extension_urls(ext: CheckoutExtension) -> Callable[[str], dict[str, str]]:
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


CHECKOUT = "dev.ucp.shopping.checkout"


def selected_instrument(payment: Any) -> dict[str, Any]:
    """The instrument to charge: the one marked `selected: true`, or the only one (PROTO-04)."""
    instruments = payment.get("instruments") if isinstance(payment, Mapping) else None
    if not isinstance(instruments, list) or not instruments:
        raise UCPError("Payment instruments are required", code=400, reason="invalid_request")
    chosen = [i for i in instruments if isinstance(i, dict) and i.get("selected") is True]
    if len(chosen) == 1:
        return chosen[0]
    if not chosen and len(instruments) == 1 and isinstance(instruments[0], dict):
        return instruments[0]
    raise UCPError("Select exactly one payment instrument", code=400, reason="invalid_request")


def _parents(entries: Sequence[Mapping[str, Any]]) -> set[str]:
    parents: set[str] = set()
    for entry in entries:
        ext = entry.get("extends")
        parents.update([ext] if isinstance(ext, str) else ext or ())
    return parents


def _require_port[P](port: P | None, capability: str) -> P:
    if port is None:
        raise UCPError(f"{capability} capability is not enabled", code=404, reason="unsupported")
    return port


class MerchantServer:
    """Hexagonal merchant server wiring capability ports, profile publication, and invariants.

    `embedded_delegate=None` disables the Embedded Checkout Protocol; a sequence (possibly empty)
    offers it, with the delegations each session allows in `config.delegate` (PROTO-15).
    """

    def __init__(
        self,
        *,
        profile: Mapping[str, Any] | None = None,
        catalog: CatalogPort | None = None,
        cart: CartPort | None = None,
        checkout: CheckoutPort | None = None,
        order: OrderPort | None = None,
        location: LocationPort | None = None,
        ask: AskPort | None = None,
        payment: PaymentPort | None = None,
        signer: Signer | None = None,
        keys: Signer | None = None,
        outbox: OutboxStore | None = None,
        clock: Clock | None = None,
        supported_versions: Sequence[str] = (DEFAULT_UCP_VERSION,),
        extensions: Sequence[CheckoutExtension] = (),
        complete_checkout_enabled: bool = True,
        handoff_base_url: str | None = None,
        version_profiles: Mapping[str, str] | None = None,
        embedded_delegate: Sequence[str] | None = None,
    ) -> None:
        resolved_keys = signer if signer is not None else keys
        self._base_profile = dict(profile) if profile is not None else {}
        self.catalog = catalog
        self.cart = cart
        self.checkout = checkout
        self.order = order
        self.location = location
        self.ask = ask
        self.payment = payment
        self.keys: Signer | None = resolved_keys
        self.outbox = outbox
        self._clock = clock or SystemClock()
        self.supported_versions = tuple(supported_versions)
        names = [ext.name for ext in extensions]
        fields = [ext.field for ext in extensions]
        if len(set(names)) != len(names) or len(set(fields)) != len(fields):
            raise ValueError("Checkout extensions must have unique names and wire fields")
        for ext in extensions:
            ext.validate(resolved_keys)
        self.extensions: tuple[CheckoutExtension, ...] = tuple(extensions)
        self.complete_checkout_enabled = complete_checkout_enabled
        self.handoff_base_url = handoff_base_url
        self.version_profiles = dict(version_profiles or {})
        self.embedded_delegate = None if embedded_delegate is None else tuple(embedded_delegate)
        for name in self.embedded_delegate or ():
            delegation_method(name)
        self._extension_urls = {ext.name: _extension_urls(ext) for ext in extensions}

    @property
    def signer(self) -> Signer | None:
        """Return the configured merchant `Signer`."""
        return self.keys

    @signer.setter
    def signer(self, value: Signer | None) -> None:
        self.keys = value

    def create_pipeline(
        self,
        *,
        config: PipelineConfig | None = None,
        idempotency: IdempotencyStore | None = None,
        audit: AuditStore | None = None,
        profile_fetcher: ProfileFetcher | None = None,
        rate_limiter: RateLimiter | None = None,
    ) -> RequestPipeline:
        """Build a `RequestPipeline` bound to this `MerchantServer`."""
        from ucp.server.pipeline import RequestPipeline

        return RequestPipeline(
            self,
            config=config,
            idempotency=idempotency,
            audit=audit,
            profile_fetcher=profile_fetcher,
            rate_limiter=rate_limiter,
            clock=self._clock,
        )

    def asgi_app(
        self,
        *,
        public_base_url: str = "https://shop.example",
        rest_prefix: str | None = "/ucp",
        mcp_path: str | None = "/mcp",
        pipeline: RequestPipeline | None = None,
        config: PipelineConfig | None = None,
        idempotency: IdempotencyStore | None = None,
        audit: AuditStore | None = None,
        profile_fetcher: ProfileFetcher | None = None,
        rate_limiter: RateLimiter | None = None,
        trusted_proxies: Iterable[str] = (),
    ) -> ASGIApp:
        """Build a zero-dependency ASGI app serving discovery, REST, and/or stateless MCP."""
        from ucp.transports._asgi import create_ucp_asgi_app

        resolved_pipe = pipeline or self.create_pipeline(
            config=config,
            idempotency=idempotency,
            audit=audit,
            profile_fetcher=profile_fetcher,
            rate_limiter=rate_limiter,
        )
        return create_ucp_asgi_app(
            resolved_pipe,
            public_base_url=public_base_url,
            rest_prefix=rest_prefix,
            mcp_path=mcp_path,
            trusted_proxies=trusted_proxies,
        )

    def advertised_capabilities(self) -> dict[str, list[dict[str, Any]]]:
        """Only advertise capabilities backed by a configured port."""
        caps: dict[str, list[dict[str, Any]]] = {}
        for name, port in (
            ("dev.ucp.shopping.catalog", self.catalog),
            ("dev.ucp.shopping.cart", self.cart),
            ("dev.ucp.shopping.checkout", self.checkout),
            ("dev.ucp.shopping.order", self.order),
            ("dev.ucp.common.location.search", self.location),
            ("dev.ucp.common.location.lookup", self.location),
            ("dev.ucp.common.ask", self.ask),
        ):
            if port is not None:
                caps[name] = [
                    {"version": v, **canonical_entity_urls(name, v)}
                    for v in self.supported_versions
                ]
        for ext in self.extensions:
            if ext.extends in caps:
                caps[ext.name] = [
                    {"version": v, **self._extension_urls[ext.name](v), "extends": ext.extends}
                    for v in self.supported_versions
                ]
        return caps

    async def profile_document(
        self,
        *,
        mcp_endpoint: str | None = None,
        rest_endpoint: str | None = None,
    ) -> dict[str, Any]:
        """Build the live `/.well-known/ucp` JSON document including public JWKs.

        Location and Ask are advertised under the `dev.ucp.common` service on the same endpoints.
        """
        ucp_meta = self._base_profile.get("ucp") or {}
        services: dict[str, Any] = dict(ucp_meta.get("services") or {})
        if mcp_endpoint or rest_endpoint:
            entries: list[dict[str, Any]] = []
            for v in self.supported_versions:
                spec = f"https://ucp.dev/{v}/specification/overview/"
                if mcp_endpoint:
                    entries.append(
                        {
                            "version": v,
                            "spec": spec,
                            "schema": f"https://ucp.dev/{v}/services/shopping/mcp.openrpc.json",
                            "transport": "mcp",
                            "endpoint": mcp_endpoint,
                        }
                    )
                if rest_endpoint:
                    entries.append(
                        {
                            "version": v,
                            "spec": spec,
                            "schema": f"https://ucp.dev/{v}/services/shopping/rest.openapi.json",
                            "transport": "rest",
                            "endpoint": rest_endpoint,
                        }
                    )
            if self.embedded_delegate is not None:
                entries += [embedded_service_entry(v) for v in self.supported_versions]
            services[SHOPPING_SERVICE] = entries
            if self.location is not None or self.ask is not None:
                services[COMMON_SERVICE] = [
                    {**e, "schema": e["schema"].replace("/services/shopping/", "/services/common/")}
                    for e in entries
                ]

        jwks = published_jwks(self.keys) if self.keys is not None else []
        return build_ucp_profile(
            version=self.supported_versions[0] if self.supported_versions else DEFAULT_UCP_VERSION,
            version_profiles=self.version_profiles,
            services=services,
            capabilities=self.advertised_capabilities(),
            payment_handlers=ucp_meta.get("payment_handlers"),
            keys=jwks,
        )

    def response_ucp(self, root: str, ctx: RequestContext, existing: Any = None) -> dict[str, Any]:
        """PROTO-01 response envelope: the protocol version and only the active capabilities
        relevant to the response (`root` plus negotiated extensions of it).

        With no negotiated capabilities (development without a profile fetcher) the shop's
        own advertised capabilities stand in.

        Checkout envelopes also name the payment handlers on offer and, when embedded checkout is
        enabled, the per-session ECP binding the spec requires.
        """
        offered = self.advertised_capabilities()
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
            handlers = (self._base_profile.get("ucp") or {}).get("payment_handlers") or {}
            block.setdefault("payment_handlers", dict(handlers))
            if self.embedded_delegate is not None:
                block["services"] = {
                    SHOPPING_SERVICE: [
                        embedded_service_entry(
                            ctx.protocol_version, delegate=self.embedded_delegate
                        )
                    ]
                }
        return {**block, "version": ctx.protocol_version, "capabilities": relevant}

    def extension_fields(self) -> frozenset[str]:
        """Checkout wire fields owned by registered extensions."""
        return frozenset(ext.field for ext in self.extensions)

    def _strip_extensions(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        for name in self.extension_fields():
            snapshot.pop(name, None)
        return snapshot

    async def handle_operation(
        self,
        operation: str,
        payload: dict[str, Any],
        ctx: RequestContext,
    ) -> dict[str, Any]:
        """Dispatch a logical UCP operation to the corresponding port with guards.

        Location and Ask are read-only by contract: their ports receive `ctx.read_only` and must
        not change state.
        """
        if operation.endswith("_checkout"):
            return await self._checkout(operation, payload, ctx)
        match operation:
            case "search_catalog":
                return await _require_port(self.catalog, "Catalog").search(
                    payload.get("catalog") or payload, ctx
                )
            case "lookup_catalog":
                cat = payload.get("catalog") or payload
                return await _require_port(self.catalog, "Catalog").lookup(
                    list(cat.get("ids") or []), ctx
                )
            case "get_product":
                cat_port = _require_port(self.catalog, "Catalog")
                cat = payload.get("catalog") or payload
                pid = str(cat.get("id") or "")
                if not pid:
                    raise UCPError("get_product requires 'id'", code=400, reason="invalid_request")
                return await cat_port.get_product(pid, ctx)

            case "create_cart":
                return await _require_port(self.cart, "Cart").create(
                    validate_patch(operation, payload), ctx
                )
            case "get_cart":
                return await _require_port(self.cart, "Cart").get(str(payload["id"]), ctx)
            case "update_cart":
                return await _require_port(self.cart, "Cart").update(
                    str(payload["id"]), validate_patch(operation, payload), ctx
                )
            case "cancel_cart":
                return await _require_port(self.cart, "Cart").cancel(str(payload["id"]), ctx)

            case "get_order":
                return await _require_port(self.order, "Order").get(str(payload["id"]), ctx)

            case "search_locations":
                return await _require_port(self.location, "Location").search(
                    validate_read(operation, payload), replace(ctx, read_only=True)
                )
            case "lookup_locations":
                return await _require_port(self.location, "Location").lookup(
                    validate_read(operation, payload), replace(ctx, read_only=True)
                )
            case "ask_business":
                return await _require_port(self.ask, "Ask").ask(
                    validate_read(operation, payload), replace(ctx, read_only=True)
                )

            case _:
                raise UCPError(
                    f"Unknown UCP operation: {operation!r}", code=404, reason="unknown_operation"
                )

    async def _checkout(
        self, operation: str, payload: dict[str, Any], ctx: RequestContext
    ) -> dict[str, Any]:
        """Route a checkout operation after loading the caller's record.

        Completing a checkout stuck in `complete_in_progress` (for example after a gateway timeout)
        reconciles the recorded attempt through the provider instead of failing with "not ready",
        and never charges twice (BUG-08).
        """
        port = _require_port(self.checkout, "Checkout")
        required = frozenset(ext.name for ext in self.extensions if ext.requires(ctx))
        if operation == "create_checkout":
            snapshot = await port.price(validate_patch(operation, payload), ctx)
            return await self._offer(port, snapshot, ctx, required, None)
        if operation not in {
            "get_checkout",
            "update_checkout",
            "cancel_checkout",
            "complete_checkout",
        } or not payload.get("id"):
            raise UCPError("Invalid checkout operation", code=400)
        cid = str(payload["id"])
        record = await port.load(cid, ctx)
        existing = record.snapshot
        if operation == "get_checkout":
            return existing
        if operation == "complete_checkout" and existing["status"] == "complete_in_progress":
            return await self.reconcile_checkout(cid, ctx)
        guard_checkout_mutable(existing["status"])
        version = existing["version"]
        patch = (
            validate_patch(operation, payload, extension_fields=self.extension_fields())
            if operation != "cancel_checkout"
            else {}
        )
        if patch.pop("version", version) != version:
            raise ConflictError("Checkout version mismatch", reason="version_conflict")
        if operation == "cancel_checkout":
            return (await self._transition(port, record, "canceled")).snapshot
        if operation == "update_checkout":
            return await self._update_checkout(
                port, cid, record, patch, ctx, required=required, version=version
            )
        return await self._complete_checkout(port, record, patch, ctx, required=required)

    async def _update_checkout(
        self,
        port: CheckoutPort,
        cid: str,
        record: CheckoutRecord,
        patch: dict[str, Any],
        ctx: RequestContext,
        *,
        required: frozenset[str],
        version: int,
    ) -> dict[str, Any]:
        existing = record.snapshot
        updated = await port.price(patch, ctx, existing)
        if updated.get("id") != cid:
            raise UCPError("Checkout identity changed", code=500)
        transition(existing["status"], updated["status"])
        return await self._offer(port, updated, record.owner, record.locked | required, version)

    async def _complete_checkout(
        self,
        port: CheckoutPort,
        record: CheckoutRecord,
        patch: dict[str, Any],
        ctx: RequestContext,
        *,
        required: frozenset[str],
    ) -> dict[str, Any]:
        """Authorize payment for a ready checkout through at most one gating extension.

        Fails closed: a security-locked checkout never completes without its registered extension.
        """
        existing = record.snapshot
        if not self.complete_checkout_enabled:
            raise UCPError("Checkout completion disabled", code=503, reason="checkout_disabled")
        if self.payment is None:
            if self.handoff_base_url and existing.get("continue_url"):
                return existing
            raise UCPError("No payment provider configured", code=503, reason="checkout_disabled")
        if existing["status"] != "ready_for_complete" or record.approved_total is None:
            raise ConflictError("Checkout is not ready for payment")
        verify_totals_unchanged(record.approved_total, payment_total(existing))
        registered = {ext.name for ext in self.extensions}
        if missing := record.locked - registered:
            raise UCPError(
                f"Checkout is locked by unavailable extension(s): {sorted(missing)}",
                code=503,
                reason="extension_unavailable",
            )
        gating = [
            ext
            for ext in self.extensions
            if ext.name in record.locked or ext.name in required or ext.field in patch
        ]
        if len(gating) > 1:
            raise UCPError(
                "Only one checkout extension may gate completion",
                code=400,
                reason="invalid_request",
            )
        if not gating:
            return await self._authorize_and_finish(port, record, self.payment, patch, None)
        ext = gating[0]
        signer = _require_port(self.keys, ext.name)
        try:
            authorizer = await ext.prepare(
                record, patch, signer=signer, payment=self.payment, ctx=ctx
            )
            result = await self._authorize_and_finish(port, record, self.payment, patch, authorizer)
        except UCPError as exc:
            block = await ext.attest(patch, None, error=exc, signer=signer, ctx=ctx)
            if block is not None:
                exc.details[ext.field] = block
            raise
        if result.get("status") != "completed":
            return result
        block = await ext.attest(patch, result, error=None, signer=signer, ctx=ctx)
        return result if block is None else {**result, ext.field: block}

    async def _authorize_and_finish(
        self,
        port: CheckoutPort,
        record: CheckoutRecord,
        provider: PaymentPort,
        patch: dict[str, Any],
        authorizer: Authorizer | None,
    ) -> dict[str, Any]:
        """Charge the checkout and finish it.

        The attempt (payment key) is committed and any extension challenge consumed before the
        provider is called, so a timeout leaves a reconcilable `complete_in_progress` record
        instead of permitting a duplicate payment.
        """
        if checkout_expired(record.snapshot, self._clock.utc_now()):
            raise ConflictError("Checkout has expired", reason="checkout_expired")
        key = new_id("pay_")
        pending = await self._transition(
            port, replace(record, payment_key=key), "complete_in_progress"
        )
        try:
            if authorizer is not None:
                result = await authorizer(key)
            else:
                result = await provider.authorize(
                    record.snapshot, selected_instrument(patch.get("payment")), key
                )
        except TimeoutError:
            return pending.snapshot
        except UCPError as exc:
            if exc.code in (400, 402):
                await self._decline(port, pending)
            raise
        if result.get("status") in ("failed", "declined"):
            await self._decline(port, pending)
            raise UCPError("Payment declined", code=402, reason="payment_declined")
        if result.get("status") != "authorized":
            return pending.snapshot
        return await self._finish(port, pending)

    async def _offer(
        self,
        port: CheckoutPort,
        snapshot: dict[str, Any],
        owner: RequestContext,
        required: frozenset[str],
        version: int | None,
    ) -> dict[str, Any]:
        """Seal and persist a new offer version.

        The `ucp` envelope is part of what extensions sign, so it is final before sealing.
        """
        cid = snapshot.get("id")
        if not cid:
            raise UCPError("Missing checkout ID", code=500)
        snapshot = self._strip_extensions({**snapshot, "version": (version or 0) + 1})
        snapshot["ucp"] = self.response_ucp(CHECKOUT, owner, snapshot.get("ucp"))
        if self.payment is None and self.handoff_base_url:
            snapshot = handoff_checkout(
                snapshot, continue_url=f"{self.handoff_base_url.rstrip('/')}/{cid}"
            )
        seals: dict[str, str] = {}
        for ext in self.extensions:
            if ext.name in required:
                signer = _require_port(self.keys, ext.name)
                block, seals[ext.name] = await ext.seal(snapshot, signer=signer, ctx=owner)
                snapshot[ext.field] = block
        record = CheckoutRecord(
            owner,
            snapshot,
            payment_total(snapshot),
            locked=required,
            seals=frozendict(seals),
        )
        await port.save(record, expected_version=version)
        return snapshot

    async def _decline(self, port: CheckoutPort, record: CheckoutRecord) -> dict[str, Any]:
        """Roll a declined attempt back to `incomplete`, then re-price and re-seal it (BUG-08).

        The fresh offer carries new extension seals (for AP2 a new `merchant_authorization` and
        nonce), so the buyer can retry with another instrument without an extra update, and the
        consumed mandate can never be replayed. If re-pricing fails the checkout stays
        `incomplete`.
        """
        rolled = await self._transition(port, record, "incomplete")
        try:
            snapshot = await port.price({}, rolled.owner, rolled.snapshot)
            transition(rolled.snapshot["status"], snapshot["status"])
            return await self._offer(
                port, snapshot, rolled.owner, rolled.locked, rolled.snapshot["version"]
            )
        except UCPError, IllegalTransitionError:
            logging.getLogger(__name__).warning("Could not re-offer a declined checkout")
            return rolled.snapshot

    async def _transition(
        self, port: CheckoutPort, record: CheckoutRecord, status: str
    ) -> CheckoutRecord:
        old = record.snapshot
        snapshot = {
            **old,
            "status": transition(old["status"], status),
            "version": old["version"] + 1,
        }
        self._strip_extensions(snapshot)
        if record.pending_order:
            snapshot["order"] = {
                "id": record.pending_order["id"],
                "permalink_url": record.pending_order["permalink_url"],
            }
        updated = replace(record, snapshot=snapshot, seals=frozendict())
        await port.save(updated, expected_version=old["version"])
        return updated

    async def _finish(self, port: CheckoutPort, record: CheckoutRecord) -> dict[str, Any]:
        snapshot = record.snapshot
        order = None
        if self.order is not None:
            order = {
                k: snapshot[k] for k in ("ucp", "currency", "line_items", "totals") if k in snapshot
            }
            oid = new_id("ord_")
            order.update(
                id=oid,
                checkout_id=snapshot["id"],
                permalink_url=self.order.permalink(oid, record.owner),
                fulfillment={},
                line_items=[
                    {
                        **line,
                        "quantity": {"total": line["quantity"], "fulfilled": 0},
                        "status": "processing",
                    }
                    for line in snapshot["line_items"]
                ],
            )
            WireOrder.model_validate(order)
        completed = await self._transition(port, replace(record, pending_order=order), "completed")
        return await self._publish(port, completed)

    async def _publish(self, port: CheckoutPort, record: CheckoutRecord) -> dict[str, Any]:
        """Store the order and enqueue its webhook, then clear the pending order.

        The snapshot keeps the pending order for reconciliation until both idempotent writes
        succeed.
        """
        order = record.pending_order
        if order:
            await _require_port(self.order, "Order").put(order, record.owner)
            if self.outbox and record.owner.webhook_url:
                await self.outbox.enqueue(
                    OutboxEvent(
                        event_id=f"evt_{order['id']}",
                        destination_url=record.owner.webhook_url,
                        payload={"event_type": "order.created", "order": order},
                        created_at=self._clock.utc_now().timestamp(),
                    )
                )
            await port.save(
                replace(record, pending_order=None), expected_version=record.snapshot["version"]
            )
        return record.snapshot

    async def reconcile_checkout(
        self, checkout_id: str, ctx: RequestContext | None = None
    ) -> dict[str, Any]:
        """Trusted workers may omit ctx to use the recorded owner."""
        port = _require_port(self.checkout, "Checkout")
        record = await port.load(checkout_id, ctx)
        if record.snapshot["status"] != "complete_in_progress":
            return await self._publish(port, record)
        if record.approved_total is None:
            raise ConflictError("Missing approved checkout total", reason="price_changed")
        verify_totals_unchanged(record.approved_total, payment_total(record.snapshot))
        if not record.payment_key or not self.payment:
            raise UCPError("Missing payment reference or provider", code=503)
        status = (await self.payment.status(record.payment_key)).get("status")
        if status == "authorized":
            return await self._finish(port, record)
        if status in ("failed", "declined"):
            return await self._decline(port, record)
        return record.snapshot


Shop = MerchantServer
