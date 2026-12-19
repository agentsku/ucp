"""The checkout capability: offers, state changes, payment and the orders completion creates.

`CheckoutRecords` owns a checkout's persisted lifecycle (sealing offers, transitions, orders);
`CheckoutFlow` routes the five checkout operations and runs completion through payment and at most
one gating extension. Both read the shared `ShopPorts`.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from ucp_sdk.models import Order as WireOrder

from ucp.core.clock import Clock
from ucp.core.context import RequestContext
from ucp.core.errors import ConflictError, IllegalTransitionError, UCPError
from ucp.core.ids import new_id
from ucp.protocol.checkout import (
    checkout_expired,
    guard_checkout_mutable,
    handoff_checkout,
    payment_total,
    transition,
    verify_totals_unchanged,
)
from ucp.protocol.operations import validate_patch
from ucp.server.extensions import Authorizer, CheckoutExtension
from ucp.server.ports import CheckoutPort, CheckoutRecord, OutboxEvent, PaymentPort
from ucp.server.profile import CHECKOUT
from ucp.server.shop_ports import ShopPorts, require

log = logging.getLogger(__name__)

type Envelope = Callable[[str, RequestContext, Any], dict[str, Any]]
"""Builds a response's `ucp` envelope: (root capability, caller, existing block)."""

_BY_ID = frozenset({"get_checkout", "update_checkout", "cancel_checkout", "complete_checkout"})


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


@dataclass(frozen=True, slots=True)
class CheckoutSettings:
    """How checkouts behave: completion on or off, and the hand-off page used without payment."""

    complete_enabled: bool = True
    handoff_base_url: str | None = None


class CheckoutRecords:
    """A checkout's persisted lifecycle: sealed offer versions, status transitions, declines,
    and the order and webhook a completed checkout produces."""

    def __init__(
        self,
        ports: ShopPorts,
        *,
        extensions: Sequence[CheckoutExtension],
        envelope: Envelope,
        clock: Clock,
        settings: Callable[[], CheckoutSettings],
    ) -> None:
        """Persist through `ports.checkout`; `settings` is read at each offer."""
        self._ports = ports
        self._extensions = tuple(extensions)
        self._envelope = envelope
        self._clock = clock
        self._settings = settings

    @property
    def extension_fields(self) -> frozenset[str]:
        """Checkout wire fields owned by registered extensions."""
        return frozenset(ext.field for ext in self._extensions)

    def strip_extensions(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        """`snapshot` without extension-owned fields (they are re-sealed on every offer)."""
        for name in self.extension_fields:
            snapshot.pop(name, None)
        return snapshot

    async def offer(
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
        snapshot = self.strip_extensions({**snapshot, "version": (version or 0) + 1})
        snapshot["ucp"] = self._envelope(CHECKOUT, owner, snapshot.get("ucp"))
        handoff = self._settings().handoff_base_url
        if self._ports.payment is None and handoff:
            snapshot = handoff_checkout(snapshot, continue_url=f"{handoff.rstrip('/')}/{cid}")
        seals: dict[str, str] = {}
        for ext in self._extensions:
            if ext.name in required:
                signer = require(self._ports.keys, ext.name)
                block, seals[ext.name] = await ext.seal(snapshot, signer=signer, ctx=owner)
                snapshot[ext.field] = block
        record = CheckoutRecord(
            owner, snapshot, payment_total(snapshot), locked=required, seals=frozendict(seals)
        )
        await port.save(record, expected_version=version)
        return snapshot

    async def transition(
        self, port: CheckoutPort, record: CheckoutRecord, status: str
    ) -> CheckoutRecord:
        """`record` moved to `status` and saved, its seals cleared (every change re-seals)."""
        old = record.snapshot
        snapshot = {
            **old,
            "status": transition(old["status"], status),
            "version": old["version"] + 1,
        }
        self.strip_extensions(snapshot)
        if record.pending_order:
            snapshot["order"] = {
                "id": record.pending_order["id"],
                "permalink_url": record.pending_order["permalink_url"],
            }
        updated = replace(record, snapshot=snapshot, seals=frozendict())
        await port.save(updated, expected_version=old["version"])
        return updated

    async def decline(self, port: CheckoutPort, record: CheckoutRecord) -> dict[str, Any]:
        """Roll a declined attempt back to `incomplete`, then re-price and re-seal it (BUG-08).

        The fresh offer carries new extension seals (for example a newly signed offer and nonce),
        so the buyer can retry with another instrument without an extra update, and a consumed
        authorization can never be replayed. If re-pricing fails the checkout stays
        `incomplete`.
        """
        rolled = await self.transition(port, record, "incomplete")
        try:
            snapshot = await port.price({}, rolled.owner, rolled.snapshot)
            transition(rolled.snapshot["status"], snapshot["status"])
            return await self.offer(
                port, snapshot, rolled.owner, rolled.locked, rolled.snapshot["version"]
            )
        except UCPError, IllegalTransitionError:
            log.warning("Could not re-offer a declined checkout")
            return rolled.snapshot

    async def finish(self, port: CheckoutPort, record: CheckoutRecord) -> dict[str, Any]:
        """Complete the checkout, creating its order when an order port is configured."""
        completed = await self.transition(
            port, replace(record, pending_order=self._order(record)), "completed"
        )
        return await self.publish(port, completed)

    def _order(self, record: CheckoutRecord) -> dict[str, Any] | None:
        """The order a completed checkout becomes, validated against the official model."""
        orders = self._ports.order
        if orders is None:
            return None
        snapshot = record.snapshot
        order = {
            k: snapshot[k] for k in ("ucp", "currency", "line_items", "totals") if k in snapshot
        }
        oid = new_id("ord_")
        order.update(
            id=oid,
            checkout_id=snapshot["id"],
            permalink_url=orders.permalink(oid, record.owner),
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
        return order

    async def publish(self, port: CheckoutPort, record: CheckoutRecord) -> dict[str, Any]:
        """Store the order and enqueue its webhook, then clear the pending order.

        The snapshot keeps the pending order for reconciliation until both idempotent writes
        succeed.
        """
        order = record.pending_order
        if order:
            await require(self._ports.order, "Order").put(order, record.owner)
            outbox = self._ports.outbox
            if outbox and record.owner.webhook_url:
                await outbox.enqueue(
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


class CheckoutFlow:
    """Routes checkout operations and runs completion: payment through the `PaymentPort`, gated
    by at most one extension, never charging twice."""

    def __init__(
        self,
        ports: ShopPorts,
        records: CheckoutRecords,
        *,
        extensions: Sequence[CheckoutExtension],
        clock: Clock,
        settings: Callable[[], CheckoutSettings],
    ) -> None:
        """Run checkouts on `ports` and `records`; `settings` is read at each completion."""
        self._ports = ports
        self._records = records
        self._extensions = tuple(extensions)
        self._clock = clock
        self._settings = settings

    async def handle(
        self, operation: str, payload: dict[str, Any], ctx: RequestContext
    ) -> dict[str, Any]:
        """Route a checkout operation after loading the caller's record.

        Completing a checkout stuck in `complete_in_progress` (for example after a gateway timeout)
        reconciles the recorded attempt through the provider instead of failing with "not ready",
        and never charges twice (BUG-08).
        """
        port = require(self._ports.checkout, "Checkout")
        required = frozenset(ext.name for ext in self._extensions if ext.requires(ctx))
        if operation == "create_checkout":
            snapshot = await port.price(validate_patch(operation, payload), ctx)
            return await self._records.offer(port, snapshot, ctx, required, None)
        if operation not in _BY_ID or not payload.get("id"):
            raise UCPError("Invalid checkout operation", code=400)
        cid = str(payload["id"])
        record = await port.load(cid, ctx)
        existing = record.snapshot
        if operation == "get_checkout":
            return existing
        if operation == "complete_checkout" and existing["status"] == "complete_in_progress":
            return await self.reconcile(cid, ctx)
        guard_checkout_mutable(existing["status"])
        version = existing["version"]
        patch = (
            validate_patch(operation, payload, extension_fields=self._records.extension_fields)
            if operation != "cancel_checkout"
            else {}
        )
        if patch.pop("version", version) != version:
            raise ConflictError("Checkout version mismatch", reason="version_conflict")
        if operation == "cancel_checkout":
            return (await self._records.transition(port, record, "canceled")).snapshot
        if operation == "update_checkout":
            return await self._update(port, record, patch, ctx, required | record.locked, version)
        return await self._complete(port, record, patch, ctx, required)

    async def _update(
        self,
        port: CheckoutPort,
        record: CheckoutRecord,
        patch: dict[str, Any],
        ctx: RequestContext,
        locked: frozenset[str],
        version: int,
    ) -> dict[str, Any]:
        """Re-price the checkout with `patch` and offer the new version."""
        existing = record.snapshot
        updated = await port.price(patch, ctx, existing)
        if updated.get("id") != existing["id"]:
            raise UCPError("Checkout identity changed", code=500)
        transition(existing["status"], updated["status"])
        return await self._records.offer(port, updated, record.owner, locked, version)

    async def _complete(
        self,
        port: CheckoutPort,
        record: CheckoutRecord,
        patch: dict[str, Any],
        ctx: RequestContext,
        required: frozenset[str],
    ) -> dict[str, Any]:
        """Authorize payment for a ready checkout through at most one gating extension.

        Fails closed: a security-locked checkout never completes without its registered extension.
        """
        existing = record.snapshot
        settings = self._settings()
        if not settings.complete_enabled:
            raise UCPError("Checkout completion disabled", code=503, reason="checkout_disabled")
        payment = self._ports.payment
        if payment is None:
            if settings.handoff_base_url and existing.get("continue_url"):
                return existing
            raise UCPError("No payment provider configured", code=503, reason="checkout_disabled")
        if existing["status"] != "ready_for_complete" or record.approved_total is None:
            raise ConflictError("Checkout is not ready for payment")
        verify_totals_unchanged(record.approved_total, payment_total(existing))
        gate = self._gate(record, patch, required)
        if gate is None:
            return await self._authorize(port, record, payment, patch, None)
        return await self._complete_gated(port, record, payment, patch, ctx, gate)

    def _gate(
        self, record: CheckoutRecord, patch: dict[str, Any], required: frozenset[str]
    ) -> CheckoutExtension | None:
        """The one extension gating this completion, if any (SEC: fail closed)."""
        registered = {ext.name for ext in self._extensions}
        if missing := record.locked - registered:
            raise UCPError(
                f"Checkout is locked by unavailable extension(s): {sorted(missing)}",
                code=503,
                reason="extension_unavailable",
            )
        gating = [
            ext
            for ext in self._extensions
            if ext.name in record.locked or ext.name in required or ext.field in patch
        ]
        if len(gating) > 1:
            raise UCPError(
                "Only one checkout extension may gate completion",
                code=400,
                reason="invalid_request",
            )
        return gating[0] if gating else None

    async def _complete_gated(
        self,
        port: CheckoutPort,
        record: CheckoutRecord,
        payment: PaymentPort,
        patch: dict[str, Any],
        ctx: RequestContext,
        ext: CheckoutExtension,
    ) -> dict[str, Any]:
        """Complete through `ext`, which authorizes the payment and attests the outcome."""
        signer = require(self._ports.keys, ext.name)
        try:
            authorizer = await ext.prepare(record, patch, signer=signer, payment=payment, ctx=ctx)
            result = await self._authorize(port, record, payment, patch, authorizer)
        except UCPError as exc:
            block = await ext.attest(patch, None, error=exc, signer=signer, ctx=ctx)
            if block is not None:
                exc.details[ext.field] = block
            raise
        if result.get("status") != "completed":
            return result
        block = await ext.attest(patch, result, error=None, signer=signer, ctx=ctx)
        return result if block is None else {**result, ext.field: block}

    async def _authorize(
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
        pending = await self._records.transition(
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
                await self._records.decline(port, pending)
            raise
        if result.get("status") in ("failed", "declined"):
            await self._records.decline(port, pending)
            raise UCPError("Payment declined", code=402, reason="payment_declined")
        if result.get("status") != "authorized":
            return pending.snapshot
        return await self._records.finish(port, pending)

    async def reconcile(
        self, checkout_id: str, ctx: RequestContext | None = None
    ) -> dict[str, Any]:
        """Settle a checkout whose payment outcome is unknown; trusted workers may omit `ctx` to
        act as the recorded owner."""
        port = require(self._ports.checkout, "Checkout")
        record = await port.load(checkout_id, ctx)
        if record.snapshot["status"] != "complete_in_progress":
            return await self._records.publish(port, record)
        if record.approved_total is None:
            raise ConflictError("Missing approved checkout total", reason="price_changed")
        verify_totals_unchanged(record.approved_total, payment_total(record.snapshot))
        payment = self._ports.payment
        if not record.payment_key or not payment:
            raise UCPError("Missing payment reference or provider", code=503)
        status = (await payment.status(record.payment_key)).get("status")
        if status == "authorized":
            return await self._records.finish(port, record)
        if status in ("failed", "declined"):
            return await self._records.decline(port, record)
        return record.snapshot
