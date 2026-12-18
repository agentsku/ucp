"""Checkout/client extension registry, exercised with a toy extension (no AP2 involved)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

import httpx2
import pytest

from ucp.client import ClientExtension, MerchantSession, UCPClient
from ucp.core import ConflictError, RequestContext, UCPError
from ucp.jose import LocalSigner
from ucp.protocol import DEFAULT_AGENT_CAPABILITIES, AgentProfile, AllowlistHostPolicy
from ucp.protocol.operations import input_schema, validate_patch
from ucp.server import (
    Authorizer,
    CheckoutExtension,
    CheckoutRecord,
    KeyRing,
    PaymentPort,
    Shop,
    Signer,
)
from ucp.testing import (
    FakeCatalogPort,
    FakeCheckoutPort,
    FakePaymentPort,
    create_fake_shop,
    fake_payment,
)
from ucp.testing.stores import FakeIdempotencyStore
from ucp.transports.mcp import MCPBinding

LOCK = "com.example.lock"
CTX = RequestContext("https://agent.example")
LOCK_CTX = RequestContext(
    "https://agent.example", negotiated_capabilities=frozendict({LOCK: "2026-08-25"})
)
CREATE = {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}}


class LockExtension:
    """Seals each offer with a token that must be echoed back to complete."""

    def __init__(self, *, name: str = LOCK, field: str = "lock", always: bool = False) -> None:
        self._name, self._field, self._always = name, field, always
        self.authorized: list[str] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def schema(self) -> str:
        """Served from the extension's own namespace authority (example.com)."""
        return "https://example.com/ucp/lock.json"

    @property
    def extends(self) -> str:
        return "dev.ucp.shopping.checkout"

    @property
    def field(self) -> str:
        return self._field

    def validate(self, signer: Signer | None) -> None:
        if signer is None:
            raise ValueError("lock needs a signer")

    def requires(self, ctx: RequestContext) -> bool:
        return self._always or ctx.supports(self._name)

    async def seal(
        self, snapshot: dict[str, Any], *, signer: Signer, ctx: RequestContext
    ) -> tuple[dict[str, Any], str]:
        """The server strips extension fields before sealing."""
        assert self._field not in snapshot
        token = f"tok-{snapshot['id']}-{snapshot['version']}"
        return {"token": token}, f"seal:{token}"

    async def prepare(
        self,
        record: CheckoutRecord,
        patch: dict[str, Any],
        *,
        signer: Signer,
        payment: PaymentPort,
        ctx: RequestContext,
    ) -> Authorizer:
        token = patch.get(self._field, {}).get("token")
        if not token or record.seals.get(self._name) != f"seal:{token}":
            raise UCPError("Lock token required", code=400, reason="mandate_required")

        async def authorize(key: str) -> dict[str, Any]:
            self.authorized.append(key)
            return await payment.authorize(record.snapshot, patch.get("payment", {}), key)

        return authorize

    async def attest(
        self,
        patch: dict[str, Any],
        completed: dict[str, Any] | None,
        *,
        error: UCPError | None,
        signer: Signer,
        ctx: RequestContext,
    ) -> dict[str, Any] | None:
        if error is not None:
            return {"receipt": f"rejected:{error.reason}"}
        assert completed is not None
        return {"receipt": f"completed:{completed['id']}"}


def test_toy_extension_satisfies_the_protocol() -> None:
    assert isinstance(LockExtension(), CheckoutExtension)


async def test_extension_is_advertised_and_seals_every_offer() -> None:
    """Checks, in order:

    - Caller did not negotiate the lock.
    - The lock persists even when a later request does not negotiate it.
    - The extension's wire field is server-owned outside completion.
    - Stale token (from version 1) and missing token are rejected before any state change, each
      carrying the extension's attestation in the error details.
    """
    ext = LockExtension()
    shop = create_fake_shop(extensions=[ext])
    caps = shop.advertised_capabilities()
    assert caps[LOCK] == [
        {
            "version": "2026-08-25",
            "schema": "https://example.com/ucp/lock.json",
            "extends": "dev.ucp.shopping.checkout",
        }
    ]
    assert caps["dev.ucp.shopping.checkout"][0]["schema"] == (
        "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json"
    )
    assert LOCK in (await shop.profile_document())["ucp"]["capabilities"]
    assert shop.extension_fields() == frozenset({"lock"})

    plain = await shop.handle_operation("create_checkout", CREATE, CTX)
    assert "lock" not in plain

    created = await shop.handle_operation("create_checkout", CREATE, LOCK_CTX)
    assert created["lock"] == {"token": f"tok-{created['id']}-1"}
    updated = await shop.handle_operation(
        "update_checkout",
        {"id": created["id"], "checkout": {"line_items": CREATE["checkout"]["line_items"]}},
        CTX,
    )
    assert updated["lock"] == {"token": f"tok-{created['id']}-2"}

    with pytest.raises(UCPError) as err:
        await shop.handle_operation(
            "update_checkout", {"id": created["id"], "checkout": {"lock": {"token": "x"}}}, CTX
        )
    assert err.value.reason == "invalid_request"

    for patch in [{"lock": {"token": created["lock"]["token"]}}, {}]:
        with pytest.raises(UCPError, match="Lock token required") as rejected:
            await shop.handle_operation(
                "complete_checkout",
                {"id": created["id"], "checkout": {**patch, "payment": fake_payment()}},
                CTX,
            )
        assert rejected.value.details == {"lock": {"receipt": "rejected:mandate_required"}}
    assert ext.authorized == []

    done = await shop.handle_operation(
        "complete_checkout",
        {"id": created["id"], "checkout": {"lock": updated["lock"], "payment": fake_payment()}},
        CTX,
    )
    assert done["status"] == "completed"
    assert done["lock"] == {"receipt": f"completed:{created['id']}"}
    assert len(ext.authorized) == 1
    assert shop.ports.checkout is not None
    record = await shop.ports.checkout.load(created["id"], CTX)
    assert record.locked == frozenset({LOCK}) and not record.seals


async def test_locked_checkout_fails_closed_without_its_extension() -> None:
    """Without the extension its wire field is an unknown extension field: it passes request
    validation, but the security lock still refuses to complete (PROTO-05, fail closed).
    """
    first = create_fake_shop(extensions=[LockExtension(always=True)])
    created = await first.handle_operation("create_checkout", CREATE, CTX)
    restarted = Shop(
        checkout=first.ports.checkout, payment=first.ports.payment, keys=first.ports.keys
    )
    with pytest.raises(UCPError) as err:
        await restarted.handle_operation(
            "complete_checkout", {"id": created["id"], "checkout": {"payment": fake_payment()}}, CTX
        )
    assert err.value.http_status == 503 and err.value.reason == "extension_unavailable"
    with pytest.raises(UCPError) as err:
        await restarted.handle_operation(
            "complete_checkout",
            {"id": created["id"], "checkout": {"lock": {}, "payment": fake_payment()}},
            CTX,
        )
    assert err.value.reason == "extension_unavailable"


async def test_only_one_extension_may_gate_completion() -> None:
    shop = create_fake_shop(
        extensions=[LockExtension(always=True), LockExtension(name="com.example.b", field="b")]
    )
    created = await shop.handle_operation("create_checkout", CREATE, CTX)
    with pytest.raises(UCPError, match="Only one checkout extension") as err:
        await shop.handle_operation(
            "complete_checkout",
            {"id": created["id"], "checkout": {"lock": created["lock"], "b": {}}},
            CTX,
        )
    assert err.value.http_status == 400


def test_extension_registration_is_validated() -> None:
    """An extension whose parent capability is not served is not advertised."""
    with pytest.raises(ValueError, match="unique"):
        Shop(keys=KeyRing(LocalSigner.generate(kid="k")), extensions=[LockExtension()] * 2)
    with pytest.raises(ValueError, match="unique"):
        Shop(
            keys=KeyRing(LocalSigner.generate(kid="k")),
            extensions=[LockExtension(), LockExtension(name="other")],
        )
    with pytest.raises(ValueError, match="needs a signer"):
        Shop(extensions=[LockExtension()])
    catalog_only = Shop(
        catalog=FakeCatalogPort(),
        keys=KeyRing(LocalSigner.generate(kid="k")),
        extensions=[LockExtension()],
    )
    assert LOCK not in catalog_only.advertised_capabilities()


def test_extension_fields_in_patch_validation_and_tool_schemas() -> None:
    """Checks, in order:

    - A registered extension's field is server-owned outside completion.
    - Unregistered: open.
    """
    fields = frozenset({"lock"})
    body = {"checkout": {"payment": fake_payment(), "lock": {"token": "t"}}}
    assert validate_patch("complete_checkout", body, extension_fields=fields) == {
        "payment": fake_payment(),
        "lock": {"token": "t"},
    }
    with pytest.raises(UCPError, match="server-owned"):
        validate_patch(
            "update_checkout", {"checkout": {"lock": {"token": "t"}}}, extension_fields=fields
        )
    assert validate_patch("complete_checkout", body) == body["checkout"]
    for bad in [{"checkout": {"lock": "not-an-object"}}]:
        with pytest.raises(UCPError) as err:
            validate_patch(
                "complete_checkout",
                bad,
                extension_fields=fields if bad is not body else frozenset(),
            )
        assert err.value.reason == "invalid_request"
    with pytest.raises(UCPError):
        validate_patch("create_checkout", {"checkout": {"lock": {}}}, extension_fields=fields)
    schema = input_schema("complete_checkout", extension_fields=fields)
    assert schema["properties"]["checkout"]["properties"]["lock"] == {"type": "object"}
    assert "lock" not in input_schema("update_checkout", extension_fields=fields)["properties"][
        "checkout"
    ].get("properties", {})

    shop = create_fake_shop(extensions=[LockExtension()])
    binding = MCPBinding(shop.create_pipeline(), "https://shop.example")
    tool = binding.schemas["complete_checkout"]
    assert "lock" in tool["properties"]["checkout"]["properties"]


async def test_create_fake_shop_accepts_custom_ports() -> None:
    payment = FakePaymentPort(mode="pending")
    keys = KeyRing(LocalSigner.generate(kid="custom"))
    shop = create_fake_shop(payment=payment, keys=keys)
    assert shop.ports.payment is payment and shop.ports.keys is keys
    assert create_fake_shop(with_payment=False).ports.payment is None
    catalog = FakeCatalogPort()
    assert Shop(checkout=FakeCheckoutPort(catalog)).extensions == ()


def test_context_and_session_capability_checks() -> None:
    assert LOCK_CTX.supports(LOCK) and not CTX.supports(LOCK)


PROFILE = {
    "ucp": {
        "version": "2026-08-25",
        "services": {
            "dev.ucp.shopping": [
                {
                    "version": "2026-08-25",
                    "transport": "rest",
                    "endpoint": "https://shop.example/ucp",
                }
            ]
        },
        "capabilities": {
            "dev.ucp.shopping.checkout": [{"version": "2026-08-25"}],
            LOCK: [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}],
        },
        "payment_handlers": {},
    }
}
CHECKOUT = {
    "id": "chk-1",
    "status": "ready_for_complete",
    "currency": "USD",
    "line_items": [
        {
            "id": "li-1",
            "item": {"id": "sku-1", "title": "Mug", "price": 1000},
            "quantity": 1,
            "totals": [{"type": "subtotal", "amount": 1000}],
        }
    ],
    "totals": [{"type": "subtotal", "amount": 1000}, {"type": "total", "amount": 1000}],
    "links": [],
    "ucp": {"version": "2026-08-25", "capabilities": {}, "payment_handlers": {}},
    "lock": {"token": "tok"},
}


class RecordingExtension:
    def __init__(self, failures: list[str | None]) -> None:
        self.failures = list(failures)
        self.calls: list[tuple[str, int]] = []

    @property
    def name(self) -> str:
        return LOCK

    @property
    def schema(self) -> str:
        """Served from the extension's own namespace authority (example.com)."""
        return "https://example.com/ucp/lock.json"

    def verify_response(
        self,
        operation: str,
        raw: Mapping[str, Any],
        signing_keys: Sequence[Mapping[str, Any]],
    ) -> None:
        self.calls.append((operation, len(signing_keys)))
        reason = self.failures.pop(0) if self.failures else None
        if reason is not None:
            raise UCPError("extension rejected response", reason=reason)


def _handler(hits: dict[str, int], bodies: list[dict]):
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/.well-known/ucp":
            hits["profile"] = hits.get("profile", 0) + 1
            return httpx2.Response(200, json=PROFILE)
        if request.content:
            bodies.append(json.loads(request.content))
        return httpx2.Response(200, json=CHECKOUT)

    return handler


async def test_client_extension_verifies_responses_and_refreshes_keys_once() -> None:
    """One forced refresh after key_not_found."""
    hits: dict[str, int] = {}
    bodies: list[dict] = []
    ext = RecordingExtension(["key_not_found", None])
    assert isinstance(ext, ClientExtension)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_handler(hits, bodies))) as http:
        client = UCPClient(
            agent_profile_url="https://agent.example/.well-known/ucp",
            allowed_hosts=["shop.example"],
            http=http,
            extensions=[ext],
        )
        assert client.agent.supported_capabilities == DEFAULT_AGENT_CAPABILITIES | {LOCK}
        session = await client.connect("shop.example")
        assert isinstance(session, MerchantSession)
        assert session.supports(LOCK)
        done = await session.checkouts.complete(
            "chk-1",
            payment=fake_payment("p"),
            extension_fields={"lock": {"token": "tok"}},
            require_capability=LOCK,
        )
        assert done.data.id == "chk-1"
        assert bodies[-1] == {"payment": fake_payment("p"), "lock": {"token": "tok"}}
        assert ext.calls == [("complete_checkout", 0), ("complete_checkout", 0)]
        assert hits["profile"] == 2

        ext.failures = ["signature_invalid"]
        with pytest.raises(UCPError, match="extension rejected"):
            await session.checkouts.get("chk-1")


async def test_client_requires_negotiated_capability() -> None:
    """Checks, in order:

    - Advertised by the merchant .
    - ... agent lacks it.
    """
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_handler({}, []))) as http:
        client = UCPClient(
            agent_profile_url="https://agent.example/.well-known/ucp",
            policy=AllowlistHostPolicy(["shop.example"]),
            agent=AgentProfile(profile_url="https://agent.example/.well-known/ucp"),
            http=http,
        )
        with pytest.raises(UCPError, match=f"did not negotiate {LOCK}"):
            await (await client.connect("shop.example")).checkouts.complete(
                "chk-1", payment=fake_payment(), require_capability=LOCK
            )
        profile = await client.profile("shop.example")
        assert profile.supports(LOCK)
        assert not (await client.connect("shop.example")).supports(LOCK)


async def test_completion_requires_the_persisted_seal() -> None:
    """Extensions verify against the private seal on the record, never the client-visible block."""
    ext = LockExtension(always=True)
    shop = create_fake_shop(extensions=[ext])
    created = await shop.handle_operation("create_checkout", CREATE, CTX)
    assert shop.ports.checkout is not None
    record = await shop.ports.checkout.load(created["id"], CTX)
    await shop.ports.checkout.save(
        replace(record, seals=frozendict()), expected_version=record.snapshot["version"]
    )
    with pytest.raises(UCPError, match="Lock token required"):
        await shop.handle_operation(
            "complete_checkout",
            {"id": created["id"], "checkout": {"lock": created["lock"]}},
            CTX,
        )
    with pytest.raises(ConflictError):
        await shop.handle_operation(
            "update_checkout", {"id": created["id"], "checkout": {"version": 99}}, CTX
        )


async def test_attestation_crosses_the_rest_wire_and_skips_pending_payments() -> None:
    """Checks, in order:

    - The extension block rides beside `messages` in the error body and back into UCPError.
    - A pending authorization is not an outcome yet: nothing is attested.
    """
    from ucp.server import RequestPipeline
    from ucp.testing import FakeAgentIdentity, StaticProfileFetcher
    from ucp.transports import rest

    agent = FakeAgentIdentity.create()
    shop = create_fake_shop(extensions=[LockExtension(always=True)])
    fetcher = StaticProfileFetcher({agent.profile_url: agent.profile_document()})
    app = rest.create_app(
        shop,
        pipeline=RequestPipeline(shop, profile_fetcher=fetcher, idempotency=FakeIdempotencyStore()),
    )
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        client = UCPClient(agent_profile_url=agent.profile_url, http=http, signer=agent.key)
        created = await (await client.connect("shop.example")).call_tool("create_checkout", CREATE)
        with pytest.raises(UCPError) as rejected:
            await (await client.connect("shop.example")).call_tool(
                "complete_checkout", {"id": created["id"], "checkout": {}}
            )
    assert rejected.value.http_status == 400
    assert rejected.value.details == {"lock": {"receipt": "rejected:mandate_required"}}

    pending = create_fake_shop(payment_mode="pending", extensions=[LockExtension(always=True)])
    offer = await pending.handle_operation("create_checkout", CREATE, CTX)
    result = await pending.handle_operation(
        "complete_checkout",
        {"id": offer["id"], "checkout": {"lock": offer["lock"], "payment": fake_payment()}},
        CTX,
    )
    assert result["status"] == "complete_in_progress" and "lock" not in result


def test_error_details_cannot_override_the_envelope() -> None:
    for key in ("messages", "status", "ucp"):
        with pytest.raises(ValueError, match="envelope"):
            UCPError("x", details={key: 1})
    assert UCPError("x").details == {}
