"""Phase 3C: Embedded Checkout Protocol helpers (PROTO-15)."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest
from pydantic import TypeAdapter
from ucp_sdk.models import schemas as official

from ucp.core import RequestContext, UCPError
from ucp.server import Shop
from ucp.testing import FakeCatalogPort, FakeCheckoutPort, FakePaymentPort
from ucp.transports import embedded

CONTINUE = "https://shop.example/checkout/chk_1?lang=en"
CTX = RequestContext("https://agent.example")


def test_launch_url_round_trips_through_the_business_parser():
    """Checks, in order:

    - Stale ec_ params are replaced, others kept.
    - Only offered delegations are accepted; the checkout keeps its own UI for the rest.
    """
    url = embedded.launch_url(
        CONTINUE + "&ec_version=1999-01-01",
        version="2026-08-25",
        delegate=["payment.credential", "window.open"],
        auth="tok",
        color_scheme="dark",
    )
    query = parse_qs(urlsplit(url).query)
    assert query["lang"] == ["en"] and query["ec_version"] == ["2026-08-25"]
    launch = embedded.parse_launch(url, version="2026-08-25", offered=["payment.credential"])
    assert launch == embedded.EmbeddedLaunch(
        version="2026-08-25", delegations=("payment.credential",), auth="tok", color_scheme="dark"
    )
    weird = embedded.parse_launch(
        CONTINUE + "&ec_version=2026-08-25&ec_color_scheme=sepia", version="2026-08-25"
    )
    assert weird.color_scheme is None and weird.delegations == ()


@pytest.mark.parametrize(
    "query",
    ["", "ec_version=2026-01-11", "ec_version=2026-08-25&ec_version=2026-08-25"],
)
def test_parse_launch_rejects_missing_wrong_or_repeated_versions(query):
    with pytest.raises(UCPError):
        embedded.parse_launch(f"https://shop.example/c?{query}", version="2026-08-25")


def test_launch_url_validation():
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        embedded.launch_url(CONTINUE, version="latest")
    with pytest.raises(ValueError, match="https"):
        embedded.launch_url("http://shop.example/c", version="2026-08-25")
    with pytest.raises(ValueError, match="delegation"):
        embedded.launch_url(CONTINUE, version="2026-08-25", delegate=["Payment"])


@pytest.mark.parametrize(
    ("origin", "ok"),
    [
        ("https://shop.example", True),
        ("https://shop.example:443", True),
        ("https://shop.example/", True),
        ("https://evil.example", False),
        ("http://shop.example", False),
        ("https://shop.example.evil.example", False),
        ("https://shop.example/other", False),
        ("null", False),
    ],
)
def test_message_origin_must_match_the_continue_url(origin, ok):
    assert embedded.origin_matches(origin, CONTINUE) is ok


def test_frame_ancestors():
    assert embedded.frame_ancestors(["https://agent.example", "https://app.agent.example:443"]) == (
        "frame-ancestors https://agent.example https://app.agent.example;"
    )
    for bad in [[], ["*"], ["https://agent.example/path"], ["http://agent.example"]]:
        with pytest.raises(ValueError):
            embedded.frame_ancestors(bad)


def test_envelopes_follow_request_and_notification_rules():
    """Checks, in order:

    - A notification carrying an id.
    - A request without one.
    """
    ready = embedded.request("ec.ready", {"delegate": []}, message_id="1")
    TypeAdapter(official.EmbeddedMessageRequest).validate_python(ready)
    assert embedded.check_message(ready) == ready
    started = embedded.notification("ec.start", {"checkout": {}})
    assert "id" not in started and embedded.check_message(started) == started
    asked = embedded.request(embedded.delegation_method("payment.credential"), {}, message_id=2)
    assert asked["method"] == "ec.payment.credential_request"
    with pytest.raises(ValueError, match="notification"):
        embedded.request("ec.complete", {}, message_id=3)
    with pytest.raises(ValueError, match="needs an id"):
        embedded.notification("ec.window.open_request", {})
    for bad in [
        {**started, "id": 4},
        {k: v for k, v in ready.items() if k != "id"},
        {**ready, "id": True},
        {**ready, "jsonrpc": "1.0"},
        {**ready, "method": "tools/call"},
        {**ready, "params": []},
        "not-an-object",
    ]:
        with pytest.raises(UCPError):
            embedded.check_message(bad)


async def test_shop_advertises_ecp_and_binds_delegations_per_session():
    catalog = FakeCatalogPort()
    shop = Shop(
        catalog=catalog,
        checkout=FakeCheckoutPort(catalog),
        payment=FakePaymentPort(),
        embedded_delegate=["payment.credential", "fulfillment.address_change"],
    )
    profile = await shop.profile_document(rest_endpoint="https://shop.example/ucp")
    TypeAdapter(official.ProfileBusinessSchema).validate_python(profile)
    bindings = profile["ucp"]["services"]["dev.ucp.shopping"]
    embedded_entry = next(b for b in bindings if b["transport"] == "embedded")
    assert "endpoint" not in embedded_entry and "config" not in embedded_entry
    assert embedded_entry["schema"].endswith("/services/shopping/embedded.openrpc.json")

    created = await shop.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        CTX,
    )
    TypeAdapter(official.Checkout).validate_python(created)
    session = created["ucp"]["services"]["dev.ucp.shopping"][0]
    assert session["transport"] == "embedded"
    assert session["config"] == {"delegate": ["payment.credential", "fulfillment.address_change"]}

    plain = Shop(checkout=FakeCheckoutPort(catalog))
    assert "services" not in plain.response_ucp("dev.ucp.shopping.checkout", CTX)
    with pytest.raises(ValueError, match="delegation"):
        Shop(checkout=FakeCheckoutPort(catalog), embedded_delegate=["Bad Name"])
