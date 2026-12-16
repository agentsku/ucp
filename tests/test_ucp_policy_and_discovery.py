import pytest
from pydantic import ValidationError

from ucp.core import Money
from ucp.protocol import (
    DEFAULT_UCP_VERSION,
    AgentProfile,
    AllowlistHostPolicy,
    SafeHTTPSHostPolicy,
    UCPError,
    negotiate_session,
    parse_catalog_item,
    parse_checkout,
    parse_merchant_profile,
    parse_messages,
)
from ucp.protocol.policy import clean_url, is_forbidden_ip, normalize_authority
from ucp.protocol.versions import _map_options, parse_wire_money

AP2_EXTENSION = "dev.ucp.common.payment.ap2_mandate"  # sample extension name


def test_allowlist_and_ssrf_host_policy_validation() -> None:
    default_policy = AllowlistHostPolicy(["www.shop.example"])
    with pytest.raises(UCPError, match="outside boundary"):
        default_policy.validate_service_endpoint(
            "https://evil.myshopify.com/api/mcp", merchant_host="www.shop.example"
        )

    policy = AllowlistHostPolicy(
        ["www.shop.example"], allowed_platform_suffixes=(".myshopify.com",)
    )
    assert policy.validate_merchant_host("https://WWW.SHOP.EXAMPLE:443") == "www.shop.example"
    assert (
        policy.validate_service_endpoint(
            "https://www.shop.example:443/mcp", merchant_host="www.shop.example"
        )
        == "https://www.shop.example:443/mcp"
    )
    assert (
        policy.validate_service_endpoint(
            "https://shop.example/mcp", merchant_host="www.shop.example"
        )
        == "https://shop.example/mcp"
    )
    assert (
        policy.validate_service_endpoint(
            "https://api.shop.example/mcp", merchant_host="www.shop.example"
        )
        == "https://api.shop.example/mcp"
    )
    assert (
        policy.validate_service_endpoint(
            "https://tenant.myshopify.com/api/mcp", merchant_host="www.shop.example"
        )
        == "https://tenant.myshopify.com/api/mcp"
    )

    with pytest.raises(UCPError, match="HostPolicy"):
        policy.validate_merchant_host("evil.example")
    with pytest.raises(UCPError, match="HTTPS"):
        policy.validate_service_endpoint(
            "http://www.shop.example/mcp", merchant_host="www.shop.example"
        )
    with pytest.raises(UCPError, match="outside boundary"):
        policy.validate_service_endpoint(
            "https://169.254.169.254/latest", merchant_host="www.shop.example"
        )

    assert is_forbidden_ip("::127.0.0.1") is True
    assert is_forbidden_ip("64:ff9b::127.0.0.1") is True
    assert is_forbidden_ip("64:ff9b:1::127.0.0.1") is True
    assert is_forbidden_ip("100.100.100.200") is True
    assert is_forbidden_ip("2001:0000:4136:e378:8000:63bf:f8ff:fffe") is True
    assert is_forbidden_ip("93.184.216.34") is False

    assert normalize_authority("https://Shop.Example:443/ucp") == "shop.example"
    assert normalize_authority("http://localhost:8011/ucp") == "localhost:8011"
    dev_policy = SafeHTTPSHostPolicy(allow_insecure_http=True)
    assert dev_policy.validate_merchant_host("http://localhost:8011") == "localhost"
    assert clean_url("http://127.0.0.1:8011/ucp", allow_insecure_http=True).port == 8011


def test_wire_helpers_and_messages() -> None:
    assert parse_wire_money(None) is None
    assert parse_wire_money(True) is None
    m = Money(amount_minor=500, currency="USD")
    assert parse_wire_money(m) is m
    assert parse_wire_money({"amount_minor": 250, "currency": "eur"}) == Money(
        amount_minor=250, currency="EUR"
    )
    assert parse_wire_money({"amount": 1250}) == Money(amount_minor=1250, currency="USD")
    assert parse_wire_money({"unknown": 1}) is None
    assert parse_wire_money(999) == Money(amount_minor=999, currency="USD")
    assert parse_wire_money("12.50") is None

    assert _map_options([], "Red / L") == {"color": "Red", "size": "L"}
    assert _map_options([], "L") == {"size": "L"}
    assert _map_options([], "Default Title") == {}

    assert parse_messages("not-a-list") == ()
    msgs = parse_messages(
        [
            "ignore",
            {"type": "weird", "content": "Ignored"},
            {"type": "info", "content": "Hello", "code": "C1", "path": "$.a"},
            {
                "type": "error",
                "content": "Fix it",
                "code": "E1",
                "severity": "recoverable",
            },
        ]
    )
    assert len(msgs) == 2
    assert msgs[0].severity == "info"
    assert msgs[0].path == "$.a"
    assert msgs[1].severity == "error"
    assert msgs[1].recoverability == "recoverable"


def test_parse_merchant_profile_variants_and_errors() -> None:
    policy = AllowlistHostPolicy(["shop.example"])

    with pytest.raises(UCPError, match="missing 'ucp'"):
        parse_merchant_profile({}, merchant_host="shop.example", policy=policy)
    with pytest.raises(UCPError, match="missing 'services'"):
        parse_merchant_profile({"ucp": {}}, merchant_host="shop.example", policy=policy)
    with pytest.raises(UCPError, match="no supported UCP transport"):
        parse_merchant_profile(
            {"ucp": {"services": {"dev.ucp.shopping": ["invalid", {}]}}},
            merchant_host="shop.example",
            policy=policy,
        )

    profile = parse_merchant_profile(
        {
            "ucp": {
                "version": DEFAULT_UCP_VERSION,
                "services": {
                    "dev.ucp.shopping": {
                        "mcp": {"endpoint": "https://shop.example/mcp"},
                        "rest": {"endpoint": "https://shop.example/rest"},
                    }
                },
                "capabilities": [
                    {"name": "dev.ucp.shopping.catalog", "version": DEFAULT_UCP_VERSION},
                    {
                        "name": AP2_EXTENSION,
                        "version": DEFAULT_UCP_VERSION,
                        "extends": "dev.ucp.shopping.checkout",
                    },
                ],
                "payment_handlers": {
                    "com.example.pay": [
                        {
                            "id": "pay-1",
                            "version": DEFAULT_UCP_VERSION,
                            "spec": "https://pay.example/spec",
                            "config": {"mode": "live"},
                        }
                    ]
                },
            }
        },
        merchant_host="shop.example",
        policy=policy,
    )
    assert profile.binding_for("mcp") is not None
    assert profile.binding_for("rest") is not None
    assert profile.binding_for("a2a") is None
    assert len(profile.payment_handlers) == 1
    assert profile.payment_handlers[0].id == "pay-1"


def test_negotiate_session_transport_and_version_selection() -> None:
    policy = AllowlistHostPolicy(["shop.example"])
    merchant = parse_merchant_profile(
        {
            "ucp": {
                "version": DEFAULT_UCP_VERSION,
                "services": {
                    "dev.ucp.shopping": [
                        {
                            "version": DEFAULT_UCP_VERSION,
                            "transport": "rest",
                            "endpoint": "https://shop.example/ucp",
                            "spec": "https://ucp.dev/spec",
                        }
                    ]
                },
                "capabilities": {
                    "dev.ucp.shopping.catalog": [
                        {"version": "2026-01-11"},
                        {"version": DEFAULT_UCP_VERSION},
                    ],
                    "dev.ucp.shopping.unwanted": {"version": DEFAULT_UCP_VERSION},
                },
            }
        },
        merchant_host="shop.example",
        policy=policy,
    )

    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")
    assert agent.supported_versions == (DEFAULT_UCP_VERSION,)
    session = negotiate_session(agent, merchant)
    assert session.binding.transport == "rest"
    assert session.version == DEFAULT_UCP_VERSION
    assert session.capabilities["dev.ucp.shopping.catalog"] == DEFAULT_UCP_VERSION
    assert session.supports(AP2_EXTENSION) is False

    legacy_merchant = parse_merchant_profile(
        {
            "ucp": {
                "version": "2026-04-08",
                "services": {
                    "dev.ucp.shopping": [
                        {
                            "version": "2026-04-08",
                            "transport": "rest",
                            "endpoint": "https://shop.example/ucp",
                        }
                    ]
                },
            }
        },
        merchant_host="shop.example",
        policy=policy,
    )
    with pytest.raises(UCPError) as exc_info:
        negotiate_session(agent, legacy_merchant)
    assert exc_info.value.reason == "version_unsupported"

    a2a_only_agent = AgentProfile(
        profile_url="https://agent.example/.well-known/ucp",
        preferred_transports=("a2a",),
    )
    with pytest.raises(UCPError, match="No shared UCP transport"):
        negotiate_session(a2a_only_agent, merchant)


def test_parse_catalog_and_checkout_strict() -> None:
    assert parse_catalog_item({"id": ""}, merchant_host="shop.example") is None

    item = parse_catalog_item(
        {
            "id": "p1",
            "title": "Jacket",
            "description": {"plain": "Warm waterproof jacket"},
            "url": "https://shop.example/p1",
            "media": [{"type": "image", "url": "https://img.example/top.jpg"}],
            "price_range": {
                "min": {"amount": 4999, "currency": "USD"},
                "max": {"amount": 4999, "currency": "USD"},
            },
            "variants": [
                {
                    "id": "v1",
                    "title": "Black / M",
                    "description": {"plain": "Black Medium"},
                    "price": {"amount": 4999, "currency": "USD"},
                    "list_price": {"amount": 9999, "currency": "USD"},
                    "availability": {"available": False},
                    "media": [{"type": "image", "url": "https://img.example/v1.jpg"}],
                }
            ],
        },
        merchant_host="shop.example",
    )
    assert item is not None
    assert item.image_url == "https://img.example/top.jpg"
    assert len(item.variants) == 1
    assert item.variants[0].in_stock is False
    assert item.variants[0].compare_at == Money(amount_minor=9999, currency="USD")
    assert item.variants[0].image_url == "https://img.example/v1.jpg"

    chk = parse_checkout(
        {
            "ucp": {"version": DEFAULT_UCP_VERSION, "payment_handlers": {}},
            "id": "chk-1",
            "status": "ready_for_complete",
            "currency": "USD",
            "links": [],
            "line_items": [
                {
                    "id": "li-1",
                    "item": {"id": "v1", "title": "Jacket", "price": 4999},
                    "quantity": 2,
                    "totals": [{"type": "total", "amount": 9998}],
                }
            ],
            "totals": [
                {"type": "subtotal", "amount": 9998},
                {"type": "fulfillment", "amount": 500},
                {"type": "tax", "amount": 0},
                {"type": "total", "amount": 10498},
            ],
            "continue_url": "https://shop.example/pay",
            "ap2": {"merchant_authorization": "hdr..sig"},
        },
        merchant_host="shop.example",
    )
    assert chk.line_items[0].quantity == 2
    assert chk.total == Money(amount_minor=10498, currency="USD")
    assert chk.raw["ap2"]["merchant_authorization"] == "hdr..sig"

    with pytest.raises(ValidationError):
        parse_checkout({"id": "chk-1", "total": "104.98"}, merchant_host="shop.example")
