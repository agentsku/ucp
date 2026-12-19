import ucp
from ucp.core import UNSET, UCPMessage, UCPResponse, freeze_mapping


def test_top_level_lazy_exports() -> None:
    """The client is the library: no server, extension or signing API is exported."""
    assert ucp.UNSET is UNSET
    assert hasattr(ucp.client, "MerchantSession")
    assert not hasattr(ucp.client, "PaymentExtension")
    assert not hasattr(ucp, "server") and not hasattr(ucp, "MerchantApp")
    assert hasattr(ucp.testing, "StubStore")
    assert not hasattr(ucp.client, "CommerceClient")
    assert hasattr(ucp.client, "UCPClient")
    assert hasattr(ucp.protocol, "negotiate_session")
    assert not hasattr(ucp, "ap2")


def test_freeze_mapping_recursively_freezes_nested_structures() -> None:
    assert freeze_mapping(None) == frozendict()
    assert freeze_mapping({}) == frozendict()

    frozen = freeze_mapping(
        {
            "a": 1,
            "nested": {"x": [1, {"y": "z"}]},
        }
    )
    assert isinstance(frozen, frozendict)
    assert isinstance(frozen["nested"], frozendict)
    assert frozen["nested"]["x"] == (1, frozendict({"y": "z"}))


def test_ucp_response_has_errors() -> None:
    ok = UCPResponse(
        data="x",
        version="2026-08-25",
        messages=(
            UCPMessage(severity="info", message="ok"),
            UCPMessage(severity="warning", message="low stock"),
        ),
    )
    assert ok.has_errors is False

    err = UCPResponse(
        data="x",
        version="2026-08-25",
        messages=(UCPMessage(severity="error", code="OOS", message="sold out", path="$.items[0]"),),
    )
    assert err.has_errors is True
