import pytest
from ucp_sdk.models.schemas._generated import CatalogLookupResponse

from ucp.protocol import parse_catalog_item


def lookup_product(**extra):
    """A lookup product as UCP 2026-08-25 defines it, variants correlated with the request."""
    return {
        "id": "air-max-90",
        "handle": "air-max-90",
        "title": "Air Max 90",
        "description": {"plain": "Classic runner."},
        "url": "https://shop.example/product/air-max-90",
        "price_range": {
            "min": {"amount": 8000, "currency": "USD"},
            "max": {"amount": 8500, "currency": "USD"},
        },
        "variants": [
            {
                "id": "sku-43",
                "title": "Black / 43",
                "description": {"plain": "Black / 43"},
                "price": {"amount": 8000, "currency": "USD"},
                "availability": {"available": True},
                "options": [{"name": "Size", "label": "43"}],
                "inputs": [{"id": "air-max-90", "match": "featured"}],
            },
            {
                "id": "sku-44",
                "title": "Black / 44",
                "description": {"plain": "Black / 44"},
                "price": {"amount": 8500, "currency": "USD"},
                "availability": {"available": False},
                "options": [{"name": "Size", "label": "44"}],
                "inputs": [{"id": "sku-44", "match": "exact"}],
            },
        ],
        **extra,
    }


def test_spec_compliant_lookup_product_parses() -> None:
    """Variants carrying the `inputs` UCP requires on lookup used to raise AttributeError."""
    raw = lookup_product()
    CatalogLookupResponse.model_validate({"ucp": {"version": "2026-08-25"}, "products": [raw]})
    item = parse_catalog_item(raw, merchant_host="shop.example")
    assert item is not None
    assert [v.input_ids for v in item.variants] == [("air-max-90",), ("sku-44",)]
    assert [v.in_stock for v in item.variants] == [True, False]


@pytest.mark.parametrize(
    "inputs",
    [None, [], "air-max-90", [{"match": "exact"}, {"id": ""}, {"id": 7}, "x"]],
)
def test_malformed_inputs_are_ignored(inputs) -> None:
    raw = lookup_product()
    raw["variants"][0]["inputs"] = inputs
    item = parse_catalog_item(raw, merchant_host="shop.example")
    assert item is not None
    assert item.variants[0].input_ids == ()


@pytest.mark.parametrize(
    ("extra", "brand"),
    [
        ({}, ""),
        ({"vendor": "Nike"}, "Nike"),
        ({"brand": "Nike", "vendor": "Nike Inc."}, "Nike"),
        ({"brand": "  ", "vendor": "Gymshark"}, "Gymshark"),
        ({"brand": {"name": "Nike"}}, ""),
        ({"vendor": "<b>Hat</b> Club"}, "Hat Club"),
    ],
)
def test_brand_comes_from_brand_then_vendor(extra, brand) -> None:
    item = parse_catalog_item(lookup_product(**extra), merchant_host="shop.example")
    assert item is not None
    assert item.brand == brand


def test_metadata_is_kept_as_sent() -> None:
    deal = {"customs_risk": "safe", "item_and_air_gel": {"min": 260.5, "max": 280}}
    item = parse_catalog_item(
        lookup_product(metadata={"com.example.deal": deal}), merchant_host="shop.example"
    )
    assert item is not None
    assert item.metadata == {"com.example.deal": deal}
    plain = parse_catalog_item(lookup_product(), merchant_host="shop.example")
    assert plain is not None
    assert plain.metadata == {}
