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


def test_variant_availability_status_is_kept() -> None:
    raw = lookup_product()
    raw["variants"][0]["availability"] = {"available": True, "status": "preorder"}
    raw["variants"][1]["availability"] = {"available": False}
    item = parse_catalog_item(raw, merchant_host="shop.example")
    assert item is not None
    assert [(v.in_stock, v.availability) for v in item.variants] == [
        (True, "preorder"),
        (False, None),
    ]


@pytest.mark.parametrize(
    ("raw", "page"),
    [
        (None, None),
        ("next", None),
        ({"cursor": "c2", "has_next_page": True}, ("c2", True, None)),
        ({"cursor": "c2"}, ("c2", True, None)),
        ({"has_next_page": False, "total_count": 3}, (None, False, 3)),
        ({"cursor": "", "has_next_page": "yes", "total_count": -1}, (None, False, None)),
    ],
)
def test_pagination_parses_leniently(raw, page) -> None:
    from ucp.core import Page

    parsed = Page.parse(raw)
    if page is None:
        assert parsed is None
    else:
        assert parsed is not None
        assert (parsed.cursor, parsed.has_next_page, parsed.total_count) == page


def test_policies_keep_text_and_targets_and_drop_the_unusable() -> None:
    from ucp.protocol import parse_policies

    policies = parse_policies(
        [
            {
                "type": "dev.ucp.shopping.policy.return",
                "description": {"markdown": "**30 days**"},
                "applies_to": ["$.products[1]"],
            },
            {"type": "com.example.policy.html_only", "description": {"html": "<b>x</b>"}},
            {"type": "not reverse dns", "description": {"plain": "x"}},
            {"description": {"plain": "no type"}},
            "junk",
        ]
    )
    assert [(p.type, p.description, p.applies_to) for p in policies] == [
        ("dev.ucp.shopping.policy.return", "**30 days**", ("$.products[1]",))
    ]
    assert parse_policies(None) == ()


def test_catalog_items_keep_rating_media_categories_tags_and_barcodes() -> None:
    from ucp.protocol import Barcode, Rating

    raw = lookup_product(
        media=[
            {"type": "image", "url": "https://shop.example/a.webp"},
            {"type": "video", "url": "https://shop.example/a.mp4"},
            {"type": "image", "url": "https://shop.example/b.webp"},
            {"type": "image", "url": "https://shop.example/a.webp"},
        ],
        rating={"value": 4.6, "scale_max": 5, "count": 213},
        categories=[{"value": "Shoes > Running", "taxonomy": "merchant"}],
        tags=["running", "cushioned"],
    )
    raw["variants"][0]["barcodes"] = [{"type": "UPC", "value": "195907000000"}]
    item = parse_catalog_item(raw, merchant_host="shop.example")
    assert item is not None
    assert item.image_url == "https://shop.example/a.webp"
    assert item.image_urls == ("https://shop.example/a.webp", "https://shop.example/b.webp")
    assert item.rating == Rating(value=4.6, scale_min=1, scale_max=5, count=213)
    assert item.categories == ("Shoes > Running",)
    assert item.tags == ("running", "cushioned")
    assert item.variants[0].barcodes == (Barcode(type="UPC", value="195907000000"),)
    assert item.variants[1].barcodes == ()

    bare = parse_catalog_item(lookup_product(), merchant_host="shop.example")
    assert bare is not None
    assert (bare.rating, bare.image_urls, bare.categories, bare.tags) == (None, (), (), ())
