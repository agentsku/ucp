"""Testing utilities: fake shop, fake agent, and adapter contract test suites."""

from ucp.testing.contracts import (
    assert_catalog_port_contract,
    assert_checkout_port_contract,
    assert_idempotency_store_contract,
    assert_signer_contract,
)
from ucp.testing.fake_agent import FakeAgentIdentity, StaticProfileFetcher
from ucp.testing.fake_shop import (
    DEFAULT_DEMO_PRODUCTS,
    FakeCartPort,
    FakeCatalogPort,
    FakeCheckoutPort,
    FakeOrderPort,
    FakePaymentPort,
    create_fake_shop,
    fake_payment,
)
from ucp.testing.stores import FakeAuditStore, FakeIdempotencyStore, FakeOutboxStore

__all__ = [
    "DEFAULT_DEMO_PRODUCTS",
    "FakeAgentIdentity",
    "FakeAuditStore",
    "FakeCartPort",
    "FakeCatalogPort",
    "FakeCheckoutPort",
    "FakeIdempotencyStore",
    "FakeOrderPort",
    "FakeOutboxStore",
    "FakePaymentPort",
    "StaticProfileFetcher",
    "assert_catalog_port_contract",
    "assert_checkout_port_contract",
    "assert_idempotency_store_contract",
    "assert_signer_contract",
    "create_fake_shop",
    "fake_payment",
]
