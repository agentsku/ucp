"""Universal Commerce Protocol (UCP 2026-08-25) discovery, negotiation, checkout, and signing."""

from __future__ import annotations

from ucp.core.errors import UCPError
from ucp.protocol.checkout import (
    ALLOWED as CHECKOUT_TRANSITIONS,
)
from ucp.protocol.checkout import (
    guard_checkout_mutable,
    handoff_checkout,
    transition,
    verify_totals_unchanged,
)
from ucp.protocol.discovery import (
    DEFAULT_AGENT_CAPABILITIES,
    AgentProfile,
    CapabilityDescriptor,
    MerchantProfile,
    NegotiatedSession,
    ServiceBinding,
    build_ucp_profile,
    canonical_entity_urls,
    namespace_authority_ok,
    negotiate,
    negotiate_session,
    parse_merchant_profile,
)
from ucp.protocol.models import (
    Barcode,
    Cart,
    CatalogItem,
    Checkout,
    CheckoutLineItem,
    Order,
    OrderFulfillmentEvent,
    OrderWebhookEvent,
    PaymentHandler,
    Rating,
    Variant,
)
from ucp.protocol.policy import (
    AllowlistHostPolicy,
    HostPolicy,
    SafeHTTPSHostPolicy,
    webhook_matches_caller,
)
from ucp.protocol.signatures import (
    ReplayCache,
    SignatureError,
    content_digest,
    precheck_request,
    sign_request,
    verify_request,
)
from ucp.protocol.versions import (
    DEFAULT_UCP_VERSION,
    SHOPPING_SERVICE,
    parse_cart,
    parse_catalog_item,
    parse_checkout,
    parse_messages,
    parse_order,
    parse_policies,
)
from ucp.protocol.webhooks import (
    sign_order_webhook,
    verify_order_webhook,
)

__all__ = [
    "CHECKOUT_TRANSITIONS",
    "DEFAULT_AGENT_CAPABILITIES",
    "DEFAULT_UCP_VERSION",
    "SHOPPING_SERVICE",
    "AgentProfile",
    "AllowlistHostPolicy",
    "Barcode",
    "CapabilityDescriptor",
    "Cart",
    "CatalogItem",
    "Checkout",
    "CheckoutLineItem",
    "HostPolicy",
    "MerchantProfile",
    "NegotiatedSession",
    "Order",
    "OrderFulfillmentEvent",
    "OrderWebhookEvent",
    "PaymentHandler",
    "Rating",
    "ReplayCache",
    "SafeHTTPSHostPolicy",
    "ServiceBinding",
    "SignatureError",
    "UCPError",
    "Variant",
    "build_ucp_profile",
    "canonical_entity_urls",
    "content_digest",
    "guard_checkout_mutable",
    "handoff_checkout",
    "namespace_authority_ok",
    "negotiate",
    "negotiate_session",
    "parse_cart",
    "parse_catalog_item",
    "parse_checkout",
    "parse_merchant_profile",
    "parse_messages",
    "parse_order",
    "parse_policies",
    "precheck_request",
    "sign_order_webhook",
    "sign_request",
    "transition",
    "verify_order_webhook",
    "verify_request",
    "verify_totals_unchanged",
    "webhook_matches_caller",
]
