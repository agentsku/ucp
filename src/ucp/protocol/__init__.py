"""Universal Commerce Protocol (UCP 2026-08-25): discovery, negotiation, wire parsing and
URL policy, for agents."""

from __future__ import annotations

from ucp.core.errors import UCPError
from ucp.protocol.discovery import (
    DEFAULT_AGENT_CAPABILITIES,
    AgentProfile,
    CapabilityDescriptor,
    MerchantProfile,
    NegotiatedSession,
    ServiceBinding,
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
    PaymentHandler,
    Rating,
    Variant,
)
from ucp.protocol.policy import AllowlistHostPolicy, HostPolicy, SafeHTTPSHostPolicy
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

__all__ = [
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
    "PaymentHandler",
    "Rating",
    "SafeHTTPSHostPolicy",
    "ServiceBinding",
    "UCPError",
    "Variant",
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
]
