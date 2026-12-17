"""Server role: MerchantServer facade, hexagonal ports, middleware pipeline, and extension registry."""

from ucp.jose import KeyRing, LocalSigner, Signer
from ucp.protocol.operations import IDEMPOTENT_OPERATIONS
from ucp.server.app import MerchantApp
from ucp.server.extensions import Authorizer, CheckoutExtension
from ucp.server.middleware import OPERATION_CAPABILITIES, Call, Handler, Middleware, compose
from ucp.server.pipeline import (
    PipelineConfig,
    PipelineRequest,
    PipelineResponse,
    RequestPipeline,
    extract_agent_profile_url,
)
from ucp.server.ports import (
    AskPort,
    AuditEntry,
    AuditStore,
    CartPort,
    CatalogPort,
    CheckoutPort,
    CheckoutRecord,
    IdempotencyRecord,
    IdempotencyStore,
    LocationPort,
    OrderPort,
    OutboxEvent,
    OutboxStore,
    PaymentPort,
    ProfileFetcher,
    RateLimiter,
)
from ucp.server.shop import MerchantServer, Shop
from ucp.server.stores import (
    MokaReplayCache,
    SlidingWindowRateLimiter,
    dispatch_outbox,
)

__all__ = [
    "IDEMPOTENT_OPERATIONS",
    "OPERATION_CAPABILITIES",
    "AskPort",
    "AuditEntry",
    "AuditStore",
    "Authorizer",
    "Call",
    "CartPort",
    "CatalogPort",
    "CheckoutExtension",
    "CheckoutPort",
    "CheckoutRecord",
    "Handler",
    "IdempotencyRecord",
    "IdempotencyStore",
    "KeyRing",
    "LocalSigner",
    "LocationPort",
    "MerchantApp",
    "MerchantServer",
    "Middleware",
    "MokaReplayCache",
    "OrderPort",
    "OutboxEvent",
    "OutboxStore",
    "PaymentPort",
    "PipelineConfig",
    "PipelineRequest",
    "PipelineResponse",
    "ProfileFetcher",
    "RateLimiter",
    "RequestPipeline",
    "Shop",
    "Signer",
    "SlidingWindowRateLimiter",
    "compose",
    "dispatch_outbox",
    "extract_agent_profile_url",
]
