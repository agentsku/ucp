"""Server role: MerchantServer facade, hexagonal ports, 12-step pipeline, extension registry, and reference stores."""

from ucp.jose import KeyRing, LocalSigner, Signer
from ucp.server.extensions import Authorizer, CheckoutExtension
from ucp.server.pipeline import (
    IDEMPOTENT_OPERATIONS,
    PipelineConfig,
    PipelineRequest,
    PipelineResponse,
    RequestPipeline,
    extract_agent_profile_url,
)
from ucp.server.ports import (
    AuditEntry,
    AuditStore,
    CartPort,
    CatalogPort,
    CheckoutPort,
    CheckoutRecord,
    IdempotencyRecord,
    IdempotencyStore,
    OrderPort,
    OutboxEvent,
    OutboxStore,
    PaymentPort,
    ProfileFetcher,
    RateLimiter,
)
from ucp.server.shop import MerchantServer, Shop
from ucp.server.stores import (
    InMemoryAuditStore,
    InMemoryIdempotencyStore,
    InMemoryOutboxStore,
    MokaReplayCache,
    SlidingWindowRateLimiter,
    dispatch_outbox,
)

__all__ = [
    "IDEMPOTENT_OPERATIONS",
    "AuditEntry",
    "AuditStore",
    "Authorizer",
    "CartPort",
    "CatalogPort",
    "CheckoutExtension",
    "CheckoutPort",
    "CheckoutRecord",
    "IdempotencyRecord",
    "IdempotencyStore",
    "InMemoryAuditStore",
    "InMemoryIdempotencyStore",
    "InMemoryOutboxStore",
    "KeyRing",
    "LocalSigner",
    "MerchantServer",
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
    "dispatch_outbox",
    "extract_agent_profile_url",
]
