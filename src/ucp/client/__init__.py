"""Agent role: `UCPClient`, typed `MerchantSession`, safe profile fetching, circuit breaker."""

from ucp.client.extensions import ClientExtension, PaymentExtension, PaymentPlan
from ucp.client.profile_fetcher import SafeProfileFetcher, make_guarded_client
from ucp.client.resilience import CircuitBreaker
from ucp.client.ucp_client import MerchantSession, UCPClient, payment_idempotency_key
from ucp.jose import Signer
from ucp.protocol.policy import SafeHTTPSHostPolicy

__all__ = [
    "CircuitBreaker",
    "ClientExtension",
    "MerchantSession",
    "PaymentExtension",
    "PaymentPlan",
    "SafeHTTPSHostPolicy",
    "SafeProfileFetcher",
    "Signer",
    "UCPClient",
    "make_guarded_client",
    "payment_idempotency_key",
]
