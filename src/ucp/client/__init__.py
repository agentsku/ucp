"""The agent side of UCP: `UCPClient`, typed `MerchantSession`, safe profile fetching and a
circuit breaker."""

from ucp.client.profile_fetcher import SafeProfileFetcher, make_guarded_client
from ucp.client.resilience import CircuitBreaker
from ucp.client.ucp_client import MerchantSession, UCPClient, payment_idempotency_key
from ucp.protocol.policy import SafeHTTPSHostPolicy

__all__ = [
    "CircuitBreaker",
    "MerchantSession",
    "SafeHTTPSHostPolicy",
    "SafeProfileFetcher",
    "UCPClient",
    "make_guarded_client",
    "payment_idempotency_key",
]
