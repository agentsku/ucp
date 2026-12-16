"""Agent role: safe profile fetching, circuit breaker, `UCPClient`, and `MerchantSession`."""

from ucp.client.extensions import ClientExtension
from ucp.client.profile_fetcher import SafeProfileFetcher, make_guarded_client
from ucp.client.resilience import CircuitBreaker
from ucp.client.ucp_client import (
    CommerceClient,
    DiscoveredShop,
    MerchantSession,
    UCPClient,
)
from ucp.jose import Signer
from ucp.protocol.policy import SafeHTTPSHostPolicy

__all__ = [
    "CircuitBreaker",
    "ClientExtension",
    "CommerceClient",
    "DiscoveredShop",
    "MerchantSession",
    "SafeHTTPSHostPolicy",
    "SafeProfileFetcher",
    "Signer",
    "UCPClient",
    "make_guarded_client",
]
