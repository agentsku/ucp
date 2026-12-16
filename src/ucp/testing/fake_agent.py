"""Fake agent identity and static profile fetcher for zero-network tests."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ucp.core.errors import UCPError
from ucp.jose import LocalSigner
from ucp.protocol.discovery import AgentProfile


@dataclass(frozen=True, slots=True)
class FakeAgentIdentity:
    """Test helper holding an agent's profile URL, signing key, and published profile."""

    profile_url: str
    key: LocalSigner

    @classmethod
    def create(
        cls, profile_url: str = "https://agent.example/.well-known/ucp"
    ) -> FakeAgentIdentity:
        """Create a fake agent identity with a fresh ES256 signing key."""
        return cls(profile_url=profile_url, key=LocalSigner.generate(kid="agent-key-1"))

    def agent_profile(self) -> AgentProfile:
        """Return the matching `AgentProfile` descriptor."""
        return AgentProfile(profile_url=self.profile_url)

    def profile_document(self) -> dict[str, Any]:
        """Build a UCP agent profile JSON document publishing this agent's public key."""
        return {
            "ucp": {
                "version": "2026-08-25",
                "capabilities": {
                    k: [{"version": "2026-08-25"}]
                    for k in self.agent_profile().supported_capabilities
                },
            },
            "keys": [self.key.public_jwk()],
        }


class StaticProfileFetcher:
    """In-memory `ProfileFetcher` serving pre-registered caller/agent profiles."""

    def __init__(self, profiles: Mapping[str, dict[str, Any]] | None = None) -> None:
        self._profiles = dict(profiles) if profiles else {}

    def register(self, url: str, doc: dict[str, Any]) -> None:
        """Register or replace a static profile JSON document for `url`."""
        self._profiles[url] = doc

    async def fetch(self, profile_url: str) -> dict[str, Any]:
        """Return the registered profile JSON or raise `UCPError` 401."""
        doc = self._profiles.get(profile_url)
        if doc is None:
            raise UCPError(
                f"Unknown caller profile {profile_url!r}", code=401, reason="profile_not_found"
            )
        return doc
