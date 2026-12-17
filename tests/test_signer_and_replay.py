"""Unified `Signer` / `LocalSigner`, JWK Set parsing, and RFC 9421 nonce replay through the
server pipeline (SEC-09, SEC-17)."""

from __future__ import annotations

import pytest
from joserfc import jwk

from ucp.jose import JOSEError, LocalSigner, Signer, jws_header, jws_sign, parse_jwk_set
from ucp.protocol.signatures import SignatureError, agent_header, sign_request
from ucp.server import PipelineRequest, RequestPipeline
from ucp.testing import FakeAgentIdentity, StaticProfileFetcher, create_fake_shop

URL = "https://shop.example/ucp/catalog/search"


def test_local_signer_requires_private_kid_bearing_supported_key() -> None:
    signer = LocalSigner.generate("ES384", kid="k384")
    assert isinstance(signer, Signer) and signer.alg == "ES384"
    with pytest.raises(JOSEError, match="private"):
        LocalSigner(jwk.ECKey.import_key(signer.public_jwk()))
    with pytest.raises(JOSEError, match="kid"):
        LocalSigner(jwk.ECKey.generate_key("P-256", private=True))
    with pytest.raises(JOSEError, match="Unsupported"):
        LocalSigner.generate("RS256", kid="r")  # ty: ignore[invalid-argument-type]


async def test_jws_header_policy_is_enforced_when_signing() -> None:
    signer = LocalSigner.generate(kid="k")
    assert jws_header(await jws_sign(b"{}", signer=signer, header={"typ": "JWT"}))["typ"] == "JWT"
    with pytest.raises(JOSEError, match="Invalid JWS header"):
        await jws_sign(b"{}", signer=signer, header={"b64": "yes"})


def test_parse_jwk_set_validates_once() -> None:
    a = LocalSigner.generate(kid="a").public_jwk()
    b = LocalSigner.generate("Ed25519", kid="b").public_jwk()
    enc = {**LocalSigner.generate(kid="enc").public_jwk(), "use": "enc"}
    assert parse_jwk_set({"keys": [a, b, enc]}) == (a, b)
    assert parse_jwk_set([a]) == (a,)
    private = {**a, "d": "secret"}
    for bad in ({"keys": "x"}, {"keys": [a] * 2}, {"keys": [private]}, {"keys": [1]}, None):
        with pytest.raises(JOSEError):
            parse_jwk_set(bad)
    with pytest.raises(JOSEError, match="at most 1"):
        parse_jwk_set([a, b], max_keys=1)
    with pytest.raises(JOSEError, match="Unsupported"):
        parse_jwk_set([{"kty": "RSA", "kid": "r", "n": "AQAB", "e": "AQAB"}])


async def test_pipeline_rejects_replayed_request_signatures() -> None:
    """Re-signing the same request (a fresh nonce) is accepted."""
    agent = FakeAgentIdentity.create()
    shop = create_fake_shop()
    pipeline = RequestPipeline(
        shop, profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()})
    )
    body = b'{"query":"sneakers"}'
    headers = {"Content-Type": "application/json", "UCP-Agent": agent_header(agent.profile_url)}
    headers |= await sign_request(
        method="POST", url=URL, headers=headers, body=body, signer=agent.key
    )
    request = PipelineRequest(
        operation="search_catalog",
        method="POST",
        url=URL,
        headers=headers,
        raw_body=body,
        payload={"query": "sneakers"},
    )
    assert (await pipeline.handle(request)).status_code == 200
    with pytest.raises(SignatureError) as replay:
        await pipeline.handle(request)
    assert replay.value.http_status == 401 and replay.value.reason == "signature_replayed"

    headers |= await sign_request(
        method="POST", url=URL, headers=headers, body=body, signer=agent.key
    )
    request = PipelineRequest(
        operation="search_catalog",
        method="POST",
        url=URL,
        headers=headers,
        raw_body=body,
        payload={"query": "sneakers"},
    )
    assert (await pipeline.handle(request)).status_code == 200
