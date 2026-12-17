# ucp

[![CI](https://github.com/agentsku/ucp/actions/workflows/ci.yml/badge.svg)](https://github.com/agentsku/ucp/actions/workflows/ci.yml)
[![Python 3.15+](https://img.shields.io/badge/python-3.15%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![UCP 2026-08-25](https://img.shields.io/badge/UCP-2026--08--25-black.svg)](https://github.com/Universal-Commerce-Protocol/ucp)

**Python client & server runtime for the Universal Commerce Protocol (`UCP 2026-08-25`).**

Async client, hexagonal merchant server, stateless MCP & REST transports, RFC 9421 HTTP Message
Signatures, SSRF-safe discovery, and an Open/Closed **extension registry** — with zero application
coupling (no hardcoded stores, currencies, or storefront rules).

Payment extensions ship as separate packages. AP2 mandates (`dev.ucp.common.payment.ap2_mandate`)
live in [`ap2`](https://github.com/agentsku/ap2), which depends on `ucp`; `ucp` never depends on it.

---

## Installation

Requires **Python 3.15+**.

```bash
uv add "agentsku-ucp[http]"   # imported as `ucp`; the [http] extra is needed for the client,
                              # outbound webhooks, and profile fetching
```

Run the self-contained in-process demo (client + server over the real ASGI pipeline):

```bash
uv run python examples/demo_shop/main.py
```

---

## Quick Start

### Server (`MerchantApp`, an ASGI app)

`MerchantApp` serves `/.well-known/ucp`, REST (`/ucp`) and stateless MCP (`/mcp`) from one
zero-dependency ASGI callable (`uvicorn main:app`). Register handlers with decorators or pass
hexagonal ports; only what is registered is advertised.

```python
from ucp import LocalSigner, MerchantApp, RequestContext

app = MerchantApp(
    base_url="https://shop.example",
    signer=LocalSigner.generate("ES256", kid="shop-2026-08"),  # publishes /.well-known/ucp keys[]
    profile_fetcher=profile_fetcher,  # caller keys + capabilities (ucp.client.SafeProfileFetcher)
    idempotency=idempotency_store,  # required for state-changing operations
    audit=audit_store,  # optional
    checkout=checkout_port,  # stateful ports: checkout, payment, outbox
    payment=payment_port,
    extensions=[...],  # CheckoutExtensions, e.g. ap2.ucp.AP2Extension
    trusted_proxies=["10.0.0.0/8"],  # only these peers may set X-Forwarded-Host/-Proto
)


@app.search_catalog
async def search(query: dict, ctx: RequestContext) -> dict:
    return {"products": await db.search_products(query)}


# ... @app.lookup_catalog, @app.get_product, the four cart handlers, and the order handlers.
```

Every request passes one middleware chain: body limit → caller identity → rate limit →
signature precheck (stale or under-covered signatures never trigger a profile fetch) → profile
fetch → RFC 9421 verification → capability negotiation → **capability gate** (operations outside
the negotiated capabilities get `403 capability_not_negotiated`) → validation → your
`middleware=[...]` → idempotency → handler. Without an `IdempotencyStore`, state-changing
operations fail closed with `503`. In-memory stores are test doubles in `ucp.testing` and
`PipelineConfig.production()` rejects them.

**Wire conformance (UCP 2026-08-25).** Everything on the wire is checked against the official
`ucp-sdk` models:

- `/.well-known/ucp` is a valid business profile: every capability and service carries its
  canonical `ucp.dev` `spec`/`schema` URLs, `payment_handlers` is always present, and
  `version_profiles={"2026-04-08": url}` publishes older versions as `supported_versions`.
- Every response carries `ucp: {version, capabilities}`, listing only the negotiated
  capabilities relevant to the operation; error bodies carry `ucp.status: "error"`. REST
  `create_cart` / `create_checkout` answer `201 Created`.
- Request bodies are validated field by field against the official request models. They are
  open, so extension fields (discounts, attribution, ...) pass through, but server-owned fields
  (`totals`, `status`, `_`-prefixed state, item `price`/`title`, ...) are rejected. Line items
  need `item.id` and an integer `quantity`; completion needs `payment.instruments`, and
  `PaymentPort.authorize` receives the one `selected` instrument.
- Namespace authority: a capability, handler or extension whose `schema` URL is not served from
  the authority in its name (`dev.ucp.*` → `ucp.dev`, `com.example.*` → `example.com`) is
  dropped during discovery and negotiation. Extensions outside `dev.ucp.*` must declare a
  `schema` on their own origin.

**Location, Ask and embedded checkout.** Pass `location=` / `ask=` ports (or use the
`@app.search_locations`, `@app.lookup_locations`, `@app.ask_business` decorators) to serve the
read-only `dev.ucp.common.location.search` / `.lookup` and `dev.ucp.common.ask` capabilities
under the `dev.ucp.common` service. Their handlers receive `ctx.read_only=True`: Ask answers,
it never acts. `embedded_delegate=["payment.credential", ...]` offers the Embedded Checkout
Protocol: the profile advertises the `embedded` transport and every checkout response carries
the session's `config.delegate`. `ucp.transports.embedded` has the pure helpers for both sides
(`parse_launch`, `launch_url`, `origin_matches`, `frame_ancestors`, `check_message`).

**Payments and webhooks.**

- A completion retried while the checkout is `complete_in_progress` (for example after a
  gateway timeout) reconciles the recorded attempt through `PaymentPort.status` instead of
  failing with `409`; nothing is charged twice.
- A declined payment rolls the checkout back and re-offers it: it is re-priced and re-sealed (for
  AP2 a new nonce and `merchant_authorization`), so the buyer can retry with another instrument
  and the spent mandate is useless. If re-pricing fails the checkout stays `incomplete`.
- An order `webhook_url` must be on the caller's own host (or a subdomain). `dispatch_outbox`
  delivers through the SSRF-guarded client, never follows redirects, never reads response
  bodies, and runs at most `concurrency` deliveries at once.

`MerchantServer` (`Shop`) + `RequestPipeline` + `rest.create_app` / `mcp.create_app` remain
available for custom assembly.

### Client (`UCPClient` → `MerchantSession`)

```python
from ucp.client import UCPClient

async with UCPClient(
    agent_profile_url="https://agent.example/.well-known/ucp",
    signer=agent_signing_key,
    allowed_hosts=["shop.example"],
    extensions=[...],  # ClientExtensions, e.g. ap2.ucp.AP2ClientExtension()
) as client:
    shop = await client.connect("https://shop.example")
    catalog = await shop.search_catalog(query="sneakers")
    sku = catalog.data[0].variants[0].sku_id

    checkout = await shop.create_checkout(line_items=[{"item": {"id": sku}, "quantity": 1}])
    # One call: refreshes the checkout, requires ready_for_complete, and completes it with a
    # deterministic idempotency key (a retry of the same offer can never charge twice).
    completed = await shop.pay(
        checkout.data,
        payment={
            "instruments": [
                {
                    "id": "pi_1",
                    "handler_id": "processor_tokenizer",  # a handler from the merchant profile
                    "type": "card",
                    "selected": True,
                    "credential": {"type": "PAYMENT_GATEWAY", "token": "tok_..."},
                }
            ]
        },
    )
```

`MerchantSession` also has `search_locations()`, `lookup_locations()` and `ask()` for the
read-only `dev.ucp.common` capabilities. Extensions that implement
`ucp.client.PaymentExtension` (for example `ap2.ucp.AP2ClientExtension`) build the completion
inside `pay()` from its keyword options. The client fetches merchant profiles through the
SSRF-guarded fetcher, which caches them and allows at most `max_misses_per_host` outbound
fetches per host per minute.

### Monetary Values (`Money`)

All amounts are exact ISO 4217 minor-unit integers:

```python
from ucp import Money

price = Money(amount_minor=1999, currency="USD")  # $19.99
total = price + Money(amount_minor=500, currency="USD")
```

---

## Extensions

Extensions plug in without touching core dispatch logic.

| Seam | Implement | Responsibilities |
|---|---|---|
| `ucp.server.CheckoutExtension` | `name`, `extends`, `field`, `validate`, `requires`, `seal`, `prepare` | Advertise the capability, seal locked offers (public wire block + private seal), and verify a completion **before** any state change, returning the payment `Authorizer`. |
| `ucp.client.ClientExtension` | `name`, `verify_response` | Declare the capability in the agent profile and verify merchant responses (`key_not_found` triggers one `/.well-known/ucp` refresh). |

Guarantees enforced by `ucp`:

- An extension's wire field is server-owned everywhere except `complete_checkout`.
- Offers are re-sealed on every version; any state change clears private seals.
- A checkout in `CheckoutRecord.locked` **fails closed** (`503 extension_unavailable`) if its
  extension is not registered — a restart can never downgrade a security lock.
- At most one extension may gate a single completion.

---

## API Reference

| Module | Key Exports | Purpose |
|---|---|---|
| `ucp.core` | `Money`, `RequestContext`, `UCPMessage`, `UCPResponse`, `UCPError`, `Severity`, `redact`, `safe_path_segment`, `Clock`, `SystemClock`, `FakeClock`, `UNSET` | Minor-unit money (ISO 4217, codes upper-cased), typed errors with UCP severities and redacted wire messages, injection-safe path segments, request context, clocks, and envelopes |
| `ucp.protocol` | `negotiate`, `negotiate_session`, `build_ucp_profile`, `namespace_authority_ok`, `canonical_entity_urls`, `transition`, `sign_request`, `verify_request`, `sign_order_webhook`, `verify_order_webhook`, `SafeHTTPSHostPolicy`, `AllowlistHostPolicy` | Discovery, capability negotiation, checkout state machine, RFC 9421 signatures, SSRF host policies |
| `ucp.server` | `MerchantApp`, `MerchantServer`/`Shop`, `CheckoutExtension`, `RequestPipeline`, `Middleware`, `compose`, `PipelineConfig`, `CatalogPort`, `CartPort`, `CheckoutPort`, `OrderPort`, `PaymentPort`, `IdempotencyStore`, `AuditStore`, `OutboxStore`, `MokaReplayCache` | ASGI merchant app, hexagonal server facade, extension registry, ports, middleware chain |
| `ucp.client` | `UCPClient`, `MerchantSession`, `ClientExtension`, `PaymentExtension`, `PaymentPlan`, `SafeProfileFetcher`, `make_guarded_client`, `CircuitBreaker` | Async client with typed sessions and one-call `pay()`, SSRF-guarded profile fetcher, circuit breaker |
| `ucp.transports` | `MCPTransport`, `RESTTransport`, `UCPTransport`, `mcp.create_app`, `rest.create_app` | Stateless MCP & REST client transports and zero-dependency ASGI server factories |
| `ucp.jose` | `Signer`, `LocalSigner`, `KeyRing`, `jws_sign`, `jws_verify`, `parse_jwk_set` | JOSE facade (`ES256`/`ES384`/`ES512`, `Ed25519`, legacy `EdDSA`) with RFC 8785 JCS; one async `Signer` (`kid`, `alg`, `public_jwk()`, `sign()`) for local keys and KMS/HSM adapters |
| `ucp.testing` | `create_fake_shop`, `fake_payment`, fake ports & agent, `FakeIdempotencyStore`, `FakeAuditStore`, `FakeOutboxStore`, contract suites | In-memory test doubles (never for production) and adapter contract tests |

---

## Architecture

```mermaid
flowchart TB
    Agent["Buyer Agent / Platform"] --> Client["client: UCPClient → MerchantSession"]
    Client --> Transports["transports: mcp, rest (client & ASGI apps)"]
    Agent --> Transports
    Transports --> Pipeline["server: MerchantApp → RequestPipeline (middleware chain)"]
    Pipeline --> Shop["server: MerchantServer (ownership, CAS, locks)"]
    Shop --> Ext["CheckoutExtensions (e.g. ap2)"]
    Shop --> Core["protocol & core & jose (ucp-sdk models)"]
    Shop --> Ports["Ports: Catalog, Cart, Checkout, Order, Payment, Signer, Idempotency, Audit, Outbox"]
    Ports --> Adapters["Store, Payment, KMS & DB Adapters"]
```

### Checkout Lifecycle (`protocol/checkout.py`)

```mermaid
stateDiagram-v2
    [*] --> incomplete
    incomplete --> requires_escalation
    incomplete --> ready_for_complete
    incomplete --> canceled
    requires_escalation --> incomplete
    requires_escalation --> ready_for_complete
    requires_escalation --> completed
    requires_escalation --> canceled
    ready_for_complete --> incomplete
    ready_for_complete --> requires_escalation
    ready_for_complete --> complete_in_progress
    ready_for_complete --> completed
    ready_for_complete --> canceled
    complete_in_progress --> incomplete
    complete_in_progress --> requires_escalation
    complete_in_progress --> completed
    complete_in_progress --> canceled
    completed --> [*]
    canceled --> [*]
```

---

## Dependencies

| Library | Used for |
|---|---|
| `ucp-sdk` | Official UCP `2026-08-25` Pydantic schema models |
| `pydantic` | Domain models and request validation |
| `joserfc` | JWK import/validation, compact & detached JWS, raw ECDSA/EdDSA signatures |
| `rfc8785` | RFC 8785 JSON canonicalization |
| `http-sf` | Structured fields for `UCP-Agent` and RFC 9421 `Signature-Input` / `Signature` |
| `httpx2`, `httpcore2`, `moka-py` (`[http]`) | Async HTTP with connect-time SSRF checks and a thread-safe TinyLFU cache |

---

## Local Development

```bash
uv sync --all-extras
uv run ruff check .
uv run ruff format --check .
uv run deptry src
uv run ty check
uv run pytest
```

See [`AGENTS.md`](AGENTS.md) for architecture and design guidelines.

## License

MIT. See [`LICENSE`](LICENSE).
