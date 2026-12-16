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
uv add "ucp[http]"      # client, outbound webhooks, and profile fetching need the [http] extra
```

Run the self-contained in-process demo (client + server over the real ASGI pipeline):

```bash
uv run python examples/demo_shop/main.py
```

---

## Quick Start

### Server (`MerchantServer` → ASGI)

Wire your domain ports into `MerchantServer` (alias `Shop`) and serve discovery, REST, and
stateless MCP from one zero-dependency ASGI app:

```python
from ucp.server import MerchantServer, PipelineConfig

server = MerchantServer(
    catalog=catalog_port,
    cart=cart_port,
    checkout=checkout_port,
    order=order_port,
    payment=payment_port,
    signer=merchant_signer,  # publishes /.well-known/ucp keys[]
    extensions=[...],  # CheckoutExtensions, e.g. ap2.ucp.AP2Extension
)
app = server.asgi_app(
    public_base_url="https://shop.example",
    config=PipelineConfig.production(),
    idempotency=idempotency_store,
    audit=audit_store,
    profile_fetcher=profile_fetcher,
    trusted_proxies=["10.0.0.0/8"],  # only these peers may set X-Forwarded-Host/-Proto
)
```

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
    completed = await shop.complete_checkout(checkout.data.id, payment={"token": "tok_..."})
```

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
| `ucp.protocol` | `negotiate`, `negotiate_session`, `build_ucp_profile`, `transition`, `sign_request`, `verify_request`, `sign_order_webhook`, `verify_order_webhook`, `SafeHTTPSHostPolicy`, `AllowlistHostPolicy` | Discovery, capability negotiation, checkout state machine, RFC 9421 signatures, SSRF host policies |
| `ucp.server` | `MerchantServer`/`Shop`, `CheckoutExtension`, `RequestPipeline`, `PipelineConfig`, `CatalogPort`, `CartPort`, `CheckoutPort`, `OrderPort`, `PaymentPort`, `IdempotencyStore`, `AuditStore`, `OutboxStore` | Hexagonal server facade, extension registry, ports, 12-step pipeline |
| `ucp.client` | `UCPClient`, `MerchantSession`, `ClientExtension`, `CommerceClient`, `SafeProfileFetcher`, `make_guarded_client`, `CircuitBreaker` | Async client, SSRF-guarded profile fetcher, circuit breaker |
| `ucp.transports` | `MCPTransport`, `RESTTransport`, `UCPTransport`, `mcp.create_app`, `rest.create_app` | Stateless MCP & REST client transports and zero-dependency ASGI server factories |
| `ucp.jose` | `Signer`, `LocalSigner`, `KeyRing`, `jws_sign`, `jws_verify`, `parse_jwk_set` | JOSE facade (`ES256`/`ES384`/`ES512`, `Ed25519`, legacy `EdDSA`) with RFC 8785 JCS; one async `Signer` (`kid`, `alg`, `public_jwk()`, `sign()`) for local keys and KMS/HSM adapters |
| `ucp.testing` | `create_fake_shop`, fake ports & agent, contract suites | Reusable in-memory test doubles and adapter contract tests |

---

## Architecture

```mermaid
flowchart TB
    Agent["Buyer Agent / Platform"] --> Client["client: UCPClient → MerchantSession"]
    Client --> Transports["transports: mcp, rest (client & ASGI apps)"]
    Agent --> Transports
    Transports --> Pipeline["server: RequestPipeline (12 steps)"]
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
