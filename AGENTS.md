# AGENTS.md — Design & Architecture Guidelines

Guidelines for agents working on `ucp` (Python 3.15+, UCP `2026-08-25`).
Payment and other checkout extensions live in separate packages, which depend on `ucp`.

## 1. Hexagonal Architecture & Dependency Rule

- Keep dependencies pointing inward: `core/`, `protocol/`, and `jose.py` **must not** import `transports/`, `server/`, `client/`, web frameworks, HTTP clients (`httpx2`/`httpcore2`), or concrete store/payment adapters.
- `ucp` **must never import an extension package**. Extensions depend on `ucp`, never the reverse.
- Maintain zero application coupling: no hardcoded store logic, currencies, or storefront rules.
- `MerchantApp` (`server/app.py`) is the merchant entry point: an ASGI 3.0 callable whose REST (`transports/rest.py`) and MCP (`transports/mcp.py`) routes feed the same `RequestPipeline` middleware chain (`server/middleware.py`) and `Shop` facade. Add a security gate as a new middleware, not as a branch in an existing one.
- Operation → capability → port mapping lives only in `protocol/operations.py` (`OPERATION_CAPABILITIES`, `OPERATION_PORTS`); `READ_ONLY_OPERATIONS` (Location, Ask) run with `ctx.read_only=True` and must never change state.
- `MerchantServer` (`server/shop.py`) is a thin facade: one shared `ShopPorts` (`server/shop_ports.py`, reached as `shop.ports`), `ProfilePublisher` (`server/profile.py`: capabilities, `/.well-known/ucp`, response envelopes), `CheckoutRecords` and `CheckoutFlow` (`server/checkout_flow.py`: offers, transitions, payment, orders) and one handler per non-checkout operation (`server/routes.py`). Add behaviour to the part that owns it, not to the facade.
- `MerchantSession` (`client/ucp_client.py`) keeps negotiation and `run`; each capability has its own small client in `client/capabilities.py` (`session.catalog`, `.carts`, `.checkouts`, `.orders`, `.locations`, `.business`), depending only on the `OperationRunner` protocol.
- In-memory stores are test doubles in `ucp.testing`; production code never defaults to them. Missing persistence fails closed (`503`).

## 2. Extension Registry (Open/Closed)

- Server extensions implement `ucp.server.CheckoutExtension` (`name`, `extends`, `field`, `validate`, `requires`, `seal`, `prepare`); agent extensions implement `ucp.client.ClientExtension` (`name`, `verify_response`). `Shop` and `UCPClient` must stay extension-agnostic — no extension-specific branches.
- An extension's wire `field` is server-owned everywhere except `complete_checkout` (`ucp.protocol.operations.EXTENSIBLE_OPERATIONS`); the owning extension validates its own block.
- Offers are stripped of extension fields before sealing; every state change clears `CheckoutRecord.seals`.
- **Fail closed**: a checkout in `CheckoutRecord.locked` never completes without its registered extension (`503 extension_unavailable`), and at most one extension may gate a completion.

## 3. Minor-Unit Money & Pricing Authority

- `Money` stores exact non-negative integer minor units (`amount_minor`, alias `amount`) and a validated 3-letter ISO 4217 `currency`. Strictly reject floats, booleans, and non-monetary codes.
- All UCP `2026-08-25` wire amounts are integer minor units.
- The server (`Shop` / `CheckoutPort`) is the single source of truth for prices and totals. Persist the approved total, version, principal, extension locks & seals, and payment reference in `CheckoutRecord`, and reject completion if totals drift.

## 4. Fail-Closed Security, Idempotency & Outbound HTTP

- **Auth & ownership**: `RequestPipeline` fails closed when unconfigured. Enforce RFC 9421 request signatures (signed `created` timestamp, max 5m age / 1m forward skew) and tenant/principal ownership on every cart, checkout, and order operation. Request bodies are validated against the official `ucp-sdk` request models (open to extension fields) and must reject server-owned fields (`operations.SERVER_OWNED_FIELDS`, `_`-prefixed private state, and response-only line item/item fields such as `price`).
- **Idempotency & concurrency**: Reserve keys by `(tenant, authenticated_profile_url, operation, idempotency_key)` and hash canonical JSON arguments (including resource ID, excluding transport metadata / JSON-RPC envelope ID). Return HTTP 409 (`idempotency_conflict` / `idempotency_in_progress`) on mismatch or active lease.
- **Atomic checkout & payment**: Checkout replacements must atomically check owner and version (CAS). Run extension verification (`prepare`) and persist the payment reference **before** calling `PaymentPort` so provider timeouts remain pending for `shop.reconcile_checkout` instead of permitting duplicate payments.
- **SSRF boundary**: Outbound calls require HTTPS with connect-time IP checks (`make_guarded_client()` using `httpx2` + `httpcore2`), redirects disabled, environment proxies disabled, identity encoding (reject compressed responses), and bounded response sizes.

## 5. Protocol Facades & Wire Models

- **Wire anti-corruption (`protocol/versions.py`)**: Map official `ucp-sdk` (`2026-08-25`) models into normalized domain models while preserving the original `raw` dict so field-dropping never breaks RFC 8785 JCS signatures computed by extensions.
- **JOSE & RFC 9421 (`jose.py`, `protocol/signatures.py`)**: Keep thin in-house facades over `joserfc`, `rfc8785`, and `http-sf`. Allow only EC P-256/P-384/P-521 (`ES256`/`ES384`/`ES512`) and `Ed25519` (accepting legacy `EdDSA`).

## 6. Python 3.15+ Conventions & Verification

- Target Python 3.15+ idioms where appropriate (PEP 810 `lazy import`, PEP 814 `frozendict`, PEP 661 `UNSET` sentinel, PEP 695 generics).
- Document code with docstrings only: every public module, class, function and method has one (ruff `D1`), and rationale (SEC/BUG/PROTO notes, "why") lives in the docstring of the code it explains. No inline or standalone `#` comments in `src/`, `tests/` or `examples/`; only tool directives (`# noqa`, `# ty: ignore`, `# fmt: skip`, `# pragma: no cover`). `tests/test_conventions.py` enforces this.
- Run all checks before completing work:
  ```bash
  uv run ruff check .
  uv run ruff format --check .
  uv run deptry src
  uv run ty check
  uv run pytest
  ```
- Maintain test coverage at or above the configured `95%` threshold. Test the extension registry with toy extensions, never with a real extension package.
