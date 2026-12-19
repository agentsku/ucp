# AGENTS.md — design rules for `ucp`

`ucp` is the Python **client** for the Universal Commerce Protocol (UCP `2026-08-25`), used by
shopping agents. It has no server: stores run their own UCP (Shopify natively, Scoutelle in Go).
Don't add a server, a payment-extension registry or request signing back without a consumer that
needs it.

## 1. Layers

- `core/` (money, errors, ids, clock, envelopes, wire JSON) and `protocol/` (discovery,
  negotiation, models, wire parsing, URL policy) are pure: they import no HTTP client.
  `tests/test_library_boundaries.py` enforces this.
- `transports/` holds the MCP and REST bindings; `client/` holds `UCPClient`, `MerchantSession`
  and one small client per capability (`client/capabilities.py`), each depending only on the
  `OperationRunner` protocol.
- `testing/` holds `StubStore`, the in-memory store tests run against.
- No store-specific logic: no hardcoded hosts, currencies or business rules. What a consumer
  decides (which variants it can sell, which countries it ships to) stays in the consumer.

## 2. Tolerant parsing, strict safety

- Parse what real stores send. Sparse products are completed before strict validation
  (`protocol/versions.py`); one bad variant or price field costs only that field or variant.
- Stock is in stock only when the store says so (`availability.available is true`).
- A JSON-RPC error that arrives with an HTTP error status is read, so `UCPError` carries the
  store's code and reason.
- When you meet a new store quirk, add it to the parser or transport with a test against
  `StubStore` or a recorded reply, never as a workaround in a consumer.

## 3. Outbound HTTP

- Requests go through `make_guarded_client()`: HTTPS only, connect-time IP checks against private
  and special-use ranges, redirects disabled, no environment proxies, identity encoding only, and
  bounded response sizes.
- Merchant hosts pass a `HostPolicy`; service endpoints must stay within the merchant's host.
- State-changing calls send an idempotency key; `checkouts.pay()` derives a deterministic one
  from the checkout id and version.

## 4. Python 3.15+ conventions and verification

- Target Python 3.15+ idioms where appropriate (PEP 810 `lazy import`, PEP 814 `frozendict`,
  PEP 661 `UNSET`, PEP 695 generics).
- Document code with docstrings only: every public module, class, function and method has one
  (ruff `D1`), and rationale lives in the docstring of the code it explains. No inline or
  standalone `#` comments in `src/` or `tests/`; only tool directives (`# noqa`, `# ty: ignore`,
  `# fmt: skip`, `# pragma: no cover`). `tests/test_conventions.py` enforces this.
- Run all checks before completing work:
  ```bash
  uv run ruff check .
  uv run ruff format --check .
  uv run deptry src
  uv run ty check
  uv run pytest
  ```
- Keep test coverage at or above the configured 95%.
