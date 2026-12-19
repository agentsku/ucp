# ucp

[![CI](https://github.com/agentsku/ucp/actions/workflows/ci.yml/badge.svg)](https://github.com/agentsku/ucp/actions/workflows/ci.yml)
[![Python 3.15+](https://img.shields.io/badge/python-3.15%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![UCP 2026-08-25](https://img.shields.io/badge/UCP-2026--08--25-black.svg)](https://github.com/Universal-Commerce-Protocol/ucp)

**Python client for the Universal Commerce Protocol (`UCP 2026-08-25`).**

It discovers a store from its `/.well-known/ucp` profile, negotiates a version, transport and
capabilities, and gives you one typed client per capability: catalog, carts, checkouts, orders,
locations and Ask. It speaks MCP and REST, fetches profiles through an SSRF-guarded HTTP client,
and parses store replies the way real stores send them, so a sparse Shopify product still reads
as a product.

---

## Installation

Requires **Python 3.15+**.

```bash
uv add "agentsku-ucp[http]"   # imported as `ucp`; the [http] extra brings the HTTP client
```

---

## Quick start

```python
from ucp.client import UCPClient

async with UCPClient(
    agent_profile_url="https://agent.example/.well-known/ucp",
    allowed_hosts=["shop.example"],
) as client:
    shop = await client.connect("https://shop.example")
    found = await shop.catalog.search("sneakers")
    sku = found.data[0].variants[0].sku_id

    checkout = await shop.checkouts.create(line_items=[{"item": {"id": sku}, "quantity": 1}])
    # Re-reads the checkout, requires ready_for_complete, and completes it with a deterministic
    # idempotency key, so retrying the same offer after a timeout can't charge twice.
    paid = await shop.checkouts.pay(checkout.data, payment={"instruments": [...]})
```

A `MerchantSession` has `catalog` (`search`, `lookup`, `product`), `carts`, `checkouts` (with
`pay`), `orders`, `locations` and `business` (`ask`). Each call returns a `UCPResponse` with the
parsed data, the store's messages, its pagination and any policies.

Without `allowed_hosts`, any public HTTPS store passes `SafeHTTPSHostPolicy`; a custom
`HostPolicy` can narrow it further. Profiles are cached and fetched at most a few times per host
per minute.

### What "tolerant" means

Stores don't send textbook UCP. The parser:

- fills missing ids, titles and descriptions, and computes a missing `price_range`;
- skips a variant it can't price instead of dropping the product, and drops a bad list price
  instead of the variant;
- treats a variant as in stock only when `availability.available` is true;
- keeps messages that have a `code` but no `type` (Shopify's `not_found`);
- reads JSON-RPC errors that arrive with an HTTP error status, so a `UCPError` carries the store's
  own code and reason (for example `-32001` / `profile_unreachable`).

### Money

All amounts are exact ISO 4217 minor units:

```python
from ucp import Money

price = Money(amount_minor=1999, currency="USD")  # $19.99
```

---

## Testing against a store

`ucp.testing.StubStore` is an in-memory store that answers like a live one: sparse products,
`not_found` messages on lookups, and HTTP 404 or 422 with JSON-RPC errors.

```python
from ucp.testing import StubStore

store = StubStore(carts=True)
async with store.client() as client:
    session = await client.connect(store.host)
    cart = await session.carts.create(
        line_items=[{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]
    )
assert store.requests[-1][0] == "create_cart"
```

---

## Dependencies

| Library | Used for |
|---|---|
| `ucp-sdk` | Official UCP `2026-08-25` Pydantic schema models |
| `pydantic` | Domain models and validation |
| `httpx2`, `httpcore2`, `moka-py` (`[http]`) | Async HTTP with connect-time SSRF checks, and the profile cache |

---

## Local development

```bash
uv sync --all-extras
uv run ruff check .
uv run ruff format --check .
uv run deptry src
uv run ty check
uv run pytest
```

See [`AGENTS.md`](AGENTS.md) for the design rules.

## License

MIT. See [`LICENSE`](LICENSE).
