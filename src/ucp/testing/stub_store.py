"""`StubStore`: an in-memory UCP store for testing agents, served through an httpx mock transport.

It answers the way live stores (Shopify) do, so code tested against it meets real replies:

- products are sparse: no variant titles or descriptions, no `price_range`, and stock only where
  `availability.available` says so;
- a lookup leaves unknown ids out and adds a `not_found` message without a `type`;
- an unknown cart, checkout, order or product is HTTP 404 with a JSON-RPC error;
- with `agent_profile_reachable=False`, every call is HTTP 422 `profile_unreachable`, as a store
  answers an agent whose profile it can't fetch.

    store = StubStore(carts=True)
    async with store.client() as client:
        session = await client.connect(store.host)
        found = await session.catalog.search("sneakers")
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from typing import Any

import httpx2

from ucp.core.wire import json_compact, json_strict
from ucp.protocol.versions import DEFAULT_UCP_VERSION

type AskHandler = Callable[[dict[str, Any]], dict[str, Any]]
"""Answers an Ask request (`{"query": ..., ...}`) with the reply body."""

DEFAULT_PRODUCTS: tuple[dict[str, Any], ...] = (
    {
        "id": "prod-sneakers",
        "handle": "white-sneakers",
        "title": "White Sneakers",
        "vendor": "Scoutelle",
        "url": "https://shop.example/products/white-sneakers",
        "variants": [
            {
                "id": "sku-sneakers-42",
                "price": {"amount": 8900, "currency": "USD"},
                "availability": {"available": True},
                "options": [{"name": "Size", "label": "42"}],
            }
        ],
    },
    {
        "id": "prod-jacket",
        "handle": "rain-jacket",
        "title": "Rain Jacket",
        "vendor": "Scoutelle",
        "url": "https://shop.example/products/rain-jacket",
        "variants": [
            {
                "id": "sku-jacket-m",
                "price": {"amount": 14500, "currency": "USD"},
                "availability": {"available": True},
                "options": [{"name": "Size", "label": "M"}],
            }
        ],
    },
)
"""Two Shopify-shaped products: White Sneakers (one variant, $89) and Rain Jacket ($145)."""

_NOT_FOUND = -32004
_INVALID_PARAMS = -32602
_METHOD_NOT_FOUND = -32601


class _Refusal(Exception):
    """A call the store refuses: the HTTP status and JSON-RPC error to send."""

    def __init__(self, status: int, code: int, message: str, data_code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.data_code = data_code


class StubStore:
    """An in-memory UCP store at `https://{host}`, speaking MCP.

    `requests` records every tool call as `(tool, arguments)`, so tests can check what an agent
    sent. Products, carts, checkouts and orders live in memory for the store's lifetime.
    """

    def __init__(
        self,
        host: str = "shop.example",
        *,
        products: Sequence[Mapping[str, Any]] = DEFAULT_PRODUCTS,
        carts: bool = False,
        handoff: bool = False,
        ask: AskHandler | None = None,
        policies: Sequence[Mapping[str, Any]] = (),
        agent_profile_reachable: bool = True,
    ) -> None:
        """A store selling `products`.

        `carts` adds the cart capability; `handoff` gives checkouts a `continue_url` to the
        store's own checkout page; `ask` answers the Ask capability; `policies` are sent with
        every search reply.
        """
        self.host = host
        self.endpoint = f"https://{host}/api/ucp/mcp"
        self.products = {str(p["id"]): deepcopy(dict(p)) for p in products}
        self.carts_enabled = carts
        self.handoff = handoff
        self.ask_handler = ask
        self.policies = [deepcopy(dict(p)) for p in policies]
        self.agent_profile_reachable = agent_profile_reachable
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self._carts: dict[str, dict[str, Any]] = {}
        self._checkouts: dict[str, dict[str, Any]] = {}
        self._orders: dict[str, dict[str, Any]] = {}
        self._ids = 0

    @property
    def profile(self) -> dict[str, Any]:
        """The store's `/.well-known/ucp` document."""
        capabilities = ["dev.ucp.shopping.catalog", "dev.ucp.shopping.checkout"]
        capabilities.append("dev.ucp.shopping.order")
        if self.carts_enabled:
            capabilities.append("dev.ucp.shopping.cart")
        if self.ask_handler is not None:
            capabilities.append("dev.ucp.common.ask")
        return {
            "ucp": {
                "version": DEFAULT_UCP_VERSION,
                "services": {
                    "dev.ucp.shopping": [
                        {
                            "version": DEFAULT_UCP_VERSION,
                            "transport": "mcp",
                            "endpoint": self.endpoint,
                        }
                    ]
                },
                "capabilities": {name: [{"version": DEFAULT_UCP_VERSION}] for name in capabilities},
                "payment_handlers": {},
            }
        }

    def transport(self) -> httpx2.MockTransport:
        """An httpx transport that serves this store."""
        return httpx2.MockTransport(self._handle)

    def client(self, **kwargs: Any) -> Any:
        """A `UCPClient` that reaches only this store, through `transport()`. Keyword arguments
        go to `UCPClient` (for example `agent=` or `circuit_breaker=`)."""
        from ucp.client import UCPClient

        options: dict[str, Any] = {
            "agent_profile_url": "https://agent.example/.well-known/ucp",
            "allowed_hosts": [self.host],
            "http": httpx2.AsyncClient(transport=self.transport()),
        } | kwargs
        return UCPClient(**options)

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        """Serve the profile and the MCP endpoint; anything else is 404."""
        url = str(request.url)
        if request.method == "GET" and url == f"https://{self.host}/.well-known/ucp":
            return _json(200, self.profile)
        if request.method == "POST" and url == self.endpoint:
            return self._mcp(json_strict(request.content))
        return httpx2.Response(404)

    def _mcp(self, message: dict[str, Any]) -> httpx2.Response:
        """Answer one JSON-RPC `tools/call`."""
        req_id = message.get("id")
        params = message.get("params") or {}
        tool = str(params.get("name") or "")
        arguments = dict(params.get("arguments") or {})
        arguments.pop("meta", None)
        self.requests.append((tool, deepcopy(arguments)))
        try:
            if not self.agent_profile_reachable:
                raise _Refusal(422, -32001, "UCP discovery failed", data_code="profile_unreachable")
            result = self._call(tool, arguments)
        except _Refusal as refusal:
            error: dict[str, Any] = {"code": refusal.code, "message": str(refusal)}
            if refusal.data_code:
                error["data"] = {"code": refusal.data_code, "content": str(refusal)}
            return _json(refusal.status, {"jsonrpc": "2.0", "id": req_id, "error": error})
        content = {"structuredContent": result, "content": [{"type": "text", "text": ""}]}
        return _json(200, {"jsonrpc": "2.0", "id": req_id, "result": content})

    def _call(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """Run one tool."""
        handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "search_catalog": self._search,
            "lookup_catalog": self._lookup,
            "get_product": self._product,
            "create_checkout": self._create_checkout,
            "get_checkout": lambda a: self._checkout(a["id"]),
            "update_checkout": self._update_checkout,
            "complete_checkout": self._complete_checkout,
            "cancel_checkout": self._cancel_checkout,
            "get_order": lambda a: {"order": self._find(self._orders, a["id"], "order")},
        }
        if self.carts_enabled:
            handlers |= {
                "create_cart": self._create_cart,
                "get_cart": lambda a: self._cart(a["id"]),
                "update_cart": self._update_cart,
                "cancel_cart": self._cancel_cart,
            }
        if self.ask_handler is not None:
            handlers["ask_business"] = lambda a: self._ask(a.get("ask") or a)
        handler = handlers.get(tool)
        if handler is None:
            raise _Refusal(200, _METHOD_NOT_FOUND, f"Unknown tool {tool}")
        return handler(args)

    def _search(self, args: dict[str, Any]) -> dict[str, Any]:
        """Products whose title or vendor contains the query."""
        query = str((args.get("catalog") or {}).get("query") or "").strip().lower()
        found = [
            p
            for p in self.products.values()
            if not query
            or query in str(p.get("title", "")).lower()
            or query in str(p.get("vendor", "")).lower()
        ]
        reply: dict[str, Any] = {"products": deepcopy(found)}
        if self.policies:
            reply["policies"] = deepcopy(self.policies)
        return reply

    def _lookup(self, args: dict[str, Any]) -> dict[str, Any]:
        """The products with the given ids; unknown ids are left out, with a `not_found` message."""
        ids = [str(i) for i in (args.get("catalog") or {}).get("ids") or []]
        return {
            "products": [deepcopy(self.products[i]) for i in ids if i in self.products],
            "messages": [
                {"code": "not_found", "content": f"Product {i} not found"}
                for i in ids
                if i not in self.products
            ],
        }

    def _product(self, args: dict[str, Any]) -> dict[str, Any]:
        """One product."""
        product_id = str((args.get("catalog") or {}).get("id") or "")
        return {"product": deepcopy(self._find(self.products, product_id, "product"))}

    def _create_cart(self, args: dict[str, Any]) -> dict[str, Any]:
        cart_id = self._next("cart")
        lines = (args.get("cart") or {}).get("line_items") or []
        self._carts[cart_id] = self._session(cart_id, lines, "active", cart=True)
        return self._cart(cart_id)

    def _cart(self, cart_id: str) -> dict[str, Any]:
        return {"cart": deepcopy(self._find(self._carts, cart_id, "cart"))}

    def _update_cart(self, args: dict[str, Any]) -> dict[str, Any]:
        cart = self._find(self._carts, args["id"], "cart")
        if cart["status"] != "active":
            raise _Refusal(409, _INVALID_PARAMS, "Cart is closed")
        lines = (args.get("cart") or {}).get("line_items")
        if lines is not None:
            self._carts[cart["id"]] = self._session(cart["id"], lines, "active", cart=True)
        return self._cart(cart["id"])

    def _cancel_cart(self, args: dict[str, Any]) -> dict[str, Any]:
        cart = self._find(self._carts, args["id"], "cart")
        cart["status"] = "canceled"
        return self._cart(cart["id"])

    def _create_checkout(self, args: dict[str, Any]) -> dict[str, Any]:
        checkout_id = self._next("chk")
        lines = (args.get("checkout") or {}).get("line_items") or []
        self._checkouts[checkout_id] = self._checkout_session(checkout_id, lines)
        return self._checkout(checkout_id)

    def _checkout(self, checkout_id: str) -> dict[str, Any]:
        return {"checkout": deepcopy(self._find(self._checkouts, checkout_id, "checkout"))}

    def _update_checkout(self, args: dict[str, Any]) -> dict[str, Any]:
        current = self._find(self._checkouts, args["id"], "checkout")
        self._require_open(current)
        changes = args.get("checkout") or {}
        lines = changes.get("line_items")
        updated = self._checkout_session(
            current["id"],
            lines if lines is not None else _requested_lines(current),
            version=current["version"] + 1,
        )
        for key in ("buyer", "fulfillment"):
            if key in changes:
                updated[key] = changes[key]
        self._checkouts[current["id"]] = updated
        return self._checkout(current["id"])

    def _complete_checkout(self, args: dict[str, Any]) -> dict[str, Any]:
        current = self._find(self._checkouts, args["id"], "checkout")
        self._require_open(current)
        if current["status"] != "ready_for_complete":
            raise _Refusal(409, _INVALID_PARAMS, "Checkout is not ready")
        if not (args.get("checkout") or {}).get("payment"):
            raise _Refusal(422, _INVALID_PARAMS, "Payment is required")
        order_id = self._next("order")
        permalink = f"https://{self.host}/orders/{order_id}"
        current |= {"status": "completed", "order": {"id": order_id, "permalink_url": permalink}}
        current["version"] += 1
        self._orders[order_id] = {
            "ucp": {"version": DEFAULT_UCP_VERSION},
            "id": order_id,
            "checkout_id": current["id"],
            "permalink_url": permalink,
            "currency": current["currency"],
            "line_items": [
                {
                    **deepcopy(item),
                    "quantity": {"total": item["quantity"], "fulfilled": 0},
                    "status": "processing",
                }
                for item in current["line_items"]
            ],
            "totals": deepcopy(current["totals"]),
            "fulfillment": {"events": []},
        }
        return self._checkout(current["id"])

    def _cancel_checkout(self, args: dict[str, Any]) -> dict[str, Any]:
        current = self._find(self._checkouts, args["id"], "checkout")
        self._require_open(current)
        current["status"] = "canceled"
        current["version"] += 1
        return self._checkout(current["id"])

    def _ask(self, request: dict[str, Any]) -> dict[str, Any]:
        handler = self.ask_handler
        if handler is None:  # pragma: no cover - only routed when set
            raise _Refusal(200, _METHOD_NOT_FOUND, "Unknown tool ask_business")
        return handler(request)

    def _checkout_session(
        self, checkout_id: str, lines: Sequence[Mapping[str, Any]], *, version: int = 1
    ) -> dict[str, Any]:
        session = self._session(
            checkout_id, lines, "ready_for_complete" if lines else "incomplete", cart=False
        )
        session["version"] = version
        if self.handoff:
            session["continue_url"] = f"https://{self.host}/checkout/{checkout_id}"
        return session

    def _session(
        self, session_id: str, lines: Sequence[Mapping[str, Any]], status: str, *, cart: bool
    ) -> dict[str, Any]:
        """A cart or checkout pricing `lines` at the store's own prices."""
        priced = [self._line(index, line) for index, line in enumerate(lines)]
        subtotal = sum(line["totals"][0]["amount"] for line in priced)
        envelope: dict[str, Any] = {"version": DEFAULT_UCP_VERSION}
        session: dict[str, Any] = {
            "ucp": envelope,
            "id": session_id,
            "status": status,
            "currency": "USD",
            "line_items": priced,
            "totals": [
                {"type": "subtotal", "amount": subtotal},
                {"type": "total", "amount": subtotal},
            ],
        }
        if cart:
            session["continue_url"] = f"https://{self.host}/cart/{session_id}"
        else:
            envelope["payment_handlers"] = {}
            session["links"] = []
        return session

    def _line(self, index: int, line: Mapping[str, Any]) -> dict[str, Any]:
        """One line priced from the catalog; an unknown variant or bad quantity is refused."""
        item = line.get("item")
        sku = str(item.get("id") or "") if isinstance(item, dict) else ""
        quantity = line.get("quantity", 1)
        if type(quantity) is not int or quantity <= 0:
            raise _Refusal(422, _INVALID_PARAMS, "Invalid quantity")
        title, price = self._variant(sku)
        return {
            "id": f"li-{index + 1}",
            "item": {"id": sku, "title": title, "price": price},
            "quantity": quantity,
            "totals": [{"type": "total", "amount": price * quantity}],
        }

    def _variant(self, sku: str) -> tuple[str, int]:
        """The title and price of variant `sku`."""
        for product in self.products.values():
            for variant in product.get("variants") or []:
                if variant.get("id") == sku:
                    return str(product.get("title") or ""), int(variant["price"]["amount"])
        raise _Refusal(422, _INVALID_PARAMS, f"Unknown variant {sku}")

    def _require_open(self, checkout: Mapping[str, Any]) -> None:
        if checkout["status"] in {"completed", "canceled"}:
            raise _Refusal(409, _INVALID_PARAMS, f"Checkout is {checkout['status']}")

    def _find(self, records: dict[str, dict[str, Any]], key: str, kind: str) -> dict[str, Any]:
        record = records.get(str(key))
        if record is None:
            raise _Refusal(404, _NOT_FOUND, f"{kind.capitalize()} {key} not found", "not_found")
        return record

    def _next(self, prefix: str) -> str:
        self._ids += 1
        return f"{prefix}_{self._ids}"


def _requested_lines(session: Mapping[str, Any]) -> list[dict[str, Any]]:
    """A session's lines as a client sends them: variant id and quantity."""
    return [
        {"item": {"id": line["item"]["id"]}, "quantity": line["quantity"]}
        for line in session["line_items"]
    ]


def _json(status: int, body: Any) -> httpx2.Response:
    return httpx2.Response(
        status, content=json_compact(body), headers={"Content-Type": "application/json"}
    )
