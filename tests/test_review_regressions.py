import httpx2
import pytest

from ucp.core import (
    UCPError,
)
from ucp.transports import MCPTransport

BASE = "https://shop.example"
LINES = [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]
CREATE = {"checkout": {"line_items": LINES}}


async def test_mcp_redirect_is_never_followed():
    seen = []

    def redirect(request: httpx2.Request):
        seen.append(request.url.path)
        return httpx2.Response(307, headers={"Location": BASE + "/elsewhere"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(redirect)) as http:
        with pytest.raises(UCPError, match="redirect"):
            await MCPTransport(http).invoke(
                endpoint=BASE + "/mcp",
                agent_profile_url="https://agent.example/.well-known/ucp",
                operation="search_catalog",
                payload={},
            )
    assert seen and set(seen) == {"/mcp"}
