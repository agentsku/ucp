"""Single-command demo: Shop (MCP ASGI app) + UCPClient discovery, search, and checkout."""

from __future__ import annotations

import asyncio

import httpx2

from ucp.client import UCPClient
from ucp.server import RequestPipeline
from ucp.testing import FakeAgentIdentity, StaticProfileFetcher, create_fake_shop
from ucp.transports import mcp


async def main() -> None:
    shop = create_fake_shop(with_payment=True)
    agent = FakeAgentIdentity.create()
    pipe = RequestPipeline(
        shop, profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()})
    )
    app = mcp.create_app(shop, pipeline=pipe, public_base_url="https://shop.example")

    async with (
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
        UCPClient(
            agent_profile_url=agent.profile_url,
            signer=agent.key,
            allowed_hosts=["shop.example"],
            http=http,
        ) as client,
    ):
        discovered = await client.discover("https://shop.example")
        print(f"Discovered {discovered.host} (UCP {discovered.profile.version})")

        if discovered.supports("dev.ucp.shopping.catalog"):
            catalog = await discovered.search_catalog(query="sneakers")
            for item in catalog.data:
                print(
                    f"- {item.title}: {item.variants[0].price.amount_minor} {item.variants[0].price.currency}"
                )

            sku = catalog.data[0].variants[0].sku_id
            checkout = await discovered.create_checkout(
                line_items=[{"item": {"id": sku}, "quantity": 1}]
            )
            print(f"Created checkout {checkout.data.id} ({checkout.data.status})")

            completed = await discovered.complete_checkout(
                checkout.data.id,
                payment={"token": "demo-tok"},
            )
            print(f"Completed checkout {completed.data.id} ({completed.data.status})")


if __name__ == "__main__":
    asyncio.run(main())
