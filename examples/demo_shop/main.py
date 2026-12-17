"""Single-command demo: a MerchantApp (REST + MCP) and a UCPClient doing discovery, search,
and checkout. The `Fake*` ports and stores are in-memory test doubles; swap in your own."""

from __future__ import annotations

import asyncio

import httpx2

from ucp import LocalSigner, MerchantApp
from ucp.client import UCPClient
from ucp.testing import (
    FakeAgentIdentity,
    FakeCatalogPort,
    FakeCheckoutPort,
    FakeIdempotencyStore,
    FakeOrderPort,
    FakePaymentPort,
    StaticProfileFetcher,
    fake_payment,
)


async def main() -> None:
    agent = FakeAgentIdentity.create()
    catalog = FakeCatalogPort()
    app = MerchantApp(
        base_url="https://shop.example",
        signer=LocalSigner.generate(kid="shop-key-1"),
        profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()}),
        idempotency=FakeIdempotencyStore(),
        catalog=catalog,
        checkout=FakeCheckoutPort(catalog),
        order=FakeOrderPort(),
        payment=FakePaymentPort(),
    )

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
                payment=fake_payment("demo-tok"),
            )
            print(f"Completed checkout {completed.data.id} ({completed.data.status})")


if __name__ == "__main__":
    asyncio.run(main())
