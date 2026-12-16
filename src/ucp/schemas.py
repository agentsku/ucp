"""Language-agnostic JSON Schema (Draft 2020-12) exporter using official `ucp_sdk.models`."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel
from ucp_sdk import models as ucp_models

from ucp.protocol.models import OrderWebhookEvent

SCHEMA_MODELS: frozendict[str, type[BaseModel]] = frozendict(
    {
        "ucp/2026-08-25/catalog_item.schema.json": ucp_models.Product,
        "ucp/2026-08-25/cart.schema.json": ucp_models.Cart,
        "ucp/2026-08-25/checkout.schema.json": ucp_models.Checkout,
        "ucp/2026-08-25/order.schema.json": ucp_models.Order,
        "ucp/2026-08-25/order_webhook_event.schema.json": OrderWebhookEvent,
    }
)


def build_json_schemas(
    models: Mapping[str, type[BaseModel]] = SCHEMA_MODELS,
) -> frozendict[str, str]:
    """Generate deterministic JSON Schema strings for every UCP contract model."""
    out: dict[str, str] = {}
    for rel_path, model in models.items():
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            **model.model_json_schema(),
        }
        out[rel_path] = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    return frozendict(out)


def export_schemas(
    output_dir: Path, models: Mapping[str, type[BaseModel]] = SCHEMA_MODELS
) -> dict[str, Path]:
    """Write all versioned UCP JSON Schemas (or the given `models`) into `output_dir`."""
    written: dict[str, Path] = {}
    for rel_path, content in build_json_schemas(models).items():
        target = output_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written[rel_path] = target
    return written
