import json
from pathlib import Path

from ucp.schemas import SCHEMA_MODELS, build_json_schemas, export_schemas


def test_build_and_export_json_schemas(tmp_path: Path) -> None:
    schemas = build_json_schemas()
    assert set(schemas) == set(SCHEMA_MODELS)

    written = export_schemas(tmp_path)
    assert len(written) == len(SCHEMA_MODELS)
    for rel_path, target in written.items():
        assert target.exists()
        parsed = json.loads(target.read_text(encoding="utf-8"))
        assert parsed["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert "properties" in parsed
        assert rel_path.endswith(".schema.json")
