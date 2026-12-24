"""Export the static OpenAPI 3.1 spec to openapi.json (for API.market / RapidAPI import)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.main import app  # noqa: E402

spec = app.openapi()
spec.setdefault("servers", [{"url": "https://YOUR-DEPLOYMENT-HOST", "description": "Replace with your deployed base URL"}])
(ROOT / "openapi.json").write_text(json.dumps(spec, indent=2, ensure_ascii=False) + "\n")
print("wrote openapi.json", spec["openapi"], sorted(spec["paths"]))
