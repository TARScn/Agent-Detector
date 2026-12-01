"""Export the FastAPI OpenAPI document for the frontend type generator."""
from __future__ import annotations

import json
from pathlib import Path

from agent_detector.console.api.app import create_app


def main() -> None:
    app = create_app(serve_console=False)
    out = Path(__file__).resolve().parents[1] / "openapi.json"
    out.write_text(json.dumps(app.openapi(), ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
