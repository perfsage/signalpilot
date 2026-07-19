"""PerfSage brand assets shared by HTML reports and the web dashboard."""

from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def logo_data_uri() -> str:
    """Return the bundled PerfSage logo as a base64 data URI."""
    candidates: list[Path] = []

    # Package-relative asset (shipped with the wheel)
    try:
        pkg_assets = Path(__file__).resolve().parent / "report" / "assets" / "perfsage-logo.png"
        candidates.append(pkg_assets)
    except Exception:
        pass

    workspace = Path(__file__).resolve().parent.parent.parent
    candidates.append(
        workspace / "src" / "signalpilot" / "report" / "assets" / "perfsage-logo.png"
    )

    for path in candidates:
        if path.exists():
            data = base64.b64encode(path.read_bytes()).decode()
            return f"data:image/png;base64,{data}"
    return ""


def logo_bytes() -> bytes | None:
    """Raw PNG bytes for static file routes."""
    uri = logo_data_uri()
    if not uri.startswith("data:image/png;base64,"):
        return None
    return base64.b64decode(uri.split(",", 1)[1])
