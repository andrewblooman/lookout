"""Shared test helpers."""
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

from app.services.indicators import warninglists

FIXTURES = Path(__file__).parent / "fixtures"


def fixture_lists() -> warninglists.Lists:
    data = json.loads((FIXTURES / "warninglists.json").read_text())
    return warninglists.Lists.build({k: tuple(v) for k, v in data.items() if not k.startswith("_")})


def with_warninglists(case):
    """Serve the fixture warninglists for the duration of a test case."""
    patcher = patch.object(warninglists, "current", AsyncMock(return_value=fixture_lists()))
    patcher.start()
    case.addCleanup(patcher.stop)
