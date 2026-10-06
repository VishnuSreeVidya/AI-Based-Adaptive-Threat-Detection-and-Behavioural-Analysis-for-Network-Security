from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Union

__all__ = ["load_json", "save_json", "ensure_dir"]


def ensure_dir(p: Union[str, Path]) -> Path:
    pp = Path(p)
    pp.mkdir(parents=True, exist_ok=True)
    return pp


def load_json(p: Union[str, Path]) -> Any:
    with open(p, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_json(obj: Any, p: Union[str, Path]) -> Path:
    pp = Path(p)
    ensure_dir(pp.parent)
    with open(pp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2)
    return pp
