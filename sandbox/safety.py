from __future__ import annotations

import os
from pathlib import Path
from typing import Union

__all__ = ["SandboxSafety", "SandboxError"]


class SandboxError(Exception):
    pass


class SandboxSafety:
    def __init__(self, allowed_root: Union[str, Path] | None = None):
        if allowed_root is None:
            self.allowed_root = (Path(__file__).parent).resolve()
        else:
            self.allowed_root = Path(allowed_root).resolve()
        self.allowed_root.mkdir(parents=True, exist_ok=True)

    def resolve(self, path: Union[str, Path]) -> Path:
        return Path(path).resolve()

    def ensure_inside(self, path: Union[str, Path]) -> Path:
        p = self.resolve(path)
        try:
            p.relative_to(self.allowed_root)
        except ValueError:
            raise SandboxError(f"path {p} is outside sandbox root {self.allowed_root}")
        return p

    def reject_executable(self, path: Union[str, Path]) -> None:
        p = Path(path)
        ext = p.suffix.lower()
        if ext in (".exe", ".bat", ".cmd", ".ps1", ".sh", ".msi", ".com", ".scr", ".dll"):
            raise SandboxError(f"unsupported executable type: {ext}")

    def reject_external_process_request(self) -> None:
        raise SandboxError("external process execution disabled")

    def reject_network_execution_request(self) -> None:
        raise SandboxError("network execution disabled")

    def reject_destructive(self, op: str) -> None:
        raise SandboxError(f"destructive operation rejected: {op}")
