from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import Enum
from typing import Any, Dict, Optional

__all__ = ["VerificationState"]


class VerificationState(Enum):
    ANOMALY = "ANOMALY"
    THREAT_CANDIDATE = "THREAT_CANDIDATE"
    UNDER_REVIEW = "UNDER_REVIEW"
    VERIFIED_THREAT = "VERIFIED_THREAT"
    REJECTED = "REJECTED"
    BENIGN = "BENIGN"
