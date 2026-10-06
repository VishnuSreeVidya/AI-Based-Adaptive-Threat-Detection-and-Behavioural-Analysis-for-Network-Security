from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

from ml.behaviour.baseline import (
    BehaviourBaseline,
    DEFAULT_BASELINE_PATH,
    create_baseline_from_normal,
)
from ml.behaviour.scoring import BehaviourScorer
from ml.behaviour.validation import BEHAVIOUR_NUMERIC_FIELDS
from sandbox.collector import BehaviourCollector
from sandbox.fixtures import ControlledFixtures

_lock = threading.Lock()
_scorer: Optional[BehaviourScorer] = None


def _normal_observations() -> List[Dict[str, Any]]:
    observations: List[Dict[str, Any]] = []
    for _ in range(3):
        collector = BehaviourCollector()
        fixtures = ControlledFixtures(safety=collector.safety)
        for event in fixtures.normal():
            collector.record(event)
        observations.append(collector.aggregate("NORMAL_BEHAVIOUR").to_dict())
    return observations


def _get_scorer() -> BehaviourScorer:
    global _scorer
    if _scorer is None:
        with _lock:
            if _scorer is None:
                baseline: Optional[BehaviourBaseline] = None
                if DEFAULT_BASELINE_PATH.exists():
                    try:
                        baseline = BehaviourBaseline.load(DEFAULT_BASELINE_PATH)
                    except Exception:
                        baseline = None
                if baseline is None:
                    baseline = create_baseline_from_normal(_normal_observations())
                    try:
                        baseline.save(DEFAULT_BASELINE_PATH)
                    except OSError:
                        pass
                _scorer = BehaviourScorer(baseline=baseline)
    return _scorer


def _collect_scenario(scenario: str) -> Dict[str, Any]:
    collector = BehaviourCollector()
    fixtures = ControlledFixtures(safety=collector.safety)
    method = {
        "NORMAL_BEHAVIOUR": fixtures.normal,
        "HIGH_FILE_ACTIVITY": fixtures.high_file_activity,
        "HIGH_DATA_VOLUME": fixtures.high_data_volume,
        "HIGH_CONNECTION_ACTIVITY": fixtures.high_connection_activity,
        "FAILED_LOGIN_ACTIVITY": fixtures.failed_login_activity,
        "NEW_DESTINATION": fixtures.new_destination,
        "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR": fixtures.multi_factor_suspicious,
    }.get(scenario, fixtures.normal)
    for event in method():
        collector.record(event)
    return collector.aggregate(scenario).to_dict()


def analyze(req: Dict[str, Any]) -> Dict[str, Any]:
    scenario = req.get("scenario") or "NORMAL_BEHAVIOUR"
    custom = req.get("features") or {}
    scorer = _get_scorer()
    if any(k in custom for k in BEHAVIOUR_NUMERIC_FIELDS):
        current: Dict[str, Any] = dict(custom)
        scenario_id = f"custom:{scenario}"
    else:
        current = _collect_scenario(scenario)
        scenario_id = scenario
    result = scorer.compare(current, scenario_id=scenario_id).to_dict()
    return {
        "behaviour_deviation_score": float(result["overall_deviation_score"]),
        "category": str(result["deviation_category"]),
        "deviations": result,
    }
