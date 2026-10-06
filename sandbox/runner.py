from __future__ import annotations

from typing import Dict

from sandbox.collector import BehaviourCollector
from sandbox.fixtures import ControlledFixtures, SCENARIOS

__all__ = ["run_scenario", "run_all"]


def run_scenario(name: str, collector: BehaviourCollector | None = None) -> Dict:
    c = collector or BehaviourCollector()
    f = ControlledFixtures(safety=c.safety)
    meth = {
        "NORMAL_BEHAVIOUR": f.normal,
        "HIGH_FILE_ACTIVITY": f.high_file_activity,
        "HIGH_DATA_VOLUME": f.high_data_volume,
        "HIGH_CONNECTION_ACTIVITY": f.high_connection_activity,
        "FAILED_LOGIN_ACTIVITY": f.failed_login_activity,
        "NEW_DESTINATION": f.new_destination,
        "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR": f.multi_factor_suspicious,
    }[name]
    evs = meth()
    for e in evs:
        c.record(e)
    feats = c.aggregate(name)
    c.save_evidence(feats)
    return feats.to_dict()


def run_all() -> Dict[str, Dict]:
    res = {}
    for s in SCENARIOS:
        res[s] = run_scenario(s)
    return res
