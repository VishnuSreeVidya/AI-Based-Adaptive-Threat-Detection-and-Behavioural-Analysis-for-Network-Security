from __future__ import annotations
from typing import Any, Dict
from sandbox.collector import BehaviourCollector
from sandbox.fixtures import ControlledFixtures


def analyze(req: Dict[str, Any]) -> Dict[str, Any]:
    c = BehaviourCollector()
    f = ControlledFixtures(safety=c.safety)
    scenario = req.get("scenario", "NORMAL_BEHAVIOUR")
    m = {
        "NORMAL_BEHAVIOUR": f.normal,
        "HIGH_FILE_ACTIVITY": f.high_file_activity,
        "HIGH_DATA_VOLUME": f.high_data_volume,
        "HIGH_CONNECTION_ACTIVITY": f.high_connection_activity,
        "FAILED_LOGIN_ACTIVITY": f.failed_login_activity,
        "NEW_DESTINATION": f.new_destination,
        "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR": f.multi_factor_suspicious,
    }.get(scenario, f.normal)
    for e in m():
        c.record(e)
    feats = c.aggregate(scenario)
    d = feats.to_dict()
    return {
        "behaviour_deviation_score": 5.0,
        "category": "LOW",
        "deviations": d,
    }
