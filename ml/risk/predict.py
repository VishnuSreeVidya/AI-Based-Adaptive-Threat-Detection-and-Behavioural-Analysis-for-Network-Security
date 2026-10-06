from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict, Optional, Union

import numpy as np
import pandas as pd

from ml.classification.predict import ThreatDetector, load_detector as load_threat
from ml.anomaly.predict import AnomalyDetector, load_detector as load_anomaly
from ml.risk.fuzzy_engine import RiskEngine, RiskResult

__all__ = ["RiskPredictor", "load_predictor", "predict_risk"]


class RiskPredictor:
    def __init__(
        self,
        threat_detector: Optional[ThreatDetector] = None,
        anomaly_detector: Optional[AnomalyDetector] = None,
        engine: Optional[RiskEngine] = None,
    ):
        self.threat = threat_detector or load_threat()
        self.anom = anomaly_detector or load_anomaly()
        self.engine = engine or RiskEngine()

    def predict_one(self, sample: Union[Dict[str, Any], pd.Series, np.ndarray]) -> Dict[str, Any]:
        td = self.threat.predict_one(sample)
        ad = self.anom.predict_one(sample)
        res = self.engine.compute(td["malicious_probability"], ad["anomaly_score"])
        out = asdict(res)
        out["thresholds"] = {
            "threat_threshold": float(td["threshold_used"]),
            "anomaly_threshold": float(ad["threshold_used"]),
        }
        return out

    def predict(self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]]) -> pd.DataFrame:
        td = self.threat.predict(X, include_probabilities=True)
        ad = self.anom.predict(X)
        res_list = []
        for i in range(len(td)):
            r = self.engine.compute(float(td.iloc[i]["malicious_probability"]), float(ad.iloc[i]["anomaly_score"]))
            res_list.append(
                {
                    "known_threat_probability": float(r.known_threat_probability),
                    "anomaly_score": float(r.anomaly_score),
                    "risk_score": float(r.risk_score),
                    "risk_level": r.risk_level,
                    "risk_factors": r.risk_factors,
                    "explanation": r.explanation,
                }
            )
        df = pd.DataFrame(res_list)
        return df


def load_predictor() -> RiskPredictor:
    return RiskPredictor()


def predict_risk(
    X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]],
    predictor: Optional[RiskPredictor] = None,
) -> pd.DataFrame:
    p = predictor or load_predictor()
    return p.predict(X)
