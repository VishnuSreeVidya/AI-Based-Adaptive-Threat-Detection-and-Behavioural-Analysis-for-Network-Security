from __future__ import annotations

__all__ = ["MonitoringError", "MonitoringValidationError", "MonitoringResourceError"]


class MonitoringError(Exception):
    pass


class MonitoringValidationError(MonitoringError):
    pass


class MonitoringResourceError(MonitoringError):
    pass
