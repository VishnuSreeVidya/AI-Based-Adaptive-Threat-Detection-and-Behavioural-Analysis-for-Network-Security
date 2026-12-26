# Phase 6 Report — Safe Sandbox-Based Behavioural Analysis

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 6 — Safe Sandbox Behavioural Analysis (Simulated)
**Status:** Complete. All tests executed; implementation uses controlled/simulated behaviours only.

---

## 1. Objective

Implement a safe behavioural-analysis framework that collects behavioural evidence from controlled, deterministic test scenarios inside a project-local sandbox. Phase 6 produces BehaviourFeatures suitable for Phase 7; it does not compute behavioural deviation and does not perform final risk refinement.

---

## 2. Safety model

This phase prioritizes safety. No real malware, arbitrary executables, or external attacks are executed. All activity is simulated via structured events and minimal, local, controlled file writes to generated fixture files inside sandbox/runtime/.

Explicit safety policy enforced via sandbox.safety.SandboxSafety with safe failure (SandboxError).

---

## 3. Sandbox boundaries

- Allowed root: project-local sandbox/ (resolved). 
- Path validation: all paths resolved; ensure_inside() rejects paths outside sandbox (including C:\Windows\..., traversal ../).
- Executable rejection: .exe, .bat, .cmd, .ps1, .sh, .msi, .com, .scr, .dll rejected.
- External process/network execution: disabled by policy (raises SandboxError).
- Destructive operations: rejected by policy.
- Runtime storage: sandbox/runtime/, sandbox/outputs/, sandbox/logs/ used.

---

## 4. Behaviour event schema

BehaviourEvent (dataclass) fields: `event_type`, `timestamp`, `process_name`, `file_operation`, `file_count`, `bytes_read`, `bytes_written`, `connection_count`, `failed_login_count`, `destination_count`, `new_destination_count`, `device_change`, `access_frequency`, `duration`, `data_volume`. Validation rejects negative values and malformed input.

---

## 5. Controlled scenarios

Deterministic fixtures implemented in sandbox/fixtures.py:
- NORMAL_BEHAVIOUR
- HIGH_FILE_ACTIVITY
- HIGH_DATA_VOLUME
- HIGH_CONNECTION_ACTIVITY
- FAILED_LOGIN_ACTIVITY
- NEW_DESTINATION
- MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR

All represent synthetic/test behaviours only (no real network connections or attacks).

---

## 6. Behavioural feature extraction

BehaviourCollector records events, validates them, aggregates to BehaviourFeatures (totals + counts + duration + `behaviour_features` metadata). Evidence serialized to JSON in `sandbox/outputs/`.

---

## 7. Evidence format

`json
{
  "scenario_id": "...",
  "file_count": ...,
  "bytes_read": ...,
  "bytes_written": ...,
  "data_volume": ...,
  "connection_count": ...,
  "failed_login_count": ...,
  "new_destination_count": ...,
  "destination_count": ...,
  "access_frequency": ...,
  "duration": ...,
  "behaviour_features": {"event_count": ...}
}
`
Values come from controlled fixture/event execution. No security conclusions.

---

## 8. Security restrictions tested

- Absolute paths outside sandbox rejected
- ../ traversal rejected
- Windows system paths rejected
- Unsupported executable types rejected
- External process execution disabled
- External network execution disabled
- Negative/malformed events rejected

---

## 9. Test results

- Phase 6 tests: 19 passed (	ests/test_sandbox.py)
- Existing Phase 1–5: 116 passed
- Total: 135 passed
- No existing tests modified

---

## 10. Limitations

Simulated telemetry only; not a live process monitor. Designed for safe testing and to produce structured features for downstream analysis.

---

## 11. Real malware execution

Not used. Deliberately avoided due to safety constraints; all behaviours are synthetic.

---

## 12. Consumption by Phase 7

Phase 6 outputs BehaviourFeatures/evidence JSONs suitable as inputs to Phase 7 behavioural baseline comparison and deviation calculation. Phase 7 is not implemented here.

---

## Verification

pytest -q: 135 passed, 312 warnings (existing, unchanged). Files created: sandbox package modules + 	ests/test_sandbox.py + docs/phase6_sandbox_behavioural_report.md. No dependencies added.
