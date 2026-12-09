# OCSF Export Format — Design Spec

- **Date:** 2026-06-27
- **Status:** Approved design, pending spec review
- **Part of:** OCSF full phased adoption, sequenced **A → B → C**. This spec is **A**.
  - **A — OCSF export format** (this spec): analytic findings out as OCSF.
  - **B — OCSF-native internal model**: `models.py`/`parsers.py` and all consumers.
  - **C — Rust eBPF sensor** emits OCSF at the source.

## 1. Goal & background

The analyzer already renders an analysis report (`honeypot_ai.report.analyze_events`)
into MISP, Splunk HEC, and Wazuh NDJSON via dedicated exporters. This sub-project
adds an **OCSF** exporter so honeypot detections are consumable by any OCSF 1.8.0
consumer (SIEMs, OCSF data lakes, Amazon Security Lake via a downstream Parquet
conversion) without coupling to one vendor.

Scope is the **analytic layer**: scored risky sessions and ML alerts become OCSF
**Detection Finding** events. Per-event activity-class mapping and any change to
the internal event model are deferred to **B** by design — keeping A self-contained
with no A/B rework.

## 2. OCSF target facts (verified 2026-06-27 against schema.ocsf.io)

- **Pinned version:** `1.8.0` (latest stable, released 2026-03-18). Single module
  constant `OCSF_VERSION = "1.8.0"` for easy bump.
- **Class:** Detection Finding, `class_uid = 2004`, `category_uid = 2` (Findings).
- **`type_uid = class_uid * 100 + activity_id`** → Create = `200401`.
- **Required attributes** (always present + valid): `activity_id`, `category_uid`,
  `class_uid`, `finding_info`, `metadata`, `severity_id`, `time`, `type_uid`.
- **`activity_id` enum:** 0 Unknown, 1 Create, 2 Update, 3 Close, 99 Other → we emit **1 (Create)**.
- **`severity_id` enum:** 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal, 99 Other.
- Source of truth: `https://schema.ocsf.io/1.8.0/classes/detection_finding`.

## 3. Scope

**In:** `--format ocsf` on `analyze`; report → Detection Finding NDJSON; ML-alert
parity; lightweight required-attribute validation; tests; README note.

**Out (deferred):** activity-class events (Process/File/Network/HTTP/DNS/Auth) → B;
internal model/parser changes → B; Rust sensor emission → C; Parquet/Security-Lake
partitioning → downstream of A; an `ocsf-stream` tailer → optional follow-up.

## 4. Module & interfaces

New `src/honeypot_ai/ocsf.py`, stdlib-only, mirroring `wazuh.py` shape/naming.

**Public:**
- `OCSF_VERSION = "1.8.0"`, `DETECTION_FINDING_CLASS_UID = 2004`, `FINDINGS_CATEGORY_UID = 2`
- `report_to_ocsf_findings(report) -> list[dict]`
- `report_to_ocsf_ndjson(report) -> str`
- `ml_alerts_to_ocsf_ndjson(alerts) -> str`

**Internal:** `_session_to_detection_finding(...)`, `_ml_alert_to_detection_finding(...)`,
`_attacks(mitre)`, `_observables(iocs)`, `_evidences(session)`, `_severity_id(...)`,
`_metadata()`, `_ocsf_time(dt) -> int` (epoch ms), `_validate_finding(dict)`.

**CLI:** add `"ocsf"` to the `analyze --format` choices and dispatch
`report_to_ocsf_ndjson` (parallel to the existing `wazuh` branch). Document in README.

## 5. Mapping: scored session → Detection Finding

| OCSF attribute | Source |
|---|---|
| `class_uid` / `category_uid` / `type_uid` | constants: 2004 / 2 / 200401 |
| `class_name` / `category_name` / `activity_name` / `type_name` | "Detection Finding" / "Findings" / "Create" / "Detection Finding: Create" |
| `activity_id` | 1 (Create) |
| `time` | session start (epoch ms) |
| `start_time` / `end_time` | session window bounds (epoch ms) |
| `severity_id` | `_severity_id` from the analyzer's severity bucket |
| `risk_score` | session heuristic/anomaly score |
| `count` | session event count |
| `message` | short human summary |
| `finding_info` | `{uid: session id, title, desc, types: ["Honeypot Attacker Session"], first_seen_time, last_seen_time}` |
| `attacks[]` | existing MITRE mapping → `{tactic:{name,uid}, technique:{name,uid}, version}` |
| `observables[]` | IOCs, typed (§5.2) |
| `evidences[]` | key events / command lines (start minimal) |
| `src_endpoint` | attacker IP → `{ip, ...}` |
| `dst_endpoint` | honeypot/protected endpoint |
| `metadata` | `{version: OCSF_VERSION, product: {name: "honeypot-ai", vendor_name: "NSF Research", version: <honeypot-ai-research package version, 0.1.0>}}` |

**§5.1 Severity map:** unknown→0, low→2, medium→3, high→4, critical→5. The exact
input buckets the analyzer emits will be enumerated during implementation and a test
pins each case.

**§5.2 Observables:** IOC kind → OCSF Observable `{name, type, type_id, value}`:
IP→"IP Address", domain→"Hostname"/Domain, url→"URL String", hash→"Hash",
username→"User Name", command→"Command Line". Exact `type_id` integers are pinned
from the OCSF 1.8.0 Observable object enum and asserted in tests against the vendored
schema fixture (§6) — not hand-guessed here.

**ML alerts:** `_ml_alert_to_detection_finding` maps endpoint→`dst_endpoint`,
anomaly score→`risk_score`/`severity_id`, alert reasons→`finding_info.desc` +
`evidences`. Same envelope and validation as sessions.

## 6. Validation & version pinning

- **Runtime (no new dependency):** `_validate_finding` asserts the 8 required
  attributes are present, `activity_id`/`severity_id` are in-range, and
  `type_uid == class_uid * 100 + activity_id`. Raises `ValueError` on violation;
  the CLI surfaces a clear error.
- **Strict (test-only):** a vendored OCSF 1.8.0 `detection_finding` schema fixture
  under `tests/fixtures/ocsf/` backs an optional structural-validation test. Use
  `jsonschema` only if added as a **test** dependency — never at runtime.
- `OCSF_VERSION` is the single bump point.

## 7. Serialization

NDJSON — one Detection Finding JSON object per line, UTF-8, newline-terminated
(same primitive as `wazuh.py`). `sort_keys=True` for deterministic, test-stable output.

## 8. Testing (TDD, red→green per function)

New `tests/test_ocsf.py`:
- `sample_logs/honeypot.ndjson` → report → findings: ≥1 finding; all 8 required
  attrs present; `class_uid==2004`, `category_uid==2`, `type_uid==200401`.
- severity-map cases; MITRE→`attacks` shape; IOC→`observables` typing per kind.
- NDJSON round-trip (`json.loads` each line).
- `_validate_finding` rejects a missing-required-attr and an out-of-range enum.
- optional: strict structural validation against the vendored fixture.

## 9. Risks / open items

- Observable `type_id` integers + any Domain-specific observable: confirm against the
  1.8.0 Observable enum during implementation (covered by the fixture test).
- Enumerate the analyzer's actual severity buckets to finalize `_severity_id`.
- `finding_info.analytic`, `evidences`, and `confidence` start minimal (YAGNI), grow later.

## 10. Relationship to later sub-projects

The `_session_to_detection_finding` / `_observables` / `_attacks` mapping built here
is the intended seam that **B** adopts when the internal model becomes OCSF-native, so
the field-level mapping work carries forward rather than being thrown away.
