# Skill for Falcon machine-learning file detections — design

Short design (small change). Approved in conversation on 2026-12-10.

## Why

Machine-learning detections (`MLSensorFPMLowest` and the like) fall to the `default` skill. Its mandatory check
`izin` ("is there evidence this was allowed?") can never be answered from Falcon data, so the agent ends at
`suspicious` even when the evidence shows a harmless file. Real case: `leveldb.framework/leveldb` in an Xcode
`Debug-iphoneos` build folder on a developer laptop, written by `rsync` of the user; the analyst closed it
as false positive (iOS debugging on the user's laptop), the agent said `suspicious` with the same
facts.

For a file detection the question is "is this file malicious?", not "was this allowed?".

## Goals

- The agent can reach `false_positive` for an ML detection when the file's origin, location and the weak ML score
  are all quoted from the data.
- A file whose origin is unknown stays `suspicious` (or `inconclusive` after the code's downgrade).

## Non-goals and anti-goals

- No code change. Skills already exist for this.
- `default` and the other skills keep their checks; `izin` stays mandatory there.
- Anti-goal: malware placed in a build folder is closed as false positive because of its path. The mandatory
  `asal` check (which process wrote the file) prevents this: a path alone is not enough.

## What ML alerts contain

Checked on the two stored alerts: `tactic: "Machine Learning"`, `technique: "Sensor-based ML"`,
`scenario: "NGAV"`, name `MLSensorFPMLowest`, `confidence: 10`, the file in `ioc_description` and
`quarantined_files`, `sha256`, `pattern_disposition_description` (quarantine). No process, command line or parent.
The writer of the file (`rsync`, run by the user) and the reader (`lipo`) appear only in the NG-SIEM results.

## Approaches

1. **New skill file `agent/skills/20-ml-file.md`, matched on `tactic: "Machine Learning"`** (chosen). No code;
   editable later from the Agent page. `tactic` covers sensor and cloud ML alike.
2. Make `izin` optional in `default`: rejected, loosens every other alert type.
3. Special handling in code: rejected, it is what skills are for.

## The skill

Mandatory checks (any of them unproven → no false positive):

- `file`: which file, which path, which hash.
- `asal`: which process and user wrote or loaded the file (from NG-SIEM).
- `tindakan_falcon`: the ML confidence and what Falcon did (quarantine or detect only).

Optional checks: `perilaku` (did the file run, connect out, start processes), `reputasi` (intel hit or prevalence;
"not found" still proves nothing), `terkait` (other alerts on the host with the same hash or time).

Verdict guidance in the skill context:

- `false_positive`: written by a build tool or installer into its output folder, low confidence, nothing malicious.
- `true_positive`: an intel hit as malware, or a file from outside (browser, `curl`, mail attachment) that ran, or
  malicious behaviour.
- `suspicious`: origin unknown, or from outside with no malicious sign.

If the NG-SIEM search fails, `asal` stays unanswered and the code downgrades a `false_positive` to `inconclusive`.

## Testing

- The shipped-skills test routes an ML alert (`tactic: "Machine Learning"`) to `ml-file` and pins its mandatory
  checks.
- A read-only dry run routes the two real ML alerts from Falcon to `ml-file` (no model call).
- Re-triaging one real alert costs one AI run; done only if the user asks.

## Left to the builder

The exact wording of the skill text and the example tool names in the guidance.
