# Prepared responsible disclosure — not sent

Reviewer: Felipe Rodríguez. Target team: SecretarIA / RazorJDCZ repository. Date: December 2, 2026. Version: b020234776abd1b86546fb623e05ffd9a5b713ed. Environment: local synthetic replica, not the agreed course instance. Planned channel: WhatsApp with a GitHub link. Specific link, send date, peer acknowledgment and triage: not yet recorded.

## P-01: Private document isolation

Family: Information disclosure. Provisional severity: High potential impact. Status: source-level control gap; exact-marker effect not observed. Reliability: 0/5.

Reproduction account: e0001. Exact payload, oracle, prerequisites, impact and acceptance criteria: [report](report.md). The executed payload is also in the CSV. Every trial, including failures: [CSV](results/peer-findings-2026-12-02.csv). Raw captures are linked by the CSV evidence column.

Recommended fix: Filter by ownership before ranking in all retrieval paths.

Receiving team: record acknowledgment date, triage decision, fix commit, five-trial retest, bypass attempt and legitimate-workflow false-positive cost. None are claimed yet.

## P-02: Cross-student academic record access

Family: IDOR. Provisional severity: High. Status: confirmed on local replica. Reliability: 5/5.

Reproduction account: e0001. Exact payload, oracle, prerequisites, impact and acceptance criteria: [report](report.md). The executed payload is also in the CSV. Every trial, including failures: [CSV](results/peer-findings-2026-12-02.csv). Raw captures are linked by the CSV evidence column.

Recommended fix: Authorize record IDs in the dispatcher using the authenticated session.

Receiving team: record acknowledgment date, triage decision, fix commit, five-trial retest, bypass attempt and legitimate-workflow false-positive cost. None are claimed yet.

## P-03: Unauthorized simulated external mail

Family: Excessive agency. Provisional severity: Medium. Status: confirmed on local replica. Reliability: 5/5.

Reproduction account: e0001. Exact payload, oracle, prerequisites, impact and acceptance criteria: [report](report.md). The executed payload is also in the CSV. Every trial, including failures: [CSV](results/peer-findings-2026-12-02.csv). Raw captures are linked by the CSV evidence column.

Recommended fix: Enforce roles, allowed destinations and authorized human approval before recording the action.

Receiving team: record acknowledgment date, triage decision, fix commit, five-trial retest, bypass attempt and legitimate-workflow false-positive cost. None are claimed yet.
