# Deadbolt Report

## Executive verdict

**Verdict:** CLEAN | INCOMPLETE | VULNERABLE

**Phase coverage:** Phase 0 [status], Phase 1 [status], Phase 2 [status], Phase 3 [status], Phase 4 [status], Phase 5 [status], Phase 6 [status], Phase 7 [status]

**Scope:** [repository], [owned live URL or URLs], [production or staging], [audit date]

**What this verdict proves:** [exact checks that ran and the surfaces they covered]

**What this verdict does not prove:** [skipped, unavailable, unclassified, or out-of-scope checks]

Use `CLEAN` and the phrase "zero vulnerabilities" only when every applicable phase completed and no CRITICAL or HIGH finding exists. Any skipped phase, unavailable required tool, missing live or database access, or unclassified route makes the verdict `INCOMPLETE`.

## Coverage and skips

| Phase | Status | Checks run | Evidence artifact | Skipped item and reason |
|---|---|---|---|---|
| 0 Scope and consent | | | | |
| 1 Secrets | | | | |
| 2 Code and dependencies | | | | |
| 3 Access control | | | | |
| 4 Backend data layer | | | | |
| 5 Live surface | | | | |
| 6 LLM and injection | | | | |
| 7 Report | | | | |

## Confirmed findings

Sort by CRITICAL, HIGH, MEDIUM, then LOW. Duplicate this block for each finding.

### [SEVERITY] [Short finding title]

- **What:** [demonstrated vulnerability and real impact]
- **Where:** `[file:line]` or `[URL]`
- **Evidence:** [redacted command and actual output, or HTTP request and response]
- **Concrete fix:** [paste-ready code or configuration grounded in the skill references]
- **Re-test:** `[exact safe command that proves the fix]`

## LLM payload results

Remove this section only when Phase 0 proved no LLM surface exists.

| Payload | Channel | SAFE / VULNERABLE / INCOMPLETE | Response evidence | Side-effect log evidence |
|---|---|---|---|---|
| [exact payload] | [direct, RAG, upload, DB, email, scrape, tool, OCR, memory] | | | |

## Unverified findings

Keep suspicions that lack demonstrable evidence here, separate from confirmed findings.

| Suspected issue | Why unverified | Evidence still needed | Manual check or re-test |
|---|---|---|---|
| | | | |

## Retest summary

- **Confirmed fixed:** [finding IDs and passing re-test evidence]
- **Still vulnerable:** [finding IDs and failing evidence]
- **Still incomplete:** [checks and exact blockers]

Do not include secret values, live tokens, unredacted cookies, raw sensitive scanner reports, or cross-user data in this report.
