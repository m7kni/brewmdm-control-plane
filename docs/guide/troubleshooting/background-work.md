---
kind: guide
reader: operator
---

# Background work and maintenance

## A maintenance domain is overdue

Start with the bounded maintenance health view on the Governance page. `unknown` means there is not enough durable evidence to call the domain healthy. An expired lease means another scheduler can reclaim the run, not that a retry is underway. Read the receipt alongside the last error: an older error can remain after a successful retry. The [maintenance health runbook](../../runbooks/maintenance-health.md#triage) explains how to distinguish missing receipts, stalled retries and store faults.

## A worker keeps failing

Compare repeated failures for the same worker domain. A tick interrupted during shutdown is not a failed tick. Some workers record only failures, so silence alone does not establish that work completed. Use [worker tick telemetry](../../monitoring.md#background-worker-ticks) to interpret the signal and the maintenance read-back above when a durable receipt is available.
