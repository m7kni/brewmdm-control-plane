---
kind: reference
reader: contributor
---

# Console copy rules

The terms themselves are in the [glossary](glossary.md). This page holds the rules for wording them in the
console.

Use these rules in visible text, accessible names, notices and confirmations. API field
names, routes, permission strings, event identifiers and exported wire values remain unchanged.

## Terms in console text

- Do not replace compliance, conformance or admission with one another, infer a positive result from missing
  evidence, or change status colours or permissions as part of a copy edit.
- Policy assignment states read **No policy assigned**, **Policy assigned, not applied** and **Policy
  applied**. A revision activated on the control plane is the **Active policy revision**.
- Use **Homebrew commands** for the Homebrew command list, so that it is distinct from MDM commands.
- Use “Save a vetted command” for the form on Vetted commands.

## Language and identifiers

- Use UK English: **enrolment**, **authorisation**, **prioritise**, **materialised**,
  **licences**, **catalogue**, **cancelled**. Preserve protocol spellings and proper names.
- Use sentence case for headings, eyebrows and status labels. Preserve acronyms such as MDM,
  SIP and XProtect.
- Use **Refresh** to fetch current data, **Try again** after a failed request and **Load more**
  for pagination. Do not rename actions that actually reload the browser.
- No em dash or en dash. Use a spaced hyphen in prose and an unspaced hyphen for ranges.
- Label version numbers explicitly, for example **XProtect version**.
- Prefer a reported human name as primary content. Keep identifiers copyable in secondary
  detail, without inventing a name, fetching a new resource, or widening permissions.
- Explain evidentiary limits in plain language and retain the limit. A bounded list is not
  a complete fleet inventory. An attributed MDM channel is not proof of device ownership.
- An empty-state action must name its destination or action. Do not invent a route or imply
  that an unavailable action is permitted.

## Status labels

Visible labels may differ from wire enums, but submitted filters and parsed values must not.
Use “Non-compliant”, “Not evaluated”, “Broad rollout”, “Canary rollout” and “Pilot rollout”.
Use “Executed with permitted divergence” for `executed-with-admitted-divergence`: permission
is explicit, and the divergence must not disappear from the result. Unknown future values retain
an honest readable fallback rather than being reclassified as success or failure.
