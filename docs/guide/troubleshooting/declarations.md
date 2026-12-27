---
kind: guide
reader: operator
---

# Declarations

## Saving or assigning a declaration is refused

Separate a server-side validation refusal from a device report about a delivered declaration. For a server refusal, start with the named key and correct the revision against the pinned Apple schema. For device feedback, use the declaration and device status views instead of treating a successful save as proof of delivery or application.

## An older assigned declaration still delivers

Validation does not rewrite or withdraw a stored assignment. The read-only
`brewmdmd declaration-payload-report` reports payload validation refusals for assigned declarations it can
validate. An empty report is not proof of application: it does not read device status and can skip
an assignment it cannot read well enough to validate. Use the
[declaration repair steps](../../local-control-plane.md#stored-declarations-apples-schema-refuses).
Keep report output in protected evidence: it identifies affected declarations and enrolments even
though it does not print payload values.
