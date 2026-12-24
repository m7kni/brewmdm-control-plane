# Device fixtures and environment checks

Read the named section in the repository root's `AGENT-NOTES.md` before

- assuming inventory, dependency-edge or device-facts storage is missing, or asserting on
  `catalogue_metadata`, or MDM device-read / FileVault verdict fixtures: "Things that are already true";
- a console e2e failing on `#console-content` not visible after 5 s: "Console e2e shell readiness";
- committing a schema rename: "Schema rename commit custody";
- a gate failing on `gofmt`, protocol vectors, raw profile validation, migration-test custody or
  Fetch Metadata: "Settled qualification traps";
- MDM DDM currentness, targeted capture, User Enrollment fixtures, ADE token writers or bridge lock
  order, or typed device-facts versions: "MDM authentication-generation evidence";
- the FileVault editor or public layer source binding: "FileVault generated editor metadata";
- SCIM correlation or OIDC connection fixtures: "SCIM singleton issuer fixtures";
- `brewmdm-mirror`: "Customer mirror materialiser custody";
- profile-layer or profile-store mutation ordering: "Profile mutation authority and target ordering";
- the envelope resource entry, transaction-bound email cipher or OIDC display snapshots: "Unwired
  transaction custody primitive";
- retention-boundary migration fixtures: "Migration retention boundary clocks";
- Brewfile integration fixtures or contribution custody: "Brewfile integration and contribution
  qualification";
- changing the console smoke or the nightly workflow: "Console smoke in CI";
