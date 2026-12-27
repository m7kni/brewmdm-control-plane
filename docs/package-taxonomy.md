---
kind: explanation
reader: operator
---

# Package taxonomy

Package taxonomy supplies category labels for catalogue packages without making
category labels part of a signed policy. It has three deliberate layers:

1. Catalogue metadata is saved with a SHA-256 digest and automatic tags.
2. An operator override, if present, is the effective tag set and survives
   every automatic metadata refresh.
3. At policy or self-service catalogue activation, categories are expanded to
   their current concrete package identities. Only those identities pass to
   the existing policy activation and effective-policy evaluator.

## Derivation contract

`internal/packagetaxonomy.DerivationVersion` identifies the algorithm. Version
`v1` normalises the token, description and upstream homepage to lower case,
then applies the following stable category keywords:

| Category | Metadata evidence |
|---|---|
| `browsers` | `browser`, `web client` |
| `communication` | `communication`, `messaging`, `chat`, `video conference`, `email client` |
| `databases` | `database`, `sql`, `postgres`, `mysql`, `sqlite`, `redis` |
| `developer-tools` | `developer`, `development`, `programming`, `compiler`, `source code`, `editor`, `ide` |
| `security` | `security`, `password manager`, `encryption`, `certificate`, `firewall`, `malware`, `vpn` |

The returned tags are deduplicated and sorted. The stored metadata digest is
SHA-256 over four inputs: the derivation version, token, description and
upstream homepage, in that order and separated by NUL bytes. Consequently the same metadata and derivation version always
produce the same automatic tags and digest. A changed record is re-derived;
it never overwrites `package_taxonomy_overrides.operator_tags`.

An automatic result with no matching rule is an explicit empty tag list. An
operator may also persist an explicit empty override to suppress a false
positive while retaining the automatic evidence for later review.

## Counts and expansion

Package lists and tag summaries join taxonomy to
`device_homebrew_inventory_current_packages`; category membership never proves
installation. Counts are distinct current device IDs. Effective categories use
the override when one exists, otherwise automatic tags.

Category authoring is kind-scoped (`formula` or `cask`) and supports allowed,
required and prohibited sections. Expansion is sorted, deduplicated and occurs
immediately before `policy.NewAuthoringInputWithTerms`. The signed payload and
the evaluator therefore see only concrete package identities. Self-service
catalogue category entries use the same expansion query before creating the
ordinary explicit catalogue proposal once that caller is wired; this slice
mounts category authoring only on policy activation.

## Operator overrides

An operator with `fleet.metadata.manage` (Owner, Admin and Operator today) sets or
clears one package's categories from the package detail page in the Packages view. An
override is a fleet-configuration metadata write, so it uses the capability that gates the
other metadata writes, not policy activation: expansion happens at activation, so a change
never alters an already activated policy.

- `GET /api/v1/package-taxonomy/packages/{kind}/{identity}` (`fleet.read`) returns the
  automatic tags, the effective tags and whether a correction applies.
- `PUT .../override` with `{"tags": [...]}` replaces the effective tags; an empty list is valid.
  `DELETE .../override` returns to the automatic tags. `identity` is percent-encoded, for
  example `homebrew%2Fcore%2Fopenssl`. Both need `fleet.metadata.manage`, from a browser session or
  an agent credential whose issuer holds that capability.
- Each accepted change appends one `package.taxonomy.override.changed` audit event in the
  same transaction, carrying the actor, the package identity and the tag sets before and after.
