---
kind: explanation
reader: operator
---

# Advisory provider matching

Formula assessments retain the existing reviewed upstream identity catalogue and OSV query path.
Cask assessments use a second route: a reviewed cask-token entry identifies one NVD CPE 2.3
vendor/product pair, and the inventory's installed bundle version supplies the version component.
Only those reviewed coordinates are sent to NVD. A token absent from the catalogue is persisted and
shown as `unmapped`; the service never derives a vendor or product from spelling similarity.

Every assessment retains mapping confidence, provenance and catalogue version. Every finding retains
the same confidence, so changing a mapping creates a new refresh rather than rewriting history. NVD
and OSV receive de-duplicated package coordinates only, never a device or observation identifier.

EPSS and KEV are enrichment sources for CVE identifiers returned by either advisory provider. Missing
EPSS is stored as unknown. A successful KEV refresh stores explicit membership or non-membership.
When EPSS or KEV cannot be read, the verified findings are still stored, the signals from the failed
source are unknown and that source is reported as unavailable. A failed enrichment source never
resolves a finding.
Provider failure, intentional disablement and staleness remain separate health states.

The NVD asks for six seconds between requests, so one refresh can ask about roughly 19 versions. The
versions take turns: the one asked longest ago, or never, is next. Each answer is stored as it
arrives, and a refresh uses the stored answers for the versions it did not reach. While a version has
no answer from the last day, the next refresh follows after 15 minutes instead of a day.
A version without an answer, or with one older than 36 hours, is shown as having no complete answer.
It is never a zero-findings result and never resolves a finding. The Vulnerabilities page counts both.

A future MDM inventory consumer attaches by projecting its managed-software records into the same
provider-neutral package-coordinate and mapping-provenance seam; it does not need a second advisory
engine or a Homebrew-shaped provider API.
