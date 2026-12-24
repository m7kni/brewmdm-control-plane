# Apple beta seeds

Review the full Apple schema and example diff for each release or published seed. Check
declarations, status items, MDM commands and profiles, check-in, errors and Setup Assistant
skip keys. Cross-check schema fields against Apple's availability notes. Exclude fields
that Apple marks beta-only even when they appear in a release snapshot.

Pin releases to immutable upstream revisions. Apply release OS floors and the existing
channel, enrolment, supervision and capability checks to the affected targets. Remove
absorbed seed overlays and build allowlists when adopting a release. Exercise older
targets against revised scopes, values and fields. Record hardware evidence separately
from schema and server fixtures.

The drift workflow queues review. A future seed requires separate qualification for
each family before BrewMDM serves it. Identify the immutable seed revision and prove
build or capability eligibility when the OS version could identify multiple contracts.
See [Apple beta support](../../docs/apple-beta-support.md) for the serving policy.
