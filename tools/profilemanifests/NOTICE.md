# ProfileManifests attribution

BrewMDM's app settings catalogue includes preference metadata from
[ProfileManifests](https://github.com/ProfileManifests/ProfileManifests) and its contributors.
The exact source revision is recorded in `pin.json`. The upstream
[acknowledgements](ACKNOWLEDGEMENTS.md) are preserved as published. BrewMDM does not
claim a licence for the catalogue.

`manifests/` contains the reviewed application manifests from that revision. Apple's payloads
and declarations still come from Apple. We do not import the Apple directories, Apple-owned
application domains or developer examples that demonstrate the manifest format. Product naming
and privacy rules exclude some domains, settings and references. `local-additions.json` lists keys
that a reviewed copy carries but the pinned revision lacks, each checked against the vendor's
documentation. The generator fails when a listed key is missing, so a repin that replaces such a
manifest must reapply the addition in the same pull request. Reviewed value bounds carry forward
even when upstream adds a previously local key. Use reserved example addresses and omit
identifying defaults.

The current pin includes separate OneDrive domains for the standalone and Mac App Store clients.
Both copies retain the reviewed integer bounds. The alternate login endpoint setting is excluded
because it would forward an access token to the configured URL.

The console lists preference domains and the platforms described by the manifests. These are
not Apple eligibility rules or permission to create, assign or deliver a profile. Manifest
variants may share a preference domain and are identified by their original file stems.

Use `just gen-profilemanifests` to rebuild the console index from the reviewed files. Generation
is offline and refuses a community entry that collides with the pinned Apple catalogue. The
scheduled watcher opens a review issue for changes to the upstream application manifests or
notices. Only a reviewed pull request can adopt changes.
