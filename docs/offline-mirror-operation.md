---
description: Carry verified Homebrew formula bottles to an isolated network, serve them from your own HTTPS mirror, and check that Macs refuse anything missing.
kind: guide
reader: operator
---

# Run an offline Homebrew mirror

This page covers moving Homebrew formula bottles to a network with no internet access: exporting a bundle,
carrying it across, importing it, serving it and checking a Mac against it. You operate every part of the
mirror and hold any licence obligation for what it caches. Read
[who operates the mirror and who holds the licences](customer-mirror-materialiser.md#who-operates-the-mirror-and-who-holds-the-licences)
before you copy anything.

## What works today

`brewmdm-mirror` exports, imports and reports on bundles as a standalone tool. The managed part of the
[offline mirror bundle contract](offline-mirror-bundle.md) is not available:

- The control plane does not write the export request. You must supply one that follows the
  [export request contract](offline-mirror-bundle.md#export-request).
- Importing a bundle does not record receipts, release an assignment or tell the control plane that the
  objects exist. BrewMDM therefore refuses a managed formula install or upgrade that depends on them. For
  managed operations, use the [online materialiser](customer-mirror-materialiser.md).

An imported mirror can serve a Mac whose Homebrew settings you control yourself.

!!! warning "Block public egress at your network"
    Homebrew retries its public API when your mirror fails to serve the API document, and has no setting
    that turns the retry off. A network rule that denies every other origin is what makes the mirror the sole source.

## Before you start

| Side | You need |
| --- | --- |
| Connected | `brewmdm-mirror`, the export request, and upstream origins that the tool can read |
| Transfer | Media that you control, with room for the whole bundle |
| Isolated | `brewmdm-mirror`, a local disk for the publication directory, and an HTTPS server |
| Each Mac | Apple silicon, with Homebrew already installed and run once |

Install Homebrew on each Mac before you isolate it. Homebrew downloads its own Ruby on first use, and a bundle
does not contain it. The same applies after a Homebrew update that needs a newer Ruby.

The export tool sends no credentials, follows no redirects and reads each path directly below the origin named
in the request. Homebrew's public API is served below `/api`, and its public registry requires a bearer
token and redirects bottle downloads. Name an artefact proxy that you run on the connected side
as the upstream. The proxy needs no special trust: every object is checked against the digest in the request.

## 1. Record the request digest

Do this on the isolated side, from the request you authorised, before it leaves:

```sh
openssl dgst -sha256 -binary request.json | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

Keep the 43-character result on the isolated side. The import accepts only a bundle made from that exact
request. A digest that arrives with the bundle proves nothing, because whoever changed the bundle could have
changed the digest too.

## 2. Export on the connected side

```sh
brewmdm-mirror export \
  -request /absolute/request.json \
  -bundle-directory /absolute/bundle \
  -max-artefact-bytes "$CUSTOMER_BYTE_BUDGET" \
  -timeout "$CUSTOMER_EXECUTION_BUDGET"
```

The bundle directory must not exist. Both budgets are required, and the byte budget applies to each object.
Add `-ca-file` with an absolute PEM path if your proxy uses a private certificate authority. The tool contacts
no control plane.

A request that names a cask, or that is not in its exact canonical form, is refused before any download.
A failed download removes the partial bundle, so a directory that remains is complete.

## 3. Carry the bundle

Copy the whole directory unchanged, including `request.json`, `manifest.json` and `manifest.sha256`. Do not add
files to it: the import refuses extra files, symbolic links and hard links. `manifest.json` lists every
formula's declared licence, so keep the bundle as your audit record.

`manifest.sha256` detects a damaged copy. It does not authorise the bundle.

## 4. Import on the isolated side

Create the publication directory once, as the user that will run the import. Use a dedicated directory on a
local disk, with no symbolic link anywhere in its path:

```sh
mkdir -m 755 /absolute/mirror /absolute/mirror/generations
mkdir -m 700 /absolute/mirror/.brewmdm-import
(umask 077 && : > /absolute/mirror/.brewmdm-import/lock)
```

Map an HTTPS base URL to that directory. Run the server as a different user. It must serve files
read-only and deny hidden paths and directory listings. Then import:

```sh
brewmdm-mirror import \
  -bundle-directory /absolute/bundle \
  -request-digest "$REQUEST_DIGEST" \
  -mirror-directory /absolute/mirror \
  -mirror-base-url https://mirror.example.test/ \
  -verify-served \
  -max-artefact-bytes "$CUSTOMER_BYTE_BUDGET" \
  -timeout "$CUSTOMER_EXECUTION_BUDGET"
```

The import checks the request digest, every object's digest and length, Homebrew's signature on the API
document, and the dependency closure. It then publishes the whole generation in one step, or nothing.
`-verify-served` reads every object back through your HTTPS server. Without it the import uses no
network and leaves the served copy unchecked.

Each generation has its own directory and never replaces another. For generation `7`, the API document is below
`generations/7/api` and the bottles are below `generations/7/artifacts`.

### When an import is refused

| Message contains | Meaning | What to do |
| --- | --- | --- |
| `incomplete` | An object, the manifest, the request or a dependency is missing. | Copy the bundle again. If it still fails, export again. |
| `altered` | Content, a signature or the layout does not match, or there is an extra file. | Discard the copy and transfer it again. If the message names `generation`, inspect the publication directory. |
| `wrong-platform` | The bundle is for something other than macOS on Apple silicon. | Correct the request. |
| `unsupported-client` | The bundle needs a format or object reference that this version does not accept. | Use matching tool versions, or correct the request. |
| `unauthorised` | The request digest differs, or a later generation is already published. | Check the digest against your own record. Never take it from the media. |
| `did not verify through the customer's HTTPS service` | The files were published, but the server did not return them correctly. | Correct the server, then run the same command again. |

Only the last case leaves a new generation in place. Point no Mac at it until the command succeeds.

## 5. Point a Mac at the mirror

Set these for the user that runs Homebrew:

```sh
export HOMEBREW_API_DOMAIN=https://mirror.example.test/generations/7/api
export HOMEBREW_ARTIFACT_DOMAIN=https://mirror.example.test/generations/7/artifacts
export HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1
export HOMEBREW_NO_AUTO_UPDATE=1
```

Leave `HOMEBREW_BOTTLE_DOMAIN` unset, because it adds the public registry as a fallback. If the mirror's certificate
comes from a private certificate authority, set `HOMEBREW_CURLRC` to the absolute path of a file containing
`cacert = "/absolute/ca.pem"`.

Use a new `HOMEBREW_CACHE` directory when you move to another generation. Homebrew otherwise keeps using
the API document that it cached from the previous one.

## 6. Check the result before you rely on it

Use a test Mac whose network blocks everything except your mirror and the services that you need:

1. Confirm that the block works: `curl https://formulae.brew.sh/` must fail.
2. With an empty `HOMEBREW_CACHE`, install a formula from the bundle. It must succeed, and the mirror's access log
   must show the API document, the manifests and the bottles.
3. Uninstall it and install it again with the same cache. It must succeed.
4. Make the server return `404` for that formula's bottle. Uninstall the formula, empty the cache and install again.
   It must fail and leave the formula uninstalled.
5. Serve the bottle again and repeat the install. It must succeed, which shows that the missing object
   caused the refusal.
6. Repeat steps 4 and 5 for the API document. While it is missing, your firewall log must show a blocked attempt to
   reach `formulae.brew.sh`.

Withhold objects at the server. Do not edit a published generation: importing it again then refuses with
`altered`.

This checks your mirror and Homebrew. It does not check BrewMDM admission.

## Update or go back

Every bundle is complete, so an update is a new request with a higher generation number and a full transfer. Import it,
check it, then change the generation number in the two Homebrew URLs.

To go back, point the Macs at the earlier generation's URLs again. The import refuses a number below the highest
one published, so keep the earlier generations in place.

## Inspect and keep imported objects

Use `brewmdm-mirror report -help` to inspect an imported generation against current export
requests obtained from the trusted destination, not from the transfer media. Run the report
against the dedicated publication directory used for import. Each current request must match
its complete local generation, including the served paths and content digests. A missing or
altered generation, or conflicting requests for the same generation, refuses the whole report.
The report is read-only, uses the import lock and does not support other concurrent writers
in the publication directory. It can be written as text or JSON. Objects named by any supplied
request are `referenced`, even when another generation serves the same bytes. Other objects
are `within-validity-window` until the reported generation's request expires according to the
reporting machine's clock. After that, those objects are `unreferenced-by-input`.

Keep all imported generations. Every row says `retain` in the last text column or the JSON
`disposition` field. Use `status` to compare local references, not to filter objects for deletion.
Neither request expiry nor absence from the supplied requests proves that an endpoint, a running
operation or a rollback no longer needs the bytes. The report cannot see those live pins and is
not a deletion list. Prune does not accept an offline report or an offline import directory.

## Synthetic check from a source checkout

`just test-offline-mirror` runs a container with no network except loopback. A fixture client installs synthetic
archives from an imported mirror, reuses a dependency that is already installed, and refuses when the server withholds the
target bottle. The project runs it nightly in hosted CI. The client is a test fixture: the check does not run
Homebrew, prove agent admission or qualify a macOS release.
