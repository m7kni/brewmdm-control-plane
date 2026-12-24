---
kind: guide
reader: operator
---

# Customer-operated mirror materialiser

`brewmdm-mirror` consumes one admitted formula-bottle job, downloads the upstream
object into customer custody, verifies its SHA-256, publishes it without replacing
existing files, verifies the bytes returned by the customer's HTTPS mirror, and
submits the lease-bound receipt to BrewMDM. It exits after that one job. A refused
claim, expired lease, failed transfer or failed receipt submission exits nonzero.

BrewMDM receives coordination JSON only. The tool runs on the customer's machine;
its publication directory and the HTTPS service exposing that directory belong to
the customer. It starts no listener and gives BrewMDM no file or byte-serving API.
This is a directory publication backend, not an OCI registry upload client. It
does not run Homebrew, unpack bottles, resolve dependencies, mirror casks or infer
redistribution rights. Endpoint dependency observations do not establish an
upstream artifact closure. The admitted job supplies the single object identity.

Build the executable from this checkout:

```sh
just build-mirror /absolute/customer/bin/brewmdm-mirror
```

Prepare a customer-owned publication directory and an HTTPS static server mapping
the configured base URL to that directory. The server **must deny every hidden
path and directory listing**, including the private `.brewmdm-staging` subtree.
Run the static server under a different user from the materialiser. Staging is
mode 0700; downloaded files remain private until verification. The tool publishes
verified files as read-only hard links on the same filesystem. Treat the directory
as dedicated to bottle objects; do not use an application or configuration root.
TLS and the configured URL-to-directory mapping are customer responsibilities.

An Owner can issue a dedicated materialiser credential through the credential API.
It lasts up to 24 hours. If an agent credential issued it, the materialiser loses access
as soon as that credential expires or is revoked. See [Privacy for operators](operator-privacy.md).

Give the tool an absolute path to a regular, non-symlink file
containing only that credential's canonical base64url bearer token, with an
optional final newline. Its permissions must prohibit group and other access.
Keep the credential file outside any repository; never place a token on the
command line. The tool neither issues nor saves credentials. Upstream and served
mirror reads use verified TLS without a bearer token; this backend requires those
objects to be readable from the customer machine without HTTP credentials.

```sh
/absolute/customer/bin/brewmdm-mirror \
  --control-plane https://control.example.test \
  --credential-file /absolute/customer/credentials/materialiser \
  --upstream-origin https://upstream.example.test \
  --mirror-base-url https://mirror.example.test/bottles/ \
  --mirror-directory /absolute/customer/mirror \
  --max-artefact-bytes "$CUSTOMER_BYTE_BUDGET" \
  --timeout "$CUSTOMER_EXECUTION_BUDGET"
```

Both budgets are mandatory positive local operator policy. The byte budget covers
each upstream/served body and any reused local object. The execution budget covers
the network and publication operation and is shortened to the claimed lease/job
expiry. The existing admin API limits JSON supplies the coordination-response cap;
this tool introduces no numeric protocol-limit authority. An optional `--ca-file`
accepts an absolute path to a PEM trust bundle added to system roots. There is no
TLS-verification bypass. `--help` lists the flags.

All three configured HTTPS origins must differ. Job URLs must stay within the
configured upstream origin and mirror base path. Redirects, URL credentials,
queries, fragments, encoded path ambiguity, hidden path components and directory
traversal are refused. Environment HTTP proxies are not used, and the BrewMDM
credential is sent only to the two coordination POST routes. Diagnostics contain
no response bodies, job URLs, file contents or tokens.

For a job with mirror URL `https://mirror.example.test/bottles/sha256:abc…`, the
published name is `sha256:abc…` under the configured directory. Existing names are
never overwritten: an identical regular object may be reused after a bounded hash
check; a conflicting object or an escaping symlink fails closed. Symlink escape
is also refused for intermediate directory components. Successful publication is
followed by a real HTTPS GET of the exact admitted mirror URL, and only a matching
served digest permits receipt submission. The authenticated job digest is passed
back as an opaque identity; the tool does not claim to recompute the server digest
from wire timestamps.

If served verification or receipt submission fails after publication, verified
customer bytes remain. There is no automatic rollback, deletion, retry or lease
extension. A later claim may reuse matching bytes, but the control plane still
decides whether that claim/receipt is current and admissible. Ambiguous submission
outcomes need operator inspection. To inspect online pins, use the separate
[report and prune](#report-and-prune-an-online-mirror).

The executable integration proof uses actual subprocesses and three local TLS
services. Production coordination routes parse/authenticate the requests; a
fixture coordination service supplies the pre-admitted job and checks the
receipt. Actual bytes pass through the tool, a private local file, the customer
publication directory and a real HTTPS readback. The proof asserts BrewMDM sees
only JSON requests and checks checksum, origin, redirect, size, TLS, lease, path,
existing-file and receipt refusals. It does not prove live registry compatibility,
credential issuance/revocation in Postgres or legal redistribution permission.
The existing server custody/schema proofs remain required in the full gate.

```sh
go test -timeout 2m ./cmd/brewmdm-mirror ./internal/mirrormaterializer ./internal/mirrormaterialization
```

## Move bottles to a network without internet access

The same tool exports, imports and reports on offline bundles. See
[run an offline Homebrew mirror](offline-mirror-operation.md).

## Who operates the mirror and who holds the licences

You operate the mirror. You run `brewmdm-mirror`, own the publication directory and the HTTPS service in
front of it, and decide which formulae it holds. BrewMDM supplies the tool and coordination records. It
does not host a mirror, ship an image already filled with bottles, or hold or serve bottle bytes.

You also hold any licence obligation that arises from what you cache. This applies to the online
materialiser on this page and to an [offline mirror](offline-mirror-operation.md) alike.

| Activity | Position |
| --- | --- |
| You cache formula bottles for your own organisation's devices, online or by carrying a bundle to an isolated network | Supported. The copies stay inside the organisation that made them. |
| You pass the mirror, a bundle or an image containing bottles to another organisation | Redistribution. You are the distributor, so check each formula's licence first. BrewMDM grants no right to do it. |
| BrewMDM hosts a mirror or supplies bottles | Not offered. |
| Casks | Not mirrored. Their vendors set separate terms. |

This is the project's recorded decision on mirroring, not legal advice. Three conditions support it: upstream
bytes are kept and served unmodified, only formula bottles are accepted, and an offline bundle carries each
formula's declared licence so that you can audit what you hold. A declared licence is upstream's
statement, not a finding that you may redistribute the formula.

## Report and prune an online mirror

Use `brewmdm-mirror report -help` and `brewmdm-mirror prune -help` for the options. Pass the
control plane and the materialiser credential file, and point the command at one flat directory of
digest-named objects with the exact HTTPS prefix that serves it. For a nested mirror, work on one
flat leaf and its matching URL prefix at a time. The tool checks local checksums, refuses an
offline import directory, and sends neither object bytes nor local paths to BrewMDM.

The control plane works out the pins each time it is asked, from current assignments and
operations, never from a stored list. An object is `pinned` while any of these needs it:

- `assigned-snapshot`: the newest assignment published to an active endpoint, or the one that
  endpoint last reported.
- `in-flight-operation`: an admitted delivery attempt that has not finished.
- `rollback-window`: an assignment an active endpoint has moved on from. It stays pinned until
  the endpoint reports its newest assignment in effect, and then for the rollback window in
  `mirror-retention-limits.v1.json` (ten days).
- `materialisation-job`: a publication job that is still valid and not complete.

`unpinned` means the control plane knows the object and nothing above needs it. `untracked`
means the control plane does not know the object at that prefix; prune never removes it.

To prune:

1. Pause local publishers and do not publish a new assignment while you prune, so nothing new is
   pinned between the last check and the removal.
2. Save `report --json` to a file outside the mirror directory.
3. Run `prune --report <file>` with the same options. It refuses a report older than the age
   limit in the limits file, reads the pins again, and lists each object as `would-remove` or as
   skipped with the reason. An object pinned since the report is skipped and named.
4. Run the same command with `--confirm` to remove the `would-remove` objects. It reads the pins
   once more first. Only objects that the saved report and that fresh read both mark `unpinned`
   are removed.

BrewMDM never removes anything from a customer mirror by itself: prune runs only when you run it.
