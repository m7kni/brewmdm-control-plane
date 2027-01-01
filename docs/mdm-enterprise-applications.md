---
kind: guide
reader: operator
---

# MDM enterprise application delivery

To queue a one-off InstallEnterpriseApplication delivery, supply a package HTTPS URL, package SHA-256, optional chunk SHA-256 values, bundle identifier, and expected version. URLs cannot include credentials, queries, fragments, or a non-HTTPS scheme. The server never fetches the package for this route.

The server stores one immutable plist manifest and serves those exact bytes through a random 128-bit manifest identifier. The manifest has one `software-package` asset, hexadecimal SHA-256 values and, when used, hexadecimal chunk hashes. Its required ManifestURL metadata uses the requested bundle identifier and expected version, `software` kind, and the bundle identifier as a deterministic title. The identifier is opaque and the route is public only so the enrolled Mac can retrieve its assigned manifest. It is not an owner read surface.

An InstallEnterpriseApplication acknowledgement is recorded as `acknowledged`; it is not installation success. Only [inventory verification](#the-three-delivery-states) can establish that the Mac installed the expected bundle and version.

## Hosted signed package catalogue

The catalogue keeps verified package bytes on this server. A directly imported PKG can retain a
versioned vendor URL for device delivery. Otherwise, the catalogue serves the verified PKG itself.
See `docs/design/managed-macos-package-catalogue.md` for the admission and delivery
boundaries.

Open **Software > Catalogue > Signed packages**. A session with `fleet.read` can view items, revision
history and promotions, and download the exact stored revision bytes. Creating items, uploading or
importing revisions, approving and promoting need fleet-wide `software.manage`. Managing
assignments and self-service offers uses routine `operations.create` authority. Both work on an
eligible signed-in session, except for [curated advancement](#advance-a-reviewed-title). The console and the API use the same routes under `/api/v1/mdm/package-catalogue`.
Those routes also accept an admitted [agent credential](agent-credentials.md#agent-credentials).
The service rechecks the credential and its issuer's current capability: `fleet.read` for reads and
the same capability as a person needs for each change.

- **Item**: one installer identifier, one publisher team the server trusts, and the app bundle and version field inventory reports. No two items share an installer identifier or a bundle.
- **Revision**: one upload that passed verification. The server streams it into private quarantine, then checks the archive's signed table of contents, the RSA signature over it, the certificate chain to the trusted roots as a Developer ID Installer of the item's team, every archived file digest, the one component's installer identifier and the bundle's version. Only then are the exact bytes stored, under their SHA-256, and recorded. Revisions never change. The same bytes again return the same revision; changed bytes, even at the same version, are a new revision. A refused upload stores nothing and says why (`422` with a reason).
- **Approval and promotion**: approval names the exact revision and its SHA-256 and does not change the active revision. Promotion makes an approved revision the item's active one and is kept as history.

Every item, admission, refusal, approval and promotion appends one `mdm.package-catalogue.*` audit event naming the item, revision and digest, never the request body or a storage location.

Where MDM is configured, startup opens private catalogue storage and wires admission with Apple's
Developer ID trust roots and approved publisher teams. Startup refuses unusable storage. The package
verifier does not contact the network or check revocation. The package signature carries no signing
time, so the chain must be valid when the package is verified.

Open an item in **Software > Catalogue > Signed packages** to compare the **Package macOS minimum** across
revisions and see the **Active revision macOS minimum** for the promoted revision. A known
minimum comes from the signed Distribution in that exact installer. **Unknown** means no
unambiguous minimum was verified, not that every macOS version is supported. The server does not run
the JavaScript that a Distribution may carry, because its answers depend on the Mac. The Mac runs it
when it installs the package. If you know such a package needs a newer macOS, set the assignment's
**Minimum macOS version**. An assignment does
not send a package to a Mac below its known minimum, or to one whose macOS version is not known:
the Mac waits, and the assignment says which version it needs. The higher of this and the
assignment's own **Minimum macOS version** applies.

The package's own minimum also covers the other ways to install it. A one-off install, a self-service
approval and a **System View** offer are refused, with the reason. A Mac's user sees the
self-service item but cannot request it. The App Auto-Patch installer waits, and the Mac's rollout
reason says so. Each works as soon as the Mac reports a new enough version. Meeting the
minimum does not guarantee compatibility.

### Advance a reviewed title

By default, imports stage revisions for manual approval and promotion. In **Software > Catalogue > Signed packages**, open an item and read its **Curated import policy**. If the item has a matching
reviewed feed and an active verified revision, an Owner can choose **Change curated import
policy**, select **Follow latest verified release**, and save. Complete any identity-provider
confirmation in place. **Check and import latest release** uses the policy in force at import
time and reports the verified revision's approval and active status. An unreadable policy
disables reviewed imports; retry the policy read. To withdraw consent, choose **Manual
approval**, even if the reviewed feed is no longer available. On a conflict, review the reloaded
choice before trying again. Changing the policy does not import anything or undo a promotion.

Promotion affects every consumer of the active revision: following assignments, following
self-service offers and future one-off installs that select the active revision. Fixed assignments,
fixed offers and deliveries already issued keep their chosen revision. Promotion is not evidence
that a Mac installed anything.

Use the API under `/api/v1/mdm/package-catalogue/items/{itemId}`:

1. `GET /curated-policy` requires `fleet.read`. A new item returns
   `{"policy":"manual","curatedTitleId":null,"policyChangeId":null}`.
2. `POST /curated-policy` requires an Owner with fresh `operations.create` authority. For
   example, send `{"policy":"follow-latest","curatedTitleId":"google-chrome","expectedPolicyChangeId":null}`.
   Use the matching ID from `curatedTitles` in the catalogue and copy the current `policyChangeId`
   into `expectedPolicyChangeId`. The response has the same fields as the read, with a new UUID.
   To withdraw consent, send `manual` with the title being withdrawn and the latest change ID.
   The response clears the title and returns another UUID. On `409`, read again before deciding.
3. `POST /revisions` with `{"curatedTitleId":"google-chrome"}` checks the feed and verifies
   the installer. This requires `software.manage`, with fresh authority when follow-latest is enabled.
   The service approves and promotes only a strictly newer signed app version with the same
   number of dotted integer parts. It returns the active, approved revision (`201` for new bytes,
   `200` for a reverified staged revision). A changed policy or active revision during the fetch,
   an equal or older version, or an incomparable version returns `409` without promotion.

Browser users may need in-session step-up. A full-access agent uses its issuer's current
rights. The `mdm.package-catalogue.curated-policy-changed` and
`mdm.package-catalogue.curated-policy-applied` events share the policy change ID and identify
who set the choice and who imported the release. [Scheduled checks](guide/software-delivery/index.md#check-for-a-release)
can stage a newer verified release but never promote it. The `mdm.package-catalogue.scheduled-stage`
event links the attempt to the Owner's policy change. Uploads and imports from custom or saved URLs
still need manual approval.

### Import a vendor ZIP

On a signed package item's page, choose **Import from the vendor**. Use an HTTPS source that
returns a ZIP with exactly one regular flat PKG. If you enter a SHA-256 digest, use the one for the
inner PKG, not the ZIP. BrewMDM checks the PKG against the item's publisher, installer and app
identity without running the archive or installer. When a shipped title definition names the inner
package (`archive.member`), only a PKG of exactly that file name is accepted; the definition also
records whether the vendor archive is public or must be supplied by the customer, and its
architectures. The outer ZIP may be up to 512 MiB. Amazon WorkSpaces is the shipped example: its
public vendor ZIP holds one `WorkSpaces.pkg`. A refusal leaves the active revision in service.
A successful import stages a revision for approval and promotion; it does not queue an update.

Devices fetch only the original signed PKG bytes through hosted delivery. The revision's API
record keeps the inner package digest and, for a first admission from a ZIP, the download origin,
requested URL digest and ZIP digest separately. An import of identical PKG bytes does not change
the recorded source. The ZIP digest identifies the wrapper; it does not verify the publisher or
grant redistribution rights.

Check that the terms allow hosting and deploying the extracted PKG, not just downloading the ZIP.
Do not use a public download in place of a customer-entitled installer. Local archive uploads,
disk images (DMGs), nested wrappers and ZIPs with more than one PKG are not supported.

### Assignments and their status

On an item's page, a user with `operations.create` assigns the item to one Mac enrolment or a device group, either pinned to one approved revision or following the promoted revision. One target holds at most one live assignment per item: assigning the same thing again changes nothing, and a different intent for the same target is refused (`409`) until the old one is withdrawn. Withdrawal stops later reconciliation for that assignment. It does not uninstall anything or recall a delivery already queued. Setting and withdrawing each append one `mdm.package-catalogue.assignment-*` audit event.

**Reconcile now** evaluates the assigned Macs, at most `reconcileEnrolments` (from `internal/mdm/pkgcatalogue/observation/package-catalogue-limits.v1.json`) per request; when more remain, **Continue reconciling the next Macs** carries on from the last one, and **Show more assigned Macs** pages the status table the same way. For each Mac it resolves the desired revision; two assignments naming different revisions are a conflict and nothing is queued. A Mac that is not an enabled macOS device enrolment with the issued app installation and app inventory rights is reported ineligible. Otherwise it queues a delivery only when the latest settled installed-application answer, no older than `inventoryFreshnessSeconds`, proves the app missing or at an older version with the same number of dotted integer parts. It never queues while an earlier attempt is in progress, never downgrades, and retries only after an attempt ended and a newer answer still shows the app missing or older, at most `assignmentAttempts` times per revision. When no fresh answer decides, it asks the Mac for one. Each delivery goes through the same producer as a one-off delivery, with its `mdm.application.delivery-requested` audit fact, and keeps the revision's own package URL and digest after a later promotion.

The status table shows, for each Mac, the desired revision, the latest delivery's queued, acknowledged and verified facts, the version inventory observed and one state. **Acknowledged** means the Mac accepted the install command; it is never installed. Only **Verified** means a settled inventory answer reported the desired version in the item's own version field, either the delivery's own check or fresh inventory; a delivery the enterprise check passed on the other version field does not count. Only deliveries issued to the Mac's current authentication generation count: after the Mac authenticates again, earlier attempts neither satisfy nor block the assignment, and the attempt bound starts again.

## Deliver a package from the console

In **Devices > All devices**, open the Mac and select its **Configuration** tab. **Signed package delivery** lists the Mac's deliveries, newest first, to anyone with `fleet.read`. A user with `operations.create` can install an approved catalogue revision there. Sending a package from a web address needs fleet-wide `software.manage`, which also makes the delivery form available.

For an approved package, under **Install from catalogue** choose a **Catalogue title** and an **Approved revision**.
**Latest approved** uses the promoted revision at queue time. Choose a numbered revision to pin it instead.
Choose **Review catalogue install**, check the Mac and revision and choose **Queue delivery**.

To use a URL instead, expand **Advanced: install from a package URL**.

1. Enter the HTTPS package URL, its SHA-256 and size in bytes. Give a chunk size and one chunk SHA-256 per line only for a chunked manifest; leave both empty otherwise.
2. Enter the verification bundle identifier and the expected version: the app bundle and version that inventory reports once the package is installed.
3. Select **Review delivery**. Check the destination Mac and every value, then select **Queue delivery**.

The server refuses an ineligible target and the console shows why, with nothing queued: 404 for an unknown, disabled or checked-out enrolment or one without issued access rights, 403 when the session lacks fleet-wide `software.manage` authority or the issued rights do not allow both installing an application and listing installed applications, and 400 for invalid package details. The server never fetches the package, so it cannot refuse a version mismatch when you submit: a wrong version shows later as not verified.

Each submission carries one Idempotency-Key, made when you review it. If the outcome is unknown (a network failure or a server error), the dialog stays open and **Retry delivery** sends the same request with the same key, so the server queues it at most once. A new review is a new submission with a new key.

## The three delivery states

Each delivery reports three separate facts:

- **Queued**: when the server queued InstallEnterpriseApplication, and the queue entry's state.
- **Device acknowledgement**: whether the Mac acknowledged the command, refused it (an `Error` status), or has not answered. Acknowledgement means the Mac accepted the command for validation. It never means installed.
- **Inventory verification**: acknowledgement starts a fixed two-hour window and queues a fresh
  InstalledApplicationList query. **Verified** means a reply within that window reports the exact
  bundle identifier and version, without `Installing: true` or a malformed `Installing` value.
  Inventory requested after acknowledgement can also verify the delivery. An absent or different
  version leaves it **checking**, not failed. After a completed query that did not verify the
  install, maintenance can ask again: after at least 30 seconds while fewer than three queries
  have been queued, then after at least 10 minutes. These are minimum waits, not a fixed schedule
  or a cap of three queries. No retry extends the window. If the Mac cannot be asked or the
  deadline passes without verification, the delivery is **Not verified after acknowledgement**.
  The status can show the last version reported or that the answer listed no version for the bundle.

If the Mac acknowledged the install and the app is there, but no answer ever lists it, the likely cause is that Spotlight
indexing is off for the Mac's data volume. macOS then leaves the apps in `/Applications` out of its app list, and every
install on that Mac ends not verified. To check, run `mdutil -s /System/Volumes/Data` on the Mac. To turn indexing on, run
`sudo mdutil -i on /System/Volumes/Data`. Once the Mac has built its index, request its app inventory again.

Choose a bundle identifier and version the Mac's InstalledApplicationList actually reports. An
installer receipt version is not inventory evidence. A package can install successfully and still
end not verified if it installs no app bundle inventory lists or the bundle reports a different
version string.

## API equivalent

The console calls the same route as any other caller: `POST /api/v1/mdm/applications`, with the same contract, authority and audit. An agent credential (see the operator guide's agent credentials section) can call it with its issuer's authority. Write the request body to `delivery.json`:

```json
{
  "enrolmentId": "<enrolment UUID>",
  "packageUrl": "https://packages.example.test/company-portal.pkg",
  "sha256": "<64 lowercase hex characters>",
  "size": 2048,
  "chunkSize": 0,
  "chunkSHA256s": [],
  "bundleIdentifier": "com.example.portal",
  "expectedVersion": "5.2"
}
```

Then send it with a key of your own, and reuse the same key if you retry the same request:

```bash
read -rs -p 'Agent credential: ' BREWMDM_AGENT_TOKEN
printf '\n'
export BREWMDM_AGENT_TOKEN
DELIVERY_KEY="$(uuidgen | tr 'A-Z' 'a-z')"
curl --disable --silent --show-error --fail-with-body --proto '=https' \
  --variable '%BREWMDM_AGENT_TOKEN' \
  --expand-header 'Authorization: Bearer {{BREWMDM_AGENT_TOKEN}}' \
  --header 'Content-Type: application/json' \
  --header "Idempotency-Key: ${DELIVERY_KEY}" \
  --data @delivery.json \
  "${BREWMDM_URL%/}/api/v1/mdm/applications"
unset BREWMDM_AGENT_TOKEN
```

The Idempotency-Key is optional on this route and on `POST /api/v1/mdm/applications/agent`: one visible ASCII value of 16 to 256 bytes, scoped to the requester (a browser user, or one agent credential). The server checks that the requester still has `software.manage` before returning a result for a used key. An authorised replay of the same request returns the original 202 receipt and queues nothing new. The same key with a different request, or on the other delivery route, is a 409 and queues nothing. Without a key each authorised request queues a new delivery, as before.

Each accepted delivery appends one `mdm.application.delivery-requested` audit event, attributed to the requesting user and naming the browser session or the agent credential. It records the delivery, the route, the bundle identifier, the expected version and the package SHA-256, never the package URL. A one-off catalogue install that waits for a script is recorded this way when it is asked for, with the command it will be sent with. When the package goes, the catalogue scheduler's own event names the same delivery and command.

`GET /api/v1/mdm/enrolments/{enrolmentId}/applications` returns the three states (newest first, up to the published `pageItems` limit). Both browser sessions and admitted [agent credentials](agent-credentials.md#agent-credentials) need `fleet.read`. The status read never returns the package download URL, whose path can carry access material. The console lets the submitting operator review the URL they entered before queuing, and the Mac still receives the URL in its manifest. Deliveries the agent route sent as a package declaration are not listed there.

## Homebrew and the agent on a fresh Mac

On a Mac without Homebrew, the agent package refuses to install: its preinstall check needs a Homebrew prefix owned by the `brewmdm` account. Homebrew's own guide for Mac admins asks for the same order, so BrewMDM sends three packages in turn through `POST /api/v1/mdm/applications/agent`:

1. The BrewMDM preparation package, whose bundle identifier ends `.homebrew-preparation`. It creates the `brewmdm` account and tells the Homebrew installer which account owns the prefix.
2. Homebrew's official installer, bundle identifier `sh.brew.homebrew`.
3. The agent package.

Before you send Homebrew, approve one Homebrew release in Settings, under Signed packages, as **Approved Homebrew installer** (`mdm.homebrewInstaller.pin`): the version, the SHA-256 of `Homebrew.pkg` from that release on Homebrew's GitHub releases page, and its size in bytes, separated by single spaces. A Homebrew request must name exactly that release: the download URL `https://github.com/Homebrew/brew/releases/download/<version>/Homebrew.pkg`, that SHA-256 and size, and one chunk whose SHA-256 is the whole file's. Any other Homebrew request is refused with a 409, as is a Homebrew request sent before any preparation package since the Mac last enrolled, or one for a Mac that is not supervised.

You can deliver any of the three packages from the console on the Mac's **Configuration** tab, under **Signed package delivery**, then **Fresh-Mac and BrewMDM agent delivery** (which reads the recorded Settings pins when your session has `governance.read`, and keeps a manual form for direct submission). You can also send all three at once through the console or API. On a supervised Mac the server holds Homebrew until the Mac reports the preparation package installed, and holds the agent until it reports Homebrew installed. A held request returns a 202 receipt with state `held` and no declaration; when the step before it is installed, the server sends it under the same delivery id, with the same audit event. If the step before it fails, the later one stays held: send the failed package again. Sending a step again replaces a held request for it, and a held request ends if the Mac enrols again or the approved Homebrew release changes. An agent request with no Homebrew request goes to the Mac straight away, as before.

To deliver the fresh-Mac sequence automatically at enrolment with no manual step, also set **Fresh-Mac preparation package** (`mdm.freshMac.preparationPackage`) and **Fresh-Mac BrewMDM agent package** (`mdm.freshMac.agentPackage`) in Settings under Signed packages (each as `<bundleId> <version> <sha256> <size> <https-url>`, using a public HTTPS URL with no credentials, query or fragment). Once all three Settings are set, the maintenance sweep automatically starts the sequence (preparation declared, Homebrew held for preparation, agent held for Homebrew) for each eligible supervised Mac with declarative management enabled that has no agent/sequence delivery and no authenticated agent contact in its current enrolment generation. Re-enrolling a wiped Mac in a new generation starts a fresh sequence automatically. Clearing the preparation or agent package Setting stops automatic delivery for future Macs without affecting sequences already started. Clearing or changing the Homebrew pin also ends the Homebrew and agent holds of sequences in flight; those Macs need the sequence sent again.

The device page's **Setup tasks** panel shows a **Homebrew sequence** table whenever the preparation package or Homebrew was requested since the Mac last enrolled. Check each step's state and what a held step waits for.

### If preparation stays sent after an upgrade

On the Mac's device page, open **Overview > Setup tasks > Homebrew sequence**. If Homebrew and the agent are both held, open **Inventory > Typed device facts > Declarative packages**. Look for an `invalid` list with a **Server observation** time before the upgrade. An installed row inside that list is not proof by itself.

Leave the requests in place. The next maintenance sweep checks the original report without reinstalling preparation. It can use a single installed BrewMDM preparation receipt paired with an empty removal in an incremental report. The receipt must match the current declaration, package and version for this Mac since its last enrolment. The stored list still reads `invalid`. Return to **Homebrew sequence**. If the evidence is verified, preparation shows as installed with its original evidence time and Homebrew as sent. The agent waits for Homebrew's own installation report.

If the evidence is missing, stale or conflicting, or the server cannot establish the order of the reports, wait for a fresh package report. Recovery also checks the original report and every retained status report in the current authentication generation for an ambiguous format. For example, a missing errors list or two encodings of the package list prevents recovery and keeps Homebrew held. Another non-empty package report can keep Homebrew held even if it was first received before preparation was sent: the Mac may have sent that report again later. **Request declarative sync** asks the Mac to check for declaration changes. An acknowledgement or up-to-date sync tokens do not confirm installation or guarantee a new package list. An app inventory response cannot release either hold.
