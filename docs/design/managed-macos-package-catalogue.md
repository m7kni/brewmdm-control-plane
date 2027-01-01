# Managed signed macOS package catalogue

Design for #1132 (managed signed macOS packages). Admission and vendor-URL delivery ship on
wherever MDM runs (#1606, see "Production" below). The console also supports operator-initiated
checks for reviewed sources. A hosted package has separate content, approval
and device assignment records: adding bytes is not a fleet action. Keep the [one-off delivery
contract](../mdm-enterprise-applications.md) unchanged, including its no-server-fetch guarantee.
The catalogue uses the same native MDM command, not the agent-package, DDM or Homebrew paths.
No server or agent installer, signing service or new root-helper authority is involved.

## Admission and revisions (AC1, AC2)

- A catalogue item has a stable ID, installer identifier, approved publisher identity and one
  inventory target (application bundle identifier and version field). Do not let distinct items
  manage the same installer identifier or inventory bundle. Initially admit flat `.pkg` archives
  with an unambiguous installer identity and version and an intended app bundle identifiable in
  the signed contents. The publisher must come from deployment trust policy, not from the upload
  or feed. An operator selects the app; admission checks its identifier and exact version from
  the packaged bundle metadata. Installer, upstream release and observed app
  versions are separate values. Ambiguous, script-generated or unobservable targets are out.
- Upload and upstream import call the same admission boundary. Authenticate and authorise before
  accepting a large body. Stream to private, bounded quarantine; compute byte count and SHA-256
  and compare declared integrity values when supplied (required for upstream imports). Pass the
  same sealed object to a verifier. Only a positive verdict can publish an immutable revision:
  item and revision IDs, installer identity and version, exact size and digest, verified signer
  team and leaf fingerprint, target and exact expected app version, and verification provenance
  (policy and verifier versions and time). Never use submitted labels, a checksum or a certificate
  subject as a signature verdict. Failure publishes no usable revision or download.
- Qualify the verifier on the deployed Linux image before accepting uploads. It must verify the
  flat archive signature, the signed table of contents and referenced content digests, with an
  explicit Apple Developer ID Installer trust policy and a matching approved team. Qualification
  must cover signer purpose, trust roots, signing time, chain expiry and revocation, and define
  what notarisation claims, if any, it can make. Unknown trust or integrity fails closed. Compare
  Linux verdicts with native macOS package-signature and install assessment on the same bytes;
  report the checks separately. An unavailable verifier, stale required trust material or an
  unexplained disagreement leaves admission off. Do not execute scripts or trust package-supplied
  certificate URLs. Parse with bounded memory, time, expansion and disk, isolated from credentials
  and network access; use maintained verification primitives, not a new signature implementation.
- Same item and same bytes replay the same revision; changed bytes, even at the same installer
  version, create a new revision and distinct download identity. Approval names the exact revision
  and digest; promotion atomically changes the active pointer only to a verified, approved revision.
  Keep revision and approval history. Commit the revision reference only after immutable storage
  confirms the verified object is durable. Never rewrite in place or serve a reassembled archive.

## Delivery and read authority (AC1, AC2)

- Console and API use one service and the same permissions and state. Use `software.manage`
  for upload, approve and promote, `operations.create` for assign, `fleet.read` for reads, and the existing transport
  checks. Approval is an explicit action separate from upload. Only the Owner's
  [curated import policy](../mdm-enterprise-applications.md#advance-a-reviewed-title) can combine
  admission, approval and promotion. User mutations are actor-scoped
  and idempotent: an authorised exact replay returns the recorded result; changed intent with the
  same key conflicts. Audit actor, action, IDs, digest and outcome, not request bodies or download
  locators. Read the active revision and paginated revision and approval history. Do not expose
  source URLs, storage keys or raw verifier errors in status reads.
- Queue through [the enterprise application producer](../../internal/mdm/appinstall), using only
  managed origin, size, hash and target from the sealed revision. Record enrolment, authentication
  generation, assignment intent, revision and manifest/command identity in the same transaction.
  Each issued manifest and its asset resolve only to that revision, never to the active pointer.
  Retain the exact object while a delivery can fetch it. Ordinary retirement blocks new use;
  explicit security revocation may deny an outstanding fetch but never substitute bytes. A missing
  or damaged object fails closed. Require a storage integrity guarantee that binds reads to the
  verified object version and digest, including partial reads.
- The published manifest route for one-off delivery is public and cached. Do not inherit that
  policy for catalogue manifests or assets. Use a configured HTTPS origin, no listing, redirects,
  public caches, or secrets in URLs. Opaque download identities locate records, not authenticate
  Macs. On both manifest and package reads, including retries and ranges, require the authenticated
  current enrolment and generation to equal the pair recorded when the delivery was issued, and
  check its fetch lifetime. A replacement generation cannot redeem the original delivery. A new
  desired revision or promotion changes neither the existing bytes nor their authority binding.
  Unrelated, stale and unknown lookups have the same non-disclosing response. Serve bytes without
  transformation and keep locators out of logs and referrers. **Exposure gate:** prove that supported
  Macs present the issued MDM identity on both imperative manifest and package requests, including
  retried/ranged fetches, and that the ingress preserves that proof. DDM asset authentication is not
  evidence for this command. If Apple does not support this transport, keep both catalogue endpoints
  dark pending separate approval of an alternative. No bearer-URL fallback.

## Production (#1606)

Production works as follows. This replaces the qualification gates above where
they differ:

- Trust is Apple's Developer ID chain, built in: Apple Root CA as the one anchor and both Developer
  ID Certification Authorities as intermediates, each pinned by its SHA-256 fingerprint in
  `internal/mdm/pkgcatalogue/appletrust`. Nothing is fetched at run time. Revocation and signing
  time stay unasserted, as each revision's verification record says.
- Approved publishers are the teams of the shipped catalogue titles
  (`internal/mdm/pkgcatalogue/titles`) plus the Owner's `packages.approvedPublisherTeams`
  setting, read at each use.
- A scheduled worker reads each shipped title's reviewed release metadata, one bounded document per
  title (no redirects, a fixed size and time budget), and keeps the latest
  version, when it was first seen and the last outcome in `mdm_package_catalogue_title_releases`.
  The Owner's `packages.releaseCheckIntervalSeconds` setting sets how often each title is due, and
  the database claim stops two instances repeating a check. A failed check keeps the last version
  and records a safe reason. The Title patch report reads this observation as `upstreamVersion`,
  independently of whether the worker can stage the installer.
- Package bytes are stored under the server's data directory, `/var/lib/brewmdm/package-catalogue`,
  created by the image for the server's user. Composition refuses to start if it cannot use it.
- An Owner may import a revision from a vendor HTTPS URL. The server fetches it once, over HTTPS
  only, to public addresses only, through at most five HTTPS redirects, and admits the bytes
  exactly as an upload. When the final URL has no query and names the verified version, the
  revision records it and the enterprise application producer sends Macs there with the verified
  SHA-256 in the manifest; the Mac refuses any other bytes. This is a deliberate server fetch,
  separate from the one-off delivery contract, which still fetches nothing.
- Direct vendor delivery applies only to a response that is itself the signed PKG. With a
  [vendor ZIP](../mdm-enterprise-applications.md#import-a-vendor-zip), admission streams only
  the selected member into the same PKG verifier. Wrapper provenance never becomes a device URL.
  Revisions without a stable direct PKG URL, including uploads and ZIP imports, use private
  hosted delivery (AC6 of #1132).
- The verifier accepts the archive shapes Apple's tools write for notarised packages (repeated
  name elements, a stapled notarisation ticket after the heap, productbuild's descriptive
  `pkg-ref` children, bzip2 metadata and pkgbuild's bundle layout), each with its own bound.

## Upstream checks (AC3)

The [reviewed title definitions](../../internal/mdm/pkgcatalogue/titles) distinguish version
metadata from the signed installer. Metadata may name a different package format or download
location, so the shipped definition controls which installer staging fetches. A release check
never runs scripts or trusts the metadata as a signature verdict. Staging requires the response
to be the flat PKG itself, not a ZIP containing it. An operator who needs a vendor's ZIP
distribution can use the separate vendor HTTPS import. A mutable installer endpoint may race
the metadata; refuse the package unless its signed app version exactly matches the checked
version.

In **Software > Catalogue > Signed packages**, operators can check metadata without downloading an installer.
Release check history distinguishes that observation from staging, which checks the feed again
and verifies the actual package. Recent outcomes are shown with the source host and check time.
For an item without a reviewed source, an operator can save a public HTTPS installer URL and
optionally pin its SHA-256. The saved URL is used only when an operator asks to stage from it;
it is not a metadata feed, and the reported version comes from the signed bundle. No URL
submitted by an operator is polled. Admission uses the same quarantine and verifier whether
the package was uploaded or fetched. By default a successful import stages a candidate for
manual approval and promotion. Custom sources and uploads always use this path.

With item-wide follow-latest consent, the scheduled worker uses that observation to stage a
strictly newer release not already in the item's history. It uses the same reviewed installer,
digest rules and signature verification as an interactive import. Before download and under lock
at admission, the consenting user must still be an active Owner with fleet-wide `software.manage`.
The item, policy change and active approved revision must still match. Without a recorded Owner
there is no scheduled download. The worker commits the revision, scheduled check and
`mdm.package-catalogue.scheduled-stage` event together. The event names the consenting Owner and
policy change, not a browser session or agent use. A failed attempt records a safe reason.
Scheduled staging never approves, promotes or assigns.

With the same consent, an authenticated curated import snapshots the title,
policy change ID and active revision before fetching. After verification it locks the live item,
rechecks fresh authority and the same choice and revision, and compares signed app versions.
Only a strictly newer version with the same dotted integer shape can advance. The release check,
approval, promotion, policy application and audit records commit together. A failed import leaves
the active revision in service. Only consumers that select the active revision move with it.
Fixed assignments, fixed offers and already-issued deliveries retain their exact revision. The
[operator flow](../mdm-enterprise-applications.md#advance-a-reviewed-title) reads the saved choice
before offering an import and lets an Owner withdraw it even after a reviewed feed is removed.

## Standing assignments and observations (AC4, AC5)

- Assign an item to a device or the existing group selector, fixed to an exact approved revision
  or following the active approved pointer. Evaluate current membership in bounded batches.
  Identical effective intents coalesce; differing desired revisions report conflict and queue
  nothing. An ineligible target has no new delivery: report absent/disabled enrolment, unsupported
  device-channel target or missing issued `AllowAppInstallation` or `AllowQueryApplications` rights.
  Recheck intent, membership, revision approval, lifecycle, generation and issued rights under
  the existing target mutation lock at queue time. The worker acts only on the recorded accepted assignment, not a synthetic
  operator or arbitrary URL. Withdrawal parks only work not yet sent; it does not uninstall or
  cancel an in-flight install. Recheck eligibility before a queued command goes out.
- Reconcile against fresh, correlated device observations. Queue for a proven missing app or a
  forward update when both app versions have the same number of dotted integer components,
  compared in order. Unknown, stale or incomparable inventory waits; never silently downgrade.
  When desired moves between different approved revisions with the same target version, a fresh
  match permits one replacement attempt rather than skipping it. Inventory cannot prove the
  replacement ran, so that match is not a reason to retry it. Use one durable intent per item,
  enrolment generation and requirement period (starts on effective assignment change or observed
  drift after satisfaction). Bind each attempt to that intent and revision. Commit its attempt
  number with the one queue receipt; a worker replay
  reuses it. Retry only after the prior attempt is terminal and a fresh observation supports retry;
  bound retries and surface exhaustion. Do not run overlapping attempts, even across supersession.
- Show desired revision, queued command, device acknowledgement and observed version/time as
  separate facts. Apple's pinned [install reply](../../internal/mdm/command/testdata/results/apple/application.install.enterprise/example2.plist)
  has `Queued` and `Acknowledged`; the separate [inventory reply](../../internal/mdm/command/testdata/results/apple/application.installed.list/example2.plist)
  carries the bundle identifier, version and installing flag. For a delivery, only its correlated,
  settled, exact `InstalledApplicationList` match after acknowledgement and within the verification
  window can verify the target version. Compare the selected version field, not whichever of
  `ShortVersion` or `Version` matches. Ambiguous matches and outdated authentication generations
  do not count. An already matching fresh observation can satisfy the desired version without a
  delivery, but never proves which installer ran or which bytes are installed. Homebrew inventory,
  timestamps alone and a previously verified delivery do not prove current state.

## Declarative delivery qualification (#1710) and the system install view (#1720)

Required catalogue assignments keep the enterprise install command. Its attempt and
installed-version check already bind to the selected revision. The required declaration fixture
qualifies revision evidence only; it does not replace the command route or fetch a manifest.

### Revision mapping, prerequisites and lifecycle

For a supervised macOS 26.0 or later device channel (`system` scope), one immutable catalogue
revision maps onto declarative package delivery as four distinct facts:

- **Declaration pair**: one immutable `com.apple.configuration.package` configuration identifier
  (`app.brewmdm.optional-package.<offer-id>` for System View, or a fresh per-revision pair for any
  future required declaration) paired with one `com.apple.activation.simple`
  (`<config-id>.activation`) listing only that configuration in `StandardConfigurations`. Never
  reuse an identifier for a different revision because `package.list` carries
  `declaration-identifier` and installer `version`, not `ServerToken` or a catalogue revision ID.
- **Declared package version**: the manifest's `bundle-identifier` (`installer_identifier`) and
  `bundle-version` (`installer_version`) served from the private signed `ManifestURL`.
- **Package status**: the unique `package.list` entry for that exact `declaration-identifier` on
  the current enrolment and authentication generation, observed after publication. States such as
  `optional`, `installing` and `failed` report progress only; only `installed` with the expected
  `installer_version` confirms package installation.
- **Observed app version**: a separate fresh `InstalledApplicationList` answer on the same
  enrolment and authentication generation, received strictly after the `package.list` observation
  and within `InventoryFreshness`, matching `target_bundle_identifier` in the item's
  `target_version_field`. This confirms the app version only, never proving which installer or
  bytes supplied those files.

Eligibility and prerequisites fail closed:

- **Declaration eligibility**: supervised macOS 26.0 or later device channel (`system` scope), DDM
  enabled, current-generation `management.client-capabilities` advertising both
  `com.apple.configuration.package` and `com.apple.activation.simple`, and server-managed
  subscriptions for `package.list` (plus `app.managed.list` for management-app readiness).
- **Optional user initiation (System View)**: requires macOS 26.4 or later
  (`ManagedPackageView`), a pinned fixed approved hosted revision with `approval = not-required`,
  private signed manifest and package hosting, and an installed management app holding Apple's
  `ManagedAppDistribution` entitlement.
- **Unsupported or unsupervised targets**: unsupervised Macs, Macs with unknown supervision, user
  channels, non-macOS targets, macOS below 26.0 (or below 26.4 for System View), DDM-disabled
  targets and targets missing either advertised capability are refused. Missing DDM support or an
  absent management app never triggers a fallback install command or companion offer.
- **Install and update**: System View sets `InstallBehavior.Install` explicitly to `Optional`. To
  update an installed declared package, Apple documents advancing both the manifest's
  `bundle-version` (`installer_version`) and the configuration's `ServerToken` (under a fresh
  declaration pair for a distinct catalogue revision). Renewing an expiring signed `ManifestURL`
  changes `ServerToken` alone without changing `bundle-version`. New approved bytes at the same
  `installer_version` are a distinct catalogue revision, not an Apple declarative package update;
  the command route retains its existing same-version replacement and observation rules.
- **Withdrawal**: `UninstallBehavior.Remove` (available from macOS 27.0, default `false`) is
  deliberately omitted so withdrawing a declaration stops serving signed manifest and package URLs,
  removes both configuration and activation from the manifest, and leaves installed app files
  untouched without queueing `RemoveApplication`. Route release does not wait for a fresh
  `management.declarations` report confirming both identifiers gone, and neither a timer nor a
  missing `package.list` row proves withdrawal; where device-side withdrawal proof is needed,
  `DeclaredPackageRevision.WithdrawalReported` requires a post-withdrawal same-generation receipt
  showing both identifiers absent across all four declaration categories.

### Sharing boundary with the agent package producer (#363)

The existing agent-specific producer (`internal/mdm/declarative/agent_package.go`) and catalogue
declarative delivery safely share only protocol plumbing:

- **Safe to share**: Apple's `com.apple.configuration.package` and `com.apple.activation.simple`
  schema types, target and `management.client-capabilities` checks, paired manifest completion and
  partner-withholding filters (`finishPackagePairManifest`, `chainPartner`), and current-generation
  `package.list` declaration-identifier projection (`statusfacts.PackageList.ForDeclaration` and
  `InstalledVersion`).
- **Must stay separate**: install policy (`Required` agent bootstrap vs `Optional` catalogue
  offer), declaration origin and custody (`app.brewmdm.agent-package.*` and
  `mdm_agent_package_deliveries` vs catalogue admission, approval, promotion, group scoping,
  private signed URL materialisation and per-title delivery-route ownership).

See Apple's [Installing packages](https://developer.apple.com/documentation/devicemanagement/installing-packages).

### Delivery route decision, Self Service (#1573) and single update owner

The existing system-view offer publishes `com.apple.configuration.package` with `Optional` and
one simple activation to the one supervised macOS 26.4 or later device-channel enrolment the Owner
selects. If that Mac no longer supports the view or either member of the declaration pair, both
declarations are withheld. The group bounds that selection; it does not turn the offer into a
companion install for other members. Self Service (#1573, companion requests) uses an independent
offer under the command route, with its own approval and fresh inventory checks. Neither a
capability report nor a group match approves an install.

**Apple optional package declarations do not share the Self Service request flow** (the question
from #1573, qualified by #1710). Self Service is request-driven: the Mac submits a request, the
server applies approval and allocates one fulfilment, and the install command delivers it. An
optional declaration is itself the offer. The person starts the install in Apple's view, BrewMDM
receives no request to approve or fulfil and learns of it only from `package.list`, and only a
revision that needs no approval is published. A title also has one delivery route, and Self Service
needs `command`. The two share the catalogue revision, its hosted bytes and confirmation from
inventory, not the request record.

The offers list names the recorded route. A System View row names its selected Mac while the
assignment exists. It shows package status and the time of that report separately from a fresh,
later matching app version observed by MDM inventory. If the exact publication no longer passes
its eligibility and delivery checks, the list withholds these observations from the offer. This
read does not test the management app or grant approval, licence or update ownership.

One delivery route owns each title. The administrator selects it on
the item, and a new item starts on `command`:

- `command` is the MDM install command: standing assignments, one-off installs, budget retries and
  BrewMDM Self Service (#1573) companion requests, which the install command delivers.
- `declaration` is the System View optional package declaration.
- `patcher` leaves the title to the opt-in Third-Party-Patcher. BrewMDM queues no install command
  and publishes no declaration for it.

Every other route refuses the title with 409 `delivery-route`. Each writer and execution path
(`SetAssignment`, `SetSelfServiceOffer`, `InstallOnMac`, `RetryDeliveries`, `Reconcile`,
`AssignmentSweep`, companion offer reads/submissions/approvals and the standing catalogue producer)
checks `delivery_route` under lock. The patcher itself cannot refuse a title: its profile names
titles by label, with no link to a catalogue bundle identifier. Choosing `patcher` stops
BrewMDM's own routes; it does not configure the patcher.

The route changes only once the current one has released the title. Release means no live
standing assignment and no live self-service offer of either kind; otherwise the change is 409
`delivery-route-held`. The change is serialised on the item row with every assignment and offer
writer, and appends `mdm.package-catalogue.delivery-route-changed`. Release is withdrawal, not
an uninstall. Withdrawing a System View offer stops serving its manifest and removes both
declarations, and the installed app stays. Withdrawal does not recall a command already sent. The
receiving route keeps its own per-Mac check, so at most one route has work in flight on a Mac: a
System View publication still waits while an enterprise install of the bundle is in progress on
that Mac. Approval, promotion, licence policy and the fresh inventory version check stay with each
route; a route change grants none of them, and a prior `package.list` receipt never satisfies
command-route `InstalledApplicationList` verification after handover.

#### Scripts around a package (#2944)

An item may name one library script to run before its package is sent, one to run after it is
installed and one that uninstalls it. All must run as root: a signed-in user can stop or alter their own
script, so its exit code cannot decide whether a package goes. Attaching a script approves its exact revision, so it needs `software.manage` and
`scripts.manage`. When the script is revised or archived, nothing is sent until someone approves the
new revision or detaches the script. Only the `command` route runs scripts, so route
changes are refused while a script is attached: on the other routes the Mac installs without asking the
server first.

`mdm_package_catalogue_script_steps` holds one row for each run on each Mac. A step is an ordinary run
request, signed into the Mac's script work with purpose `package` and run by the root job. The order is:

1. Reconciliation decides that the package could go now. It starts the pre-install step instead.
2. The Mac reports exit code 0. The next evaluation decides again and sends the package. One pass lets
   one package through, so a second attempt at the package runs the script again.
3. Inventory shows the wanted version, or a newer one that the app updated itself to. The post-install step
   starts, once for each delivery that was queued while the script was attached. An acknowledgement starts nothing.
4. The assignment is verified when the post-install script passes.

Only a reported exit code of 0 is a pass. A script that the Mac collected and did not answer in time has
failed. The time the server received the result decides that: up to one hour after the script could last have
finished. A Mac that was offline may upload a result for 28 days. A late one stays in the run history and
never lets a package go, because it no longer shows that the Mac is ready. The script runs again. A
script that the Mac never collected did not run, so it uses no attempt and is asked for again. Each stage
has the same number of attempts as a package. Another attempt waits for inventory that was asked for after
the failure, and a person can allow more. A retry of a post-install script does not send the package. A Mac
without an agent that can run scripts is sent nothing. An app whose post-install script has not passed does not yet satisfy
an assignment that depends on it.

A one-off or self-service install has no assignment, so `mdm_package_catalogue_mac_requests` records the ask
when the item has scripts, and the sweep takes it through the same order. Each script gets one try: a
failure or a late result ends the ask, and asking again is the retry. The package is sent under the ask's id. Each wait for
the Mac ends after seven days. While an ask is open, an assignment of the item starts nothing on that Mac.
An ask whose scripts need approval again before the package goes ends, and nothing is sent. An app that was
asked for satisfies an assignment that depends on it only once its post-install script has passed. After a
failure, an assignment of the item runs the script again. Without one, ask again or remove the script.

The uninstall script runs on one Mac when a person with `software.manage` asks for it there. The ask is a row
in the same table and has the same rules. Nothing else uninstalls: withdrawing an assignment or an offer, or
retiring the item, leaves the app in place. A Mac that an assignment covers is refused, because the
assignment would install the app again. Exit code 0 is not proof. Only the answer to
an inventory query sent after the script ended counts. The uninstall is done when that answer lacks the app,
and has failed when it still shows it.

One rule decides whether a script may still run. The sweep, the console's reconciliation and the signer all
evaluate the item on the Mac with it, so a Mac is never given a script that the sweep would stop. They read
what a step came to in one place: a result that has arrived counts from then on, also before its row is closed.

| Script | It stops being allowed when | What ends its owner, and closes the step |
| --- | --- | --- |
| Any | the item or version is retired, the script is revised, archived or detached, the Mac cannot take packages, another route owns the app, or the Mac's agent or enrolment changed | the same events |
| Before an assigned package | the assignments no longer agree on this version, or the app is there already, at this version or a newer one | withdrawal, a group change, retirement |
| After an assigned package | the assignments no longer agree on this version | the same |
| Before a one-off package | the ask ended | the ask ends, after seven days at the latest |
| Before a self-service package | also when the offer was withdrawn or no longer covers the Mac | the same |
| After a one-off or self-service package | the ask ended | the same |
| The same script, run by an assignment after the ask | the assignments no longer agree on a version, or a later package reached the Mac | withdrawal, a group change, retirement |
| Uninstall | an assignment covers the Mac | the same |

An ask also ends when its Mac's agent is paired with another enrolment, or its enrolment with another agent.
While the agent has no pairing, the script is withdrawn. A one-off install or an uninstall then waits up to
seven days for the agent to come back. A self-service install whose package has not gone ends at once.

The signer does not wait for a lock. While someone changes an item or its script, a Mac that asks for work gets
its other scripts, and the package script follows in a later document.

An unmet prerequisite, a release date or another delivery holds the package back, not a script that was already
asked for. A script that the Mac already collected may still answer. Its step stays open for the result, or
until the time for one is over.

One rule also decides what a Mac owes after a package. The last package that reached the Mac counts, by the
delivery's own check, by its script or by inventory from after the Mac took the package. That check gives up
after two hours, so a later install still owes the script, and so does an app that has updated itself since.
Inventory may show this version or a newer one, because the app may have updated itself before anyone looked. A
Mac that already had the newer version, or never took the package, owes nothing. The apps that need this one
wait for exactly that debt. A one-off or self-service install on such a Mac ends as not installed and runs no
script, because its package changed nothing. They also wait while an uninstall of this one is open.

One package on one Mac has one debt, whoever asked for it. An assignment of the item is not verified while a
one-off or self-service package owes its script, also when that package is newer than the assigned version:

| The package that a person asked for | The assignment shows | Who runs the script |
| --- | --- | --- |
| The ask is open: its script waits or runs | `other-delivery-in-progress` | the ask |
| The ask ended and its script failed | `post-install-failed` | the assignment, after inventory that was asked for after the failure |
| The ask ended before its script ran | `post-install-pending` | the assignment, at once |
| The assignment runs the script | `post-install-pending` | the assignment |
| The tries are used up | `post-install-failed`, with a retry | the assignment, once a person allows more |
| The script passed, whoever ran it | `verified` or `newer-installed` | nobody |

The ask's failure counts as one of the tries, and one script of an item runs on a Mac at a time. The ask
itself stays failed. Setup progress follows the assignment's state. Without an assignment it reads the one-off package,
which is done only when its script has passed.

Existing `app.managed` ownership is never taken over. When a Mac holds either a confirmed
`mdm_app_management_ownership` latch or an active assigned `com.apple.configuration.app.managed`
declaration targeting the item's bundle (by `BundleID`, `AppComposedIdentifier` or `AppStoreID`
mapped through `mdm_apps_books_asset_bundles`), System View publication, manifest/package fetch
and renewal, companion Self Service submission and approval, one-off `InstallOnMac` and standing
command reconciliation/sweeps all refuse or report `ineligible` (`unsupported-update-owner`).
Unrelated `app.managed` declarations (such as the management app or another Store title) do not
block catalogue delivery.

The optional route reuses the private signed manifest and package fetches rather than issuing an
enterprise command. Authenticated DDM readback signs access for the pinned approved hosted
revision and the exact configuration, activation, enrolment and authentication generation. Renewal
changes the configuration server token and manifest URL, not the approved package version. The
link is not stored in the declaration, and withdrawal invalidates access but does not recall a
package the device already fetched. No historical rows are promoted to evidence.

The system view additionally needs an installed management app distributed with Apple's
ManagedAppDistribution entitlement and its required extension configuration. No such app,
entitlement, distribution or extension is configured by this slice. `RequiredAppIDForMDM` is an
App Store ID for the account-driven enrolment profile, not a switch for supervised Mac packages.
The Owner currently confirms that the app is installed when publishing. The readiness read
reports whether the selected Mac's current `app.managed.list` shows the app named in Settings
(`mdm.managementApp.bundleId`) as `managed`; publication does not depend on that answer.
Store apps need their own managed-app policy and licence assignment; do not grant either through
a package offer. For optional managed apps, use `app.managed.list`, not `package.list`.

### Device behaviour not yet proven

Server fixtures prove schema shape, target gating, private signed delivery, token renewal,
withdrawal, route handover and `app.managed` non-takeover, not Apple device behaviour. An
entitled, supervised macOS 26.4 or later Mac is still needed to observe:

1. System View discovery and user-initiated install of an `Optional` package inside a
   `ManagedAppDistribution`-entitled management app, with `package.list` transitions (`optional`,
   `installing`, `installed` and `failed`).
2. Pre-expiry signed `ManifestURL` renewal (`ServerToken` change without `bundle-version` change)
   and recovery after a signed URL expires.
3. A declarative package revision update advancing both manifest `bundle-version` and
   `ServerToken`.
4. Declaration withdrawal leaving installed application files untouched and reporting both
   configuration and activation identifiers absent in `management.declarations`.
