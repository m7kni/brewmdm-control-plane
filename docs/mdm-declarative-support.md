---
kind: reference
reader: operator
---

# Apple declarative management support

Use this matrix to decide what to assign and what to verify afterwards. It
covers the **Apple 27.3 release** contract at the [schema pin][release]. The
released cases use the platform, OS, channel, enrolment and capability rules,
not a Seed 2 build allowlist. See [Apple beta support][beta] for seed handling
and beta-only exclusions. The [inventory lookup](#inventory-lookup) covers
individual declaration types, payload keys, status items and protocol shapes.

- **Served** describes what the server can return to an eligible target. Check
  device reports to see what the target received or applied.
- **Server fixture** means the named Go test uses synthetic enrolments or
  reports and exercises the paths described in that row. It does not prove
  that an Apple device applied a declaration. The tests below name the
  boundary they reach, not a blanket qualification of the family.
- **Browser fixture** means the console renders synthetic API responses through
  its normal navigation. It does not exercise server ingestion or delivery.
- **Schema check** means metadata or a validator admits or refuses a wire
  shape. It does not test delivery. A type in the catalogue is not a promise
  that every payload, channel or enrolment supports it.
- **Device observation** requires a real device's OS version, build, channel
  and enrolment, the applicable declaration revision, and the resulting
  status or device-side outcome. **No such observation is claimed here.**
- **Unknown** means the linked evidence does not cover that target or outcome.
  It is not the same as a key or workflow that the server explicitly refuses.

## Release matrix

Start native configuration in **Configuration > Profiles and declarations**. On that page,
select **Declaration diagnostics** to inspect assignments. For a particular linked device, open
**Configuration > Declarations**, and select the device
or user channel. Check the declared revision and the report separately. A fetch, activation result, and inventory
fact answer different questions. Do not infer an applied policy from a save
receipt, a manifest entry, or a standalone management declaration marked inactive.

Unless noted, rows refer to the release schema. A platform in a fixture cell
is the target used there, not all targets Apple allows.

| Family and owner | Target and restriction | Evidence and remaining gap |
| --- | --- | --- |
| Native passcode and simple activation; inventory subscriptions owned by the server | Supervised iPhone, 27.2 system channel. The two passcode booleans describe the device, not the settings revision. | Server fixture `TestReleaseCataloguePasscodeAuthoringDeliveryAndStatus`: save, activation and item fetch, revision, full report and incremental error. |
| Native accounts and inline identity | Check the account type and channel before assigning an identity or credential asset. | Account credential and inline identity server fixtures cover their named paths, not a device signing in. |
| Native LDAP account; builder plus server-owned subscriptions | [LDAP configuration][ldap-schema] and [account reports][ldap-status] use the system channel on iPhone and the user channel on Mac. Apple scopes both to the user channel on Shared iPad. The example needs the corrected search key below. | The signed LDAP lifecycle uses a synthetic supervised iPhone on iOS 27.2 with device enrolment and the system channel. It covers mounted authoring, subscription and declaration fetch, withdrawal, and the difference between a retained account observation after withdrawal and its later removal from readback. It does not qualify the Mac or Shared iPad user channel. |
| Native Mail account; builder plus server-owned subscriptions | Apple 27.2: the fixture uses the system channel on a supervised iPhone and the user channel on a supervised Mac. [`SMIME`][mail-schema] is available from iOS 17 and not on macOS. The credential-free variant uses `AuthenticationMethod: None` for both servers and omits their credential references. | `TestMDMReleaseMailAuthoringDeliveryAndStatus` exercises mounted authoring, configuration and activation fetch, revision, and [incoming][mail-incoming] and [outgoing][mail-outgoing] status. The mounted reads show a full report and one incremental removal. A Mac system channel advertising the same items cannot subscribe or author Mail, and newly received out-of-scope Mail items do not become facts. No server login, account recreation, profile takeover or on-device application is observed. |
| Account Settings; native builder | [Account Settings][account-settings-schema] is available on supervised Mac system and user channels from macOS 27.2. `Exchange.AllowEWSRetirementAlerts` controls alerts for organisation-installed Exchange accounts. It does not create an account or choose its protocol. | The mounted Account Settings fixture refuses the same payload and capabilities at macOS 27.1 on the synthetic Mac device channel. At 27.2 it fetches the configuration and activation, revises the alert policy and reads a matching synthetic configuration report separately from **Sent**. The Mac user channel and actual alerts were not exercised. |
| Native networking and security; operator asset and service | Keys can be more restricted than their top-level declaration. Relay credentials must use the protected path, not the ordinary header field. | Schema checks and protected relay server fixtures. They do not prove connectivity or certificate installation; see [protected Relay headers][relay-guide] and [service certificates][certificate-guide] for the separate workflows. |
| Native Software Update Settings; builder | Supervised Mac and iPhone, device enrolment, system channel. Use the platform-specific variants below. Settings govern update behaviour, not the target or deadline. | The signed settings editor fixture uses synthetic 27.3 targets. It reopens and edits each variant in place, then distinguishes the revised fetch from a matching declaration report. This is not evidence that settings took effect or an update ran. See the [configuration guide][configuration-guide] for beta programme policy. |
| Specific software update enforcement; OS update workflow | The [Apple enforcement schema][update-enforcement-schema] allows the supervised Mac system channel from macOS 14. Enforcement requires a target OS version and a device-local deadline; the target build is optional. See [OS update workflows][update-guide] for cohort publication and iPhone or iPad eligibility. | The signed enforcement lifecycle uses a synthetic supervised macOS 26.0 device enrolment on the system channel and 27.3 release-shaped reports. It covers mounted creation and assignment, manifest and item fetch, generated subscriptions, and separate reports for failure, cleared progress and the target OS/build. It does not exercise bootstrap-token retrieval, cohort publication or an actual installation. |
| Published Mac update cohort; OS update workflow | Review the resolution in **Security > OS updates** and publish from **Group assignments**. Preparation alone does not change delivery. An eligible supervised Mac system channel must support both specific enforcement and simple activation. The published pair is separate from a behaviour-only Software Update Settings declaration. | The published Mac delivery fixture uses two supervised macOS 27.0 device enrolments in the server cohort. It checks signed fetch of the exact published configuration and its activation. Replacement removes the old pair. Loss of activation support withholds the new pair only from the reporting Mac. The preview distinguishes escrowed from missing bootstrap readiness. Only the Mac that sends a synthetic OS report gets an observed OS version and build. It does not exercise token exchange, device activation or installation. |
| Management, predicates and capabilities; operator or server depending on type | System channel in the mounted management fixture. The server owns its capability advertisement. A device, not the server, evaluates custom predicates. | Mounted management fixtures cover properties and organisation information, activation and predicate round trip, and reported status with reasons. Server capability fixtures cover channel eligibility and revision; these do not simulate the device's decision. |
| Content Caching; native settings plus generated subscriptions | Supervised Mac, 27.2 system channel, DDM already enabled. A revision enables periodic cache info reporting. The fixture subscribes only to advertised cache status items. | Server fixture `TestReleaseContentCachingAuthoringDeliveryAndReadback` covers save, settings and activation fetch, revision, withdrawal and current channel reads for info, parents, peers and service status, separate from declaration acceptance. No Mac cache was exercised. |
| Disk Management and Audio Accessory settings; native builder | Disk Management is system-scoped on supervised Macs from macOS 15. `ReadOnly` is not a way to mount writable storage read-only. Audio Accessory temporary pairing requires a supervised iOS/iPadOS system channel from 26; the `Hour` policy requires the local unpairing hour. | `TestMDMReleaseStorageAndAccessoryAuthoring` saves Apple-based examples on a synthetic Mac and iPhone running 27.2, fetches each configuration and its activation, and fetches a revised configuration. The same payload and advertised capability are refused on the other platform. This does not observe a mount or a pairing. |
| Keyboard and Maths Settings; native builder | On a supervised iPhone system channel, [Keyboard Settings][keyboard-schema] starts at iOS 26.4 and [Maths Settings][math-schema] at iOS 18. Omit `Calculator.ProgrammerMode` from the iPhone example. `AllowSlideToType` is not available on Mac. | The mounted keyboard and maths fixture uses a synthetic iPhone on iOS 27.3. It fetches both configurations and their shared activation, refuses the Mac-only maths key without replacing the saved revision, and revises both settings. It distinguishes stale and matching reports even when both appear in the same report. No keyboard or calculator behaviour was observed. |
| Productivity, Safari, migration and intelligence; native builder | The Safari examples use the Mac user channel. Intelligence, External Intelligence and Migration Assistant are eligible on the supervised Mac system channel from 26.4. Use Mac-supported Intelligence keys, not the full Apple example: `AllowVisualIntelligence` requires 27.0. Supply at most one external workspace ID and both required Migration Assistant booleans. | The save/assign/reopen fixture covers the broader family on Mac 27.0. It refuses a Safari Privacy key below its floor and Intelligence when supervision is unknown. The Safari delivery fixture covers Mac 27.2 user-channel delivery and revision. `TestMDMReleaseIntelligenceAndMigrationMountedLifecycle` covers mounted authoring, manifest, configuration and activation fetch, and revision on a synthetic Mac 27.3 system channel. It refuses the same payloads below their declaration or field floors despite identical advertised capabilities. The Owner read distinguishes late reports for served revisions from reports for their successors. These reports are synthetic: they do not show hardware eligibility, applied settings or a Mac-to-Mac migration. The remaining variants have no device evidence. |
| Screen Sharing connections and groups; native builder plus generated subscriptions | In a [connection group][screen-group-schema], set `Members` to the `ConnectionUUID` values of connections available to the same channel, not their declaration identifiers. | The mounted Screen Sharing fixture uses the system channel of a synthetic supervised macOS 27.3 device enrolment. It fetches the connection, group, activation and generated subscription, then adds an unresolved member without changing the connection or activation. A synthetic report matches the current group as active and valid while separately reporting the unresolved member. The device read fixture covers incremental removal and group withdrawal, not a successful connection. |
| Safari Extensions Settings; native builder | The [Apple schema][safari-extensions-schema] requires supervision. On Mac, target the user channel from macOS 15. In **Configuration > Profiles and declarations**, set `ManagedExtensions`. A wildcard can set a default while a composed extension identifier sets an exception or restricts domain access. | Mounted Safari extensions fixture assigns and reopens two Apple-based variants on a synthetic macOS 27.3 user channel. Signed fetches cover the configuration and activation. The edit changes the configuration and manifest tokens, not the activation. The Mac system channel refuses the save and fetch despite advertising support. The Owner read distinguishes **Sent**, an earlier reported token and a match for the current revision. No extension or host app was installed, and no Safari behaviour was observed. |
| Managed app and extension configuration; app delivery | In [Managed App][app-managed-schema], give `AppConfig` and each `ExtensionConfigs` entry its own data asset when their configurations differ. Use the composed extension identifier in the payload. Existing `app.managed` ownership is not taken over by the app delivery workflow. | The mounted app and extension fixture uses the declaration authoring route and signed fetches on a synthetic supervised iOS 27.3 system channel. Replacing the extension's authenticated asset reference leaves the app asset and configuration revision unchanged. The synthetic `app.managed.list` report distinguishes valid app config from unknown extension config by extension bundle ID. No download, install or optional offer in a management app was exercised. See also the managed app asset fixture and the [software delivery guide][software-guide]. |
| Mac packages; agent and catalogue package owners | Supervised macOS 26.0 device channel for `com.apple.configuration.package`, 26.4 for System View (`ManagedPackageView`) and 27.0 for `UninstallBehavior.Remove` (deliberately omitted so withdrawal leaves installed files). Use the appropriate delivery workflow rather than inferring support from raw builder metadata. Package status is not an install receipt for a different revision. | Mac agent package, catalogue package qualification, required revision fixture, System View publication, offer evidence, route handover and withdrawal server fixtures exercise server-side gating, status projection and private signed hosting, not Apple device installs. Use the [software delivery guide][software-guide] to choose the route. |
| Service configuration archives; native builder and hosted data asset | Apple allows [Services Configuration Files][service-archive-schema] from macOS 14 on the supervised system channel. In **Configuration > Profiles and declarations > New configuration**, upload a ZIP as a `com.apple.asset.data` asset with content type `application/zip`. Uploading the asset needs `software.manage` (Owner or Admin). In the service configuration, set `DataAssetReference` to the asset identifier and `ServiceType` to the service identifier, for example `com.apple.smbclient` for a ZIP containing `etc/nsmb.conf`. BrewMDM checks the type and media of a resolved reference on save, not the ZIP contents. | Server fixture `TestReleaseServiceConfigurationArchiveAuthoringAndDelivery` uses a synthetic supervised Mac on the 27.3 system channel. It refuses a configuration referencing a text asset without saving changes, then saves the ZIP-backed configuration and its activation. It checks the versioned manifest and item fetches, MDM authentication metadata and the archive's SHA-256 digest, and reads back the exact bytes from the engine. It records a synthetic rejection for the served revision and dependency key. After withdrawal, the pair is off the manifest and the configuration no longer fetches. No CMS or TLS exchange, device-originated report, file installation or service connection was exercised. |
| Hosted and inline assets and embedded credentials | A data URL and an inline asset have different delivery rules. | Asset fetch server tests cover named paths only. |
| Ordinary and interactive legacy profiles; profile routing | In **Configuration > Profiles and declarations > Profile history and policy tools**, select a device and **Import profile** with an unsigned XML `.mobileconfig`. For an interactive offer, select **Let the device user choose whether to install this profile** and enter the name shown on the device (`VisibleName`). On Mac, declarative routing requires a non-templated profile, a DDM-enabled system channel from macOS 15, a ready profile host and the configuration and activation capabilities. The [ordinary][legacy-schema] and [interactive][legacy-interactive-schema] asset references require macOS 27.0 or later and data-asset support. An interactive offer does not fall back to `InstallProfile`. | Mounted legacy delivery uses two synthetic supervised macOS 27.2 device enrolments. It fetches each assigned configuration, activation and asset via signed check-in, and the exact uploaded bytes using the assigned identity at the file handler. Updating the profile keeps its declaration identifier but issues a new file URL, asset token and manifest token. The old URL is refused; changing the offer name also revises the interactive configuration. Check **Delivery history** and distinguish the sent revision from device-reported state. The XML profile media fixture checks that new references and authenticated file responses both use `application/xml` and preserve the uploaded bytes. No device presentation, installation or media acceptance was observed. See profile routing for separate routing evidence. |
| Shared iPad and other Apple platforms; builder and server subscriptions | Device and user channels are distinct. Never treat a device-channel fixture as user-channel proof. | Apple platform server fixtures exercise selected tvOS, visionOS, Watch and pairing paths. See [status evidence and subscription exceptions](#status-evidence-and-subscription-exceptions) for device-channel Inventory fixtures. These do not qualify the Shared iPad user-channel workflow. |
| Watch enrolment; native builder and hosted certificate asset | Assign [Watch enrolment][watch-schema] and its activation to the supervised iPhone's system channel from iOS 17, not to a standalone Watch or Shared iPad. If using `AnchorCertificateAssetReferences`, assign those certificate assets to the same iPhone. See [Enrol an Apple Watch][watch-guide]. | Mounted Watch enrolment fixture uses a synthetic iPhone on iOS 27.3. It refuses the unsupervised save and uses signed check-in to fetch the configuration, activation and asset reference. The file handler refuses an anonymous fetch and returns the exact uploaded PEM for the assigned identity. Revising `EnrollmentProfileURL` leaves the activation and anchor unchanged. The Owner read separates fetch evidence, an earlier reported token and a matching configuration report. No pairing, Watch profile delivery or Watch enrolment was observed. |

### Release examples that need special handling

Four examples that the server once refused need care. Use these
current fixture paths for them.
None of the fixtures below verifies the resulting device behaviour.

| Apple release example | What to use and what the server fixture covers |
| --- | --- |
| [Management properties][properties-schema] | Keep administrator-defined names in the properties object. `TestMDMManagementPropertiesRoundTripThroughTheMountedRoute` saves the Apple example, finds its revision in the manifest and fetches it. This does not show a device evaluating a predicate. |
| [Network Relay][relay-schema] | Set authentication headers through [protected Relay headers][relay-guide], not in the ordinary payload. `TestRelayAuthenticationHeaderIsSealedAndOnlyServedToTheDevice` covers save, device fetch, rotation and withdrawal. It does not connect to a relay. |
| [LDAP account][ldap-schema] | Keep top-level `VisibleName`; use `SearchSettings[].VisibleDescription` for a search entry. The signed iPhone fixture in the matrix refuses the nested `VisibleName` without changing the saved declarations or the manifest. |
| [Software Update Settings][update-settings-schema] | Split the example into a Mac policy with `AllowStandardUserOSUpdates` and an iPhone policy with `RecommendedCadence`. The release fixture refuses the mixed payload and fetches both variants on their respective targets. It does not enforce or install an update. |

### Apple 27.3 changes

| Family | Target and served limit | Evidence and remaining gap |
| --- | --- | --- |
| Battery settings and `device.power.battery-ship-mode` | Supervised iOS/iPadOS system channel from 27.3, with the applicable capabilities advertised. Shared iPad is excluded. | Same-server fixture exercises save, activation and configuration fetch, subscription, the synthetic report and withdrawal when an enrolment returns to 27.2. Status projection fixtures exercise every Apple state, and device read fixtures exercise eligibility. |
| Siri | The [released Siri scopes][release-siri] allow the declaration on the Shared iPad system scope from 27.3. Individual keys still have their own scopes, including `Enabled` on the user scope. See [Apple beta support][beta] for the excluded keys. | Siri fixtures exercise validation and delivery eligibility on constructed targets. |
| Extensible SSO and Platform SSO | The [Extensible SSO declaration][release-sso] documents combinations that require `UseSharedDeviceKeys`, including OpenID, temporary sessions and enrolment registration. Apple allows one configuration containing `PlatformSSO`. BrewMDM checks for a second eligible configuration across the Mac's enabled enrolments. | Platform SSO server fixtures exercise save and assignment. No hardware login, registration or unlock was exercised. |
| Exchange authoring and status; builder plus server-owned subscriptions | In [Exchange][exchange-schema], list `EnabledProtocolTypes` in preference order. Every target must qualify for Graph from 27.3, even when it appears last. On a linked Mac, select the user channel in **Configuration > Reported facts**. Read **Device-reported Exchange status** for the reported protocol, not the preferred one. The view can also show mailbox Graph support for EWS and migration state by data class. | Mounted Exchange delivery refuses Graph on the same synthetic supervised Mac user channel at 27.2 without changing the manifest. At 27.3 it saves and fetches the configuration, activation and generated subscription. Fetching creates no account observation. A full [account report][exchange-status] links the account to the declaration and reports Graph despite EWS being listed first. Incremental removal clears only that account fact, not the assignment. The fixture does not edit or withdraw the declaration or connect to Exchange. Device read fixtures separately cover migration fields and the older report shape. |
| Account updates and profile transitions | A change to a significant property can make the device recreate the account and discard local account data. Apple applies a declaration to exactly one matching MDM profile-installed account of the same kind. A locally created account cannot be taken over. The editor explains the [account behaviour](guide/apple-configuration/index.md#account-updates-and-profile-transitions). | Hardware checks for in-place edits, recreation, profile transitions and data preservation were **not run**. A saved declaration or a new token gives no result for any of these cases. |
| Mac app and service configurations | Apple's app settings schema clarifies composed identifiers. See the service configuration archives row for SMB settings. | Release example fixtures exercise payload validation. |
| DNS proxy and socket filter; native builder | In **Configuration > Profiles and declarations**, target the [supervised Mac system channel][dns-schema] from macOS 27.0. Use the Mac form of `ProviderComposedIdentifier` for DNS and `Filter.Sockets.ProviderComposedIdentifier` for the [plug-in filter][filter-schema]. Enable sockets and omit `ContentFilterUUID` on Mac. | Mounted network delivery uses a synthetic supervised macOS 27.3 device enrolment. Signed fetches match the manifest for both configurations and their shared activation. Editing the providers revises both configuration tokens and the manifest without changing the activation token. Check **Sent** and **Device-reported declaration** separately. A later synthetic report matches the revised configurations as active and valid. It does not report the activation or show that DNS or filtering worked. |
| VPN plug-in; native configuration and referenced identity asset | The [Apple VPN plug-in schema][vpn-schema] allows supervised Mac system channels from macOS 27.0. Use the Mac form of `Provider.ComposedIdentifier`. Certificate authentication requires `Authentication.IdentityAssetReference`; omit `OnDemand.DisableUserOverride` on Mac. | `TestMDMReleaseVPNPluginMountedLifecycle` uses a synthetic supervised macOS 27.3 device enrolment on the system channel. It saves the configuration and activation, uses signed check-in to list the identity asset in the manifest and fetch the configuration and activation. The unsupported key is refused without changing the saved revision. After an edit, the mounted Owner read distinguishes a fetch from a later synthetic report matching the revised configuration. This is not an activation report, identity issuance, provider signature validation or tunnel connectivity. This has not yet been proven on a physical device. |

## Read status and decide what to do next

1. Open **Configuration > Profiles and declarations > Declaration diagnostics**. Check the
   current revision, assigned enrolment and channel. For a Library configuration, **Per-enrolment
   delivery evidence** separates **Intended**, **Sent**, **Device-reported
   declaration** and **Channel reports**. **Sent** records a payload response
   from the server, not installation. **Last report** can advance without a
   report for that declaration.
2. Follow the device evidence link, then select the reporting channel and read
   **Declaration drift**. For an MDM-only enrolment, open its **Configuration**
   tab and choose **Declarations**. Apple MDM on that
   channel reports `management.declarations`; the BrewMDM agent does not. For
   activation evidence, look at the activation row, not a configuration or a
   standalone management row. If no activation appears, check whether an
   assigned activation lists the configuration and targets the same channel.
   An earlier token is not evidence for the intended revision, even if the old
   report said active and valid. For an invalid declaration, read **Reason
   codes** and check its referenced items on the same channel. A pending or
   missing report is not an inactive report.
3. If evidence is missing, check DDM enablement, enrolment type, supervision,
   OS version and build where reported. On a linked device, check
   `management.client-capabilities` in **Declarative facts** for that channel.
   Capability reports affect eligibility and subscriptions but say nothing
   about whether an activation ran. Re-enrolment starts a new authentication
   generation: old reports no longer count, even when the channel, assignment
   and revision stay the same. Refresh the read after the current channel
   reports again; a sync receipt is not a status report.

### Find the reported status family

- **Linked device:** In **Devices > All devices**, open the device and go to
  **Configuration > Reported facts**. Select the **Device channel** or the
  specific **User channel** that reported. **Typed device facts** and
  **Declarative facts** below refer to that selected channel. For declaration
  drift, choose **Declarations** and select the channel there.
- **MDM-only enrolment:** In **Devices > All devices**, open the enrolment (also
  listed under **MDM-only enrolments**). **Inventory** shows **Typed device
  facts** when there is a current report. It offers **Raw declarative status**
  only on active, organisation-managed iPhone and iPad enrolments with raw
  facts. **Configuration > Declarations** shows declaration
  drift and, where reported, beta enrolment for the active device channel. The
  enrolment record has no user-channel selector. An inactive enrolment does
  not show current DDM status.

Typed fact lists with more than 25 entries show 25 per page. Use **Search results**
to filter identifiers and scalar reported values without regard to case, and **Previous page**
or **Next page** to browse the matches. The search does not include nested values, observation
times or report IDs.

| Apple status family | Where to look and what the report means |
| --- | --- |
| OS, identifiers and model | **Typed device facts > Operating system** and **Device identity and model**. Use the reported OS version and build, not the configured target. Apple withholds serial number and UDID under User Enrollment. |
| Battery and system health | **Typed device facts > Battery** shows battery health. Find `device.power.battery-ship-mode` under **Raw declarative status** on an eligible iPhone or iPad; it is not a battery-health field. **Inventory > System health** on a supervised iPhone or iPad from 27.0 lists only the components the device reported. Shared iPad can report system health but not battery ship mode. |
| Enrolment, passcode and security | **Typed device facts > Security and enrolment** shows reported enrolment type and flags, passcode presence and compliance, Lockdown Mode and Mac FileVault state where eligible. On an eligible iPhone or iPad, look for the MDM management app (`mdm.app`) in **Raw declarative status**, not the managed application list. |
| Accounts | **Typed device facts > Managed accounts**. On Mac, select the reporting user channel. On Shared iPad these reports also belong to the user channel, which the enrolment-only view does not expose. **Device-reported Exchange status** on the linked Mac user channel shows reported protocol and migration fields where available, not the declaration's preferred protocol. |
| Managed apps, packages and certificates | **Typed device facts > Managed applications**, **Declarative packages** or **Managed certificates**. These lists describe reported managed items, not all installed software or certificates. On an eligible iPhone or iPad, use `app.managed.list` in **Raw declarative status** to compare the reported app and extension configuration states when present. A declaration identifier in a list does not identify an installed revision. |
| Software updates and beta enrolment | **Typed device facts > Software updates** shows device ID, install state and reason, pending version and failures. Confirm installation separately under **Operating system**. **Device-reported beta enrolment** in **Declarative device management** does not confirm an installed beta OS. |
| Mac background tasks and Content Caching | On the device channel, read `services.background-task` under **Typed device facts > Other device facts** on either record. On a linked device, **Configuration > Baseline checks** also summarises **Background-task registration**. Registration does not prove execution. In **Declarative facts**, look for `content-cache.*` for service status, info, parents and peers. These are reports about the cache, not evidence that its settings declaration applied. |
| Mac Screen Sharing and Migration Assistant | Find unresolved Screen Sharing members under **Declarative facts** on the reporting channel. Use **Migration Assistant progress** on the linked Mac device channel for current-generation state and the bounded report summary, not raw migration details or proof of success. |
| Enhanced logging | **Typed device facts > Enhanced logging** shows status and timestamp. Find `enhanced-logging.noninteractive-eligibility` in **Declarative facts** on the linked Mac user channel or in **Raw declarative status** on an eligible iPhone or iPad. Status or eligibility does not start collection. |
| Implicit management reports | **Declaration drift** on either record shows declaration state and reason codes. Check `management.client-capabilities` in **Declarative facts** on a linked device or **Raw declarative status** where available on an enrolment. Capabilities are not proof that an activation ran. |

On an active organisation-managed Mac without an agent, open **Inventory >
Device status reports** for Content Caching, unresolved Screen Sharing connections
and `management.client-capabilities`. **Migration Assistant progress** shows only
state and a bounded summary. Apple TV, Apple Vision and Apple Watch also show
client capabilities in **Inventory** when eligible. These are current device-channel
reports, not proof of application.

On active organisation-managed Apple TV (tvOS 16 or later), Apple Vision
(visionOS 1.1 or later) and supervised Apple Watch (watchOS 10 or later), open
**Inventory > MDM-installed apps**. The `mdm.app` report lists bundle identifiers,
names, versions and states, not apps managed by declarations. A removed entry
can mean that management transferred to a declaration, not that the app was
uninstalled. On supervised tvOS 27.2 or later, **Device status reports** shows
`enhanced-logging.noninteractive-eligibility` as true or false when reported.
This is eligibility, not logging activity. Reading it does not start collection.

**Readout gaps:** The Mac device channel does not substitute for user-channel
accounts or enhanced logging. The enrolment-only Inventory does not offer Mac
user-channel or Shared iPad user selectors. The raw fallback is also absent
under User Enrollment. None of these readouts is proven yet.
Do not read an absent panel, an ineligible item or an unreported value as a
negative result.

In a raw table, match the Apple status item in **Source**; a list can have a
separate **Path** for each entry. Check **Observed** for the fact, not only the
channel's latest report time. A full report replaces the set of facts; an
incremental report can change or remove entries without clearing omissions.
Prefer the typed report state where available. An error on `management.declarations` makes the earlier
declaration observation unavailable on that channel until it reports the item
again. A declaration's own reported invalid state and reasons are different
from an error reporting the status item.

### Status evidence and subscription exceptions

| Current observation | Target and server fixture evidence |
| --- | --- |
| Partial update, item error and recovery | `TestMountedDDMStatusPatchAndErrorStayOnTheirChannel` uses one synthetic supervised macOS 27.3 Mac with separate device and user enrolment records. Signed full reports give each channel its own Screen Sharing facts and implicit management observation. The user patch changes one group and reports a `management.declarations` item error, so the user's standalone server-capabilities declaration is pending and its earlier active/valid fields no longer show. A later user patch removes one group and restores the management observation; the sibling group and the device channel are unchanged. |
| Signed successor and changed capabilities | `TestMDMDeclarationsReadCurrentStatusAfterReenrolment` uses a synthetic supervised macOS 26.0 device enrolment on the system channel with 27.3 release-shaped reports. The mounted Owner read loses the original active observation after signed `Authenticate` and `TokenUpdate`. The successor's capability report advances the channel report time and changes the generated subscription revision but not the assigned activation or its token. Fetching that activation is not a status report. Only the successor's later declaration report shows the same activation revision as inactive. |
| Enrolment Inventory, Mac and other Apple platforms | The mounted Inventory fixture checks current device-channel Content Caching, Screen Sharing, Migration Assistant and capability reads, including removal and generation changes. The same file covers `mdm.app` and supervised tvOS logging eligibility separately, with platform floors, partial removal and refusal outside eligible enrolments. |

These server fixtures do not exercise Automated Device Enrolment or the User
Enrollment workflow. They are not physical Mac or Shared iPad observations.
Other enrolments and dedicated status readouts still need their own evidence
and are not yet proven.

Routine subscriptions omit the seven Apple `test.*` protocol items and the
three credential-bearing items (`mdm.push-token`, `mdm.push-magic` and
`enhanced-logging.applecare-token`).
`TestAppleTestStatusItemsAreNeverSubscribed` checks the
routine registries. Credential-bearing items are unsupported as readouts:
`TestProjectStatusReportNeverRetainsCredentialStatusItems`
checks that projection drops them even from unsolicited reports. The accepted
report is re-encoded before it is stored
(`TestCanonicalStatusReportMasksCredentialItemsByName` and
`TestCanonicalStatusReportDropsCredentialCarriedByDuplicateKey`), so a
credential is masked and a duplicate key cannot carry one through; only the
wire body's SHA-256 digest is kept besides it.

The server fixture `TestIsolatedAppleTestStatusSubscription`
seeds a test-only subscription revision for one synthetic supervised macOS 26.0
system-channel enrolment. It checks the manifest and fetches the configuration
and activation, reads all seven synthetic values through the current-generation
facts query, and checks that the accepted error report retains its reason. A
separate routine enrolment advertising the same items cannot fetch the isolated
pair, keeps its own manifest token and has no test facts from the isolated
report. This is not an operator option, a local profile test or a device report.

For LDAP, check the desired configuration and its assignment in
**Configuration > Profiles and declarations > Declaration diagnostics**. Then open **Typed device facts > Managed accounts > LDAP
accounts** on the reporting channel. On an MDM-only iPhone, open the enrolment's
**Inventory**. Match the reported `declaration-identifier` to the declaration's
identifier, not the account's own identifier. Check the account row's
**Element observation** for when it was reported. The link identifies the
declaration, not its revision or a successful directory connection. A fetch
does not create an account report. Withdrawal stops serving the configuration
but does not remove the last reported account from this view. An incremental
removal report clears only the named account from the list. An entry without a
declaration link is not evidence for that configuration.

For incoming and outgoing Mail accounts, read **Managed accounts** in the Mac's
user channel or the iPhone enrolment. These are separate status lists. Removing
an incoming item does not remove its outgoing counterpart. The fixture covers
newly received reports, not a backfill of historical projections. Re-run it with
`just test-go-package internal/httpapi/integrationtest/mdmreadsuite '^TestMDMReleaseMailAuthoringDeliveryAndStatus$' </dev/null`.

For specific enforcement, compare the requested version, optional build and
deadline with **Typed device facts > Software updates** on the device channel.
Check **Install state**, **Install reason**, **Pending version** and **Failure reason**.
The install reason can link an attempt to the declaration; the pending version
is a target, not the installed version. A cleared failure or install state of
`none` does not confirm installation. Under **Operating system**, check the
reported **OS version** and **OS build** against the target. Use each fact's
observation time and report ID: an unrelated partial report or a cleared failure
does not refresh earlier OS evidence.

For a published Mac cohort, read bootstrap readiness, policy and reported OS
separately in **Security > OS updates**. In the published Mac fixture,
missing escrow blocks readiness but does not prevent delivery.

The separate signed check-in fixture `TestOwnedEscrowSignedAllSites`
checks that `GetBootstrapToken` returns the same synthetic token sent by
`SetBootstrapToken` for the same enrolment. Neither the specific enforcement
fixture nor the published cohort fixture retrieves a token. Readiness is not
evidence of token use. No fixture observes a physical Mac using the token,
activating the policy or installing the update.

The Fleet browser fixture starts at **Devices** and opens
**Inventory** on the enrolment. With synthetic responses, it shows an LDAP
account's declaration identifier and the surviving account's unchanged
observation after removal. It also shows that a failed or cleared update
leaves the reported OS version, build and their observations unchanged. This
checks the operator view, not how those responses were produced.

For Screen Sharing groups, find `screensharing.connection.group.unresolved-connection`
in **Declarative facts**. Compare the listed member connection UUIDs with the
`Members` in the group declaration and the `ConnectionUUID` of connection
declarations available to the same channel. Use the observation time on that
row. An omitted row does not confirm that a connection succeeded. The
mounted Screen Sharing fixture shows why: a report can
match the active, valid group revision without resolving every member. The
device read fixture separately covers incremental removal.

For system health, open the iPhone or iPad enrolment's **Inventory** and read
**System health**. The [Apple status schema][system-health-schema] allows
this item from 27.0 on supervised iOS/iPadOS system channels, including the
Shared iPad system scope. It lists only present, reportable components. An
omitted component is not a healthy component. An item error makes the report
unavailable rather than leaving an earlier result in use; a present component
with an unrecognised state is not a confirmed result. Other supplied fields
remain in **Raw declarative status**. The enrolment read fixture
exercises a full report, unrelated incremental update, conflicting item error,
full replacement, an unsupervised refusal and generation rollover. It uses a
synthetic supervised iPhone. A real device or Shared iPad was not exercised.

For generated subscriptions, check what the current channel advertised before
using a missing status item as evidence. The server serves a configuration and
activation pair for the eligible set. `TestStatusSubscriptionsServeFilteredVersionedPair`
shows that shrinking the set changes the manifest token, whereas reordering
the same set does not. An empty set withdraws the pair. This is evidence of
what the server offers, not of what the device has reported.

`management.client-capabilities` and `management.declarations` are implicit
protocol reports. `status-reason` is an error shape, not a subscription.
`mdm.push-token` and `mdm.push-magic` are held by push registration, not read
from DDM into inventory. `enhanced-logging.applecare-token` is not supported as
an operator-visible DDM fact. See the status registry for the routine
filter and the generated Apple support rules for the target limits.

## Local testing is not OTA management

Apple's [`com.apple.declarations` profile schema][local-schema] describes a
manual Settings install, with Base64-encoded JSON objects in `Declarations`.
For example, its floors are macOS 14 and iOS/iPadOS 17. It is not an MDM-installed
profile. Shared iPad and User Enrollment restrictions apply; even where the
profile can be installed, Apple applies only configuration types that allow
`local` enrolment. The [Apple data asset schema][asset-auth] says a download
uses MDM authentication by default, including the device identity, and that
this mode is DDM-only. `None` is a standard GET, not a way to access a protected
BrewMDM asset. For a manual test, follow [Apple's local testing guide][local-guide]
and keep the outcome separate from OTA evidence.

| Device evidence | Observation |
| --- | --- |
| Manual installation of a local declarations profile on a supported OS | **Not observed.** |
| Device-issued declaration rejection and actionable reason | **Not observed.** Synthetic reasons in the fixtures are not device reports. |
| Release device applying the corrected LDAP configuration, connecting to the directory and reporting account removal after withdrawal | **Not observed.** The signed server fixture does not contact a directory or exercise a physical iPhone system channel or Mac user channel. |
| Release device applying either Software Update Settings variant | **Not observed.** The server fixtures check delivery and synthetic reports, not application. |
| Supervised Apple silicon Mac using an escrowed bootstrap token for enforcement, then reporting the installed OS and build | **Not observed.** The signed fixture replays reports, not bootstrap-token escrow, retrieval or use, or an update and restart. See [Apple's enforcement phases][update-phases]. Bootstrap-token use on a device is not yet proven. |
| Published Mac OS update cohort followed through delivery and device outcomes | **Not observed on a device.** The published Mac delivery fixture covers publication, signed delivery, replacement, capability loss and synthetic OS readback. It is separate from the explicit enforcement fixture, and neither proves that a Mac activated the policy or installed the update. |
| 27.3 device checks for the release changes above, including VPN provider matching and tunnel connectivity | **Not run.** See [Apple beta support][beta] for hardware checks across schema families. |
| OTA declaration reports across Mac channels and activation reports after signed re-enrolment | **Not observed.** The mounted reads above use synthetic reports; they do not qualify a physical device, build or enrolment workflow. |
| Supervised macOS 26.4+ Mac discovering, initiating and reporting an optional catalogue package in System View | **Not observed.** Needs an entitled `ManagedAppDistribution` management app. |
| Supervised macOS 26.4+ Mac renewing a signed package `ManifestURL` before or after expiry, updating a declared package revision (`bundle-version` and `ServerToken`), and reporting declaration withdrawal without removing installed files | **Not observed.** Server fixtures cover manifest renewal, status projection and withdrawal receipts on synthetic targets. |

## Inventory lookup

Read the [27.3 schemas][release] and [examples][examples] at the immutable Apple
release pin. The [release comparison][diff] includes changed examples as well as
schema changes. The base declaration, embedded credential formats and status
reason describe structures within deliverable types. Use an Apple
`device-management` Git checkout with both revisions present.

```sh
previous_release=9e7fdbe23990b2551c4b29b39bc8b0de956805eb
release=4247d8083a5d86f9e10df303ba5f60d7e5f48f3c
git ls-tree -r --name-only "$release" declarative examples/declarative
git diff --name-status "$previous_release" "$release" -- declarative examples/declarative mdm/profiles/com.apple.declarations.yaml
```

Look up each Apple identifier or wire shape in the table below. Use the
root entry for type-level support and the payload path for key-level support.
The pinned schema and generated support rules give the platform,
OS floor, scope and enrolment type. Check the target's reported capabilities
for assignment and status subscriptions.

| Inventory entry | Owner and evidence lookup |
| --- | --- |
| Activations and native configurations | Operator builder. The generated builder catalogue gives types and field paths. Use the matching release matrix row for named server evidence. |
| Ordinary legacy profiles, app and package delivery, and specific update enforcement | Profile routing, app or package workflow, or the OS update workflow respectively. Use the release matrix and [configuration guide][configuration-guide], not a builder listing, to choose the owner. |
| Assets and the four embedded credential formats (ACME, identity, SCEP and username/password) | Asset delivery owns these references and bodies. An embedded format is not assigned separately. Use the asset and inline identity fixtures above only for the named cases. |
| Management declarations and generated status subscriptions | Use the operator management workflow for properties and organisation information. The server owns capability advertisement and subscriptions. See the management row and status registry. |
| Status report items, including `statusreason.yaml` | The server's subscriptions and device read path own status. Match the generated status roots to the [status family locator](#find-the-reported-status-family). The reason shape is not subscribed. |
| Base declaration envelope and protocol shapes | DDM check-in serves the token and declaration-items responses and the individual declaration envelope; it accepts the status report. See the endpoint shape fixture and status report fixtures. The envelope itself is not assignable. |

`TestAppleDeclarationExamplesAreAdmitted` checks release schema
variants on admitted Mac system and user scopes and iOS system scope. It does
not demonstrate delivery for each example. A case not named in the matrix has
no lifecycle evidence here. The remaining release
lifecycle, status readout and local device behaviour is not yet proven. Do not reuse historical
example counts as current coverage.

[release]: https://github.com/apple/device-management/tree/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative
[examples]: https://github.com/apple/device-management/tree/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/examples/declarative
[diff]: https://github.com/apple/device-management/compare/9e7fdbe23990b2551c4b29b39bc8b0de956805eb...4247d8083a5d86f9e10df303ba5f60d7e5f48f3c
[local-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/mdm/profiles/com.apple.declarations.yaml
[local-guide]: https://support.apple.com/guide/deployment/depc30268577/web
[asset-auth]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/assets/data.yaml
[beta]: apple-beta-support.md
[properties-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/management/properties.yaml
[relay-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/network.relay.yaml
[ldap-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/account.ldap.yaml
[ldap-status]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/status/account.list.ldap.yaml
[update-settings-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/softwareupdate.settings.yaml
[update-enforcement-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/softwareupdate.enforcement.specific.yaml
[update-phases]: https://developer.apple.com/documentation/devicemanagement/phases-of-software-update-enforcement
[configuration-guide]: guide/apple-configuration/index.md
[update-guide]: guide/apple-configuration/index.md#os-updates-settings-deadlines-and-currency-are-separate
[software-guide]: guide/software-delivery/index.md
[relay-guide]: mdm-relay-protected-headers.md
[certificate-guide]: mdm-service-certificates.md
[mail-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/account.mail.yaml
[mail-incoming]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/status/account.list.mail.incoming.yaml
[mail-outgoing]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/status/account.list.mail.outgoing.yaml
[account-settings-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/account.settings.yaml
[keyboard-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/keyboard.settings.yaml
[math-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/math.settings.yaml
[safari-extensions-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/safari.extensions.settings.yaml
[screen-group-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/screensharing.connection.group.yaml
[system-health-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/status/device.system.health.yaml
[app-managed-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/app.managed.yaml
[legacy-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/legacy.yaml
[legacy-interactive-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/legacy.interactive.yaml
[service-archive-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/services.configuration-files.yaml
[dns-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/network.dns-proxy.yaml
[filter-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/webcontent-filter.plugin.yaml
[vpn-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/network.vpn.vpn-plugin.yaml
[watch-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/watch.enrollment.yaml
[watch-guide]: mdm-enrolment-profile.md#enrol-an-apple-watch
[release-siri]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/siri.settings.yaml
[release-sso]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/extensible-sso.yaml
[exchange-schema]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/account.exchange.yaml
[exchange-status]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/status/account.list.exchange.yaml
