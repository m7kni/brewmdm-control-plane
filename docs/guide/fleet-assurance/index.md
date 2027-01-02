---
kind: guide
reader: user
---

# Review fleet compliance and alerts

Use **Security > Compliance** to find which devices need attention, **Security > Vulnerabilities** to see which installed packages match advisories, and **Activity > Reports** to record what BrewMDM knew at a point in time. To investigate a recorded action instead, [find and export audit events](#find-and-export-audit-events). **Settings > All settings > Notifications** sends selected events to destinations you approve. A report or an alert does not change the device.

## Confirm a suggested Mac link

Owners and Admins can open **Devices > All devices > More actions > Review suggested device links** and select a Mac. Compare the serial number, model, macOS version, last contact and enrolment time on both records. If several agents match, the MDM enrolment shows each agent’s name, last report and enrolment time. Select **Confirm this link** for the agent that belongs to the Mac. The others stay separate. Select **Not the same Mac** if none matches. Group profiles and scripts cannot reach the Mac through a suggested link until you confirm it.

After you confirm a unique link, both addresses open the same Mac. Check which channel supplied a
fact before acting. The agent and the MDM enrolment still have separate identifiers. Use the
identifier menu to copy the one that matches the evidence you are investigating.

## Review a device action from search

Enter the action, for example **restart**, and choose the device. Check its identity and the
action in the confirmation. Selecting a search result opens the review without sending the command.
If the link has changed, return to **Devices > All devices** and check the two records again.

A lost reply leaves the outcome unknown. Check command history before repeating the action.
If **Check receipt** appears after retirement or release, use it to look up the original request.
A missing receipt does not prove that the device is still enrolled.

## Find the devices behind a compliance result

1. Open **Security > Compliance**. Search rules or filter the findings table, then choose **Inspect** beside a failing or unknown count to see the matching devices and their evidence. A count also opens **All devices** filtered to that rule and result. The rule matters: a posture verdict, a Homebrew policy deviation and declaration drift answer different questions about the same device.
2. Open a device from the findings to inspect its **Compliance** tab; **Back to results** returns to the same finding. You can also open **Security > Compliance > Device posture > Device evidence**. Read the individual rule, its reason and any exception before acting. **Unknown** includes stale evidence and evaluation errors; neither is a pass. An unavailable source on Home is not a count of zero.
3. Use **Rules and exceptions** on **Device posture** to review posture rules and group exceptions. Open **Configuration > Scripts and checks > Check policies** to see which checks apply to a group. Devices without a group policy use their platform's default checks. An exception sets aside a rule until it expires; it does not change the device or supply missing evidence. After a change, look for a new observation rather than treating a saved policy or a command acknowledgement as proof.

If your access is limited to device groups, use the device record's **Compliance** tab. It shows the rule and exception details, but does not link to fleet posture rules or group exceptions. Device exceptions remain linked on the device record.

## Review quiet hours

Open **Security > Auto-fix > Quiet hours** to create an interval that defers matching scheduled operations and automatic remediation. Choose the schedule, time basis and whole fleet or selected device groups. Review the timing and coverage before creating it.

For selected groups, the review shows their current revisions and the number of distinct agent-managed devices. MDM-only group members are outside that scope. Future group members are covered as membership changes. If coverage is unavailable, select **Refresh group coverage** before creating the interval. If membership changes during creation, review the updated coverage and submit again.

Open configured quiet hours to review their current coverage. Disabling or deleting them removes that deferral; other matching quiet hours still apply.

## Run a script when a Mac fails a check

An Owner or Admin can attach an optional remediation script to a macOS check policy. First
[approve the script revision](../../device-administration.md#managed-scripts) with a group assignment.
The policy author needs `identity.manage`, plus `fleet.read` and `scripts.run` over the policy's
assigned groups. The same applies to an agent credential within its issuer's authority.

Open **Configuration > Scripts and checks > Check policies** and create or edit a macOS policy. Under
**Remediation script (optional)**, select an **Approved remediation script**, its **Pinned approval
assignment** and a **Retry cap** from 0 to 5. Save the policy. The action pins the latest script
revision and that exact live approval; approval for a single manual request does not qualify. The
script may run as root or as the signed-in user. Review it before approving it.

If **Approved scripts could not be loaded** appears, choose **Try again**. Script
information already shown may be out of date; a failed refresh keeps the current
selection and draft.

Remediation is off unless you select a script. When a check required by the policy has a fresh
failure after its grace period, BrewMDM queues the script for the Mac. This also works for agent-only
Macs. Missing, stale or ambiguous evidence and an offline Mac do not start a run. A retry follows
only a definitively failed script run while the check is still freshly failing. A cap of 0 allows
one attempt and no retries; 5 allows up to six attempts. A **Not started** report does not answer
the request. If it has not expired, it remains pending and can be offered again. An expired request is not retried.

The policy's **Remediation** column shows the selected script and exhausted episodes in your device scope. Open a Mac
in **Device posture** to see its **Remediation scripts**, attempts, last result and status. A run
answer is not proof that the check passed; look for fresh posture evidence. An exhausted or answered
episode remains open until the check recovers, the Mac leaves the policy's scope or the action ends. Missing evidence does not reset it.
After recovery, a later fresh failure can start another episode.

Saving a new policy revision withdraws the current action. Select the script and approval again if
the new revision should continue remediation. API clients must include `remediationScript` again,
with `scriptId`, `scriptRevision`, `approvalAssignmentId` and `retryCap`.
Retiring or changing the policy, changing or archiving the script, or ending the pinned approval
withdraws pending work. BrewMDM also rechecks the policy author's current authority, credential
and device scope before delivery.

## Triage vulnerability findings

Open **Security > Vulnerabilities** and check mapping coverage and provider health before reading the findings total. The page assesses current Homebrew inventory against configured advisory sources. An unmapped package was not assessed; an unavailable or disabled provider leaves a gap. A valid zero means an available provider returned no retained findings for the mapped packages it assessed, not that the fleet is free of vulnerabilities. See [Advisory provider matching](../../advisory-provider-matching.md) for the assessment boundary.

For group-limited readers, findings and installation counts cover permitted devices; provider health and refresh details describe the shared advisory service. The reported findings trend requires fleet-wide access.

Use the installed version, severity and exploitation signals to decide what to investigate first. The **Known exploited** signal is separate from EPSS, which estimates the likelihood of exploitation. A missing signal is not evidence that exploitation is unlikely. Where a fixed version is shown, it is a candidate to check against the installed inventory, not evidence of a completed upgrade.

## Check Ubuntu security updates

Open a device under **Devices > All devices** and choose **Inventory**. If it has reported Ubuntu 24.04 facts, **Ubuntu security updates** shows the observation time and, for each reported update to an installed Ubuntu package, the package name, architecture, installed and candidate versions, and eligibility. These are Ubuntu packages, separate from the Homebrew inventory under **Software**. This view does not install updates.

**No updates** means a current assessment reported an empty list. **Not reported**, **Unavailable** and **Stale** do not mean there are no updates. Using the browser's clock, the console marks a complete assessment stale when its package index expires or its observation is more than 7200 seconds old, and hides the list or empty result. **Refresh facts** reads the latest report from the server; it does not request a new report from the device. If the assessment is missing or stale, check the agent's reporting and look again after a new report arrives.

## Capture a report or schedule a digest

In **Activity > Reports**, choose a report type and window, then select **View report**. Check the report's generation time, window and any retention notice before comparing it with another run. Use **Row details** to inspect a row and **Show all columns** to expand the preview. Search, filtering and sorting cover loaded rows; use **Load more rows** when offered. **Export full report CSV** requests a fresh export for the selected type and window, with all export fields and without preview filters or paging. It can differ from the preview and is not saved in export history. Handle exports as fleet data.

If your access is limited to device groups, reports calculate rows and totals from your permitted devices. The report selector and `GET /api/v1/reports` list only the types available to your session. Each type requires `reports.read` and, for a group-limited reader, the supporting capability in the same role assignment:

| Report type | Supporting capability |
| --- | --- |
| Compliance posture, policy violations | `policy.read` |
| Software inventory, Mac app patch report | `fleet.read` |
| Operation outcomes | `operations.read` |
| Agent update variants | `endpoint.update.read` |
| Custom attributes | `custom-attributes.read` |

Custom attributes requires its supporting capability for fleet-wide readers too. Patch compliance requires fleet-wide access. To include individual device posture in the compliance posture report, a group-limited reader also needs `fleet.read` in the same assignment. A full CSV uses the authorised rows at export time.

The **Patch compliance** report distinguishes an affected device from one confirmed fixed, one where the package was removed, and one without enough evidence. A device going quiet is not a fix. Time to patch starts at BrewMDM's first advisory detection, not the advisory's publication date. A newer Homebrew release's availability is based on the first time the fleet observed it, not the upstream release date.

Use **Scheduled digests** if eligible recipients need the report by email. This requires fleet-wide access, configured transactional email and permission to manage report schedules. The report window controls the data covered; the cadence, local time and time zone control when the digest is due. Check **Last digest** for failures or suppressed recipients. Suppressed means the recipient was no longer eligible when delivery was attempted; review the saved recipients rather than assuming everyone received it.

### Read the Mac app patch report

1. Open **Activity > Reports**, select **Mac app patch report** and choose
   **View report**. Check **Generated** for the snapshot time. This report
   cannot be scheduled. The required `start` and `end` parameters of
   `GET /api/v1/reports/title-patch` do not select past assignments or inventory.
2. Choose **View _n_ assigned** on an app to see the Macs its standing
   catalogue assignments cover. Choose a Mac's enrolment ID to open its
   record. **Back to results** returns to the report.
3. For [App Auto-Patch](../../device-administration.md#third-party-patcher-profile),
   check **Expected App Auto-Patch release**. Read **Reported App Auto-Patch progress**
   alongside **Progress observed at**. If delivery failed, check **App
   Auto-Patch failure**, **Device error** and **Failed at** on the Mac's row.

Without a title filter the report also covers Homebrew packages and managed
apps on iPhones and iPads. Choose **ios-app** for counts by app, including
unknown when iOS reports no update verdict. Choose **ios-app-device** for
installed versions and a link to each device.

On the Mac's row, compare **Desired version** with **Last reported version** and check **Inventory state** and **Inventory received**. A Mac pinned to an older version can match its assignment even when it is behind the catalogue. The catalogue comparison uses versions admitted to BrewMDM. **Upstream version** shows the vendor release the scheduled check found. Seeing a release here does not approve it for delivery. Each eligible Mac counts once in the desired-version breakdown, even when both direct and group assignments cover it. Delivery progress is a separate count and can overlap any of the version counts.

- **Latest attempt queued** records when BrewMDM queued the attempt. **Last command dispatch recorded by server** records a send, not receipt by the Mac. **Mac acknowledgement** is a response to the command, not proof of installation. The latest attempt may be for an earlier revision.
- **Desired version confirmed by inventory** means a fresh, authenticated app inventory observation matched the current desired version. It confirms what was present at that observation, not what installed it. Stale, unknown or incomparable inventory cannot confirm a match. Missing inventory is not evidence that the app is absent; that requires a fresh, complete app list from the current enrolment. Run the report again after new inventory arrives. Viewing it does not refresh device inventory.

The console requires a signed-in session with `reports.read`. The API also accepts an admitted agent credential with that capability. Group-limited readers also need `fleet.read`, as shown above. No schedule management or device write permission is needed to read this report or open its assigned rows.

## Save an export

In **Activity > Reports > Exports**, select a read model to save a snapshot for download in JSON or CSV. Export creation, history and download require `fleet.read`; operations and outcomes, vulnerability findings, and compliance posture devices also require `operations.read`, `vulnerabilities.read`, and `reports.read` respectively. Policy revisions additionally require `policy.read`. Each model's required capabilities must be in the same role assignment.

**Export all matching rows** opens **Saved exports** with the list's filters. Select **Prepare matching CSV**, then **Download matching CSV**. It reads current matching rows across list pages up to the server limit and is not saved in export history. In **All devices**, this action is available for supported agent-only views and columns. Group-limited readers can use it for agent device inventory and groups, subject to the corresponding read permission.

For group-limited readers, devices, installed packages, package rollups, operations and outcomes, vulnerability findings, and compliance posture devices cover permitted devices. Scoped package rollups count active devices; fleet-wide rollups also retain inventory from revoked devices. Licences and policy revisions require fleet-wide access. Saved export history and downloads recheck current authority and device membership. If a device leaves your scope, a snapshot containing it is no longer available to you; create a fresh export for your current scope. An empty snapshot is visible to its creator and fleet-wide readers with the required model permissions. Older compliance snapshots with an incomplete device index can also be refused to group-limited readers.

## Find and export audit events

Open **Activity > Audit log**. Narrow the **Event timeline** by event name or category, or find a person, select an actor and select **Apply actor**. Open a matching row to inspect it. Reading the timeline requires fleet-wide `audit.read`; exporting requires fleet-wide `audit.export` too. If you can read events but cannot see the export controls, ask someone with audit export permission.

- **Export current filters** uses the timeline's filters and the same bounded recent event window, not just the rows on screen. The window has fixed boundaries, but is not a frozen snapshot: retention can remove entries and backdated events can appear within it. An empty result does not rule out a match in older retained events.
- **Export retained history** lets you choose a time range and event types independently of the timeline. It does not carry over the actor, category or search filters. Use it when the incident may predate the recent window. It cannot recover events already pruned by [retention](../../retention-policy.md).

Both exports contain up to 10,000 rows. Check the **Export receipt** for the row count, truncation and evidence digest. A truncated export is incomplete even within its chosen scope. For retained history, narrow the time range or event types and try again. Open **Export history** to see each artifact's filter and expiry. Files expire after 24 hours and cannot be downloaded again, even if the underlying events still exist. Treat the file as fleet data even though sensitive values are redacted.

Erasing a retired device removes it from device pages and removes saved export files that name it. Historical package rollup files contain no device identifiers and remain available to authorised fleet-wide readers until expiry, but become unavailable to group-limited readers if the erased device contributed. Erasure does not rewrite the audit log. Existing raw audit files stay unchanged. New audit exports can still include key and challenge IDs from earlier security events, and an attachment ID, size and checksum for a deleted file. A spent enrolment token use may retain the original public key and fingerprint, but it cannot grant access again.

For commands sent to several devices, the command list omits the erased device. The original target list remains in storage because the request digest covers the whole list.

## Route alerts and check delivery

The console health banner and outbound subscriptions serve different purposes. A banner can point you to a provider or delivery problem even when nobody is subscribed to that event. Warning text can appear without a link when you cannot access its destination; ask someone with access to investigate. For infrastructure and service metrics alerts, use the [monitoring guide](../../monitoring.md).

1. Open **Settings > All settings > Notifications** and select **Create subscription**.
2. Choose a **Destination type** and enter the destination. For email, enter
   the addresses under **Recipient emails (comma-separated)**. Select **Continue**.
3. Under **Events**, select one or more events and select **Continue**. Under
   **Device scope**, leave the group selection empty for all devices or choose the device groups the team looks after. Select **Continue**.
4. Review the destination type, events and device scope, then select **Create subscription**. Find the destination in the table and check
   the events under **Subscriptions**.

Use **Signed webhook** for a generic HTTPS receiver. The console also offers email and chat destinations; they do not use the generic receiver's payload contract. Destination secrets are write-only. A browser session must step up in place to save a sealed webhook destination or its replacement. Keep destination URLs and signing keys out of tickets, logs and screenshots. **Send test delivery** sends a real message to the saved destination.

Open a notification's console link to see its event type, time, record ID and any subject or related record. The panel links to a referenced record when your session can open its destination; otherwise it shows the record type and a copyable ID. Opening a linked record still checks your access to that record. For an MDM command outcome, the panel shows the command UUID and links to the enrolment when it is available and your session can open it. Select **Show subscribed destinations** to filter the destination table by that event type. If the event is unavailable, check the link or try again later. A test delivery link opens a test ID and lets you check destination status or send another test; see the [webhook contract](../../api/notification-webhook-payload-v2.md#body) for the test payload.

If a sink is paused, check its delivery health and correct the destination before selecting **Resume deliveries**. Resuming applies to future events; it does not replay skipped ones. A delivery failure says the notification could not be delivered, not that the underlying device action failed.

For a generic receiver, use the [Notification webhook payload v2 contract](../../api/notification-webhook-payload-v2.md) to verify the signature and timestamp and deduplicate retries by event record ID. An event may link back to a console record that requires separate authority to read. Do not treat the delivery itself as access to that record or as independent confirmation of device state.
