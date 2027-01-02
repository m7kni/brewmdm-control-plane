---
kind: guide
reader: operator
---

# Manage Homebrew on Macs and Linux devices

Use admission policy to decide what may change, Brewfiles to declare package
membership, and device evidence to see what actually happened. Version locks
and mirrors answer different questions: which versions you intend to run, and
which formula bottles are available from a verified customer copy. Neither
replaces admission policy.

## Check package availability

In **Software > Installed**, choose **Formulae** or **Casks** and open a
package. With `catalogue.requests.read`, you can read **Package availability**
for macOS and Linux on ARM64 and x86_64. The list uses the full tap and package
name. Without it the console cannot look up the package.

**No prebuilt binary** can still allow a build from source. **Unknown** means
the list cannot answer. Neither tells you what is installed. Check the device's
**Software** tab for that. The list does not override admission policy or
enable cask installation.

To check the list itself, open **Settings > System > Package availability
index**. The [embedded index](../../embedded-availability-index.md#startup-publication)
can answer before any agent reports. The Packages list shows the packages
your agents have reported.

Use **Columns** to add **Version spread** or other fields to the package list.
Under **Export CSV**, **Download visible CSV** uses loaded rows and visible
columns. **Export all matching rows** prepares a fresh export with the supported
filters and columns, up to the server limit. It is unavailable while a package
category filter is selected. See [matching exports](../fleet-assurance/index.md#save-an-export)
for the download steps.

## Decide what is allowed

Open **Software > Rules** to review the active policy. Formulae and casks
have separate lists. **Open** admits packages by default, subject to policy
restrictions. **Allowlist** restricts admission to packages named by the policy.
An allowed package is not necessarily required, and listing a package as
required expresses desired presence, not proof of installation. A prohibited
entry is a restriction, not an uninstall request. Review the policy after
activation and use the device's **Effective policy** view to check what applies
to that device. Its policy may differ from the fleet baseline.

The admission lists do not make every package operation available. In
particular, allowing a cask does not enable remote cask installation. The
[policy enforcement contract](../../homebrew-policy-enforcement.md) explains
where checks run, what divergence means and why a later contained operation
does not clear a prior breach.

## Upgrade a package on a Mac

Open a Mac under **Devices > All devices**, choose **Software** and select **Upgrade** beside an
outdated formula or cask. The new operation starts with that Mac, package kind,
identity and upgrade action selected. The installed and target versions are the
Mac's last reported values; they disappear from the form if you change the matching
device, package or operation. Review the selection before creating the operation.
For a cask, choose whether to skip or include self-updating applications.

## Change one formula on Linux

Open **Devices > All devices**, choose a Linux device and open **Software**. Choose
**Upgrade** beside an outdated formula or **Remove** beside an installed one.
To install a formula, enter its full name in **Formula to install**, for
example `homebrew/core/tree`, then choose **Install tree**.

You can also start in **Software > Installed**. Open a formula with a full tap
name, then choose one Linux device. The console checks that device’s inventory
before showing the available actions. If the device has no active session
that supports changes, update its Linux agent, let it check in and refresh
the page.

Check the device and formula in the confirmation. Once you confirm, the
operation page shows progress and the recorded result. To find it again,
open **Activity** on the device record or **Activity > Operations**. Check
the next inventory report to verify the installed version.

- A version lock records the intended version. It is advisory.
- A version ceiling can stop an install or upgrade, including one that
  would move a dependency above the ceiling. Check the ceiling and the
  newest available version.
- The agent can hold an upgrade while a blocking app runs or during quiet
  hours. Check **Software > Updates > Upgrade safety** for the last reported reason.
- An install or upgrade needs a current bottle for the Linux architecture.
  If a bottle disappears after you confirm, the operation waits and other
  eligible work can proceed. A removal needs no bottle.

Linux formula changes do not run through bulk selections, groups, schedules
or campaigns. Casks are unavailable on Linux.

## Find failed devices in a campaign

In **Activity > Operations**, choose **New operation**. Check **Package kind**
and **Operation**. The form starts with a formula install. Enter the **Package
identity**. Under **Target selection**, choose **Select devices** or **Saved
group revision**. Check the selection and choose **Create operation**.

For more than 256 devices, check the count and confirm the action. BrewMDM
splits the work into batches in one campaign. For a saved group, only members
that can run the action count towards the limit. A confirmed cask upgrade
carries the chosen self-updating policy into every batch; cask installation
remains unavailable.

Follow **View campaign progress** or, for a single operation, **View operation
outcomes**. To find a rollout later, open **Activity > Operations** and choose
**Campaigns**. You can also follow **Campaign-managed** on a batch operation.
From the campaign page, **Cancel campaign** cancels the whole campaign only
before any device starts; **Stop remaining batches** cancels waiting devices
and future stages while letting devices already running finish.

Under **Batches**, choose **Failed only** to show batches with at least one
failed device. An active batch can already have failures. Follow the stage
and batch number to see the device outcomes. The totals above the table
always cover the whole campaign, including devices waiting for later stages.

In **Activity > Operations**, filter **State** by **Completed with failures**
to find finished operations with at least one failed device. Home
also links to operations completed with failures in the 24 hours ending at the
count's observation time. An operation's target outcomes group visible failures
by cause and platform, including devices on other pages. Review the cause and
any advice before retrying. Select the failed count on an operation to open its
failed device outcomes. The retry confirmation warns when the recorded
policy is unchanged for every device in a failure group.

Target outcomes show a device's current name when it is available and your `fleet.read` access covers it;
otherwise they show its ID. Use **Device actions > Copy device ID** to copy the ID.

On a finished operation, a person with `operations.create` can choose **Retry**
on a failed or expired device, or retry all failed and expired targets from the
operation. Review the confirmation. It creates a new operation with the same
command and package; a cask upgrade also keeps its upgrade policy. Successful,
cancelled and authority-revoked targets are left out. Check the new operation
for devices left out at creation. Before retrying, follow the
[containment and retry guidance](../../local-control-plane.md#containment-latch-retries-and-evidence).

## Declare package lists in Brewfiles

Use **Software > Catalogue > Brewfiles** when you want a reviewable package list for the
fleet, a group or a device. Under **Deployment scope**, choose **Fleet default**,
**One saved group** or **One device**. The fleet default is selected for a new
Brewfile and applies to current and future devices where no more specific target
takes precedence. A group target pins a saved group revision and needs a
priority; a device target needs a device. Clearing the selected group or device
leaves the target incomplete. Select **Fleet default** explicitly to target the
fleet instead. Device targets take precedence over groups, and the higher
priority wins among groups. A group uses the same Brewfile priority for all its
Brewfiles.

Saving preserves the authored source and leaves published policy unchanged.
**Compile and activate** publishes the compiled policy for the chosen target.
Review that target and the resulting policy, not just the saved text.

Additive mode contributes formula and cask requirements without switching the
package admission mode. A tap declaration contributes to the allowed taps.
Choose **Authoritative package admission** only when you intend to move package
admission to an allowlist. This is not a clean slate: the compiler retains other
applicable policy contributions and restrictions. Removing a declaration from
one Brewfile does not withdraw a requirement still contributed elsewhere, and
withdrawing a requirement does not remove installed software. See
[Homebrew containment and uninstall](../../explainers/homebrew-containment-and-uninstall.md)
for that distinction.

## Set Homebrew variables and proxies

In **Software > Rules > Homebrew settings**, choose **New configuration** to publish
variables and proxies to the fleet or one saved group. **Fleet default** is
selected for a new configuration. For **One saved group**, select the group
and review its exact revision. Clearing the group leaves the target incomplete;
select **Fleet default** explicitly to target the fleet instead. Publishing
replaces all settings for the selected target. Check **Effective Brew
configuration state by device** for what each device acknowledged and reported.

## Read version intent and drift separately

**Software > Updates > Version locks** shows immutable manifests, signed advisory
assignments and observed drift. An assignment can travel in signed effective
policy without becoming an enforcement rule. An application receipt concerns
a particular assignment; it does not prove the Mac still matches it. Matching
inventory does not prove that the Mac applied the assignment, and unproven
drift is not a match.

A Brewfile says which packages belong in the list. A lock manifest describes
intended formula versions from a snapshot. Exact installation would also need
controlled resolution and matching retained bottles. The
[fleet version locking design](../../fleet-version-locking.md) describes that
stronger contract, not a console enforcement action you can use today.

## Name packages as Homebrew reports them

Homebrew reads `user/homebrew-tools/widget` as `user/tools/widget`, and a Mac
reports only the shorter name. You can write either in an allowed tap, a
package rule, a version limit or a Brewfile. BrewMDM saves the policy under the
shorter name, so that is what the console shows afterwards. A Brewfile keeps the
text you wrote.

Two entries that turn out to be one package become one entry. BrewMDM refuses a
policy that requires and prohibits the same package, or gives it two version
limits, whichever names you use.

If you saved a policy under a longer name before BrewMDM shortened names, you do
not need to change it. Each Mac receives it under the shorter name the next time
it fetches policy. If that brings a requirement and a prohibition together, the
prohibition applies. If it brings two version limits together, the lower one
applies.

## Let policy trust the taps you allow

Homebrew can require a tap to be trusted before it loads formulae or casks from
it. BrewMDM works out the trusted taps for each Mac from two places: the
taps that policy allows, and the tap lines of the Brewfiles published to that
Mac. Nobody at the Mac has to approve them. This needs an agent that supports
managed tap trust, on a Mac whose agent came from
[automatic agent rollout](../apple-mdm-onboarding/index.md#automatic-agent-rollout)
or whose match with its MDM enrolment an Owner has confirmed. An agent enrolled
with any other token gets none, because BrewMDM cannot prove which Mac it runs
on. **Effective policy** on the device says what is missing.

Trust belongs to a tap at one Git remote:

- If policy or the Brewfile names a remote, that remote is used.
- If neither does, the remote is the one Homebrew itself would clone,
  `https://github.com/<user>/homebrew-<repository>`. Name the remote when the
  tap lives anywhere else.
- Write a Brewfile remote as a plain quoted address. A tap line with any other
  option than `trusted: true` or `trusted: false` is not trusted, because it may
  name a remote that BrewMDM cannot read. Writing `trusted: false` does not
  withhold trust: to do that, remove the tap.
- Give each tap line a line of its own, with matching quotes. BrewMDM cannot
  settle a remote from a line that holds a second statement.
- `user/homebrew-tools` and `user/tools` are one tap, as they are in Homebrew.
  BrewMDM shows it under the short name, with one remote.
- If two of them name different remotes, or the remote cannot be settled, the
  tap is not trusted and the console says why. A remote in the fleet policy also
  counts against a group or device Brewfile that names another one.

Trusting a tap covers everything in it, now and later, so allow only taps whose
owner you trust. To withdraw trust, remove the tap from the policy and from every
published Brewfile that names it. The next policy the Mac applies untrusts it.
Removing only the remote leaves the tap allowed, and trusted at the default
remote. Withdrawing trust does not remove the tap or software installed from it.

Open a device and choose **Effective policy** to see its trusted taps, whether
each came from policy or a Brewfile, and what the Mac last reported. After a
change to the taps or their remotes, each tap shows **Not reported** until the
Mac has fetched the new policy and reported on it.

## Separate observed taps from managed tap operations

**Software > Catalogue > Taps** is an inventory view of tap names found in package
identities. A name appearing there does not grant permission to use a tap, and
an absent name is not proof that its repository is absent from the Mac.

Tap operations are switched off: the server refuses
`POST /api/v1/tap-operations`. To add a tap to a Mac, trust it there as
described above, then install one of its formulae by its full name,
`owner/tap/formula`. The agent adds the tap from the trusted remote before it
installs. The formula needs a bottle, and a Mac that uses a package mirror gets
no new tap. A formula without a bottle for the Mac fails with "Formula has no
bottle". The [tap execution contract](../../tap-execution-contract.md)
describes the boundary for tap operations; [private-tap credential delivery](../../private-tap-credential-delivery.md)
is design only and is not enabled.

## Keep mirror selection separate from verified bottles

A mirror assignment selects a customer-operated source for an endpoint. A
receipt acknowledging retention of the assignment is not a report that the Mac
selected it, and selection is not proof that a requested bottle is available.
For a mirror-backed formula operation, admission checks the current selected
assignment, the active operation attempt and the matching, still-valid verified
materialisation record. Missing or stale evidence refuses admission.

The [customer-operated materialiser](../../customer-mirror-materialiser.md)
handles one admitted formula bottle at a time. It verifies the copy served by
the customer's HTTPS mirror before recording its receipt. The control plane
coordinates jobs and records evidence; it does not store or serve bottle bytes.
Casks are outside this workflow.

For a network without internet access,
[run an offline Homebrew mirror](../../offline-mirror-operation.md) explains how to
export, carry and import a bundle. That is not a managed workflow: the control plane
does not author the export request, release an imported generation or admit its
objects.
