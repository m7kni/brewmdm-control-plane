---
kind: guide
reader: operator
---

# Binary allow and deny rules on a Mac

Use Apple's `com.apple.configuration.app.settings` declaration to configure binary
launch rules, including rules for binaries Homebrew installs. Binary rules need
macOS 27 or later, a supervised enrolment and the system scope.

You write the policy in the configuration builder and assign it like any other
declaration. The server checks it against Apple's pinned schema and then against the
rules that keep the BrewMDM agent running.

A valid declaration is not proof that macOS enforces a rule. One macOS 27.3 virtual
machine showed an allow list stopping unlisted ad-hoc-signed binaries but not unlisted
Developer ID command-line programs. See [Ad hoc signatures](#ad-hoc-signatures) before
relying on binary rules for Homebrew bottles.

## The BrewMDM agent stays allowed

- **Allow lists.** When a policy has `AllowedBinaries`, saving it adds one rule with
  BrewMDM's Team ID, `YU65KTP3N8`. The builder's form does not show the added rule. The
  rule covers the daemon, the signing helper, every other component and later releases. A
  policy with no `AllowedBinaries` gets no rule: adding one would turn it into an allow
  list and could block other binaries.
- **Deny rules.** A deny rule that could match a BrewMDM signature is refused. Apple's
  own example denies a binary that its allow list allows, so an allow rule does not
  protect the agent from a deny rule.
- **Deny rules by hash.** A deny rule with `CDHash` also needs `TeamID` or
  `SigningID`. The server does not know the hash of every agent build, and the second
  identifier proves that the rule is about another binary. Every signed binary has a
  signing identifier, an ad-hoc-signed one included, and `codesign -dvvv` prints it
  beside the hash.
- **Wildcards.** `*APPLE*` as a `TeamID` is the only value with a `*` that Apple
  documents. Any other value with one does not prove that a deny rule is about another
  binary, so the rule needs a second, exact identifier.
- **Older policies.** A policy stored before these rules is refused when you assign it
  to another device or enable declarative management on a device that has it. A device
  that already has it keeps it until a corrected revision is saved or the policy is
  withdrawn. The builder cannot reopen this type. Publish a replacement for the same
  devices, then add its identifier to an activation assigned to those devices. Without
  that activation, the replacement stays pending. Check coverage for the current
  replacement revision before [withdrawing the old policy](#withdrawing-a-policy).
  To repair in place through the API:
  - An allow list without the agent: send the payload from your own copy as a revision.
    The server adds the agent rule before comparing the result with all saved revisions
    of that policy. If it matches any of them, even a prior revision that is no longer
    current, the save returns HTTP 409 and changes nothing. Send a different valid
    revision or use the replacement procedure above.
  - A deny rule that could match the agent: the server does not change deny rules, and the
    same payload is refused again. Send a revision without the rule, or with the exact
    identifier that the rule needs.

The protection covers the agent, not Homebrew. An allow list that leaves out tools
Homebrew needs can stop Homebrew operations while the agent keeps reporting.

## What Apple's schema says

A binary matches a rule only when every identifier in the rule matches. One rule is one
set of identifiers; alternatives need separate rules.

| Identifier | What it matches | Where it may stand |
| --- | --- | --- |
| `CDHash` | The 40-character code directory hash. | Enough on its own for Apple in either list. |
| `TeamID` | The signature's team. `*APPLE*` means Apple binaries that have no team. | Enough on its own in either list. |
| `SigningID` | The signature's signing identifier. | Enough on its own in a deny rule only. |
| `PathPrefix` | A file system path prefix. | Only beside one of the above. |
| `SigningState` | `All` (the default), `TestFlight`, `DeveloperID`, `Enterprise`, `AppStore` or `Apple`. | Only beside one of the above. |

- The device always runs system critical processes. Apple does not list them.
- A Mac with several of these declarations intersects their binary allow lists and
  combines their deny lists. Two allow lists can leave only the BrewMDM rule if both
  include it and share nothing else. If the old allow list excludes the agent, the
  replacement's binary allow list cannot add it back while the old list still applies.
  Keep one allow list for each Mac outside a planned replacement.
- `AlwaysAllowManagedApps` is on if any active policy turns it on. When
  `AllowedBinaries` is present, this setting adds managed apps to the effective allow
  list. If the replacement turns it on, it can add managed apps excluded by the old
  allow list before that policy is withdrawn. A formula or cask that Homebrew installs
  is not a managed app.

## What that means for Homebrew

**Bottles.** A bottle's binary is normally signed ad hoc, and Homebrew can sign a file ad
hoc again when it changes the file's paths while installing it. An ad-hoc signature has a
code directory hash and a signing identifier but no team. On Intel a bottle's binary can
also be unsigned.

- The schema accepts `CDHash` as the identifier for an allow rule for an ad-hoc-signed
  bottle. `SigningID` alone is not valid in an allow rule, and there is no team to name.
  Read the hash from the installed file and check it when the version or architecture changes.
- The schema accepts `SigningID` in a deny rule. You can add `PathPrefix` to narrow
  a rule when the identifier is shared. A signing identifier in an ad hoc signature
  does not verify the publisher.
- No `SigningState` value means ad hoc or unsigned, so a rule can't name all bottles at
  once. `All` does not narrow a rule.
- Signing again can change the hash and the identifier. Read both from the installed
  file, not from the project or the download.

**Paths.** `PathPrefix` alone is refused, so "everything under the Homebrew prefix" can
be neither allowed nor denied. A formula's real file is in the Cellar, and the names in
`bin` and `opt` are symbolic links to it. Apple does not say whether a prefix is
compared with the link or the resolved file. Use the Cellar path, add a second rule for
the link if you need to be sure, and test it. The prefix is `/opt/homebrew` on Apple
silicon and `/usr/local` on Intel.

**Casks.** A cask's app normally carries its publisher's Developer ID signature, so
`TeamID` matches it wherever it is installed and through upgrades. The same
[ad hoc signature limits](#ad-hoc-signatures) apply to a cask that ships an
ad-hoc-signed binary. A command a cask links into `bin` is a symbolic link into
the app or the Caskroom.

**Scripts.** Homebrew itself, and many formulae, are scripts. The binary that runs is the
interpreter, and a rule has no identifier for a script.

**Homebrew under an allow list.** Homebrew runs Apple command-line tools and its own
portable Ruby, and Apple names none of those as system critical. Plan rules for them
before you assign an allow list. A deny list avoids having to list every dependency,
but you still need to check that it blocks the intended binaries on the target build.

## Ad hoc signatures

**macOS 27.0 to 27.2.** BrewMDM has no device results for these versions. The pinned
schema describes which rules you can write. A launch result requires a device
observation.

**macOS 27.3.** Apple's [enterprise notes](https://support.apple.com/en-us/148830) say:

> Adhoc signed apps are now allowed when restricting the ability to launch apps using an app.settings configuration.

Apple's 27.3 schema revisions clarify matching for app identifiers. The release
note leaves open whether an unlisted ad-hoc-signed binary needs an explicit
allow rule.

BrewMDM observed these cases on 2026-12-21 on one macOS 27.3 (26C62) Apple silicon
**virtual machine**, not a physical Mac. It was supervised, enrolled with User
Approved MDM in a pre-production environment, and the server showed the declaration
active and valid before each run. The policy allowed Apple's `*APPLE*` team, one
test-tool team and the code directory hash of two test binaries (plus the BrewMDM
team the server adds), and denied the signing identifier of one of them.

| Binary | Rules that matched | Result |
| --- | --- | --- |
| Ad hoc signed, not listed | None | Killed at launch (exit 137). macOS logged a denied exec from its launch policy. A repeat and a fresh copy gave the same result. |
| Ad hoc signed | Allowed by `CDHash` | Ran. |
| Ad hoc signed | Allowed by `CDHash` and denied by `SigningID` | Killed. The deny rule took effect over the allow rule. |

Before the policy, and about nine seconds after it was withdrawn, every test binary ran.
On this build an unlisted ad-hoc-signed binary did not run, so it needed an explicit
allow rule.

!!! warning "An allow list did not stop Developer ID command-line programs"
    On this build, two unlisted command-line programs with Developer ID signatures,
    from two different teams that were not in the list, still ran under the allow
    list. Copies of both, re-signed ad hoc and unlisted, were killed. Narrowing the
    Apple rule to `TeamID` `*APPLE*` with `SigningState` `Apple` changed nothing. The cause is
    unknown. Do not rely on an allow list alone to block Developer ID command-line programs.

Not tested: a physical Mac, macOS 27.0 to 27.2, Intel, Homebrew bottles themselves,
app bundles, `PathPrefix` and what a user sees. Verify any rule you rely on against
the target build.

## Failure modes

- A valid deny rule that matches nothing blocks nothing. Validation does not check
  which binaries a rule matches.
- An upgrade can change the hash or identifier and leave a rule that no longer matches.
  Check which binaries match before relying on the same rule after an upgrade.
- An unsigned binary has no identifier a rule can use. A deny rule can't match it and an
  allow list can't include it.
- A device can report the declaration as invalid. Its reason is in the declaration's
  status on the device page. Apple's schema has no status item for a blocked launch, so
  the server does not learn of one.

## Withdrawing a policy

Use the path that matches how the policy was assigned. The **Withdraw from all targets**
button in the configuration detail is disabled.

- **Direct assignments:** use `POST /api/v1/mdm/declarations/unassignments` for the
  old declaration and each directly assigned enrolment.
- **Group assignments:** direct unassignment cannot remove an assignment made to a group.
  Use the configuration withdrawal API (`/api/v1/mdm/configuration-withdrawals`) with
  its target preview. It withdraws the old policy from all targets, including any
  direct assignments.

When replacing a policy, leave the old policy in place unless you can identify every
enrolment the withdrawal would affect and confirm an active and valid report for the
current replacement revision on each one. The declaration identifier and revision token
must match exactly, including case. The server checks the token; the console does not
show it.
A report marked as an earlier revision does not count, even if it says active and valid.
If the replacement changes, confirm coverage again for its new current revision.

The **Targets** tab shows device reports but may omit targets. The withdrawal preview
gives counts and a set token, not a list of affected enrolments. Equal counts can describe
different devices. The token checks that the old target set has not changed since the
preview; it does not check whether those enrolments report the current replacement revision
as active and valid.

Declarative management does not depend on the BrewMDM agent, so a Mac that can reach
the server takes the change even if the policy stopped other tools.

## Not yet observed on a Mac

Apple's schema does not settle these, and no physical Mac has been used to check them.
The one macOS 27.3 virtual machine covered only the cases in
[Ad hoc signatures](#ad-hoc-signatures):

- whether `PathPrefix` sees the symbolic link or the resolved file;
- what a person sees when a binary is blocked, and whether a running process is stopped;
- which Homebrew and Apple tools count as system critical;
- how fast a withdrawn policy restores execution on a Mac (the virtual machine took about nine seconds).

Sources: Apple's [app.settings schema](https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/app.settings.yaml)
and its examples at the revision this server pins, and Homebrew's
[code signing of relocated files](https://github.com/Homebrew/brew/blob/main/Library/Homebrew/extend/os/mac/keg.rb).
