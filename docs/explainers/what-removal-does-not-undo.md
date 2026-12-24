---
kind: explanation
reader: operator
---

# Removing something does not undo what it did

Removing an assignment, a policy or a device changes what BrewMDM asks for from
then on. Check what it leaves behind before you rely on it.

| You do this | What is not undone |
| --- | --- |
| Withdraw a software package assignment | Nothing is uninstalled, and an install already sent still finishes. |
| Remove a Homebrew requirement or a policy entry | Installed formulae and casks stay. A restriction is not an uninstall request. |
| Withdraw the last assignment for an app installed by command | The app normally stays. **Remove when unassigned** can trigger an uninstall and delete local app data. |
| Withdraw the last declaration for a managed app | Apple removes the app. Reinstalling it does not restore deleted app data. |
| Withdraw a profile | Nothing until the device reports the profile absent. Even then, absence does not prove that every side effect of its settings was reversed. |
| Uninstall the BrewMDM agent | The Homebrew owner account you provisioned stays. Apple MDM enrolment is separate and is not affected. |
| Revoke an agent-managed Mac | Revocation cannot be reversed. The Mac needs a new enrolment. |
| Retire or erase a device's records | The audit log is not rewritten, and audit files already exported stay as they are. |

Before changing a group or withdrawing an assignment, check [which apps can be removed](../guide/software-delivery/index.md#withdraw-a-group-assignment).
A separate [uninstall request](../guide/software-delivery/index.md#uninstall-a-managed-app) does not withdraw assignments or reclaim licences.

Choosing **Remove management** removes the enrolment profile without erasing the
device. A queued or acknowledged command does not prove removal: look for the
device's check-out.

For the detail, see
[software delivery](../guide/software-delivery/index.md),
[withdrawal and device observation](withdrawal-and-device-observation.md),
[containment and uninstall](homebrew-containment-and-uninstall.md) and the
[enrolment profile](../mdm-enrolment-profile.md).
