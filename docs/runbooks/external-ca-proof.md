# External enrolment CA proof

This proves on a test server that a Mac enrols, answers a command and renews with an identity from a certificate
authority BrewMDM did not write. It uses a throwaway CA and a throwaway macOS virtual machine (VM).
[external-ca-proof.sh](external-ca-proof.sh) has one command for each step.

`TestARealCAIssuesAndRenewsEnrolmentIdentities` covers the server's half against the same CA image and start
script in hosted CI, with a synthetic device. Run it first. This page covers what only a real device can
show: that Apple's profile installer accepts a certificate from a CA other than the one the SCEP
endpoint names.

## Before you start

- Everything runs from one checkout on a computer with `ssh`, `curl`, `jq` and `openssl`. The checkout must
  contain the release that the test server runs, with the external issuer.
- While the lab CA is active, **every** new enrolment by SCEP on that server gets its identity from it, and so
  does any renewal that comes due. Start nothing else that enrols a device.
- The lab CA is the issuer from step 5 to step 9, for **at most 24 hours**. The script refuses to start if another
  device could renew in that time. Do not change **Renew the device management identity** in the console's settings
  until step 9 is done, and do not let the window run over: the check says nothing about later renewals.
- The agent credential needs full access and the `agent:enrolment-profiles` grant. Without the grant, use
  **Devices > Add devices > No Apple Business account > Mac** in the console at step 6.
- The VM's host and guest builds must be a pair known to enrol. Use a pair that has enrolled before, and
  record it with your results.
- Keep serial numbers, enrolment identifiers and the profile out of issues and shared evidence. The script
  prints none of them, except the path of the profile.

Set the paths and names once. None of these values is a secret:

```sh
export BREWMDM_PROOF_ORIGIN=https://...          # the test server's console
export BREWMDM_PROOF_CREDENTIAL=/path/to/agent-credential
export BREWMDM_PROOF_ACCESS_ENV=/path/to/console-agent.env
export BREWMDM_PROOF_HOST=...                    # the ssh name of the test server's Docker host
export BREWMDM_PROOF_STATE="$(mktemp -d)"
proof=docs/runbooks/external-ca-proof.sh
lab_mac=...                                      # the ssh name of the Mac that runs the VMs
vm=brewmdm-ca-proof
vmpal=/Applications/VMPal.app/Contents/Helpers/VMPalMachine.app/Contents/MacOS/VMPalMachine
```

Always give `$vmpal` the `--cli` argument over ssh. Without it the program opens its window and does not
return.

## Steps

A command that cannot read an answer it needs from the API or the Docker host stops with an error, and sends no
change that depended on that answer. Stop at the first output that differs, then go to
[If a step fails](#if-a-step-fails).

### 1. Check the starting state

```sh
$proof status
$proof preflight
```

Expect `"scep": "built-in"`, `"active": null`, then `ready: the built-in CA is the issuer, and no enrolled device can
renew before` a time 24 hours away. Nothing to clean up.

Preflight follows the renewal sweep's own rules, for every Mac, iPhone and iPad with a device enrolment, with or
without the BrewMDM agent. It refuses if:

- a renewal is due, pending or failed. The sweep tries again a day after an attempt, however that attempt ended.
- an identity enters the renewal window within the next 24 hours. The window is the console setting, 90 days unless
  changed. This includes a disabled device, which renews once it comes back.
- it could not read the setting or every enrolment.

It counts two kinds of device that might not use the lab CA, because the API does not tell them apart: one with an
attested identity, which renews at the built-in CA, and one that already has an identity from an external CA, such as
the VM of an earlier proof. Each device's page in the console shows its identity's state and expiry. Wait until a
device has renewed, or retire it if it is no longer used, then run preflight again.

### 2. Make the VM

```sh
ssh "$lab_mac" "$vmpal --cli list"
ssh "$lab_mac" "$vmpal --cli systems"
ssh "$lab_mac" "$vmpal --cli create <system> --name $vm --cpus 4 --memory 8 --disk 60 --network-mode shared --password-file <new file> --wait"
ssh "$lab_mac" "$vmpal --cli set $vm --unshare Downloads --clipboard off --drag-and-drop off"
ssh "$lab_mac" "$vmpal --cli start $vm --background --wait"
ssh "$lab_mac" "$vmpal --cli exec $vm -- /usr/bin/profiles status -type enrollment"
```

Check the units and names with `$vmpal --cli help create` first. Expect no VM called `brewmdm-ca-proof` in the first
list, and `MDM enrollment: No` at the end. Touch no other VM on that Mac. Clean up in step 11.

### 3. Start the CA

```sh
$proof ca-up
$proof ca-private
```

Expect `the lab CA is up`, then `no published port, and only the control plane shares the network` and
`the Docker host does not answer on the CA port`. This is the evidence for the CA being private. The Docker
host itself can also reach it. Its keys and challenge are made in the container's memory and go when it
stops. Clean up with `$proof ca-down`.

### 4. Save and test the connection

```sh
$proof configure
```

Expect `"state": "draft"`, `"urlHost"` naming the lab CA and `"result": "ok"`. The control plane reached the CA
across the private network. A draft changes nothing for devices, and there is no command to delete one. The
next saved draft replaces it.

### 5. Make it the issuer

```sh
$proof activate
```

This runs preflight again first, because step 2 takes a while. Expect its `ready` line, `"result": "ok"` and
`"state": "active"`. Finish step 9 before the time in the `ready` line. Undo with `$proof restore`.

### 6. Enrol the VM

```sh
$proof mint
ssh "$lab_mac" 'umask 077; cat >"$HOME/brewmdm-ca-proof.mobileconfig"' <"$BREWMDM_PROOF_STATE/enrol.mobileconfig"
ssh "$lab_mac" "$vmpal --cli cp \$HOME/brewmdm-ca-proof.mobileconfig $vm:/Users/Shared/enrol.mobileconfig"
ssh "$lab_mac" "$vmpal --cli exec $vm -- /usr/bin/open /Users/Shared/enrol.mobileconfig"
```

In the VM, open **System Settings > General > Device Management**, open the BrewMDM profile, select **Install** and give the VM's
own administrator password. `$vmpal --cli ui help` lists the commands that show and click the guest's screen. If the
password prompt refuses synthetic input, a person must type it. Finish within 15 minutes of `mint`, then:

```sh
ssh "$lab_mac" "$vmpal --cli exec $vm -- /usr/bin/profiles status -type enrollment"
$proof forget-profile
ssh "$lab_mac" 'rm -f "$HOME/brewmdm-ca-proof.mobileconfig"'
ssh "$lab_mac" "$vmpal --cli exec $vm -- /bin/rm -f /Users/Shared/enrol.mobileconfig"
```

Expect `MDM enrollment: Yes (User Approved)`. The profile carries the lab CA's challenge, so remove all three
copies whether or not the installation worked.

### 7. Show the issuer and a command round trip

```sh
ssh "$lab_mac" "$vmpal --cli exec $vm -- /usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice" |
  sed -n 's/.*"IOPlatformSerialNumber" = "\(.*\)"/\1/p' | $proof find
$proof inventory
$proof ca-requests
```

Expect `"state": "active"`, `"issuer": "external"`, `"issuerName": "Lab device CA"` and an expiry 31 days away. Then
`DeviceInformation: acknowledged`, and one `operation=PKIOperation` in the counts. The device's page in the
console names the same issuer under its identity.

### 8. Optional: a retry inside the attempt interval

A second request for one profile within 60 seconds is answered 429 without reaching the CA. To see what a
Mac does then, use a second fresh VM, made as in step 2 under another name:

```sh
$proof mint
$proof ca-pause
# install the profile in the second VM, and note the times and what it shows
$proof status
$proof ca-resume
$proof ca-requests
```

Expect `"lastFailureCause": "timeout"` while the CA is paused. In the control plane's telemetry for that
window, `scep-external-attempt-limited` marks each request that was answered 429. Record the time between the
device's requests, whether it tried again by itself after `ca-resume`, and what the installer said. Resume the
CA before you continue. Remove the profile copies and the second VM as in steps 6 and 11.

### 9. Restore the built-in issuer

```sh
$proof restore
$proof inventory
```

Expect `"state": "retired"`, `the built-in CA is the issuer again` and `DeviceInformation: acknowledged`: the VM's
identity still works.

### 10. Remove the CA

```sh
$proof ca-down
```

Expect `the lab CA is gone`. It refuses while the lab CA is still the issuer. Its image stays in the host's image
store until the next image clean-up.

### 11. Renew, or retire now

A renewal cannot be hurried. BrewMDM renews an external identity only after half of its life, and accepts
none shorter than 30 days. The lab CA issues for 31 days, so the VM's identity comes due 15 and a half days
after step 6. By then the built-in CA is the active issuer, so a renewal that follows the active issuer moves
the VM to the built-in CA. The lab CA is not needed for it.

**To prove the renewal**, stop the VM with `$vmpal --cli stop $vm` and keep `$BREWMDM_PROOF_STATE`. Start the VM between day
16 and day 30 and leave it online. The sweep runs every minute:

```sh
$proof show
$proof inventory
```

Expect `"issuer": "built-in"` with an expiry later than before, and `DeviceInformation: acknowledged`. Then retire it.
After day 31 the identity has expired and the proof must start again. Do not change the identity's issue
time in the database to save the wait.

**To retire**, now or after the renewal:

```sh
$proof retire
$proof revocations
ssh "$lab_mac" "$vmpal --cli stop $vm"
ssh "$lab_mac" "$vmpal --cli delete $vm --permanently"
ssh "$lab_mac" "$vmpal --cli list"
rm -r -- "$BREWMDM_PROOF_STATE"
```

Expect `"publicState": "retired"` and `"identityDisposition": "retired-enrolment-denied"`. The revocation list has an entry from
`Lab device CA` with the reason `retired`. BrewMDM never revokes at the CA. The
CA is gone, so there is nothing to revoke there, and the entry leaves the list when the certificate expires. The last
list has no `brewmdm-ca-proof`. Remove the password file from step 2 as well.

## If a step fails

Run these in order, whichever step failed. Each is safe to repeat:

```sh
$proof restore
$proof ca-down
$proof forget-profile
$proof status
```

Then remove the profile copies as in step 6 and retire and delete the VM as in step 11. Step 11's `retire` needs a
successful `find`. If the VM never enrolled, delete it only. If `restore` stops because it cannot read the issuer, select
**Switch back to built-in CA** in **Settings > Setup > Enrolment identity issuer**. Leave the CA running until the
built-in CA is the issuer: without it, every new enrolment fails.

## What this does not prove

- **iPhone.** The VM is a Mac. The iPhone needs its own run with a device.
- **Declarative assets.** The asset origin trusts only the chain in its client CA file, which the secret store renders
  and each deployment checks. A fetch by the VM needs the lab chain added there, both asset containers recreated, and
  all of it undone afterwards. The hosted test shows only that a TLS server given the lab chain accepts the
  identity as a client certificate, and that one without it does not.
- **A three-certificate built-in chain.** That replaces the server's own SCEP signing material. It needs an
  instance of its own, or the key owner's decision.
