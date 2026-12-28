# Design: the root job that runs admin scripts

Status: design, 22 December 2026. The server part is in `internal/scriptwork`. Open: the assumed items under "To prove on a real Mac", and the signed key change that a runner can follow by itself. The first build needs its own security review.

"Assumed" marks what the code does not prove. "Runner" is the new root job. "Service account" is the `brewmdm` account that runs the daemon and Homebrew.

## 1. Problem and goal

Before this design, admin scripts ran as the service account, inside the containment coordinator. That account could not change most of a Mac, and a script could damage the agent's own state. For current behaviour, see [Managed scripts](../device-administration.md#managed-scripts). The design rests on these decisions:

- Approved admin scripts run as root by default, or as the signed-in user.
- A separate root job runs them. It verifies signed work itself, and trusts nothing the service account can write.
- The root helper still only signs. Homebrew stays on its own account, never root.
- Owners and Admins write and approve scripts. Operators run approved ones. There is no second-person approval and no switch on the Mac.

This covers library scripts, custom attribute scripts and package scripts. It does not cover casks that need an administrator, or a general command shell.

## 2. The main finding

The Mac has no record of the server's key that the service account cannot replace.

- The policy key arrives once, over TLS, in a reply that is signed by the key it carries. The daemon stores it in `/private/var/db/brewmdm/policy-trust-state.v2`, owned by the service account.
- The root helper signs any bounded bytes that a genuine daemon sends. It checks nothing from the server.
- The update job (`.apply`) is safe from this because its keys are compiled in. A server's key cannot be: each installation has its own.

So the runner needs its own trust record, made without the daemon. Everything else follows the update job's pattern.

## 3. Shape

```text
server --TLS--> daemon (service account) --signed file--> runner (root) --> script
                   ^                                          |
                   +------------ result file, read only ------+
runner --TLS--> server: "what is your policy key, and has it changed?" (not with a pin)
runner --XPC--> root helper: "what is this Mac's public key?"
```

| | Update job (`.apply`) | Runner (`.scripts`) |
| --- | --- | --- |
| Started by | `StartInterval`, 300 s | `WatchPaths` on the work file, `StartInterval` 300 s, `RunAtLoad` |
| Reads from the service account | manifest and package | one signed work file |
| Trust | keys compiled in | the server's key, pinned in a root-only file |
| Replay | version floor, attempt count | issue time, expiry, run history |
| Exposes to local callers | nothing | nothing |

The runner is a new binary, `/Library/Application Support/BrewMDM/brewmdm-script-runner`, started by `/Library/LaunchDaemons/<prefix>.scripts.plist`. It has no Mach service, socket or network listener. It starts, does what is due, and exits. The launchd file sets `ProcessType` to `Standard`, so scripts are not slowed down, and `ExitTimeOut` to 30 seconds.

Its modes are fixed words, and each refuses to run unless it is root: none (the launchd start), `reload` and `reset-trust` (section 9), and `as-user` (section 7). It links the protocol library and a small shared script library, and no Homebrew or daemon code.

Files:

| Path | Owner and mode | Holds |
| --- | --- | --- |
| `/private/var/db/brewmdm-scripts/` | root:wheel 0711 | the runner's state |
| `…/records/` | root:wheel 0700 | what only the runner reads |
| `…/records/trust.v1.json` | root:wheel 0600 | server address, instance id, key epoch, key |
| `…/records/history.v1.json` | root:wheel 0600 | for the pinned instance: newest accepted issue time and payload digest, starts |
| `…/runs/` | root:wheel 0711 | one directory for each run |
| `…/runs/<run id>/` | root:wheel, 0700 for a root run, 0711 for a user run | the script file and a `tmp` directory |
| `…/results/` | root:brewmdm 0750, files 0640 | finished results and `status.v1.json` |
| `/private/var/db/brewmdm/script-work.v1.json` | service account, 0600 | signed work from the server |

## 4. Trust

### Where it comes from

**The pin.** If root or MDM has set a pin, the runner takes the server address, instance id, key epoch and public key from it and makes no request. The pin is the agent trust profile (identifier and preference domain `app.brewmdm.agent-trust`), or the file `/private/etc/brewmdm/policy-trust.v1.json`. The profile wins over the file. It stays when a Mac leaves the rollout, where the old enrolment profile is removed.

Without a pin:

1. The runner reads the server address from the two places only root or MDM can write: `/private/etc/brewmdm/enrollment.v1.json`, or the forced `ManagedEnrollment` preference. The daemon already uses these. The first wins.
2. It asks that address, over TLS with the system's trust settings, for a new public route: `GET /agent/v1/policy/root`. The reply holds the instance id, address, key epoch and public key. It allows no redirect and reads at most 16 KiB. The address in the reply must equal the configured one, or no record is made.
3. It writes `trust.v1.json` and never replaces the record from TLS alone. It asks the same address for signed changes, with `?after=<epoch>`, each time it starts and at least once a day, whether or not it holds work.

This gives the runner the same start as enrolment itself, TLS to an address an administrator set, without passing through the service account. That account cannot change the address, the system keychain, the hosts file, DNS or the proxy settings.

There are three places for the address: the pin, read first, then the two in step 1. If none names one and there is no record yet, the runner refuses work and reports `server-address-missing`. The pin stays when the enrolment profile goes, so a runner that first starts later still has the address. A record already made stays valid when a profile is later removed.

### This Mac only

Signed work names the SHA-256 of the Mac's device public key, not only a device id. The hash is over the 65-byte X9.63 form, as the enrolment binding uses today. The runner gets the public key from the root helper's existing `identity` method. Work for another Mac is therefore refused without trusting the daemon's binding. After a device key change the server signs for the new key.

The helper refuses root callers today, in three places: its list of client identities, its listener's uid and gid check, and its authoriser, which looks only at uid and gid. All three change to one rule. The service account's uid and gid may call `identity` and `sign`. The runner's code signature with uid 0 and gid 0 may call `identity` only.

### Change and recovery

| Event | What happens |
| --- | --- |
| Root or MDM sets a different address | The runner makes a new record and starts a new history for it. |
| Same address, different instance or key | Work is refused and `server-not-trusted` is reported. It never re-pins from TLS alone. A pin that names another key is accepted at once, and work under the old key is refused. History stays for the same instance. |
| Server rebuilt with a new key | Uninstall and reinstall the agent, or run `brewmdm-script-runner reset-trust` as root. |
| An Owner changes the policy key | The server keeps signing with the key each runner reports, so nothing stops. A Mac with a pin moves when its trust profile or pin file names the new key. |
| An Owner retires the old key | The server refuses while an enrolled Mac's agent or runner holds the key, by the runner's last report, however old. Revoking the Mac ends its claim. If a runner reports a retired key later, for example from an old pin file, the server signs nothing for it and the device page says why. The Mac drops the work it already holds at its next contact. It gets work again when a trust profile or pin file names the new key, or after `reset-trust`. |
| An Owner replaces a lost key | No old key that the server cannot open signs script work. For a Mac whose runner holds one, the server answers 204 and the device page says that the key was lost. The Mac drops the work it already holds at its next contact. The runner moves to the new key as above. If the right wrapping key comes back and opens the old key, the hold ends by itself. |
| Agent update | The record stays. |
| Uninstall | The record goes. |

A stolen policy key would let its holder run root code on every Mac that also takes work from them. The key is sealed in the database under a separate wrapping key. An Owner can change the key, but a runner goes on trusting the stolen key until its own record changes. Recovery is therefore a new key, then the new trust profile or pin file on each Mac, or `reset-trust` there. The old key can be retired only after that.

The signed list of key changes, which lets a runner without a pin follow a change by itself, comes in a later slice. Until then such a Mac stays on the old key, and the server keeps signing with that key, until the Mac gets a pin or `reset-trust`.

## 5. Signed work

A new document, separate from the Homebrew policy. A policy with one expired script fails as a whole today, and its reader sets are fixed lists. A separate document leaves the policy alone, and gives the root process a small thing to parse.

### Envelope

JSON with `schemaVersion` (1), `payload` and `signature`. Both values are unpadded base64url. The signature is the 64-byte P-256 form, by the policy key, over two fields: the domain `brewmdm-script-work-v1` and the payload bytes. Each field is preceded by its length as **four** bytes, big-endian. The two-byte length used elsewhere in the protocol stops at 65,535 bytes, which is too small here.

The decoded payload is at most 1 MiB and the envelope at most 1.5 MiB. The runner checks the signature over the received bytes before it parses the payload, so no canonical form is needed.

### Payload

UTF-8 JSON. Ids are lower-case UUIDs. Every field is required unless marked optional. An unknown field, unknown value, duplicate name or duplicate `entryId` refuses the whole document.

```json
{
  "instanceId": "…", "signingKeyEpoch": 0, "deviceKeySha256": "<base64url>",
  "issuedAt": 1798000000000, "expiresAt": 1798086400000,
  "entries": [
    {"entryId": "…", "scriptId": "…", "revision": 3,
     "purpose": "library", "trigger": "assignment", "runAs": "root",
     "interpreter": "zsh", "body": "…",
     "parameters": [{"name": "PARAM_SITE", "value": "London"}],
     "schedule": {"kind": "recurring", "intervalSeconds": 3600},
     "notAfter": 1798086400000,
     "timeoutMilliseconds": 300000, "outputBytesPerStream": 16384},
    {"entryId": "…", "scriptId": "…", "revision": 1,
     "purpose": "attribute", "trigger": "assignment", "runAs": "root",
     "interpreter": "bash", "body": "…", "parameters": [],
     "schedule": {"kind": "recurring", "intervalSeconds": 86400},
     "notAfter": 1798086400000,
     "timeoutMilliseconds": 30000, "outputBytesPerStream": 4096,
     "attribute": {"definitionId": "…", "valueType": "string"}},
    {"entryId": "…", "scriptId": "…", "revision": 2,
     "purpose": "package", "trigger": "package", "runAs": "root",
     "interpreter": "zsh", "body": "…",
     "parameters": [{"name": "BREWMDM_PACKAGE_VERSION", "value": "4.2"}],
     "schedule": {"kind": "once"},
     "notAfter": 1798080000000,
     "timeoutMilliseconds": 300000, "outputBytesPerStream": 16384,
     "package": {"stage": "pre-install"}}
  ]
}
```

| Field | Rule |
| --- | --- |
| `instanceId`, `signingKeyEpoch` | equal the trust record |
| `deviceKeySha256` | equals this Mac's key |
| `issuedAt` | milliseconds. Later than the newest accepted, or equal with the same payload digest. At most 5 minutes ahead of the clock |
| `expiresAt` | 24 hours after `issuedAt` |
| `entries` | everything this Mac may run now. An entry that is not there may not start |
| `entryId` | the request id for `run-now`, `retry` and `package`; the script id for `assignment` |
| `trigger` | `assignment`, `run-now`, `retry` (library only, once); `assignment` (attribute, recurring); `package` (package, once) |
| `runAs` | `root` or `signed-in-user` |
| `interpreter` | `zsh`, `bash` or `python3` |
| `parameters` | at most 32; `PARAM_` names follow today's rule (`internal/managedscript/validate.go`), others are the four `BREWMDM_PACKAGE_` names; all are unique; values at most 1,024 bytes, no NUL |
| `notAfter` | no start after this; never after `expiresAt` |
| `valueType` | as today's attribute scripts |
| `stage` | `pre-install`, `post-install` or `uninstall` |

Limits, in a new `script-work-limits.v1.json`:

| | Library and package | Attribute |
| --- | --- | --- |
| Entries | 16 (today 8) | 16 |
| Body | 65,536 bytes (today 8,192) | 2,048 bytes |
| Timeout | default 300 s, most 3,600 s (today 300 s) | 30 s |
| Output per stream | 16,384 bytes | 4,096 bytes |
| Shortest interval | 300 s | 900 s |

The larger library values follow established MDM practice. The rest are today's.

**What does not fit.** The server fills the document in today's order: one-off runs first, then scripts with no report for their revision, then the oldest report. An entry leaves when its result arrives, its `notAfter` passes or it is withdrawn, which frees its place. The server records each script it left out, and the console counts it as left out for now, so a full document is never mistaken for a withdrawal. A script whose value could not be read is counted there too, because the record does not hold the reason.

### How both sides know

There is no new reader token. The policy's reader sets are exact lists, and a new one would need a new policy version. The signal is the route itself:

- The daemon asks for work on every policy refresh, once the runner's status file exists. That request tells the server that this Mac can run scripts, and the server records the time.
- A server that does not use the new document answers 404. The daemon then runs scripts from the policy as today.
- On any other answer, or none, the daemon runs nothing from the policy in that cycle.

## 6. What the runner does

1. Take an exclusive lock in its own directory, waiting at most 10 seconds. Otherwise exit.
2. Clean up a run that a crash left behind (section 9). Delete results past their age or number (section 8).
3. Read the work file as the update job reads its files: no symlink anywhere in the path, no blocking, then check on the open file that it is regular, has one link, belongs to the service account and is within size. Read it once into memory. Nothing later depends on the file.
4. Check signature, instance, epoch, device key, issue time and expiry. Store the new issue time and digest before anything runs.
5. Choose the next due entry: one-off runs first, then the entry whose last start is the oldest, with never started first. The order comes from the runner's history, not from the document.
6. Write the start to the history and flush it to disk. If that fails, do not run.
7. Start the script suspended, add its process id and start time to the history, flush, then let it go.
8. Write the result when it ends.
9. Read the work file again and repeat until nothing is due.

One script runs at a time on each Mac. What counts as already run:

| Trigger | History key | Due |
| --- | --- | --- |
| `run-now`, `retry`, `package` | entry id | if never started |
| `assignment`, once | purpose, script id, revision | if never started |
| `assignment`, recurring | purpose, script id, revision | when the interval has passed since the last start, and the last run has ended |

A new revision has a new key, so it is due at once. Because the oldest start goes first, a script that runs longer than its interval cannot hold back the others. A one-off run whose `notAfter` passes while it waits is reported as `not-started`, not left silent.

If the clock is before the newest accepted issue time by more than 5 minutes, nothing starts until it catches up, and the status says so. What the server signed holds for good. What this Mac's own clock said holds only until the server signs something newer or, before the first document, until the clock goes back.

**New or damaged history.** The runner starts a new history whose issue-time floor is the present moment, so a document saved before a reinstall cannot run again. A history is damaged when the runner read it and it makes no sense, or when it is not the runner's own file. A second hard link is not damage. Linking a file needs no right to read or change it, so a rule against it would let another account stop the runner or make scripts run again. Only the work file, which the service account writes, must have one link. The rule does not cover the trust record, the history, the pin, the enrolment file or `/etc/zshenv`. The runner puts the new floor in its status. The daemon passes it on as `after` when it asks for work, and the server signs a new document if its current one is older. A once-only script whose result had not reached the server could run a second time.

**A history that cannot be read now.** A passing read error says nothing about what the file holds, so the runner does not replace it. It starts nothing, keeps the file and tries again at the next pass, within 300 seconds. The same rule covers the trust record.

The runner drops a one-off start after that entry's `notAfter`, which the issue-time rule makes safe. It drops an assignment's start after 90 days without that script in its work.

The runner does not take the Homebrew lease. A script may run while a package installs, as in established products.

## 7. Running a script

### As root

- **User:** root:wheel, in a new session, with `umask 022`.
- **Environment:** only `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `HOME=/var/root`, `USER`, `LOGNAME`, `LANG`, `TMPDIR` (the run's own), `FPATH` (zsh's own directories under `/usr/share/zsh`), `BREWMDM_SCRIPT_RUN` and the script's data. Input is `/dev/null`, and no other file is inherited.
- **Files:** the runner creates the run's directory, then the script (0400) and `tmp` (0700) inside it, through the open directory, as new files only and never following a link. The body never appears in the process list. The working directory is `tmp`.
- **Interpreter:** `/bin/zsh -f`, `/bin/bash --noprofile --norc`, or the Command Line Tools `python3 -I`. The previously used Homebrew `python3` is dropped, because the service account owns it. The runner checks that the interpreter and every directory above it belong to root and that no one else can write to them. If not, the result is `interpreter-unavailable`.
- **zsh start-up:** zsh always reads `/etc/zshenv`, even with `-f`, and nothing can stop it. The agent installs one that adds its own `brew` command. The runner uses zsh only if there is no such file, or if it is root's and matches the agent's own file byte for byte (`BrewCommandShellHook`). Any other file could lead to Homebrew-owned code, so the result is `interpreter-unavailable` with the words "This Mac has its own /etc/zshenv. Use bash for this script." The script starts through a fixed `-c` line that sets `PATH` again, exports `FPATH` and then sources the script.
- **zsh functions:** by default zsh looks for functions in `/usr/local/share/zsh/site-functions` first, which another account may own. The fixed line sets `FPATH=/usr/share/zsh/site-functions:/usr/share/zsh/$ZSH_VERSION/functions`, so the script, and any zsh that it starts, loads functions only from the system's directories. Every script also has such an `FPATH` in its environment, so a zsh that a bash or Python script starts does the same. No other `FPATH`, and no `ZDOTDIR`, `BASH_ENV`, `ENV`, `SHELLOPTS` or exported function can arrive from outside, because the environment is closed and the server fixes the names of a script's data.
- **Python:** `-I` ignores the user's own packages but still loads the system's site directories. Those must be root-only too, which the lab must confirm.

A script that itself calls a program under `/opt/homebrew` hands root to the service account. The runner cannot prevent that. The console warns when a root script's text contains `/opt/homebrew`, and the guide says why.

The runner secures the start of a script and not what the script then does. These stay the author's duty, and the guide says so:

- anything that the script runs, sources or loads from `/opt/homebrew`, `/usr/local` or a home folder;
- a function or module path that the script adds for zsh, Python, Perl, Ruby or another language.

### As the signed-in user

- The user is the one whose session is on the screen when the run starts, from `SCDynamicStoreCopyConsoleUser`. A locked screen counts. Another user who is signed in behind fast user switching does not.
- With no user, at the login window, during Setup Assistant or for an account below uid 500, the entry waits and others may go first. It is looked at again every 300 seconds until `notAfter`, and the device page says "Waiting for someone to sign in".
- The run stays with the user it started with if the screen changes hands.
- The runner starts itself in its `as-user` mode through `/bin/launchctl asuser <uid>`, which joins the user's session but changes neither user nor environment. The new process sets the groups, group and user id, checks that it cannot become root again, sets the working directory and starts the interpreter.
- The run id and uid are the only arguments. The script's data and the rest of a fixed environment (`HOME`, `USER`, `LOGNAME`, `LANG`, `PATH`, `FPATH`, `TMPDIR`, `BREWMDM_SCRIPT_RUN`) pass through an inherited pipe, never on the command line, where other users could read it.
- The run's directory stays root's. `tmp` is made first, then given to the user through its open descriptor. The script file stays root's too (0400), with an access control list that lets only that user read it. A group would let in more people, because every local user is in `staff`. The user can therefore change neither the text that runs nor a name that root is about to use.
- The script starts with no signal blocked or ignored, so it can be asked to stop.
- The user can stop their own script and alter its output. Results from this mode are the user's word, and the guide says so.

### Data

A script's data reaches it only as environment variables. The server never edits the script text.

- `PARAM_<NAME>` holds an administrator's value, as now.
- A parameter may instead take its value from a fixed list: device name, serial number and assigned user's email address. The server fills the value in when it signs. The source is part of the revision, so it is approved with it, and it cannot carry a typed value as well.
  - The device name is the one the Mac last reported through MDM, or else the one it enrolled with. The email address is the verified one of the directory user who is assigned to the Mac, and exists once that person has signed in to BrewMDM.
  - A script gets the exact value or an empty one, never a cut or changed one. The variable is set but empty when the Mac has no such value, when two linked records give different serial numbers, and when the value breaks the rule for a typed one: over 1,024 bytes, invalid UTF-8, or a control character other than a tab. The script still runs, and the form says so. This is how established device management products treat a value that a device lacks.
  - An address that exists but cannot be opened is different. Signed as empty, it would say that the Mac has no user. Only that script is left out, and the server tries again at the next fetch.
  - A value that changes makes a new document at the Mac's next fetch, at least a minute after the last one. Until then the Mac keeps the old value, for the document's 24 hours at most. A once-only script that has run does not run again.
  - Library and package scripts can use a source. Attribute scripts have no parameters.
  - History shows the source and never the value. The value is in the Mac's current document only, and is cleared with it. It is in no log. A script can still print it, and output is kept for 90 days.
- Package scripts always get `BREWMDM_PACKAGE_NAME`, `BREWMDM_PACKAGE_VERSION`, `BREWMDM_PACKAGE_IDENTIFIER` and `BREWMDM_PACKAGE_STAGE`.
- `BREWMDM_` names are the server's. An administrator cannot define one.
- The author must still quote the variable in the script. The script page says so.

### Ending a run

- The script leads its own session. The runner records every process in that session, its process group, and descendants seen every 100 ms, by process id and start time.
- When the script exits or times out, the runner sends SIGTERM to them, waits 5 seconds, then SIGKILL. It signals the group before it collects the script's own exit status, so that the group's number cannot have been reused. It checks the start time again just before it signals any other process.
- Time asleep does not count towards the timeout.
- A process that leaves the session, group and parent within 100 ms can survive. So can anything the script starts through launchd, which is a normal thing for a root script to do.

Output is cut at the bound and masked as today, by the same code. Masking is a safety net, not a promise.

## 8. Results

The runner writes one JSON file for each run, to a temporary name, then renames it.

| Field | Content |
| --- | --- |
| `schemaVersion`, `runId` | 1; a new UUID |
| `instanceId`, `deviceKeySha256`, `issuedAt` | from the document |
| `entryId`, `scriptId`, `revision`, `purpose`, `trigger`, `runAs` | from the entry |
| `startedAt`, `finishedAt` | milliseconds; absent for `not-started` |
| `outcome` | `exited`, `signalled`, `timed-out`, `interrupted`, `interpreter-unavailable`, `start-failed` or `not-started` |
| `exitCode`, `signal` | only for `exited` and `signalled` |
| `mayStillBeRunning` | true when a survivor could not be ruled out |
| `stdout`, `stderr`, `stdoutTruncated`, `stderrTruncated` | masked text |
| `attribute` | definition id with a typed value or a reason, by today's rules |

A result is at most 256 KiB. The daemon sends it unchanged and keeps its own list of what it has sent. The runner deletes results after 28 days, or beyond 256, oldest first and recurring first, and counts any it drops. Nothing the service account writes can make the runner delete one.

**How far to trust a result.** Root owns the file, so other code that runs as the service account cannot change it. The daemon delivers it, unsigned, on its own session. So a result can be held back, and code that takes over the daemon itself could send a false one, such as exit code 0 for a pre-install script. The package it lets through is still an approved package. Signing results would need a new signing purpose in the helper, which established products do not have. This is accepted, and the guide will say that results are evidence, not proof.

The server accepts a result when its entry was in a document signed for that Mac, the start is no later than that entry's `notAfter`, and it arrives within 28 days of the document's expiry. The start may be up to 5 minutes before the issue time, because the runner accepts a document that far ahead of its clock. The end has no such room: the runner checks the start that it reports against the same `notAfter`. A later start is refused and logged, and settles nothing. A start that is still ahead of the server's clock gets 503, so the daemon keeps the result until the server gets there. Its request ends at its own time. An honest runner reports a request that ended while it waited as `not-started`, and the run history shows that. Today a result that arrives after expiry is lost.

**How many results the server keeps.** Whoever holds the Mac's session can invent results, so the server bounds them:

- A once-only entry has one started run.
- Starts of a recurring entry are at least one interval apart, for each script revision and across documents. The interval is the shortest that the revision was ever assigned with. An attribute script counts with the protocol's least interval, because its interval can follow a setting.
- A run that never started is reported once.
- Two spare runs are allowed on each of the last two, because a clock set back or `reset-trust` starts one early. Anything more gets 422, and the daemon gives up on it.
- A Mac stores at most 64 MiB of results in 24 hours, which is 256 results of the greatest size, all that a runner can hold. Beyond that the answer is 429. The daemon then sends no more results in that cycle, still asks for work, and starts the next cycle with the same result, so one 429 holds the results behind it. The file stays until the runner deletes it by its own age and number limits, so it is not sent for ever. The runner counts what it deletes for its number limit, and once-only results that it deletes for age. A Mac that was offline for 28 days fits.

`status.v1.json` holds the runner version, trust state (`ready`, `server-address-missing`, `server-not-trusted`, `identity-unavailable`), issue-time floor, waiting entries with a reason, dropped results and the last refusal code. Once the runner trusts a key it also holds that key's epoch, its fingerprint and whether a pin set it. The daemon sends it when it changes.

## 9. Crash, restart and update

- **The runner or Mac stops during a script.** At the next start the runner reads the unfinished start. If the boot is the same and a process with that id and start time still exists, it ends that process and its session. If the id does not match, it signals nothing, because the number may now belong to something else, and sets `mayStillBeRunning`. It deletes the run's directory and reports `interrupted`. The console says "The Mac stopped during the script. It may have finished."
- **After an interruption.** It counts as a failure, so the server's retry count applies, as it does today. A recurring script runs at its next interval.
- **Deleting a run's directory.** The runner walks it by open directory, never following a link.
- **Agent update.** The installer calls the new binary's `reload` mode. That takes the runner's lock, and while it holds it stops the job, waits until launchd has let it go, and starts it again. No script can begin in between. If a script is running, `reload` exits with code 75 at once, the installer leaves the job alone, and the new binary starts next time. A changed launchd file then waits for the next update or restart of the Mac. The stop and the start have 60 seconds each, and the start is always tried, even after a slow stop. The installer then tries once more to load a job that is not loaded. A failure goes to the system log and the install log and does not fail the update. The job then stays unloaded, and no script runs, until the next update or restart.
- **A script that installs the agent.** The same rule covers it.
- **Uninstall.** The uninstaller stops the job as it stops the others, and waits up to 40 seconds for it to go. The runner ends its script when launchd asks it to stop. The uninstaller then deletes the binary, the launchd file and `/private/var/db/brewmdm-scripts`. The work file goes with the service account's home. An uninstaller that finds `BREWMDM_SCRIPT_RUN` in its environment, which the runner sets for every script, refuses with a clear message, because it would stop itself. This catches mistakes only. Send the uninstall by MDM.
- **`reset-trust`.** Waits for a running script, then removes the trust record and the history. The next start makes new ones. Results stay. It also works when the history cannot be read or used, because there may be no other way out. It prints what it removed and which scripts may run again.
- **Rollback.** The agent does not install older versions. A state file version that the runner does not know makes it refuse work.
- **Retired Mac.** The server stops sending work at once. Work already on the Mac ends within 24 hours.

### Versions that do not match

| Agent | Server | Result |
| --- | --- | --- |
| old | new | Never asks for work. Gets policy with no scripts. The console says "Update the agent to run scripts". |
| new | old | The work route answers 404. The agent runs the policy's scripts as the service account, as today. |
| new | new | Scripts arrive only in the new document. |

An organisation should update its agents before its server. Macs with an old agent run no scripts after the server changes. The release note must say this. The agent keeps declaring its current policy reader set in all cases.

## 10. Every way in

The tests are new unless marked. "Lab" means a real Mac.

| From | Attempt | What stops it | Proof |
| --- | --- | --- | --- |
| Service account | Write its own work file | Signature against the root-only key | `forgedWorkRunsNothing` |
| | Replace the key in its own home | The runner never reads it | `runnerIgnoresDaemonTrust` |
| | Replay old work | Issue time, expiry, history | `olderWorkIsRefused`, `sameWorkRunsOnce` |
| | Use another Mac's work | Device key hash | `otherMacsWorkIsRefused` |
| | Swap, link or pipe the file | One no-follow read, checks on the open file | `unsafeWorkFileIsRefused`, for a symlink, a symlinked parent, a hard link, a FIFO and a swap after the read |
| | Hard link one of root's files so that it looks damaged | The link count matters only for the work file, and the records are in a directory that only root can open | `secondNameChangesNothing`, lab |
| | Hold back a withdrawal | Not stopped. The old work ends within 24 hours | `withheldWorkExpires` |
| | Wake the runner over and over | launchd spacing; nothing is due | lab |
| | Change or delete a result file | Root owns the directory, and nothing it writes leads to a deletion | `resultsAreNotWritable` |
| | Hold back a result, or send a false one from inside the daemon | Not stopped (section 8) | none |
| | Report false software so that the Mac joins a group with a root script | Not stopped. It can only select an approved script (section 11) | console warning test |
| Homebrew prefix | Supply an interpreter, tool or library | Fixed root-owned interpreters, closed `PATH`, hardened runtime with library validation, no `/opt/homebrew` in the binary's load paths | `homebrewPythonIsNeverUsed`, a package check on load paths, lab |
| | Reach root through `/etc/zshenv` | Only the agent's exact file is allowed | `foreignZshenvIsRefused`, including a root-owned file that sources another |
| | Plant a zsh function | `FPATH` holds only the system's directories | `zshFunctionsAreTheSystems`, `zshFromBashIsTheSystems` |
| Standard user | Start or feed the runner | No service, socket or writable file | package check on modes, lab |
| | Alter a root run | The run's directory is root's, 0700 | `rootRunDirectoryIsPrivate` |
| | Gain root from their own run | Groups and ids are dropped and checked before the script | `userModeCannotRegainRoot`, lab |
| | Swap a file that root is creating, or change the script of their run | The run's directory and script file are root's; `tmp` is given by descriptor | `userRunFilesCannotBeSwapped` |
| | Plant links in `tmp` | Deletion by open directory | `cleanupNeverFollowsLinks` |
| Local administrator | Use `sudo` | Not stopped. They already have root | none |
| | Without a password | Same as a standard user. The app in `/Applications` is not used by the runner | lab |
| Another program | Pretend to be the root helper | The runner checks the helper's code signature, and only root can register the name | existing helper client tests |
| | Ask the helper to sign as the runner | The runner's identity may call `identity` only | `runnerCannotSign` |
| Update or uninstall | Leave a replaceable binary or folder | Root-owned paths, modes checked in the package tests, owned-set test extended | existing package tests, extended |

The macOS agent once ran `brew --version` as root during installation (#191 there). The Homebrew account owned that program. The lesson is a rule for this job: before the runner executes a file, it checks that file's owner and every directory above it.

## 11. What each attacker gets

- **A stolen Owner or Admin session** can write, approve and run a script as root on every Mac with the agent. The audit log records it. On a Mac under MDM the same person can already install a package. On a Mac with only the agent, this is new.
- **A stolen Operator session** can run scripts that are already approved.
- **A stolen agent credential** has its Owner's authority.
- **A compromised server** can sign any script. Every Mac that trusts it will run it as root.
- **A malicious or careless root script** can do anything on that Mac: read files, remove the agent, change the runner's records or ask the helper's key to sign. Limits and masking are for mistakes, not for hostile scripts.
- **The service account** cannot make the runner run anything that an administrator did not approve for that Mac. It can do these things:
  - Read script text, data and output, because the daemon carries them and Homebrew packages run as that account. Scripts must not hold or print secrets.
  - Delay work and results, and from inside the daemon invent a result.
  - Influence which approved scripts reach the Mac. Group rules can read the agent's software lists and custom attributes, which that account can falsify. A root script aimed at such a group runs where the Mac says it should. The console warns when a root script is assigned to a group whose rule reads those facts, and the guide explains it. Refusing the assignment would go beyond established products.

The public README, the security page and the architecture guide must say this in the release that ships the runner, not before.

## 12. Server

**Schema,** in two migrations with the next free numbers. Slice 2 adds the tables. Slice 5 does the rest, so nothing old ends before the runner is in use:

- `script_work_documents`: id, device, issue time, expiry, key epoch, payload digest, the ids left out, payload and signature. One current row for each device. When a new one replaces it, its payload and signature are cleared, so script text and personal data are stored once for each Mac and are at most 1.5 MiB.
- `script_work_entries`: document, entry id, script, revision, purpose, trigger, user mode, `notAfter`. No body and no parameter values.
- `script_work_runs`: the result fields, the exact record and its digest, and the entry it answers. A unique index allows one success or failure for a once-only assignment of a revision.
- `script_work_devices`: one row for each device, with the time of its last work request and the runner's last status. The console and the package catalogue read it to tell whether a Mac can run scripts.
- Nothing expires script history today. A new class in the existing retention job deletes runs after 90 days, and documents and entries with no run after 30 days. It needs its own delete grant. A once-only assignment that has run keeps one small row without output, so that it is not sent again.
- All four tables go with the device when it is erased.
- A document is signed again after 12 hours without a change. An idle Mac therefore costs two small rows a day.
- `managed_script_permits` and `managed_script_attempts` stay as they are for old runs. They are tied to policy revisions, so new runs do not use them. The run history that the console and the retry count read gains the new table as a third source.
- Script revisions accept bodies to 65,536 bytes, timeouts to 3,600 seconds and the user modes `root` and `signed-in-user`.

**Existing scripts.** The migration ends every assignment and open run of every existing revision, whatever user it names. Some old revisions name the signed-in user or root, were never delivered and were never approved, and must not wake up. Nothing old is converted. An administrator opens the script, chooses who it runs as, saves a new revision and approves it. An old revision for the signed-in user names a user that scripts can run as again, so it can be approved as it stands, and until then no Mac gets it.

**Attribute scripts** are stored apart, in `custom_attribute_scripts`, with no approval, assignment or user mode. Publishing one makes it live on every Mac, so publishing is the approval. The table gains a user mode that is empty for every existing row, and a row with an empty one is never signed. The migration marks every value that a script reported before as stale, because nothing renews it. The value stays on the page, group rules read it as unknown, and the next good run clears the mark. The console lists those as "Choose who this script runs as". Publishing or changing an attribute script, its user mode included, needs `scripts.manage` as well as `custom-attributes.manage`. `requireScriptAuthority` in `internal/customattribute/script.go` enforces this, for a person and for the Owner who issued an agent credential. A definition without a script stays as it is.

**Selection.** Every library and package entry, for either user mode, needs `approved_revision` equal to the latest revision. An attribute entry needs the latest published revision and a user mode. A run-now request carries its own approval when the person who asks holds `scripts.manage`. Otherwise it relies on that one. When the last approval of the revision is withdrawn, the server ends every open run-now request that relied on it. It also ends one from a person whose role has changed since they asked, because they may not have held `scripts.manage` then. The next document leaves the request out. A Mac that already holds the work can still start it until it gets that document, and the server records the result. The old query that returns signed-in-user scripts without an approval check (`PolicyEntries`) is deleted.

**Routes:**

| Route | Who | Answers |
| --- | --- | --- |
| `GET /agent/v1/policy/root` | anyone | 200 with `schemaVersion`, `instanceId`, `origin`, `signingKeyEpoch` and `publicKey` in the trust bootstrap's encoding. All are public facts. 503 before a key exists |
| `GET /agent/v1/scripts/work?after=<ms>` | device session | 200 with the envelope; 304 if `If-None-Match` names the current digest; 204 if this Mac has never had work, its runner has not reported yet, or no valid key fits its runner; 404 if the server does not use the document yet. On a 204 the daemon removes the work it holds. It keeps it on no answer, 401, 422, 429 and 5xx |
| `POST /agent/v1/scripts/runs` | device session | 200 `{runId, status}` with `recorded` or `replayed`; 409 for different bytes under a known run id; 422 if it can never be accepted; 429 when the Mac has stored a full day of results |
| `PUT /agent/v1/scripts/status` | device session | 204 |

- The daemon keeps a result on every answer but 200, 409 and 422. On 409 and 422 it gives up on that result and goes on with the next. On 401 (after one try with a new session), 404, 429 and 5xx it sends no more results in that cycle. None of these stops it from asking for work.
- A new document is signed when the content changes, after 12 hours, or when `after` is later than the current one. Additions wait until the last document is a minute old. A withdrawal is signed at once. An `after` more than 5 minutes ahead of the server is refused with 422, and the console says that the Mac's clock is wrong.
- When the last script is withdrawn the server signs a document with no entries.
- All four routes join the closed list in `device_host_gate.go`.
- The server signs with the existing key custody, under the same locks as policy, so a key cannot retire while it signs.
- The signing key is the one the runner last reported. Epoch and fingerprint must both match a key of this server that is active or retiring. Until the runner reports a key, it is the key the Mac enrolled with. The service account can forge the report, so the report only chooses between valid keys.
- If no key fits, the server signs nothing and never uses another key instead. The device page gives the reason.
- The key's epoch is part of the content. After a runner moves to another key, its document is signed again, and a document for the old key is no longer served.
- A key cannot be retired while an enrolled Mac's runner still holds it. A Mac whose agent and runner both hold it counts once.
- Work arrives when the daemon next refreshes policy, so a run-now is as quick or slow as today. That delay was not measured.

**Authority:** `scripts.manage` for Owners and Admins, `scripts.run` for Operators. No new capability. The user mode is part of the approved revision, so changing it needs a new approval.

**Console:**

- The script form gets "Run as": Root (default) or Signed-in user.
- The script page and device page show who a script ran as, waiting entries and the runner's state, in words.
- The attribute script editor gets the same choice.

## 13. Custom attributes and package scripts

- **Attributes** use the same document with their own limits. Root is the default. The runner turns output into a typed value with today's code, and values and staleness work as now.
- **Packages** have their own design (#2944, package scripts in the software catalogue). They use purpose and trigger `package`, and a stage. The script runs as root, so uninstall scripts become useful and that slice is no longer held. The run record carries the package's name and version as data.

## 14. Choices made

| Choice | Instead of | Why |
| --- | --- | --- |
| Files for the hand-off | A Mach service | The update job already works this way, and nothing local can call it |
| Start on demand | A root process that is always running | Less code at root for less time |
| Separate signed document | A new policy version | Smaller, and it does not tie scripts to Homebrew policy |
| Fetch the key over TLS where there is no pin | Requiring a pin | Works for Macs without MDM, and gives the same assurance as enrolment |
| Issue time for order | A counter | Survives re-enrolment and a restored server database |
| Results are not signed | A new signing purpose in the helper | They are evidence, not a gate to root. Established products do not sign them. Section 8 states the limit |
| The work route is the signal | A new reader token | The policy's reader sets are exact, so a token would mean a new policy version |
| Old scripts are ended, not converted | Turning them into root scripts | They were approved for a limited account, or never approved |
| New tables for runs | Changing the old ones | The old ones are tied to policy revisions |

## Implementation Plan

Each slice merges alone and changes nothing for a Mac until slice 5 is deployed. Slices 3, 4 and 6 each need a security review before they merge.

| After slice | Server sends | A new agent runs | An old agent runs |
| --- | --- | --- | --- |
| 1, 2 | scripts in policy; work route answers 404 | not released | policy scripts, service account |
| 3, 4 | the same | policy scripts, service account; the runner is idle | the same |
| 5 | library and attribute scripts in the document | the document, as root | none |
| 6, 7 | also signed-in user, then data values | the same, both user modes | none |
| 8 | also package scripts | the same | none |
| 9 | the same | the same; the old path is gone | none |

Slices 3 and 4 are released as an agent version before slice 5 reaches production. Slice 5 goes to a test environment first, where the proofs of slices 4 and 5 on a real Mac run together.

Paths below use CP for the control plane, MA for the macOS agent and PR for the protocol. "New" files are created; the rest are changed.

### Slice 1: protocol

- **New:** PR `schema/script-work.v1.schema.json`, `schema/script-work-run.v1.schema.json`, `schema/script-work-status.v1.schema.json`, `schema/script-work-limits.v1.json`; `go/protocol/script_work.go` and its test; `swift/Sources/BrewMDMProtocol/ScriptWorkV1.swift` and its test; the TypeScript codec and generator; vectors.
- **Changed:** PR `scripts/package-artifact.mjs`.
- **Tests:** the three languages agree on each vector: valid for each purpose, a payload above 65,535 bytes, a bad signature, a wrong domain, a wrong instance, a wrong device key, an expired document, a life that is not 24 hours, an unknown field, a duplicate name, a duplicate entry, a purpose with a wrong trigger, and one byte over each limit.

### Slice 2: server delivery, not in use

- **New:** CP `internal/scriptwork/` (compose, sign, serve, record, expire), `internal/httpapi/script_work_routes.go`, one migration and one schema fragment for the four tables, tests.
- **Changed:** CP `internal/httpapi/device_host_gate.go`, the agent route composition, `internal/managedscript/read.go` and `ingest.go` (history source and retry), device erasure, `internal/retentioncontract/contract.go` and its job, `validRetentionClass` in `internal/audit/retention.go` and the `retention_class` database checks, the protocol pin.
- **Tests,** through the HTTP routes with a synthetic device: only an approved latest revision is signed, for each trigger; a withdrawn script leaves the next document; a full document records what it left out and rotates; `after` forces a new document once a minute at most; another device's session gets nothing; a result matches only its own document; late, duplicate, different and too-late results; the superseded payload is cleared; device erasure empties all four tables; expiry keeps the record that a once-only script ran; the serving composition answers 404.

### Slice 3: runner that runs nothing

- **New:** MA `Sources/BrewMDMScriptRunner/` (main, trust, work file, history, status), `Sources/BrewMDMManagedScript/` (interpreters, output, masking and attribute values, moved out of `BrewMDMMacOSProcess` with no behaviour change), `Launchd/uk.brewmdm.scripts.plist`, tests.
- **Changed:** MA `Package.swift`; `Sources/BrewMDMRootHelper/RootHelperMain.swift` and `RootHelperService.swift`; `Sources/BrewMDMXPC/RootHelperXPC.swift` and `RootHelperXPCListener.swift`; `Packaging/stage-package-root.sh`, `build-package.sh`, `test-package-skeleton.sh`, `test-product-identifiers.sh`; `Installer/postinstall`, `brewmdm-uninstall`, `uninstall-owned-set.v1.tsv`, `test-service-bootstrap.sh`, `test-brewmdm-uninstall.sh`; `docs/uninstall-owned-set-design.md`; `AGENTS.md`.
- **Tests:** `forgedWorkRunsNothing`, `runnerIgnoresDaemonTrust`, `olderWorkIsRefused`, `otherMacsWorkIsRefused`, `unsafeWorkFileIsRefused`, `withheldWorkExpires`, `runnerCannotSign`; a changed address; the same address with another key; a missing address; `resetTrustStartsANewHistory`; `newHistoryRefusesOlderWork`; an unknown state version; `reload` when idle and when busy; package modes and load paths; the owned-set test; `pinIsFirstTrustWithoutNetwork`, `pinChangeRefusesOldWork`, `changeFromServiceAccountIsIgnored`, `changeNeedsTLSAndOldSignature`, `historySurvivesKeyChange`, `runnerWithNoWorkMoves` and `runnerMovesAfterOldKeyRetired`.
- **Lab:** install, update and an uninstall that leaves nothing behind.

### Slice 4: root scripts

- **New:** MA `Sources/BrewMDMScriptRunner/` run, process and result files; a root form of `ManagedScriptProcess`, which today lists only its own user's processes.
- **Changed:** MA daemon: `Sources/BrewMDMDaemon/ScriptPolicyConvergence.swift`, a work and result client in `Sources/BrewMDMReportingTransport/`, a hand-off file writer.
- **Tests:** `sameWorkRunsOnce`; a new revision, a recurring interval, a clock moved back; `longScriptDoesNotStarveOthers`; `expiredWaitIsReported`; `homebrewPythonIsNeverUsed`; `foreignZshenvIsRefused`; `zshFunctionsAreTheSystems`; `zshFromBashIsTheSystems`; `secondNameChangesNothing`; `unreadableHistoryIsKept`; `resetTrustWithoutTheHistory`; `rootRunDirectoryIsPrivate`; `cleanupNeverFollowsLinks`; `resultsAreNotWritable`; timeout, SIGTERM then SIGKILL, and a process that ignores SIGTERM; crash after the first and second history write; a reused process id is not signalled; results past 28 days and past 256; `dataNeverChangesTheScriptText`; the 404, 204, 200 and no-answer cases of the daemon's rule, where a 204 removes the stored work.

### Slice 5: switch over

- **Changed:** CP a migration that ends old assignments and runs and widens the revision limits; `internal/managedscript/validate.go`, `entries.go`, `nonroot.go` and `service.go`; `internal/policy/effective_attributes.go`, `effective_scripts.go` and `effective_combined.go` (no scripts in policy); `internal/customattribute/script.go`; the serving composition; the script OpenAPI and generated reference; `web/src/features/managed-scripts/` and `custom-attributes/`; the operator guide. MA `README.md`, `SECURITY.md` and `docs/architecture.md`, in the agent release that goes with it.
- **Tests:** the migration ends every old assignment and run, for all three old user modes; an unapproved revision is refused at assignment, run-now and retry; an attribute script with no user mode is never signed; publishing one without `scripts.manage` is refused, for a person and an agent credential; changing only its user mode publishes a new revision; the policy never holds a script; the warnings for `/opt/homebrew` and for groups that read agent facts; who a script ran as, in the browser.
- **Lab:** write, approve and run a root script in the console, and read its result. The console offers root only until slice 6.

### Slice 6: signed-in user

- **Changed:** MA the `as-user` mode; CP and the console offer the second choice.
- **Tests:** `userModeCannotRegainRoot`, `userRunFilesCannotBeSwapped`, `secondHalfClearsSignals`, no data on the command line, waiting and then `not-started`.

### Slice 7: data values

- **New:** CP `internal/scriptwork/values.go`.
- **Changed:** CP parameter sources in `internal/managedscript/`, the signer, the script form and the script OpenAPI. No migration: a source is one more field of a stored parameter. `preamble.go` went with slice 5.
- **Tests:** a device name that holds shell syntax arrives unchanged and runs nothing; a missing, too long or multi-line value arrives empty; a changed value is signed again; an address reaches its own Mac only and no log; an address that cannot be opened holds back its own script only.

### Slice 8: package scripts

- The slices of the package script design (#2944).

### Slice 9: clean up

- **Deleted:** MA script execution in the daemon and containment coordinator, and its service-account runner. This ends support for servers from before slice 5, so it waits until none is in use.

### To prove on a real Mac

1. A root script changes something only root can, and its result reaches the console.
2. Nothing owned by the service account changes the runner, its state or its interpreter. Try each service-account row of section 10 as that account.
3. `launchctl asuser` starts the second mode in the right session, keeps the process id, passes on the inherited pipe, and lets a script show a dialog (assumed). If it closes the pipe, a root-only file that the second mode opens before it drops root does the same job.
4. Forced preferences read as root. No user, two users, fast user switching, a locked screen, the login window.
5. A changed work file while the runner is busy starts it again (assumed). The 300-second start covers a miss.
6. Restart during a script. Update during a script. Uninstall during a script. A script held suspended until its record is written.
7. A child that detaches, and a child started through launchd.
8. What a root script can read without a privacy grant, and whether the runner needs its own entry in the privacy profile. The current profile names only the daemon (assumed: it does).
9. Whether macOS shows the user a notice for the new background item (assumed: managed Macs can hide it).
10. Which user an MDM-installed package's own scripts run as. This is for the package guide, not for the runner.

### Not decided here

- Privacy profile content for the runner, after item 8.
