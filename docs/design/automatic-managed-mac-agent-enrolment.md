# Automatic agent enrolment on managed Macs

A Mac can be in BrewMDM twice: as an MDM enrolment and as an agent device. This design enrols the
agent for a Mac that is already managed, with no person approving the claim, and links the two
records. A group setting turns it on.

## The setting

**Automatic agent rollout** is a setting of a device group. It names a target group for the new agent
devices, which must be a static group that no secret is delivered to. Saving it needs Owner authority to
approve device enrolment and manage groups, with step-up in place for a person. It is off for each group
until saved. The setting stands if the person who saved it leaves; their name stays on the tokens and links
it makes.

Turning it on has two effects on supervised Macs in the group:

- the server installs the agent packages, and
- once the agent is installed, the server enrols it.

A Mac outside every such group gets neither. Turning the setting off stops both, keeps agents that already
enrolled, and leaves enrolment by token and Owner approval unchanged. A Mac in several rollout groups follows
the group with the lowest ID.

## Delivery

`internal/mdm/agentrollout` owns one row per attempt in `mdm_agent_rollout_deliveries`.

1. **Queue.** The maintenance sweep finds a supervised Mac on its device channel, in a rollout group, that
   reports an agent installed and has no active agent. An agent that is not linked yet counts when it reports
   the Mac's serial number. The sweep records a delivery and queues an `InstallProfile` command that holds a
   placeholder.
2. **Send.** When the Mac collects the command over its authenticated MDM channel, the server checks it again,
   mints a token and answers with a managed preferences profile. The token enrols one device, into the target
   group, for up to 60 minutes. The server keeps only its keyed digest. If the Mac collects the command
   again, it gets a new token and only the newest works.
3. **Admit.** The agent presents the token on the ordinary claim route. The server checks the delivery when the
   claim starts, when the agent proves its key and when enrolment completes. The first claim must also carry the
   serial number and hardware UUID that MDM holds for the Mac, or it reserves nothing.
4. **Link.** Completion places the device in the target group, binds it to the Mac and ends the delivery in one
   transaction. The normal correlation pass confirms the link when the agent reports the Mac's own serial
   number, model and macOS version.
5. **Clear.** The sweep replaces the profile with one that has no token, or removes it when the Mac is no longer
   in a rollout group.

A failed delivery is tried again after 15 minutes, up to three times for one MDM enrolment. A lapsed token is
not a failure, because a Mac that was off or updating leaves one behind: the server keeps trying, and after three
lapses waits a day between attempts. An Owner can start another at once from the group page. The bounds are in
`agent-rollout-limits.v1.json`.

Once a delivery has enrolled an agent, the server starts no other for that MDM enrolment, so revoking or retiring
the agent is final until an Owner asks again.

## When a delivery closes

| Reason | Cause |
| --- | --- |
| `expired` | The token was not used in time. |
| `incomplete` | An agent used the token and did not finish enrolling. |
| `carrier-refused` | The Mac refused the profile, or never collected it. |
| `policy-off`, `policy-changed` | The setting was turned off or saved again. |
| `left-group` | The Mac left the group. |
| `enrolment-ended`, `generation-rotated` | The MDM enrolment ended, or the Mac enrolled again. |
| `already-enrolled` | An active agent has a confirmed link or a previous automatic enrolment. An Owner retires it first. |
| `placement-refused` | The target group now receives a secret. |
| `device-mismatch` | The claim named another Mac, or no Mac. An agent too old to send its identity closes a delivery this way. |

A closed delivery's token stops working at once. Each delivery, outcome and Owner retry is audited without the
token or its digest.

## What the token does and does not prove

The token shows that the claim came from something that could read the Mac's managed preferences within the hour.
Software running on that Mac can read them, so the token is not proof of hardware. These limits contain that:

- It enrols one device, into a group that receives no secret. Choosing a secret's groups, saving the setting and
  editing a group rule each refuse to join the two, and completion repeats the check.
- The delivery pairs the agent with the one MDM enrolment and generation it was sent to, so its Mac gets trusted taps
  and group version locks with no Owner's confirmation. The pair stands only while the link is verified: the agent's
  own serial number, model and macOS version match what MDM holds. It ends when the Mac enrols again, the enrolment
  ends or an Owner removes the link.
- If a second device key presents a used token, or loses a race for it, the delivery is marked as contested on the
  group page and pairs neither.

- A claim must name the Mac the token was sent to. The server compares the serial number with the one from the Mac's
  MDM check-in, and the hardware UUID with the UDID the Mac checks in with, which on a Mac is the same value. The
  agent reports both itself, so this refuses a copied token on another Mac but not software that forges the values.

Other enrolment tokens ignore the two values, so an agent enrolled with one is never paired. Agents first send them in the release that adopts protocol 1.4.0, so
every server must run this version before that release, and the setting works only with that release or later.
