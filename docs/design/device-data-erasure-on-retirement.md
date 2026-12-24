# Device data erasure

Status: served via `POST /api/v1/devices/{deviceId}/erase` and the retired device detail view in the
console. Tracks
[#255 (device data erasure on retirement)](https://github.com/m7kni/brewmdm-control-plane/issues/255).
An earlier design (tombstones, restore suppression, provider acknowledgement, claimed-send
fencing) was withdrawn.

## Contract

- **Who.** A built-in Owner or Admin with fresh SSO proof on the exact browser session, or an
  `agent:operations` credential whose issuer still holds built-in Owner authority. Read-only
  credentials, native sessions and local sessions do not qualify. Authority is checked before
  the device is read. This is not the permission to send an MDM command.
- **What.** One device, selected by id. Provide the device's exact stored name as confirmation;
  the name never selects.
- **Which devices.** Any revoked endpoint, retired or not. Established device management deletes the
  record of any device that is no longer managed, whatever ended its management. A plain revocation, or an Owner
  repair made before that route was retired, leaves an endpoint revoked but unretired; it is erasable on the same terms.
- **When it refuses.** Nothing changes on a refusal:
  - the device still holds authority (active), or the typed name differs;
  - a pre-authorised use still holds the endpoint reference. Maintenance clears it when it closes
    recovery (see [End of recovery](pre-authorised-enrolment-trust-boundary.md#end-of-recovery));
  - MDM still manages it, a Brewfile still targets it, or unfinished work still names it;
  - any other row still references it (a foreign key the purge does not know about refuses rather than
    survives).
- **What goes.** One transaction removes the endpoint, keys, sessions, inventory, facts, analytics,
  logs, notes, attachments, command targets and results, SBOM and mirror artefacts and policy
  delivery state.
- **Shared commands.** The command list omits the erased target. If other devices share the
  command, its original target snapshot still contains the erased device's identifiers. The
  command request records a digest of the whole snapshot, so removing an entry would invalidate
  the evidence for the remaining devices. This is a limit of erasure.
- **Spent enrolments.** The pre-authorised use keeps the historical device ID. A repair successor
  keeps its predecessor ID and key pin. Erasure redacts the proposed name. A spent single-use enrolment can keep the original public key and
  fingerprint. Neither restores access or makes the token reusable.
- **Audit history.** Erasure does not rewrite older events. Security events can retain key and
  challenge ids. Attachment events can retain the attachment id, byte size and checksum, not
  the file name or contents. The device page and device and fleet exports do not show the erased
  device's retained enrolment or security identifiers. Existing raw audit downloads keep their
  bytes and new audit exports still reflect the original events.
- **Audit.** One `device.erased` event: the person or credential issuer as actor, the device id as
  subject, and the serial number (null when none was reported) as the only device content. For a
  delegated request, the event links to the exact credential use.
- **Afterwards.** A repeat finds no device. A later re-enrolment or provider re-import is a new device
  with no history.

Backups age out on their normal retention. Copies already exported off the system and the device's
own disk are outside this command; wiping hardware is the MDM Erase command.
