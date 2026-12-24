package localadmin

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Primary account roles the Setup Assistant user may be given.
const (
	PrimaryStandard      = "standard"
	PrimaryAdministrator = "administrator"
)

// Conflict reasons a policy read reports for one assigned device.
const (
	// ConflictShortNameExists is an enrolled device assigned the profile whose
	// own UserList answer already reports an account with the managed
	// administrator's short name. AccountConfiguration only runs in Setup
	// Assistant, so such a device keeps that account and gets no managed one.
	ConflictShortNameExists = "short-name-exists"
)

// shortName is the server's own conservative bound for a macOS short name:
// lowercase, starting with a letter, at most 31 characters. Apple documents
// no exact rule; this one never produces a name macOS refuses.
var shortName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,30}$`)

// Account is the managed administrator and primary account shape one policy
// or custody version carries. It holds no credential.
type Account struct {
	ShortName      string  `json:"adminShortName"`
	FullName       *string `json:"adminFullName"`
	Hidden         bool    `json:"adminHidden"`
	PrimaryAccount string  `json:"primaryAccount"`
}

// Policy is one ADE profile's managed administrator policy.
type Policy struct {
	Account
	RotationIntervalDays int `json:"rotationIntervalDays"`
}

// ValidPolicy reports whether every field is inside the stored bounds. There
// is no default name: the short name is always the operator's.
func ValidPolicy(p Policy) bool {
	if !shortName.MatchString(p.ShortName) || p.RotationIntervalDays < 1 || p.RotationIntervalDays > 365 {
		return false
	}
	if p.PrimaryAccount != PrimaryStandard && p.PrimaryAccount != PrimaryAdministrator {
		return false
	}
	if p.FullName != nil {
		name := *p.FullName
		length := len([]rune(name))
		if length < 1 || length > 128 || strings.TrimSpace(name) != name || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

// ProfileKey names one ADE profile.
type ProfileKey struct {
	ServerID    string `json:"serverId"`
	ProfileUUID string `json:"profileUuid"`
}

var printable = regexp.MustCompile(`^[!-~]{1,255}$`)

func validProfileKey(k ProfileKey) bool {
	return printable.MatchString(k.ServerID) && printable.MatchString(k.ProfileUUID)
}

// Conflict is one assigned device the policy cannot apply to as written.
type Conflict struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	Reason      string    `json:"reason"`
}

// ProfilePolicy is one macOS ADE profile and its policy, if any. Revision is
// the policy's revision, 0 when the profile has none; a save names the
// revision it was made from.
type ProfilePolicy struct {
	ProfileKey
	ProfileName           string     `json:"profileName"`
	AwaitDeviceConfigured bool       `json:"awaitDeviceConfigured"`
	Policy                *Policy    `json:"policy"`
	Revision              int64      `json:"revision"`
	UpdatedAt             *time.Time `json:"updatedAt"`
	Conflicts             []Conflict `json:"conflicts"`
	// LateReleaseCount is how many enrolled Macs of this profile were
	// released from Setup Assistant before the policy existed: positive
	// evidence in the Mac's current Authenticate generation, see
	// readLateReleases. A count only; it names no Mac and holds no account
	// material.
	LateReleaseCount int `json:"lateReleaseCount"`
}

// Policies is the value-free policy read.
type Policies struct {
	Profiles []ProfilePolicy `json:"profiles"`
}

// ListPolicies returns every macOS ADE profile, those holding a policy first,
// with its managed administrator policy and every assigned device it
// conflicts with. Nothing is cut off at a fixed count: a profile's policy and
// a Mac that will not get the account are both current state. The profiles
// are the ADE servers' own and every conflict is a distinct enrolled Mac, so
// the fleet bounds the read; the conflicts are read in one query.
func (s *Service) ListPolicies(ctx context.Context, session auth.Session) (Policies, error) {
	if s == nil || s.pool == nil {
		return Policies{}, ErrInvalid
	}
	actor, sessionID, err := sessionIdentity(session)
	if err != nil {
		return Policies{}, err
	}
	out := Policies{Profiles: []ProfilePolicy{}}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireRead(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT p.server_id, p.profile_uuid, p.definition,
  l.admin_short_name, l.admin_full_name, l.admin_hidden, l.primary_account, l.rotation_interval_days, l.revision, l.updated_at
FROM mdm_ade_profiles p
LEFT JOIN mdm_ade_local_admin_policies l ON l.server_id=p.server_id AND l.profile_uuid=p.profile_uuid
WHERE p.platform='macos'
ORDER BY l.server_id IS NULL, p.server_id, p.profile_uuid`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ProfilePolicy
			var definition []byte
			var short, full, primary pgtype.Text
			var hidden pgtype.Bool
			var days pgtype.Int4
			var revision pgtype.Int8
			var updated pgtype.Timestamptz
			if err = rows.Scan(&item.ServerID, &item.ProfileUUID, &definition, &short, &full, &hidden, &primary, &days, &revision, &updated); err != nil {
				return err
			}
			var parsed struct {
				ProfileName           string `json:"profile_name"`
				AwaitDeviceConfigured bool   `json:"await_device_configured"`
			}
			if json.Unmarshal(definition, &parsed) == nil {
				item.ProfileName, item.AwaitDeviceConfigured = parsed.ProfileName, parsed.AwaitDeviceConfigured
			}
			if short.Valid {
				policy := &Policy{Account: Account{ShortName: short.String, Hidden: hidden.Bool, PrimaryAccount: primary.String}, RotationIntervalDays: int(days.Int32)}
				if full.Valid {
					name := full.String
					policy.FullName = &name
				}
				at := updated.Time.UTC()
				item.Policy, item.UpdatedAt, item.Revision = policy, &at, revision.Int64
			}
			item.Conflicts = []Conflict{}
			out.Profiles = append(out.Profiles, item)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		rows.Close()
		conflicts, err := readConflicts(ctx, tx, nil)
		if err != nil {
			return err
		}
		late, err := readLateReleases(ctx, tx, nil)
		if err != nil {
			return err
		}
		for i := range out.Profiles {
			if found, ok := conflicts[out.Profiles[i].ProfileKey]; ok && out.Profiles[i].Policy != nil {
				out.Profiles[i].Conflicts = found
			}
			if out.Profiles[i].Policy != nil {
				out.Profiles[i].LateReleaseCount = late[out.Profiles[i].ProfileKey]
			}
		}
		return nil
	})
	if err != nil {
		return Policies{}, err
	}
	return out, nil
}

// readConflicts lists, per macOS ADE profile holding a policy (or only the
// one profile named), the active enrolments of devices the profile is
// assigned to (profile_status assigned or pushed, as ADE eligibility counts it)
// whose own UserList answer reports an account with the policy's
// short name, and which have no managed administrator from this server.
func readConflicts(ctx context.Context, tx pgx.Tx, only *ProfileKey) (map[ProfileKey][]Conflict, error) {
	var server, profile pgtype.Text
	if only != nil {
		server, profile = pgtype.Text{String: only.ServerID, Valid: true}, pgtype.Text{String: only.ProfileUUID, Valid: true}
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT l.server_id, l.profile_uuid, e.id
FROM mdm_ade_local_admin_policies l
JOIN mdm_ade_profiles p ON p.server_id=l.server_id AND p.profile_uuid=l.profile_uuid AND p.platform='macos'
JOIN mdm_ade_devices a ON a.server_id=l.server_id AND NOT a.deleted AND a.document->>'profile_uuid'=l.profile_uuid
  AND a.document->>'profile_status' IN ('assigned','pushed')
JOIN mdm_devices d ON d.serial_number=a.serial_number
JOIN mdm_enrolments e ON e.device_channel_id=d.device_channel_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
WHERE ($1::text IS NULL OR (l.server_id=$1::text AND l.profile_uuid=$2::text))
  AND EXISTS(SELECT 1 FROM mdm_inventory_facts f WHERE f.enrolment_id=e.id AND f.request_type='UserList' AND f.path LIKE 'UserList/Users/%/UserName' AND f.value=to_jsonb(l.admin_short_name))
  AND NOT EXISTS(SELECT 1 FROM mdm_ade_local_admin_custody c WHERE c.enrolment_id=e.id AND c.operation='create')
ORDER BY l.server_id, l.profile_uuid, e.id`, server, profile)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[ProfileKey][]Conflict{}
	for rows.Next() {
		var key ProfileKey
		var id uuid.UUID
		if err = rows.Scan(&key.ServerID, &key.ProfileUUID, &id); err != nil {
			return nil, err
		}
		out[key] = append(out[key], Conflict{EnrolmentID: id, Reason: ConflictShortNameExists})
	}
	return out, rows.Err()
}

// readLateReleases counts, per macOS ADE profile holding a policy (or only the
// one named), the enrolled Macs released from Setup Assistant before the
// policy could apply. It counts a Mac only on positive evidence in its
// current Authenticate generation: it is the active enrolment of a macOS (or
// not yet recorded) device admitted under this profile, still assigned it;
// a DeviceConfigured for it is queued, in flight or acknowledged, created
// after the generation began and before the policy was saved; and the
// generation has no creation. The policy must still be on its first
// revision, because only then does its save time say when the policy first
// existed: a later revision may have applied earlier, so such a Mac is not
// counted. An unrecorded generation start, an older generation, an
// unassigned Mac, a failed or parked release and a Mac that was released
// under an existing policy are not counted. Storage already holds all of
// this; nothing is written.
func readLateReleases(ctx context.Context, tx pgx.Tx, only *ProfileKey) (map[ProfileKey]int, error) {
	var server, profile pgtype.Text
	if only != nil {
		server, profile = pgtype.Text{String: only.ServerID, Valid: true}, pgtype.Text{String: only.ProfileUUID, Valid: true}
	}
	rows, err := tx.Query(ctx, `SELECT l.server_id, l.profile_uuid, count(DISTINCT e.id)
FROM mdm_ade_local_admin_policies l
JOIN mdm_ade_profiles p ON p.server_id=l.server_id AND p.profile_uuid=l.profile_uuid AND p.platform='macos'
JOIN mdm_ade_profile_provenance v ON v.server_id=l.server_id AND v.intended_profile_uuid=l.profile_uuid
JOIN mdm_ade_enrolment_bridges b ON b.challenge_sha256=v.challenge_sha256 AND b.state='active'
JOIN mdm_enrolments e ON e.id=b.actual_enrolment_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation IS NOT NULL AND COALESCE(d.platform,'') IN ('','macos')
JOIN mdm_activation_lock_authentications g ON g.device_channel_id=d.device_channel_id AND g.authentication_generation=d.authentication_generation
JOIN mdm_ade_devices a ON a.server_id=l.server_id AND NOT a.deleted AND a.serial_number=d.serial_number
  AND a.document->>'profile_uuid'=l.profile_uuid AND a.document->>'profile_status' IN ('assigned','pushed')
WHERE l.revision=1 AND ($1::text IS NULL OR (l.server_id=$1::text AND l.profile_uuid=$2::text))
  AND EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands m ON m.id=q.command_id
    WHERE q.enrolment_id=e.id AND m.request_type='DeviceConfigured' AND q.state IN ('queued','in_flight','acknowledged')
      AND q.created_at>=g.authenticated_at AND q.created_at<l.updated_at)
  AND NOT EXISTS(SELECT 1 FROM mdm_ade_local_admin_custody c
    WHERE c.device_channel_id=d.device_channel_id AND c.operation='create' AND c.authentication_generation=d.authentication_generation)
GROUP BY l.server_id, l.profile_uuid`, server, profile)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[ProfileKey]int{}
	for rows.Next() {
		var key ProfileKey
		var n int
		if err = rows.Scan(&key.ServerID, &key.ProfileUUID, &n); err != nil {
			return nil, err
		}
		out[key] = n
	}
	return out, rows.Err()
}

// PutPolicy creates or replaces one macOS ADE profile's policy. The profile
// must be a macOS profile that makes Setup Assistant await configuration:
// AccountConfiguration can only be sent to a Mac in that state. Authority is a
// fresh native Owner session, re-proved before commit. expectedRevision is
// the revision the Owner's read showed (0: the profile had no policy); any
// other stored revision means another save came first, and this one is
// refused with ErrConflict and changes nothing. A saved policy has the next
// revision. A change never alters a command already queued: each custody
// version keeps the account it was created with.
func (s *Service) PutPolicy(ctx context.Context, session auth.Session, key ProfileKey, p Policy, expectedRevision int64) (ProfilePolicy, error) {
	if s == nil || s.pool == nil || s.appender == nil || !validProfileKey(key) || !ValidPolicy(p) || expectedRevision < 0 {
		return ProfilePolicy{}, ErrInvalid
	}
	actor, sessionID, err := sessionIdentity(session)
	if err != nil {
		return ProfilePolicy{}, err
	}
	var out ProfilePolicy
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireOwner(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		var platform string
		var definition []byte
		err := tx.QueryRow(ctx, `SELECT platform, definition FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid=$2 FOR SHARE`, key.ServerID, key.ProfileUUID).Scan(&platform, &definition)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var parsed struct {
			ProfileName           string `json:"profile_name"`
			AwaitDeviceConfigured bool   `json:"await_device_configured"`
		}
		if platform != "macos" || json.Unmarshal(definition, &parsed) != nil || !parsed.AwaitDeviceConfigured {
			return ErrIneligible
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var stored int64
		err = tx.QueryRow(ctx, `SELECT revision FROM mdm_ade_local_admin_policies WHERE server_id=$1 AND profile_uuid=$2 FOR UPDATE`, key.ServerID, key.ProfileUUID).Scan(&stored)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if stored != expectedRevision {
			return ErrConflict
		}
		revision := stored + 1
		var written int64
		if stored == 0 {
			// A concurrent first save inserts the same key: only one wins.
			tag, err := tx.Exec(ctx, `INSERT INTO mdm_ade_local_admin_policies(server_id,profile_uuid,admin_short_name,admin_full_name,admin_hidden,primary_account,rotation_interval_days,revision,updated_by,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (server_id,profile_uuid) DO NOTHING`,
				key.ServerID, key.ProfileUUID, p.ShortName, p.FullName, p.Hidden, p.PrimaryAccount, p.RotationIntervalDays, revision, actor, now)
			if err != nil {
				return err
			}
			written = tag.RowsAffected()
		} else {
			tag, err := tx.Exec(ctx, `UPDATE mdm_ade_local_admin_policies SET admin_short_name=$3, admin_full_name=$4, admin_hidden=$5, primary_account=$6,
  rotation_interval_days=$7, revision=$8, updated_by=$9, updated_at=$10
WHERE server_id=$1 AND profile_uuid=$2 AND revision=$11`,
				key.ServerID, key.ProfileUUID, p.ShortName, p.FullName, p.Hidden, p.PrimaryAccount, p.RotationIntervalDays, revision, actor, now, stored)
			if err != nil {
				return err
			}
			written = tag.RowsAffected()
		}
		if written != 1 {
			return ErrConflict
		}
		entry, err := audit.NewMDMLocalAdminPolicySaved(actor, key.ServerID, key.ProfileUUID, p.PrimaryAccount, p.Hidden, p.RotationIntervalDays, now)
		if err != nil {
			return err
		}
		if err = s.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		conflicts, err := readConflicts(ctx, tx, &key)
		if err != nil {
			return err
		}
		late, err := readLateReleases(ctx, tx, &key)
		if err != nil {
			return err
		}
		if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		policy := p
		at := now.UTC()
		out = ProfilePolicy{ProfileKey: key, ProfileName: parsed.ProfileName, AwaitDeviceConfigured: true, Policy: &policy, Revision: revision, UpdatedAt: &at, Conflicts: conflicts[key], LateReleaseCount: late[key]}
		if out.Conflicts == nil {
			out.Conflicts = []Conflict{}
		}
		return nil
	})
	if err != nil {
		return ProfilePolicy{}, err
	}
	return out, nil
}

// resolvedPolicy is the policy an ADE enrolment's intended profile carries.
type resolvedPolicy struct {
	key ProfileKey
	Policy
}

// resolvePolicy finds the policy of the macOS ADE profile the enrolment's
// active ADE bridge was admitted under. An enrolment with no active ADE
// bridge, or whose profile is not a macOS profile holding a policy, has none.
func resolvePolicy(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (resolvedPolicy, bool, error) {
	var r resolvedPolicy
	var full pgtype.Text
	err := tx.QueryRow(ctx, `SELECT l.server_id, l.profile_uuid, l.admin_short_name, l.admin_full_name, l.admin_hidden, l.primary_account, l.rotation_interval_days
FROM mdm_ade_enrolment_bridges b
JOIN mdm_ade_profile_provenance v ON v.challenge_sha256=b.challenge_sha256
JOIN mdm_ade_profiles p ON p.server_id=v.server_id AND p.profile_uuid=v.intended_profile_uuid AND p.platform='macos'
JOIN mdm_ade_local_admin_policies l ON l.server_id=p.server_id AND l.profile_uuid=p.profile_uuid
WHERE b.actual_enrolment_id=$1 AND b.state='active'
FOR SHARE OF l`, enrolment).Scan(&r.key.ServerID, &r.key.ProfileUUID, &r.ShortName, &full, &r.Hidden, &r.PrimaryAccount, &r.RotationIntervalDays)
	if errors.Is(err, pgx.ErrNoRows) {
		return resolvedPolicy{}, false, nil
	}
	if err != nil {
		return resolvedPolicy{}, false, err
	}
	if full.Valid {
		name := full.String
		r.FullName = &name
	}
	return r, true, nil
}

// AutoSetupAdminAccountsFactPrefix is where the inventory projection keeps the
// device's DeviceInformation AutoSetupAdminAccounts answer: one GUID and one
// shortName leaf per zero-based item index.
const AutoSetupAdminAccountsFactPrefix = "DeviceInformation/QueryResponses/AutoSetupAdminAccounts/"

var accountGUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// readAccountGUID returns the GUID this enrolment's own DeviceInformation
// answer, received during the current Authenticate generation while it is the
// device's active enrolment, reports for the administrator account with the
// short name. Nothing else names an account to SetAutoAdminPassword.
func readAccountGUID(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID, short string) (string, bool, error) {
	if enrolment == uuid.Nil || facts.ActiveEnrolment != enrolment {
		return "", false, nil
	}
	started, recorded, err := escrowcustody.ReadGenerationStart(ctx, tx, facts)
	if err != nil || !recorded {
		return "", false, err
	}
	rows, err := tx.Query(ctx, `SELECT g.value #>> '{}'
FROM mdm_inventory_facts g
JOIN mdm_inventory_facts n ON n.enrolment_id=g.enrolment_id AND n.command_id=g.command_id
  AND n.path=left(g.path, length(g.path)-length('/GUID')) || '/shortName'
WHERE g.enrolment_id=$1 AND g.request_type='DeviceInformation'
  AND starts_with(g.path, $2) AND right(g.path, 5)='/GUID'
  AND jsonb_typeof(g.value)='string' AND n.value=to_jsonb($3::text)
  AND g.observed_at > $4
LIMIT 2`, enrolment, AutoSetupAdminAccountsFactPrefix, short, started)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var guid string
		if err = rows.Scan(&guid); err != nil {
			return "", false, err
		}
		found = append(found, guid)
	}
	if err = rows.Err(); err != nil {
		return "", false, err
	}
	// Two accounts with one short name is not an answer to rely on.
	if len(found) != 1 || !accountGUID.MatchString(found[0]) {
		return "", false, nil
	}
	return strings.ToUpper(found[0]), true, nil
}
