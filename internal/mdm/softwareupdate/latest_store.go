package softwareupdate

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

var (
	// ErrLatestIntentChanged means the intent was edited between reading it and
	// saving the resolution made from it; nothing was written.
	ErrLatestIntentChanged = errors.New("enforce-latest intent changed during resolution")
	ErrLatestNotFound      = errors.New("no enforce-latest intent for this cohort")
)

// StoredLatest is one cohort's intent with the last accepted resolution.
// IntentRevision and ResolutionRevision are the compare-and-set tokens a save
// is bound to.
type StoredLatest struct {
	Role               string
	GroupPriority      *int32
	GroupName          *string
	Intent             LatestIntent
	IntentSetAt        time.Time
	IntentRevision     int64
	ResolutionRevision int64
	Prior              *ResolvedUpdate
}

type latestQueryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

const latestColumns = `role,group_priority,(SELECT g.name FROM device_groups g WHERE g.id=CASE WHEN group_priority IS NOT NULL THEN role::uuid END),delay_days,deadline_local_time,major_upgrades,set_at,intent_revision,resolution_revision,
 resolved_os_version,resolved_target_build,resolved_builds,resolved_posting_date,resolved_anchor_date,resolved_delay_days,resolved_release_age_days,resolved_local_deadline`

// LoadLatest reads every cohort's intent in role order, or only role when it is
// not empty. forUpdate locks the rows so a re-resolution and an operator edit
// cannot interleave.
func LoadLatest(ctx context.Context, q latestQueryer, forUpdate bool, role ...string) ([]StoredLatest, error) {
	query := `SELECT ` + latestColumns + ` FROM mdm_update_latest_intents`
	var args []any
	if len(role) > 0 {
		query += ` WHERE role=$1`
		args = append(args, role[0])
	}
	query += ` ORDER BY role`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []StoredLatest
	for rows.Next() {
		var item StoredLatest
		var version, build, posting, anchor, deadline *string
		var builds []string
		var delay, age *int
		if err := rows.Scan(&item.Role, &item.GroupPriority, &item.GroupName, &item.Intent.DelayDays, &item.Intent.DeadlineTime, &item.Intent.MajorUpgrades, &item.IntentSetAt, &item.IntentRevision, &item.ResolutionRevision,
			&version, &build, &builds, &posting, &anchor, &delay, &age, &deadline); err != nil {
			return nil, err
		}
		if version != nil {
			if posting == nil || anchor == nil || delay == nil || age == nil || deadline == nil {
				return nil, ErrLatestPriorUnreadable
			}
			if builds == nil {
				builds = []string{}
			}
			item.Prior = &ResolvedUpdate{ProductVersion: *version, Builds: builds, TargetBuildVersion: build, PostingDate: *posting, AnchorDate: *anchor, DelayDays: *delay, ReleaseAgeDays: *age, Deadline: *deadline}
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// SetLatestIntent creates or replaces a cohort's intent. It keeps the last
// accepted resolution: a longer delay is then an extension that the next
// re-resolution holds, not a way around the hold. Saving the same values again
// changes nothing; a new delay or time restarts the delay from today, and a
// changed major-upgrade mode alone does not.
//
// ClearLatestIntent followed by SetLatestIntent starts over with no prior, so
// the cohort-level hold cannot see the earlier deadline; the per-enrolment
// deadline floors at publication are the backstop (BMC-0404).
func SetLatestIntent(ctx context.Context, tx pgx.Tx, role string, intent LatestIntent, actor uuid.UUID, at time.Time) error {
	if !knownLatestRole(role) {
		return ErrLatestUnknownRole
	}
	return setLatestIntent(ctx, tx, role, intent, nil, actor, at)
}

func setLatestIntent(ctx context.Context, tx pgx.Tx, role string, intent LatestIntent, priority *int32, actor uuid.UUID, at time.Time) error {
	intent = intent.Normalized()
	if err := intent.Validate(); err != nil {
		return err
	}
	var user *uuid.UUID
	if actor != uuid.Nil {
		user = &actor
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_update_latest_intents AS t(role,delay_days,deadline_local_time,major_upgrades,intent_revision,set_by_user_id,set_at,group_priority)
 VALUES($1,$2,$3,$4,1,$5,$6,$7)
 ON CONFLICT (role) DO UPDATE SET
 delay_days=EXCLUDED.delay_days,deadline_local_time=EXCLUDED.deadline_local_time,major_upgrades=EXCLUDED.major_upgrades,group_priority=EXCLUDED.group_priority,
 intent_revision=CASE WHEN (t.delay_days,t.deadline_local_time,t.major_upgrades,t.group_priority) IS NOT DISTINCT FROM (EXCLUDED.delay_days,EXCLUDED.deadline_local_time,EXCLUDED.major_upgrades,EXCLUDED.group_priority) THEN t.intent_revision ELSE t.intent_revision+1 END,
 set_by_user_id=CASE WHEN (t.delay_days,t.deadline_local_time,t.major_upgrades,t.group_priority) IS NOT DISTINCT FROM (EXCLUDED.delay_days,EXCLUDED.deadline_local_time,EXCLUDED.major_upgrades,EXCLUDED.group_priority) THEN t.set_by_user_id ELSE EXCLUDED.set_by_user_id END,
 set_at=CASE WHEN (t.delay_days,t.deadline_local_time)=(EXCLUDED.delay_days,EXCLUDED.deadline_local_time) THEN t.set_at ELSE EXCLUDED.set_at END`,
		role, intent.DelayDays, intent.DeadlineTime, intent.MajorUpgrades, user, at, priority)
	return err
}

// ClearLatestIntent removes a cohort's intent and its accepted resolution.
// The per-enrolment deadline floors are not touched, so a later intent for the
// same OS version still cannot extend a device's deadline unacknowledged.
func ClearLatestIntent(ctx context.Context, tx pgx.Tx, role string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM mdm_update_latest_intents WHERE role=$1`, role)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLatestNotFound
	}
	return nil
}

// SaveLatestResolution records a resolved target as the cohort's prior. Only a
// LatestResolved outcome is stored; held, retained and pending leave the prior
// as it was. The save is bound to both the intent revision and the resolution
// revision it was resolved from, so neither an edit nor a concurrent save can
// be overwritten. Re-saving the same version and deadline keeps the reason that
// extended it.
func SaveLatestResolution(ctx context.Context, tx pgx.Tx, item StoredLatest, resolution LatestResolution, acknowledgementReason string, at time.Time) error {
	if resolution.State != LatestResolved || resolution.Effective == nil {
		return nil
	}
	effective := resolution.Effective
	if _, err := effective.Payload(); err != nil {
		return err
	}
	builds := effective.Builds
	if builds == nil {
		builds = []string{}
	}
	var reason *string
	if resolution.Acknowledged != nil {
		reason = &acknowledgementReason
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_update_latest_intents SET resolved_os_version=$4,resolved_target_build=$5,resolved_builds=$6,resolved_posting_date=$7,
 resolved_anchor_date=$8,resolved_delay_days=$9,resolved_release_age_days=$10,resolved_local_deadline=$11,resolved_at=$12,
 resolved_acknowledgement_reason=CASE WHEN $13::text IS NOT NULL THEN $13::text
  WHEN resolved_os_version=$4 AND resolved_local_deadline=$11 THEN resolved_acknowledgement_reason END,
 resolution_revision=resolution_revision+1
 WHERE role=$1 AND intent_revision=$2 AND resolution_revision=$3`,
		item.Role, item.IntentRevision, item.ResolutionRevision, effective.ProductVersion, effective.TargetBuildVersion, builds, effective.PostingDate,
		effective.AnchorDate, effective.DelayDays, effective.ReleaseAgeDays, effective.Deadline, at, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLatestIntentChanged
	}
	return nil
}

// LoadLatestGroups reads one cohort's stored group resolutions, highest key
// first. The list is empty, never nil, when none is stored, so it can be passed
// as RoleLatestInput.StoredGroups. The caller holds the cohort's intent row lock
// when it will save from what it read.
func LoadLatestGroups(ctx context.Context, q latestQueryer, role string) ([]LatestGroupRecord, error) {
	rows, err := q.Query(ctx, `SELECT group_key,hardware,device_ids,resolved_os_version,resolved_target_build,resolved_builds,resolved_posting_date,resolved_anchor_date,
 resolved_delay_days,resolved_release_age_days,resolved_local_deadline,resolved_at,hold_after_deadline,acknowledged_before_deadline,acknowledged_after_deadline,
 acknowledgement_reason,vacated_at
 FROM mdm_update_latest_group_resolutions WHERE role=$1`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []LatestGroupRecord{}
	for rows.Next() {
		var record LatestGroupRecord
		var holdAfter, ackBefore, ackAfter, reason *string
		if err := rows.Scan(&record.Key, &record.Hardware, &record.DeviceIDs, &record.Accepted.ProductVersion, &record.Accepted.TargetBuildVersion, &record.Accepted.Builds,
			&record.Accepted.PostingDate, &record.Accepted.AnchorDate, &record.Accepted.DelayDays, &record.Accepted.ReleaseAgeDays, &record.Accepted.Deadline,
			&record.ResolvedAt, &holdAfter, &ackBefore, &ackAfter, &reason, &record.VacatedAt); err != nil {
			return nil, err
		}
		record.ResolvedAt = record.ResolvedAt.UTC()
		if record.VacatedAt != nil {
			vacated := record.VacatedAt.UTC()
			record.VacatedAt = &vacated
		}
		if record.Hardware == nil {
			record.Hardware = []string{}
		}
		if record.DeviceIDs == nil {
			record.DeviceIDs = []string{}
		}
		if record.Accepted.Builds == nil {
			record.Accepted.Builds = []string{}
		}
		if holdAfter != nil {
			record.Hold = &LatestHold{Version: record.Key, BeforeDeadline: record.Accepted.Deadline, AfterDeadline: *holdAfter}
		}
		if ackBefore != nil && ackAfter != nil && reason != nil {
			record.Acknowledged, record.AcknowledgementReason = &LatestHold{Version: record.Key, BeforeDeadline: *ackBefore, AfterDeadline: *ackAfter}, *reason
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool {
		cmp, _ := updateenforcement.CompareVersions(records[i].Key, records[j].Key)
		return cmp > 0
	})
	return records, nil
}

// saveLatestGroups writes the group records a resolution produced. It only
// inserts and updates: a record is never deleted here, and the application role
// cannot delete one. Unchanged records are not rewritten.
func saveLatestGroups(ctx context.Context, tx pgx.Tx, role string, before, next []LatestGroupRecord) (bool, error) {
	previous := make(map[string]LatestGroupRecord, len(before))
	for _, record := range before {
		previous[record.Key] = record
	}
	changed := false
	for _, record := range next {
		if old, ok := previous[record.Key]; ok && sameGroupRecord(old, record) {
			continue
		}
		changed = true
		builds := record.Accepted.Builds
		if builds == nil {
			builds = []string{}
		}
		hardware := record.Hardware
		if hardware == nil {
			hardware = []string{}
		}
		deviceIDs := record.DeviceIDs
		if deviceIDs == nil {
			deviceIDs = []string{}
		}
		var holdAfter, ackBefore, ackAfter, reason *string
		if record.Hold != nil {
			holdAfter = &record.Hold.AfterDeadline
		}
		if record.Acknowledged != nil && record.AcknowledgementReason != "" {
			ackBefore, ackAfter, reason = &record.Acknowledged.BeforeDeadline, &record.Acknowledged.AfterDeadline, &record.AcknowledgementReason
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_update_latest_group_resolutions(role,group_key,hardware,device_ids,resolved_os_version,resolved_target_build,resolved_builds,resolved_posting_date,
 resolved_anchor_date,resolved_delay_days,resolved_release_age_days,resolved_local_deadline,resolved_at,hold_after_deadline,acknowledged_before_deadline,acknowledged_after_deadline,
 acknowledgement_reason,vacated_at)
 VALUES($1,$2,$3,$18,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
 ON CONFLICT (role,group_key) DO UPDATE SET hardware=EXCLUDED.hardware,device_ids=EXCLUDED.device_ids,resolved_os_version=EXCLUDED.resolved_os_version,resolved_target_build=EXCLUDED.resolved_target_build,
 resolved_builds=EXCLUDED.resolved_builds,resolved_posting_date=EXCLUDED.resolved_posting_date,resolved_anchor_date=EXCLUDED.resolved_anchor_date,
 resolved_delay_days=EXCLUDED.resolved_delay_days,resolved_release_age_days=EXCLUDED.resolved_release_age_days,resolved_local_deadline=EXCLUDED.resolved_local_deadline,
 resolved_at=EXCLUDED.resolved_at,hold_after_deadline=EXCLUDED.hold_after_deadline,acknowledged_before_deadline=EXCLUDED.acknowledged_before_deadline,
 acknowledged_after_deadline=EXCLUDED.acknowledged_after_deadline,acknowledgement_reason=EXCLUDED.acknowledgement_reason,vacated_at=EXCLUDED.vacated_at`,
			role, record.Key, hardware, record.Accepted.ProductVersion, record.Accepted.TargetBuildVersion, builds, record.Accepted.PostingDate,
			record.Accepted.AnchorDate, record.Accepted.DelayDays, record.Accepted.ReleaseAgeDays, record.Accepted.Deadline, record.ResolvedAt, holdAfter, ackBefore, ackAfter,
			reason, record.VacatedAt, deviceIDs); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func sameGroupRecord(a, b LatestGroupRecord) bool {
	sameTime := func(x, y *time.Time) bool { return (x == nil) == (y == nil) && (x == nil || x.Equal(*y)) }
	sameHold := func(x, y *LatestHold) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	return a.Key == b.Key && slices.Equal(a.Hardware, b.Hardware) && slices.Equal(a.DeviceIDs, b.DeviceIDs) && sameUpdateValues(a.Accepted, b.Accepted) && a.ResolvedAt.Equal(b.ResolvedAt) &&
		sameHold(a.Hold, b.Hold) && sameHold(a.Acknowledged, b.Acknowledged) && a.AcknowledgementReason == b.AcknowledgementReason && sameTime(a.VacatedAt, b.VacatedAt)
}

func sameUpdateValues(a, b ResolvedUpdate) bool {
	return a.ProductVersion == b.ProductVersion && slices.Equal(a.Builds, b.Builds) && (a.TargetBuildVersion == nil) == (b.TargetBuildVersion == nil) &&
		(a.TargetBuildVersion == nil || *a.TargetBuildVersion == *b.TargetBuildVersion) && a.PostingDate == b.PostingDate && a.AnchorDate == b.AnchorDate &&
		a.DelayDays == b.DelayDays && a.ReleaseAgeDays == b.ReleaseAgeDays && a.Deadline == b.Deadline
}

// resolveAndStoreLatest resolves one cohort whose intent row the caller has
// locked, against its devices and its stored group resolutions, and stores the
// result in the caller's transaction: the cohort-level accepted target when the
// cohort resolved as a whole, and every group record. devices must not be nil:
// a stored cohort is always resolved by hardware, never hardware-blind. Any write
// advances the cohort's resolution revision exactly once and is bound to the
// intent and resolution revisions read. The boolean reports that advance.
func resolveAndStoreLatest(ctx context.Context, tx pgx.Tx, current StoredLatest, catalogue Catalogue, now time.Time, devices []LatestDevice, acknowledgement *LatestAcknowledgement) (RoleLatestResolution, bool, error) {
	if devices == nil {
		return RoleLatestResolution{}, false, ErrLatestDevicesRequired
	}
	stored, err := LoadLatestGroups(ctx, tx, current.Role)
	if err != nil {
		return RoleLatestResolution{}, false, err
	}
	input := RoleLatestInput{Role: current.Role, Intent: current.Intent, IntentSetAt: current.IntentSetAt, Prior: current.Prior, Devices: devices, StoredGroups: stored}
	reason := ""
	if acknowledgement != nil {
		ack := *acknowledgement
		input.Acknowledgement, reason = &ack, ack.Reason
	}
	resolved, err := ResolveLatestRoles(catalogue, now, []RoleLatestInput{input})
	if err != nil {
		return RoleLatestResolution{}, false, err
	}
	item := resolved[0]
	if item.Error != "" {
		return item, false, nil
	}
	roleSaved := item.Resolution.State == LatestResolved && item.Resolution.Effective != nil
	if err := SaveLatestResolution(ctx, tx, current, item.Resolution, reason, now); err != nil {
		return RoleLatestResolution{}, false, err
	}
	if !roleSaved {
		// Bind the group writes to the revisions read, as the cohort-level save is.
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_update_latest_intents WHERE role=$1 AND intent_revision=$2 AND resolution_revision=$3)`, current.Role, current.IntentRevision, current.ResolutionRevision).Scan(&exists); err != nil {
			return RoleLatestResolution{}, false, err
		}
		if !exists {
			return RoleLatestResolution{}, false, ErrLatestIntentChanged
		}
	}
	changed, err := saveLatestGroups(ctx, tx, current.Role, stored, item.Records)
	if err != nil {
		return RoleLatestResolution{}, false, err
	}
	if changed && !roleSaved {
		if _, err := tx.Exec(ctx, `UPDATE mdm_update_latest_intents SET resolution_revision=resolution_revision+1 WHERE role=$1`, current.Role); err != nil {
			return RoleLatestResolution{}, false, err
		}
	}
	// Every group with an enforcement of its own version is now stored, so none
	// of them is provisional any more.
	for i := range item.Groups {
		item.Groups[i].Provisional = false
	}
	return item, roleSaved || changed, nil
}

// ReResolveLatest resolves every stored cohort against the given catalogue and
// the cohort's devices, read from devices inside each cohort's transaction, and
// stores each outcome (the cohort-level accepted target and every hardware group
// record), one transaction per cohort, so one cohort's failure never blocks or
// rolls back the other's. A nil device source is refused: a stored cohort is
// never resolved hardware-blind. A cohort whose device list is partial is not
// resolved. acknowledgements are keyed by role. A cohort that failed carries
// Error; held cohorts and groups are reported and left on their prior target, so
// a caller sees exactly what an operator must acknowledge.
func ReResolveLatest(ctx context.Context, pool *pgxpool.Pool, devices LatestDeviceSource, catalogue Catalogue, now time.Time, acknowledgements map[string]LatestAcknowledgement) ([]RoleLatestResolution, error) {
	if devices == nil {
		return nil, ErrLatestDevicesRequired
	}
	listed, err := LoadLatest(ctx, pool, false)
	if err != nil {
		return nil, err
	}
	result := make([]RoleLatestResolution, 0, len(listed))
	for _, listing := range listed {
		item, err := reResolveRole(ctx, pool, devices, listing.Role, catalogue, now, acknowledgements)
		if err != nil {
			item = RoleLatestResolution{Role: listing.Role, Intent: listing.Intent.Normalized(), Resolution: LatestResolution{State: LatestUnresolved, Reason: "this cohort could not be re-resolved"}, Groups: []LatestGroup{}, HeldDevices: []LatestHeldDevice{}, Error: err.Error()}
		}
		result = append(result, item)
	}
	return result, nil
}

func reResolveRole(ctx context.Context, pool *pgxpool.Pool, source LatestDeviceSource, role string, catalogue Catalogue, now time.Time, acknowledgements map[string]LatestAcknowledgement) (RoleLatestResolution, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return RoleLatestResolution{}, err
	}
	defer rollbackPollTransaction(tx)
	stored, err := LoadLatest(ctx, tx, true, role)
	if err != nil {
		return RoleLatestResolution{}, err
	}
	if len(stored) != 1 {
		return RoleLatestResolution{}, ErrLatestNotFound
	}
	devices, complete, err := source.LatestDevices(ctx, tx)
	if err != nil {
		return RoleLatestResolution{}, err
	}
	if !complete {
		return RoleLatestResolution{}, errLatestDevicesPartial
	}
	var acknowledgement *LatestAcknowledgement
	if ack, ok := acknowledgements[role]; ok {
		acknowledgement = &ack
	}
	item, _, err := resolveAndStoreLatest(ctx, tx, stored[0], catalogue, now, nonNilDevices(devices[role]), acknowledgement)
	if err != nil || item.Error != "" {
		return item, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RoleLatestResolution{}, err
	}
	return item, nil
}
