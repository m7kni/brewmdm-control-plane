package softwareupdate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	// ErrLatestGroupNotFound is a request for a group record that is not stored.
	ErrLatestGroupNotFound = errors.New("no stored enforce-latest group record")
	// errLatestNotExclude refuses a major withdrawal for a cohort that follows
	// new majors: the owner decision applies to exclude mode only.
	errLatestNotExclude = fmt.Errorf("%w: major upgrades are not excluded for this cohort", ErrLatestConflict)
	// errLatestNotWithdrawable refuses a device that is not in the record, is
	// not in the cohort now, has no readable OS version, or whose current major
	// is not below the record's.
	errLatestNotWithdrawable = fmt.Errorf("%w: a device is not withdrawable from this group", ErrLatestConflict)
	// errLatestRevisionMoved is a stale expected resolution revision.
	errLatestRevisionMoved = fmt.Errorf("%w: the cohort's resolution changed", ErrLatestConflict)
)

// LatestMajorWithdrawalRequest names the exact devices to remove from one stored
// group record and the cohort resolution revision the owner saw.
type LatestMajorWithdrawalRequest struct {
	Role                       string
	GroupKey                   string
	DeviceIDs                  []string
	ExpectedResolutionRevision int64
}

// LatestMajorWithdrawal is what a withdrawal stored.
type LatestMajorWithdrawal struct {
	Role               string   `json:"role"`
	GroupKey           string   `json:"groupKey"`
	DeviceIDs          []string `json:"deviceIds"`
	ResolutionRevision int64    `json:"resolutionRevision"`
	Vacated            bool     `json:"vacated"`
}

// requireAgentWithdrawal is a delegated withdrawal's authority. The grant and
// its issuer are locked through commit, and the issuer must meet the
// acknowledging actor bar now, as a browser session does: the grant's
// capability alone never does.
func requireAgentWithdrawal(ctx context.Context, tx pgx.Tx, session auth.Session, issuer uuid.UUID) (time.Time, error) {
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrLatestForbidden
		}
		return time.Time{}, err
	}
	if err := updateenforcement.RequireAcknowledgingRole(ctx, tx, issuer); err != nil {
		if errors.Is(err, updateenforcement.ErrAcknowledgementForbidden) {
			return time.Time{}, ErrLatestForbidden
		}
		return time.Time{}, err
	}
	return store.DatabaseNow(ctx, tx)
}

// WithdrawMajor is the owner decision for exclude mode (BMC-0404 AC3): a device
// whose current major is below a stored group's major leaves that group's
// record, so the group's cohort workload withdraws its enforcement at the next
// publication (a Withdraw in the cohort preview, published through the
// existing path and its deadline rules), and the device then resolves to its
// own line. Only an exclude-mode cohort, only devices in the record and in the
// cohort now, and only a device whose reported major is lower qualify; any
// other device refuses the whole request. It is serialised with every other
// write to the cohort, bound to the resolution revision the owner saw, needs
// an acknowledging actor (as a deadline exception does) and writes its audit
// fact in the same transaction. It never touches a device directly.
func (o *LatestOwner) WithdrawMajor(ctx context.Context, session auth.Session, request LatestMajorWithdrawalRequest) (LatestMajorWithdrawal, error) {
	var actor, sid uuid.UUID
	var err error
	if session.AgentGrant != nil {
		// A grant has no session: the issuing Owner is the actor. No deadline hold
		// is acknowledged here, so the grant is rechecked in the write transaction.
		if actor, err = canonicalid.Read(session.UserID); err != nil || session.ID != "" || session.Scope != "" {
			return LatestMajorWithdrawal{}, ErrLatestForbidden
		}
	} else if actor, sid, err = latestSessionIDs(session); err != nil {
		return LatestMajorWithdrawal{}, err
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return LatestMajorWithdrawal{}, err
	}
	if !ValidLatestScope(request.Role) || !updateenforcement.ValidVersion(request.GroupKey) || updateenforcement.NormalizedVersion(request.GroupKey) != request.GroupKey ||
		len(request.DeviceIDs) == 0 || uint64(len(request.DeviceIDs)) > limits.Targets || request.ExpectedResolutionRevision < 0 {
		return LatestMajorWithdrawal{}, ErrLatestRequestInvalid
	}
	requested := make(map[string]bool, len(request.DeviceIDs))
	for _, id := range request.DeviceIDs {
		if !canonicalid.Valid(id) || requested[id] {
			return LatestMajorWithdrawal{}, ErrLatestRequestInvalid
		}
		requested[id] = true
	}
	var result LatestMajorWithdrawal
	err = o.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.update-latest/"+request.Role); err != nil {
			return err
		}
		var now time.Time
		var err error
		if session.AgentGrant != nil {
			if now, err = requireAgentWithdrawal(ctx, tx, session, actor); err != nil {
				return err
			}
		} else {
			if now, err = requireLatestWriter(ctx, tx, actor, sid); err != nil {
				return err
			}
			if err = updateenforcement.RequireAcknowledgingActor(ctx, tx, auth.Session{ID: sid.String(), UserID: actor.String(), Scope: authz.GeneralSession}); err != nil {
				if errors.Is(err, updateenforcement.ErrAcknowledgementForbidden) {
					return ErrLatestForbidden
				}
				return err
			}
		}
		stored, err := LoadLatest(ctx, tx, true, request.Role)
		if err != nil {
			return err
		}
		if len(stored) != 1 {
			return ErrLatestNotFound
		}
		current := stored[0]
		if current.Intent.Normalized().MajorUpgrades != MajorUpgradesExclude {
			return errLatestNotExclude
		}
		if current.ResolutionRevision != request.ExpectedResolutionRevision {
			return errLatestRevisionMoved
		}
		records, err := LoadLatestGroups(ctx, tx, request.Role)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(records, func(record LatestGroupRecord) bool { return record.Key == request.GroupKey })
		if index < 0 {
			return ErrLatestGroupNotFound
		}
		record := records[index]
		devices, complete, err := o.roleDevices(ctx, tx, request.Role)
		if err != nil {
			return err
		}
		if !complete {
			return errLatestDevicesPartial
		}
		present := map[string]LatestDevice{}
		for _, device := range devices[request.Role] {
			present[device.ID] = device
		}
		recordMajor := versionMajor(record.Key)
		for id := range requested {
			device, inCohort := present[id]
			if !slices.Contains(record.DeviceIDs, id) || !inCohort || !updateenforcement.ValidVersion(device.OSVersion) {
				return errLatestNotWithdrawable
			}
			if cmp, err := updateenforcement.CompareVersions(recordMajor, versionMajor(device.OSVersion)); err != nil || cmp <= 0 {
				return errLatestNotWithdrawable
			}
		}
		kept := make([]string, 0, len(record.DeviceIDs))
		for _, id := range record.DeviceIDs {
			if !requested[id] {
				kept = append(kept, id)
			}
		}
		vacated := record.VacatedAt != nil
		var vacatedAt any
		if record.VacatedAt != nil {
			vacatedAt = *record.VacatedAt
		} else if len(kept) == 0 {
			// A current record needs members; the last one leaving vacates it,
			// exactly as a group with no members left is kept by re-resolution.
			vacatedAt, vacated = now, true
		}
		tag, err := tx.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET device_ids=$3,vacated_at=$4 WHERE role=$1 AND group_key=$2`, request.Role, record.Key, kept, vacatedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrLatestGroupNotFound
		}
		var revision int64
		if err = tx.QueryRow(ctx, `UPDATE mdm_update_latest_intents SET resolution_revision=resolution_revision+1 WHERE role=$1 AND resolution_revision=$2 RETURNING resolution_revision`, request.Role, current.ResolutionRevision).Scan(&revision); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errLatestRevisionMoved
			}
			return err
		}
		withdrawn := make([]string, 0, len(requested))
		for _, id := range record.DeviceIDs {
			if requested[id] {
				withdrawn = append(withdrawn, id)
			}
		}
		entry, err := audit.NewMDMUpdateLatestMajorWithdrawnEvent(actor.String(), request.Role, record.Key, withdrawn, revision)
		if err != nil {
			return err
		}
		if err = audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		if session.AgentGrant != nil {
			var event uuid.UUID
			if err = tx.QueryRow(ctx, `SELECT event_id FROM api_agent_domain_events WHERE use_event_id=$1`, session.AgentGrant.UseID).Scan(&event); err != nil {
				return err
			}
			if err = auth.RecordAgentResource(ctx, tx, event.String()); err != nil {
				return err
			}
		}
		result = LatestMajorWithdrawal{Role: request.Role, GroupKey: record.Key, DeviceIDs: withdrawn, ResolutionRevision: revision, Vacated: vacated}
		return nil
	})
	return result, err
}
