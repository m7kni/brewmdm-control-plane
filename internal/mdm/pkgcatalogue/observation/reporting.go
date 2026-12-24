package observation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
)

const (
	ReportPendingApp    = "pending-app"
	ReportPatcher       = "patcher-progress"
	PendingAppReportAge = 5 * time.Minute
)

// PatcherReportingGrant comes from the server's effective rollout, not a saved
// profile, endpoint report or an installed patcher. Epoch must change after
// withdrawal/reassignment, a release change or a reviewed mapping change, even
// if the title later returns to the same settings.
type PatcherReportingGrant struct {
	ItemID, Epoch                                   uuid.UUID
	BundleIdentifier, Release, Label, TargetVersion string
}

// ReportingScope names an existing authorisation to collect one closed fact.
// It is not a credential, install offer or command. IssuedAt is UTC Unix seconds.
type ReportingScope struct {
	Title                  string    `json:"title,omitempty"`
	DeadlineAt             int64     `json:"deadlineAt,omitempty"`
	ScopeID                uuid.UUID `json:"scopeId"`
	ItemID                 uuid.UUID `json:"itemId"`
	Kind                   string    `json:"kind"`
	BundleIdentifier       string    `json:"bundleIdentifier"`
	TargetVersion          string    `json:"targetVersion"`
	ExpectedPatcherRelease string    `json:"expectedPatcherRelease,omitempty"`
	PatcherLabel           string    `json:"patcherLabel,omitempty"`
	IssuedAt               int64     `json:"issuedAt"`
}

// ReportingDevice identifies the current verified Mac and its enrolment.
type ReportingDevice struct {
	ID, Enrolment, Generation, Correlation, correlationEpoch uuid.UUID
	resolution                                               *uuid.UUID
}

// PairingEpoch names one unbroken verified pairing. Losing and regaining the
// pairing, or moving it to another Mac or enrolment, gives a new epoch.
func (d ReportingDevice) PairingEpoch() uuid.UUID { return d.correlationEpoch }

// PairingResolution is the latest explicit pairing decision, when one exists.
func (d ReportingDevice) PairingResolution() *uuid.UUID { return d.resolution }

// ReadReportingDevice returns a zero device for an ineligible or ambiguous link.
func ReadReportingDevice(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (ReportingDevice, error) {
	d := ReportingDevice{Enrolment: enrolment}
	// The evaluation clock advances even when authority has not changed. Use
	// the correlation epoch for automatic transitions and the durable resolution
	// ID for an explicit decision, without treating either as live verification.
	err := tx.QueryRow(ctx, `SELECT a.id, c.id, COALESCE(c.authority_epoch,c.id),
 (SELECT r.id FROM mdm_correlation_resolutions r WHERE r.device_channel_id=c.device_channel_id
  ORDER BY r.created_at DESC,r.id DESC LIMIT 1)
 FROM mdm_enrolments e
 JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status='verified'
 JOIN managed_endpoints a ON a.id=c.agent_device_id AND a.status='active' AND a.platform='macos'
 WHERE e.id=$1 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
 WHERE other.agent_device_id=a.id AND other.id<>c.id AND other.status IN ('high','verified'))`, enrolment).
		Scan(&d.ID, &d.Correlation, &d.correlationEpoch, &d.resolution)
	if errors.Is(err, pgx.ErrNoRows) {
		return ReportingDevice{}, nil
	}
	if err != nil {
		return ReportingDevice{}, err
	}
	reason, generation, err := CatalogueEligibility(ctx, tx, enrolment)
	if err != nil || reason != "" {
		return ReportingDevice{}, err
	}
	d.Generation = generation
	return d, nil
}

// ResolveReportingScope grants collection only for standing native intent with a selected approved revision. An
// unassigned upload, a self-service offer and a bare installer never grant a
// collection scope. Include group revisions and promotion events so removing
// and re-adding a target, or returning to an older release, cannot reuse it.
func ResolveReportingScope(ctx context.Context, tx pgx.Tx, d ReportingDevice, item uuid.UUID, patcher PatcherReportingGrant) (ReportingScope, []byte, error) {
	var out ReportingScope
	rows, err := tx.Query(ctx, `SELECT a.id, COALESCE(g.current_revision,0), COALESCE(a.revision_id,i.active_revision_id),
 CASE WHEN a.revision_id IS NULL THEN (SELECT p.id FROM mdm_package_catalogue_promotions p
 WHERE p.item_id=i.id ORDER BY p.promoted_at DESC,p.id DESC LIMIT 1) END
 FROM mdm_package_catalogue_assignments a JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 LEFT JOIN device_groups g ON g.id=a.group_id
 WHERE `+EffectiveAssignmentSQL+` AND `+StandingCatalogueCoverage+` ORDER BY a.id`, item, d.Enrolment)
	if err != nil {
		return out, nil, err
	}
	type match struct {
		Assignment    uuid.UUID
		GroupRevision int64
		Revision      *uuid.UUID
		Promotion     *uuid.UUID
	}
	matches, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (match, error) {
		var m match
		err := r.Scan(&m.Assignment, &m.GroupRevision, &m.Revision, &m.Promotion)
		return m, err
	})
	if err != nil || (len(matches) > 0 && patcher.ItemID != uuid.Nil) || (len(matches) == 0 && patcher.ItemID == uuid.Nil) {
		return out, nil, err
	}
	var bundle string
	err = tx.QueryRow(ctx, `SELECT target_bundle_identifier FROM mdm_package_catalogue_items target
 WHERE target.id=$1 AND NOT EXISTS (`+LivePatcherTitleClaimsSQL+`
 AND claim.enrolment_id=$2 AND lower(item.target_bundle_identifier)=lower(target.target_bundle_identifier)
 AND NOT (claim.item_id=$3 AND claim.state='active' AND claim.authentication_generation=$4))`, item, d.Enrolment, patcher.ItemID, d.Generation).Scan(&bundle)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil, nil
	}
	if err != nil {
		return out, nil, err
	}
	out.ItemID, out.BundleIdentifier = item, bundle
	if patcher.ItemID != uuid.Nil {
		if patcher.BundleIdentifier != bundle {
			return ReportingScope{}, nil, nil
		}
		out.Kind, out.TargetVersion = ReportPatcher, patcher.TargetVersion
		out.ExpectedPatcherRelease, out.PatcherLabel = patcher.Release, patcher.Label
	} else {
		revision := matches[0].Revision
		for _, m := range matches {
			if revision == nil || m.Revision == nil || *revision != *m.Revision {
				return ReportingScope{}, nil, nil
			}
		}
		err = tx.QueryRow(ctx, `SELECT target_version FROM mdm_package_catalogue_revisions WHERE item_id=$1 AND id=$2 AND approved_at IS NOT NULL AND retired_at IS NULL`, item, *revision).Scan(&out.TargetVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			return ReportingScope{}, nil, nil
		}
		if err != nil {
			return ReportingScope{}, nil, err
		}
		out.Kind = ReportPendingApp
	}
	binding, err := json.Marshal(struct {
		Device, Enrolment, Generation, Correlation, CorrelationEpoch uuid.UUID
		Resolution                                                   *uuid.UUID
		Scope                                                        ReportingScope
		Matches                                                      []match
		PatcherEpoch                                                 uuid.UUID
	}{d.ID, d.Enrolment, d.Generation, d.Correlation, d.correlationEpoch, d.resolution, out, matches, patcher.Epoch})
	if err != nil {
		return ReportingScope{}, nil, err
	}
	digest := sha256.Sum256(binding)
	return out, digest[:], nil
}

// ReportsPatcherTitle says whether a stored report's binding is still the one
// that the Mac would be asked under for this title. It issues no scope.
func ReportsPatcherTitle(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, grant PatcherReportingGrant, stored []byte) (bool, error) {
	d, err := ReadReportingDevice(ctx, tx, enrolment)
	if err != nil || d.ID == uuid.Nil {
		return false, err
	}
	_, binding, err := ResolveReportingScope(ctx, tx, d, grant.ItemID, grant)
	return err == nil && binding != nil && bytes.Equal(stored, binding), err
}

// EffectiveAssignmentSQL excludes withdrawn assignments and retired releases.
const EffectiveAssignmentSQL = `a.withdrawn_at IS NULL AND EXISTS (
 SELECT 1 FROM mdm_package_catalogue_items live_item WHERE live_item.id=a.item_id AND live_item.retired_at IS NULL
 AND (a.revision_id IS NULL OR EXISTS (SELECT 1 FROM mdm_package_catalogue_revisions live_revision
  WHERE live_revision.item_id=a.item_id AND live_revision.id=a.revision_id AND live_revision.retired_at IS NULL)))`

// PendingAppState resolves the binding again on every poll. A receipt for
// another assignment, generation or promotion cannot release this update.
func PendingAppState(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, now time.Time) (string, error) {
	d, err := ReadReportingDevice(ctx, tx, enrolment)
	if err != nil || d.ID == uuid.Nil {
		return "", err
	}
	_, binding, err := ResolveReportingScope(ctx, tx, d, item, PatcherReportingGrant{})
	if err != nil || binding == nil {
		return "", err
	}
	var fact string
	err = tx.QueryRow(ctx, `SELECT fact FROM mdm_app_reporting
 WHERE enrolment_id=$1 AND item_id=$2 AND binding=$3 AND NOT ambiguous AND fact IS NOT NULL
 AND sampled_at<=$4 AND observed_at>=$5`, enrolment, item, binding, now, now.Add(-PendingAppReportAge)).Scan(&fact)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return fact, err
}

// HoldPendingUpdate rechecks the process just before sending. Leave a
// deferred command queued so a later observation or deadline can release it.
func HoldPendingUpdate(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string, now time.Time) (bool, error) {
	var item uuid.UUID
	err := tx.QueryRow(ctx, `SELECT a.item_id FROM mdm_enterprise_application_deliveries d
 JOIN mdm_package_catalogue_delivery_attempts a ON a.delivery_id=d.id
 WHERE d.enrolment_id=$1 AND d.command_uuid=$2 AND a.update_deadline_at>$3`, enrolment, commandUUID, now).Scan(&item)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	fact, err := PendingAppState(ctx, tx, item, enrolment, now)
	return fact != string(appobservation.PendingAppRunningStateV1NotRunning), err
}
