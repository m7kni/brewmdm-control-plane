package appsbooks

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var ErrDeviceLicenceAsset = errors.New("asset is not qualified for device licence assignment")

// licencePlatforms are the Apple platforms whose devices the licence plan
// serves: iPhone and iPad report iOS, Macs report macOS. Apple names an asset's
// platforms in supportedPlatforms on each catalogue row.
var licencePlatforms = []string{"iOS", "macOS"}

// licenceAssetSQL qualifies an asset for device licences on any of the platforms
// in $5: a recorded, device-assignable, revocable app that supports one of them.
const licenceAssetSQL = `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id
 WHERE o.unit_id=$1 AND r.adam_id=$2 AND r.pricing_param=$3 AND r.product_type='App'
 AND r.device_assignable IS TRUE AND r.revocable IS TRUE AND r.supported_platforms && $5::text[]
 AND o.latest_attempt_outcome='recorded' AND o.latest_attempt_at BETWEEN $4 AND clock_timestamp())`

// writeLicencePlan reports whether the effective allocation setting changed.
func writeLicencePlan(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, enabled bool) (bool, error) {
	if !enabled {
		result, err := tx.Exec(ctx, `UPDATE mdm_apps_books_licence_plans SET enabled=false WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND enabled`, unit, asset.AdamID, asset.PricingParam)
		return result.RowsAffected() == 1, err
	}
	adam, err := strconv.ParseInt(asset.AdamID, 10, 64)
	if err != nil || adam <= 0 || strconv.FormatInt(adam, 10) != asset.AdamID {
		return false, ErrDeviceLicenceAsset
	}
	var eligible bool
	if err := tx.QueryRow(ctx, licenceAssetSQL, unit, asset.AdamID, asset.PricingParam, time.Time{}, licencePlatforms).Scan(&eligible); err != nil {
		return false, err
	}
	if !eligible {
		return false, ErrDeviceLicenceAsset
	}
	result, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_licence_plans(unit_id,adam_id,pricing_param,enabled) VALUES($1,$2,$3,true)
 ON CONFLICT (unit_id,adam_id,pricing_param) DO UPDATE SET enabled=true WHERE NOT mdm_apps_books_licence_plans.enabled`, unit, asset.AdamID, asset.PricingParam)
	return result.RowsAffected() == 1, err
}

// Use the same current group revisions and verified correlation paths as the
// assignment read. Groups opt in through the plan; assigning an exact device
// opts in only that enrolment. UNION gives overlaps one licence target.
const currentLicenceMembers = `SELECT p.unit_id,p.adam_id,p.pricing_param,m.enrolment_id
 FROM mdm_apps_books_licence_plans p CROSS JOIN LATERAL (
 WITH groups AS (
  SELECT g.id,g.current_revision FROM mdm_apps_books_group_assignments a JOIN device_groups g ON g.id=a.group_id
  WHERE (a.unit_id,a.adam_id,a.pricing_param)=(p.unit_id,p.adam_id,p.pricing_param) AND a.removed_at IS NULL
 ) ` + assignmentMembersSQL + `
 ) m JOIN mdm_enrolments e ON e.id=m.enrolment_id
 WHERE p.enabled AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 UNION
 SELECT a.unit_id,a.adam_id,a.pricing_param,a.enrolment_id
 FROM mdm_apps_books_enrolment_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id
 JOIN mdm_apps_books_licence_plans p USING (unit_id,adam_id,pricing_param)
 WHERE a.removed_at IS NULL AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL`

// currentLicenceHolders names who would hold each current member's licence: the
// device by its serial or, on a User Enrolment, which has no serial, the user
// registered for its Managed Apple Account (null until there is one). Two
// devices of one person share a holder, so they share a licence.
const currentLicenceHolders = `SELECT m.unit_id,m.adam_id,m.pricing_param,m.enrolment_id,
 CASE WHEN e.enrolment_type='device' THEN d.serial_number ELSE u.id::text END AS holder
 FROM (` + currentLicenceMembers + `) m JOIN mdm_enrolments e ON e.id=m.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 LEFT JOIN mdm_apps_books_users u ON u.unit_id=m.unit_id AND e.enrolment_type='user-enrollment-device' AND u.account=` + managedAccountSQL + `
 WHERE e.enrolment_type IN ('device','user-enrollment-device')`

type licenceKey struct {
	unit      uuid.UUID
	asset     Asset
	enrolment uuid.UUID
}

type licenceTarget struct {
	licenceKey
	serial, outcome string
	job, owned      *uuid.UUID
	attempts, polls int
}

func (t *licenceTarget) save(ctx context.Context, tx pgx.Tx, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_licence_targets (unit_id,adam_id,pricing_param,enrolment_id,serial_number,job_id,owned_job_id,attempts,polls,outcome,next_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT (unit_id,adam_id,pricing_param,enrolment_id) DO UPDATE SET serial_number=excluded.serial_number,job_id=excluded.job_id,
 owned_job_id=excluded.owned_job_id,attempts=excluded.attempts,polls=excluded.polls,outcome=excluded.outcome,next_at=excluded.next_at`,
		t.unit, t.asset.AdamID, t.asset.PricingParam, t.enrolment, t.serial, t.job, t.owned, t.attempts, t.polls, t.outcome, now.Add(CatalogueRefreshInterval()))
	return err
}

func (t *licenceTarget) assignment() Assignment {
	return Assignment{AdamID: t.asset.AdamID, PricingParam: t.asset.PricingParam, SerialNumber: t.serial}
}

// Read the issued right and authenticated device, not a caller's platform or
// serial. A User Enrolment (userLicenceHolder serves those), shared serial or absent installation right is not
// a target. iPhone, iPad and Mac device enrolments are; the platform returned is
// the one the asset must support (iOS or macOS).
func licenceSerial(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (serial, platform, blocker string, err error) {
	var channel string
	var rights int64
	err = tx.QueryRow(ctx, `SELECT d.serial_number,d.device_channel_id,r.rights_mask
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 AND d.authentication_generation IS NOT NULL AND NULLIF(d.serial_number,'') IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_devices other JOIN mdm_enrolments active USING(device_channel_id)
 WHERE other.device_channel_id<>d.device_channel_id AND other.serial_number=d.serial_number
 AND active.enabled AND NOT active.checked_out AND active.enrolment_type='device' AND active.user_channel_id IS NULL)`, enrolment).Scan(&serial, &channel, &rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "device-ineligible", nil
	}
	if err != nil {
		return "", "", "", err
	}
	if err := mdm.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdm.ErrEnrolmentRetired) {
		return "", "", "device-ineligible", nil
	} else if err != nil {
		return "", "", "", err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "device-ineligible", nil
	}
	if err != nil {
		return "", "", "", err
	}
	if !slices.Contains(licencePlatforms, target.OS) || schema.Validate(schema.FamilyCommand, string(InstallApplication), target) != nil {
		return "", "", "device-ineligible", nil
	}
	right, err := schema.RequiredAccessRight(string(InstallApplication), target)
	if err != nil || schema.CheckAccessRight(rights, right) != nil {
		return "", "", "install-right-missing", nil
	}
	return serial, target.OS, "", nil
}
