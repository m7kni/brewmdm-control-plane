package appsbooks

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Async completion and grace: https://developer.apple.com/documentation/devicemanagement/managing-assets
// Incremental notifications: https://developer.apple.com/documentation/devicemanagement/subscribing-to-notifications
type Operation string

const (
	Associate    Operation = "ASSOCIATE"
	Disassociate Operation = "DISASSOCIATE"
)

func (o Operation) valid() bool { return o == Associate || o == Disassociate }

// RegisterUnitTx accepts a credential-free, already provisioned ownership claim.
// Authorization and transaction custody belong to the caller; it cannot replace
// the claim on an existing library. Tokens stay in the injected credential store.
func RegisterUnitTx(ctx context.Context, tx pgx.Tx, unit Unit) error {
	return registerUnitTx(ctx, tx, unit, "")
}

func registerUnitTx(ctx context.Context, tx pgx.Tx, unit Unit, displayName string) error {
	id, err := canonicalid.Read(unit.ID)
	if err != nil || !unit.MdmInfo.valid() || unit.UID == "" {
		return ErrInvalid
	}
	// The local label extends the stored JSON only. It is not an ownership
	// field and must not be sent to Apple or included in a custody binding.
	raw, _ := json.Marshal(struct {
		MdmInfo
		DisplayName string `json:"displayName,omitempty"`
	}{unit.MdmInfo, displayName})
	_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,$2,$3) ON CONFLICT (id) DO NOTHING`, id, unit.UID, raw)
	if err != nil {
		return err
	}
	current, err := lockUnit(ctx, tx, id)
	if err != nil {
		return err
	}
	if current.UID != unit.UID || current.MdmInfo != unit.MdmInfo {
		return ErrOwnership
	}
	return nil
}
func lockUnit(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Unit, error) {
	var unit Unit
	var raw []byte
	if tx == nil || id == uuid.Nil {
		return unit, ErrInvalid
	}
	err := tx.QueryRow(ctx, `SELECT id::text,library_uid,mdm_info FROM mdm_apps_books_units WHERE id=$1 FOR UPDATE`, id).Scan(&unit.ID, &unit.UID, &raw)
	if err != nil {
		return Unit{}, err
	}
	if json.Unmarshal(raw, &unit.MdmInfo) != nil || !unit.MdmInfo.valid() {
		return Unit{}, ErrOwnership
	}
	return unit, nil
}

// PrepareTx reserves every requested asset+serial before the network submission.
// A prepared request is deliberately not automatically retried after a crash:
// reconciling an uncertain upstream outcome is required before releasing it.
// The caller commits preparation before calling Apple, then records eventId in a
// second transaction. No remote call or independent commit occurs in this file.
func PrepareTx(ctx context.Context, tx pgx.Tx, unitID, jobID uuid.UUID, operation Operation, assignments []Assignment) error {
	if jobID == uuid.Nil || !operation.valid() || len(assignments) == 0 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	serials := make([]string, 0, len(assignments))
	for _, a := range assignments {
		if !a.valid() || seen[a.key()] {
			return ErrInvalid
		}
		seen[a.key()] = true
		serials = append(serials, a.SerialNumber)
	}
	if _, err := lockUnit(ctx, tx, unitID); err != nil {
		return err
	}
	if err := mdm.LockAppLicenceReservations(ctx, tx, serials); err != nil {
		return err
	}
	for _, a := range assignments {
		var pending bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_job_assignments target JOIN mdm_apps_books_jobs job ON job.id=target.job_id WHERE target.unit_id=$1 AND target.adam_id=$2 AND target.pricing_param=$3 AND target.serial_number=$4 AND job.state IN ('prepared','pending'))`, unitID, a.AdamID, a.PricingParam, a.SerialNumber).Scan(&pending)
		if err != nil {
			return err
		}
		if pending {
			return ErrConflict
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state) VALUES($1,$2,$3,'prepared')`, jobID, unitID, string(operation)); err != nil {
		return err
	}
	for _, a := range assignments {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_job_assignments(job_id,unit_id,adam_id,pricing_param,serial_number) VALUES($1,$2,$3,$4,$5)`, jobID, unitID, a.AdamID, a.PricingParam, a.SerialNumber); err != nil {
			return err
		}
	}
	return nil
}

type PreparedReleaseReason string

const (
	NotSent  PreparedReleaseReason = "not-sent"
	Rejected PreparedReleaseReason = "rejected"
)

// ReleasePreparedTx records a definite no-submission outcome. Its trusted caller
// must prove the request was never sent or explicitly rejected without creating
// an event. ErrUpstream alone is NOT that proof: network errors and server errors
// can leave an uncertain outcome. Such requests remain reserved for reconciliation.
// This method never retries, grants a licence, or releases an accepted event.
func ReleasePreparedTx(ctx context.Context, tx pgx.Tx, unitID, jobID uuid.UUID, reason PreparedReleaseReason) error {
	if jobID == uuid.Nil || (reason != NotSent && reason != Rejected) {
		return ErrInvalid
	}
	if _, err := lockUnit(ctx, tx, unitID); err != nil {
		return err
	}
	var state string
	var recorded *string
	if err := tx.QueryRow(ctx, `SELECT state,release_reason FROM mdm_apps_books_jobs WHERE id=$1 AND unit_id=$2 FOR UPDATE`, jobID, unitID).Scan(&state, &recorded); err != nil {
		return err
	}
	if state == "abandoned" && recorded != nil && *recorded == string(reason) {
		return nil
	}
	if state != "prepared" {
		return ErrConflict
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_apps_books_jobs SET state='abandoned',release_reason=$3,completed_at=clock_timestamp() WHERE id=$1 AND unit_id=$2`, jobID, unitID, string(reason))
	return err
}

func RecordAcceptedTx(ctx context.Context, tx pgx.Tx, unitID, jobID uuid.UUID, raw []byte) error {
	unit, err := lockUnit(ctx, tx, unitID)
	if err != nil {
		return err
	}
	if err = unit.check(raw); err != nil {
		return err
	}
	var response struct {
		EventID string `json:"eventId"`
	}
	if !catalogueUniqueJSON(raw) || json.Unmarshal(raw, &response) != nil || response.EventID == "" {
		return ErrInvalid
	}
	var state string
	var event *string
	if err = tx.QueryRow(ctx, `SELECT state,event_id FROM mdm_apps_books_jobs WHERE id=$1 AND unit_id=$2 FOR UPDATE`, jobID, unitID).Scan(&state, &event); err != nil {
		return err
	}
	if event != nil {
		if *event == response.EventID {
			return nil
		}
		return ErrConflict
	}
	if state != "prepared" {
		return ErrConflict
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_jobs SET state='pending',event_id=$3,accepted_at=clock_timestamp() WHERE id=$1 AND unit_id=$2`, jobID, unitID, response.EventID)
	return err
}

type Notification struct {
	ID           string `json:"notificationId"`
	Type         string `json:"notificationType"`
	UID          string `json:"uId"`
	Notification struct {
		EventID     string       `json:"eventId"`
		Result      string       `json:"result"`
		Type        Operation    `json:"type"`
		Assignments []Assignment `json:"assignments"`
	} `json:"notification"`
}

// ApplyNotificationTx verifies the separate webhook secret, the library and
// event/operation/assignment tuple before writing. Actual notifications have no
// mdmInfo envelope; the authenticated library binding is their ownership proof.
// Deduplication and assignment effects share the caller's transaction.
func ApplyNotificationTx(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, providedToken, expectedToken, raw []byte) error {
	if !validWebhookToken(providedToken, expectedToken) {
		return ErrOwnership
	}
	return applyAuthenticatedNotificationTx(ctx, tx, unitID, raw)
}

// The caller must hold either the explicit shared-secret check above or the
// locked eligibility proof in ApplyWebhookProof. No public route calls this.
func applyAuthenticatedNotificationTx(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, raw []byte) error {
	if len(raw) > limits.ResponseBytes {
		return ErrInvalid
	}
	var notice Notification
	if json.Unmarshal(raw, &notice) != nil || notice.ID == "" || notice.Type != "ASSET_MANAGEMENT" || notice.Notification.Result != "SUCCESS" || notice.Notification.EventID == "" || !notice.Notification.Type.valid() || len(notice.Notification.Assignments) == 0 {
		return ErrInvalid
	}
	unit, err := lockUnit(ctx, tx, unitID)
	if err != nil {
		return err
	}
	if notice.UID != unit.UID {
		return ErrOwnership
	}
	digest := sha256.Sum256(raw)
	var previous []byte
	err = tx.QueryRow(ctx, `SELECT body_sha256 FROM mdm_apps_books_notifications WHERE unit_id=$1 AND notification_id=$2`, unitID, notice.ID).Scan(&previous)
	if err == nil {
		if string(previous) != string(digest[:]) {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	job, operation, state, err := findEvent(ctx, tx, unitID, notice.Notification.EventID)
	if err != nil {
		return err
	}
	if operation != notice.Notification.Type {
		return ErrConflict
	}
	// Validate the full batch before applying any assignment. Even callers that
	// mistakenly commit after a validation error cannot retain half a notice.
	seen := map[string]bool{}
	for _, a := range notice.Notification.Assignments {
		if !a.valid() || seen[a.key()] {
			return ErrInvalid
		}
		seen[a.key()] = true
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_job_assignments WHERE job_id=$1 AND adam_id=$2 AND pricing_param=$3 AND serial_number=$4)`, job, a.AdamID, a.PricingParam, a.SerialNumber).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrConflict
		}
	}
	if state == "prepared" {
		return ErrConflict
	}
	if state == "pending" {
		for _, a := range notice.Notification.Assignments {
			if err = confirmAssignment(ctx, tx, unitID, job, operation, a); err != nil {
				return err
			}
		}
		if err = finishJob(ctx, tx, job); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_notifications(unit_id,notification_id,body_sha256) VALUES($1,$2,$3)`, unitID, notice.ID, digest[:])
	return err
}
func findEvent(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, eventID string) (uuid.UUID, Operation, string, error) {
	var id uuid.UUID
	var operation Operation
	var state string
	err := tx.QueryRow(ctx, `SELECT id,operation,state FROM mdm_apps_books_jobs WHERE unit_id=$1 AND event_id=$2 FOR UPDATE`, unitID, eventID).Scan(&id, &operation, &state)
	return id, operation, state, err
}
func confirmAssignment(ctx context.Context, tx pgx.Tx, unitID, job uuid.UUID, operation Operation, a Assignment) error {
	result, err := tx.Exec(ctx, `UPDATE mdm_apps_books_job_assignments SET state='succeeded' WHERE job_id=$1 AND adam_id=$2 AND pricing_param=$3 AND serial_number=$4 AND state='pending'`, job, a.AdamID, a.PricingParam, a.SerialNumber)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return nil
	}
	assigned := operation == Associate
	_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_assignments(unit_id,adam_id,pricing_param,serial_number,assigned,confirmed_by_job_id,confirmed_at,unassigned_at,grace_until)
 VALUES($1,$2,$3,$4,$5,$6,transaction_timestamp(),CASE WHEN $5 THEN NULL ELSE transaction_timestamp() END,CASE WHEN $5 THEN NULL ELSE transaction_timestamp()+make_interval(secs=>$7) END)
 ON CONFLICT (unit_id,adam_id,pricing_param,serial_number) DO UPDATE SET assigned=excluded.assigned,uncertain=false,confirmed_by_job_id=excluded.confirmed_by_job_id,confirmed_at=excluded.confirmed_at,unassigned_at=excluded.unassigned_at,grace_until=excluded.grace_until`, unitID, a.AdamID, a.PricingParam, a.SerialNumber, assigned, job, float64(limits.UnassignedGraceDays)*(24*time.Hour).Seconds())
	return err
}
func finishJob(ctx context.Context, tx pgx.Tx, job uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_apps_books_jobs SET state='complete',completed_at=clock_timestamp() WHERE id=$1 AND state='pending' AND NOT EXISTS(SELECT 1 FROM mdm_apps_books_job_assignments WHERE job_id=$1 AND state<>'succeeded')`, job)
	return err
}

// ApplyStatusTx reconciles missed notifications from an owned authenticated
// status response. COMPLETE is accepted only when the full request count matches
// and no failures are present. PENDING/failed responses never authorize install.
func ApplyStatusTx(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, eventID string, raw []byte) error {
	unit, err := lockUnit(ctx, tx, unitID)
	if err != nil {
		return err
	}
	if err = unit.check(raw); err != nil {
		return err
	}
	var response struct {
		State     string            `json:"eventStatus"`
		Operation Operation         `json:"eventType"`
		Completed *int              `json:"numCompleted"`
		Requested *int              `json:"numRequested"`
		Failures  []json.RawMessage `json:"failures"`
	}
	if !catalogueUniqueJSON(raw) || json.Unmarshal(raw, &response) != nil || response.Completed == nil || response.Requested == nil || *response.Completed < 0 || *response.Requested <= 0 || *response.Completed > *response.Requested {
		return ErrInvalid
	}
	job, operation, state, err := findEvent(ctx, tx, unitID, eventID)
	if err != nil {
		return err
	}
	if operation != response.Operation {
		return ErrConflict
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_apps_books_job_assignments WHERE job_id=$1`, job).Scan(&count); err != nil {
		return err
	}
	if count != *response.Requested {
		return ErrConflict
	}
	switch response.State {
	case "PENDING":
		return nil
	case "FAILED":
		if state != "pending" {
			return nil
		}
		if count == 1 && operation == Associate && *response.Completed == 0 {
			if err := markRetryableAssociationFailure(ctx, tx, job, response.Failures); err != nil {
				return err
			}
		}
		// Overall FAILED may still contain successful unreported tasks. Invalidate
		// old licence authority for unresolved pairs until an explicit subsequent
		// reconciliation proves them; retaining the previous assigned bit alone
		// would authorize a device whose disassociation might actually have worked.
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_assignments current SET uncertain=true FROM mdm_apps_books_job_assignments target WHERE target.job_id=$1 AND target.state='pending' AND current.unit_id=target.unit_id AND current.adam_id=target.adam_id AND current.pricing_param=target.pricing_param AND current.serial_number=target.serial_number`, job); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_jobs SET state='failed',completed_at=clock_timestamp() WHERE id=$1`, job)
		return err
	case "COMPLETE":
		if *response.Completed != count || len(response.Failures) != 0 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if state != "pending" {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT adam_id,pricing_param,serial_number FROM mdm_apps_books_job_assignments WHERE job_id=$1 ORDER BY adam_id,pricing_param,serial_number`, job)
	if err != nil {
		return err
	}
	var assignments []Assignment
	for rows.Next() {
		var a Assignment
		if err = rows.Scan(&a.AdamID, &a.PricingParam, &a.SerialNumber); err != nil {
			rows.Close()
			return err
		}
		assignments = append(assignments, a)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, a := range assignments {
		if err = confirmAssignment(ctx, tx, unitID, job, operation, a); err != nil {
			return err
		}
	}
	return finishJob(ctx, tx, job)
}

// An event-wide error, a mismatched price or an omitted holder is not proof
// that an exact request can be retried. See Apple's Handling Error Responses.
func markRetryableAssociationFailure(ctx context.Context, tx pgx.Tx, job uuid.UUID, failures []json.RawMessage) error {
	if len(failures) != 1 {
		return nil
	}
	var failure struct {
		Number int `json:"errorNumber"`
		Info   struct {
			Assets  []Asset  `json:"assets"`
			Serials []string `json:"serialNumbers"`
			Users   []string `json:"clientUserIds"`
		} `json:"errorInfo"`
	}
	if json.Unmarshal(failures[0], &failure) != nil || len(failure.Info.Assets) != 1 || len(failure.Info.Serials)+len(failure.Info.Users) != 1 {
		return nil
	}
	holder := slices.Concat(failure.Info.Serials, failure.Info.Users)[0]
	switch failure.Number {
	case 9644, 9709: // Apple reports maintenance or insufficient licences.
		asset := failure.Info.Assets[0]
		_, err := tx.Exec(ctx, `UPDATE mdm_apps_books_job_assignments SET state='failed'
 WHERE job_id=$1 AND adam_id=$2 AND pricing_param=$3 AND serial_number=$4 AND state='pending'`, job, asset.AdamID, asset.PricingParam, holder)
		return err
	default:
		return nil
	}
}

type Licence struct {
	Assigned     bool       `json:"assigned"`
	Uncertain    bool       `json:"uncertain"`
	ConfirmedAt  time.Time  `json:"confirmedAt"`
	UnassignedAt *time.Time `json:"unassignedAt"`
	GraceUntil   *time.Time `json:"graceUntil"`
}

// ReadLicenceTx returns no row while submission is merely accepted. It never
// asserts that an app is installed or removed. UnassignedAt is the first local
// confirmation, not Apple's event time. GraceUntil is therefore an upper bound
// on Apple's cutoff: notification delay means usability inside it is uncertain.
func ReadLicenceTx(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, a Assignment) (Licence, error) {
	var licence Licence
	var unassigned, grace pgtype.Timestamptz
	err := tx.QueryRow(ctx, `SELECT assigned AND NOT uncertain,uncertain,confirmed_at,unassigned_at,grace_until FROM mdm_apps_books_assignments WHERE unit_id=$1 AND adam_id=$2 AND pricing_param=$3 AND serial_number=$4`, unitID, a.AdamID, a.PricingParam, a.SerialNumber).Scan(&licence.Assigned, &licence.Uncertain, &licence.ConfirmedAt, &unassigned, &grace)
	if unassigned.Valid {
		licence.UnassignedAt = &unassigned.Time
	}
	if grace.Valid {
		licence.GraceUntil = &grace.Time
	}
	return licence, err
}
func (l Licence) StateAt(now time.Time) string {
	if l.Uncertain {
		return "unknown"
	}
	if l.Assigned {
		return "assigned"
	}
	if l.GraceUntil == nil {
		return "unknown"
	}
	if now.Before(*l.GraceUntil) {
		return "unassigned-grace-uncertain"
	}
	return "unassigned-unusable"
}
