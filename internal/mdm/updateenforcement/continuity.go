package updateenforcement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var (
	ErrAcknowledgement          = errors.New("exact update deadline acknowledgement required")
	ErrAcknowledgementForbidden = errors.New("update deadline acknowledgement requires a live Owner or Admin mutation session")
	ErrContinuityUnreadable     = errors.New("update deadline continuity cannot be read")
)

// Extension names one current obligation, not a declaration or a blanket bypass.
// Version is numerically normalized; the deadlines are device-local wall clocks.
type Extension struct {
	EnrolmentID string `json:"enrolmentId"`
	Version     string `json:"version"`
	Before      string `json:"beforeDeadline"`
	After       string `json:"afterDeadline"`
}
type Acknowledgement struct {
	Extension
	Reason              string `json:"reason"`
	MutationFingerprint string `json:"mutationFingerprint"`
}
type Conflict struct {
	Required            []Extension `json:"required"`
	MutationFingerprint string      `json:"mutationFingerprint"`
}

func (e *Conflict) Error() string { return ErrAcknowledgement.Error() }
func (e *Conflict) Unwrap() error { return ErrAcknowledgement }

// Fingerprint binds an acknowledgement to the concrete operation, including
// its idempotency identity. Callers supply the operation's typed canonical input,
// never an attacker-provided digest in place of the operation.
func Fingerprint(operation any) string {
	raw, err := json.Marshal(operation)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(append([]byte("brewmdm.update-deadline-mutation/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func NormalizedVersion(version string) string {
	parts := strings.Split(version, ".")
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".")
}

type Policy struct {
	EnrolmentID string
	Source      string
	Payload     json.RawMessage
}
type Floor struct {
	EnrolmentID string
	Version     string
	Deadline    string
}
type State struct {
	Policies []Policy
	Floors   []Floor
}
type Plan struct {
	Required []Extension
	Floors   []Floor
	// Include the post-mutation policies when proving future readability:
	// new lifetime floors are persisted only after the ordinary post-state read.
	policyBytes uint64
}

// Read observes both accepted cohort desired state and ordinary assignments.
// Exact cohort materialisations are represented by their desired grant, not a
// second native obligation. A native revision no longer matching its receipt
// remains an independent claimant. A current receipt whose assignment was
// edited or removed by the operator no longer represents its stale desired
// payload as a second live enforcement. A newer accepted grant does. No
// historical floor is deleted on withdrawal.
// The mutating caller must already hold the enrolment target mutation scope.
func Read(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (State, error) {
	var state State
	if len(ids) == 0 {
		return state, nil
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return state, err
	}
	if uint64(len(ids)) > limits.Targets {
		return state, ErrContinuityUnreadable
	}
	var payloadBytes uint64
	rows, err := tx.Query(ctx, `SELECT a.enrolment_id::text,'native/'||d.id::text,r.payload
 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id
 LEFT JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 WHERE a.enrolment_id=ANY($1::uuid[]) AND d.declaration_type=$2
 AND NOT EXISTS(SELECT 1 FROM mdm_cohort_target_heads h JOIN mdm_cohort_native_receipts n ON n.id=h.native_receipt_id
 WHERE h.enrolment_id=a.enrolment_id AND n.assignment_id=a.id AND n.declaration_revision_id=d.current_revision_id)
 UNION ALL
 SELECT h.enrolment_id::text,'cohort/'||h.workload_id::text,r.body->'declarationPayload'
 FROM mdm_cohort_target_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.effective_revision_id
 WHERE h.enrolment_id=ANY($1::uuid[]) AND h.desired_present AND r.body->>'declarationType'=$2
 AND NOT EXISTS(SELECT 1 FROM mdm_cohort_native_receipts n WHERE n.id=h.native_receipt_id
 AND n.outbox_id=h.authority_outbox_id AND n.assignment_id IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id
 WHERE a.id=n.assignment_id AND d.current_revision_id=n.declaration_revision_id))
 ORDER BY 1,2`, ids, DeclarationType)
	if err != nil {
		return state, err
	}
	for rows.Next() {
		var p Policy
		if err = rows.Scan(&p.EnrolmentID, &p.Source, &p.Payload); err != nil {
			rows.Close()
			return state, err
		}
		payloadBytes += uint64(len(p.Payload))
		if payloadBytes > limits.ResponseBytes {
			rows.Close()
			return state, ErrContinuityUnreadable
		}
		state.Policies = append(state.Policies, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return state, err
	}
	rows, err = tx.Query(ctx, `SELECT enrolment_id::text,os_version,local_deadline FROM mdm_update_deadline_floors WHERE enrolment_id=ANY($1::uuid[]) ORDER BY enrolment_id,os_version`, ids)
	if err != nil {
		return state, err
	}
	defer rows.Close()
	for rows.Next() {
		var f Floor
		if err = rows.Scan(&f.EnrolmentID, &f.Version, &f.Deadline); err != nil {
			return state, err
		}
		payloadBytes += floorReadBytes(f)
		if payloadBytes > limits.ResponseBytes {
			return state, ErrContinuityUnreadable
		}
		state.Floors = append(state.Floors, f)
	}
	return state, rows.Err()
}

// CheckReadBudget applies Read's aggregate byte budget to a projected state, so
// a caller can refuse a mutation whose post-state Read would refuse.
func CheckReadBudget(state State) error {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	var used uint64
	for _, p := range state.Policies {
		used += uint64(len(p.Payload))
	}
	for _, f := range state.Floors {
		used += floorReadBytes(f)
	}
	if used > limits.ResponseBytes {
		return ErrContinuityUnreadable
	}
	return nil
}

func floorReadBytes(f Floor) uint64 {
	return uint64(len(f.EnrolmentID) + len(f.Version) + len(f.Deadline))
}

// The same byte budget governs a read and the full state that Commit would
// create. Historical cardinality has no independent limit: floors cannot be
// pruned, and a cohort rule bound says nothing about an enrolment's lifetime.
func checkPlanReadBudget(plan Plan) error {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	used := plan.policyBytes
	if used > limits.ResponseBytes {
		return ErrContinuityUnreadable
	}
	for _, f := range plan.Floors {
		size := floorReadBytes(f)
		if size > limits.ResponseBytes-used {
			return ErrContinuityUnreadable
		}
		used += size
	}
	return nil
}

func floorKey(enrolment, version string) string { return enrolment + "/" + version }
func policyKey(p Policy) string                 { return p.EnrolmentID + "/" + p.Source }
func (parser *Parser) minima(policies []Policy) (map[string]Floor, error) {
	result := map[string]Floor{}
	for _, p := range policies {
		e, err := parser.Parse(p.Payload)
		if err != nil {
			return nil, ErrContinuityUnreadable
		}
		v := NormalizedVersion(e.TargetOSVersion)
		k := floorKey(p.EnrolmentID, v)
		if f, ok := result[k]; !ok || e.TargetLocalDateTime < f.Deadline {
			result[k] = Floor{p.EnrolmentID, v, e.TargetLocalDateTime}
		}
	}
	return result, nil
}
func AddExtension(list []Extension, e Extension) []Extension {
	for _, x := range list {
		if x == e {
			return list
		}
	}
	return append(list, e)
}

// Compare preserves the historical floor even with no live enforcement. A
// supplemental add does not extend the floor while its earlier base stays live.
// In-place revisions additionally compare by OS version only, never by build.
func Compare(before, after State) (Plan, error) {
	return (*Parser)(nil).Compare(before, after)
}

// Compare is Compare through this operation's parse memo.
func (parser *Parser) Compare(before, after State) (Plan, error) {
	var plan Plan
	for _, p := range after.Policies {
		plan.policyBytes += uint64(len(p.Payload))
	}
	floors := map[string]Floor{}
	for _, f := range before.Floors {
		floors[floorKey(f.EnrolmentID, f.Version)] = f
	}
	// Unreadable legacy rows may be removed as the supported repair path. Any
	// unreadable row remaining after the operation fails closed.
	for _, p := range before.Policies {
		e, err := parser.Parse(p.Payload)
		if err != nil {
			continue
		}
		f := Floor{p.EnrolmentID, NormalizedVersion(e.TargetOSVersion), e.TargetLocalDateTime}
		k := floorKey(f.EnrolmentID, f.Version)
		if old, ok := floors[k]; !ok || f.Deadline < old.Deadline {
			floors[k] = f
		}
	}
	oldPolicies := map[string]Policy{}
	for _, p := range before.Policies {
		oldPolicies[policyKey(p)] = p
	}
	var readable []Policy
	for _, p := range after.Policies {
		if _, err := parser.Parse(p.Payload); err != nil {
			old, unchanged := oldPolicies[policyKey(p)]
			if unchanged && string(old.Payload) == string(p.Payload) || len(before.Policies) == 0 && len(before.Floors) == 0 {
				continue
			}
			return plan, ErrContinuityUnreadable
		}
		readable = append(readable, p)
	}
	next, err := parser.minima(readable)
	if err != nil {
		return plan, err
	}
	for _, p := range after.Policies {
		old, ok := oldPolicies[policyKey(p)]
		if !ok {
			continue
		}
		a, ea := parser.Parse(old.Payload)
		b, eb := parser.Parse(p.Payload)
		if ea != nil || eb != nil {
			if string(old.Payload) == string(p.Payload) {
				continue
			}
			return plan, ErrContinuityUnreadable
		}
		if Extends(a, b) {
			plan.Required = AddExtension(plan.Required, Extension{p.EnrolmentID, NormalizedVersion(a.TargetOSVersion), a.TargetLocalDateTime, b.TargetLocalDateTime})
		}
	}
	for k, f := range next {
		old, ok := floors[k]
		if ok && f.Deadline > old.Deadline {
			plan.Required = AddExtension(plan.Required, Extension{f.EnrolmentID, f.Version, old.Deadline, f.Deadline})
		}
		// Once the exact obligation is acknowledged, the new effective minimum is
		// the floor. A companion-only revision cannot raise an earlier live floor.
		floors[k] = f
	}
	keys := make([]string, 0, len(floors))
	for k := range floors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		plan.Floors = append(plan.Floors, floors[k])
	}
	sort.Slice(plan.Required, func(i, j int) bool { return Fingerprint(plan.Required[i]) < Fingerprint(plan.Required[j]) })
	if err := checkPlanReadBudget(plan); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// ValidateAcknowledgementInput bounds direct service callers as well as HTTP.
func ValidateAcknowledgementInput(acks []Acknowledgement) error {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	if uint64(len(acks)) > limits.Targets*limits.Workloads {
		return ErrAcknowledgement
	}
	var size uint64
	for _, a := range acks {
		before, eb := ParseLocalDateTime(a.Before)
		after, ea := ParseLocalDateTime(a.After)
		digest, ef := hex.DecodeString(a.MutationFingerprint)
		if !canonicalid.Valid(a.EnrolmentID) || !ValidVersion(a.Version) || NormalizedVersion(a.Version) != a.Version || eb != nil || ea != nil || after <= before || ef != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != a.MutationFingerprint || !utf8.ValidString(a.Reason) || strings.TrimSpace(a.Reason) == "" || uint64(len(a.Reason)) > limits.ReasonUTF8Bytes {
			return ErrAcknowledgement
		}
		size += uint64(len(a.EnrolmentID) + len(a.Version) + len(a.Before) + len(a.After) + len(a.Reason) + len(a.MutationFingerprint))
		if size > limits.RequestBytes {
			return ErrAcknowledgement
		}
	}
	return nil
}

func ValidateAcknowledgements(required []Extension, acks []Acknowledgement, fingerprint string) error {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	if ValidateAcknowledgementInput(acks) != nil || uint64(len(acks)) > limits.Targets*limits.Workloads || len(acks) != len(required) {
		return &Conflict{required, fingerprint}
	}
	matched := map[Extension]bool{}
	for _, a := range acks {
		found := false
		for _, e := range required {
			if e == a.Extension {
				found = true
				break
			}
		}
		if !found || matched[a.Extension] || a.MutationFingerprint != fingerprint || strings.TrimSpace(a.Reason) == "" || uint64(len(a.Reason)) > limits.ReasonUTF8Bytes {
			return &Conflict{required, fingerprint}
		}
		matched[a.Extension] = true
	}
	return nil
}
func RequireAcknowledgingActor(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	actor, ea := canonicalid.Read(session.UserID)
	sid, es := canonicalid.Read(session.ID)
	if ea != nil || es != nil {
		return ErrAcknowledgementForbidden
	}
	// The ordinary mutation-session predicate holds the user/session/credential
	// authority locks and retains the repository's existing freshness semantics.
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, actor, sid, now, authz.OperationsCreate); err != nil {
		return ErrAcknowledgementForbidden
	}
	return RequireAcknowledgingRole(ctx, tx, actor)
}

// RequireAcknowledgingRole refuses an actor whose current role is not Owner or
// Admin. It is the role half of RequireAcknowledgingActor, for a delegated write
// whose grant and issuer the caller has already rechecked and locked.
func RequireAcknowledgingRole(ctx context.Context, tx pgx.Tx, actor uuid.UUID) error {
	var role authz.Role
	err := tx.QueryRow(ctx, `SELECT a.role FROM users u JOIN access_assignments a ON a.user_id=u.id
 WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL`, actor).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAcknowledgementForbidden
	}
	if err != nil {
		return err
	}
	if role != authz.Owner && role != authz.Admin {
		return ErrAcknowledgementForbidden
	}
	return nil
}

// RequireAcknowledgingWriter is the acknowledgement check for mutations that
// accept an admitted Owner credential as well as a browser session.
func RequireAcknowledgingWriter(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant == nil {
		return RequireAcknowledgingActor(ctx, tx, session)
	}
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAcknowledgementForbidden
		}
		return err
	}
	return RequireAcknowledgingRole(ctx, tx, uuid.MustParse(session.UserID))
}

// Commit is called only at the actual mutation boundary, under target locks.
// Exact matches, fresh transaction actor and single-use audit identity are all
// required; preview uses Compare only and never writes or spends approvals.
func Commit(ctx context.Context, tx pgx.Tx, plan Plan, session auth.Session, acks []Acknowledgement, fingerprint string) error {
	if err := checkPlanReadBudget(plan); err != nil {
		return err
	}
	if err := ValidateAcknowledgements(plan.Required, acks, fingerprint); err != nil {
		return err
	}
	if len(acks) > 0 {
		if err := RequireAcknowledgingWriter(ctx, tx, session); err != nil {
			return err
		}
		enrolments, versions := make([]string, len(acks)), make([]string, len(acks))
		before, after, reasons := make([]string, len(acks)), make([]string, len(acks)), make([]string, len(acks))
		for i, a := range acks {
			enrolments[i], versions[i], before[i], after[i], reasons[i] = a.EnrolmentID, a.Version, a.Before, a.After, a.Reason
		}
		tag, err := tx.Exec(ctx, `INSERT INTO mdm_update_deadline_acknowledgements(actor_user_id,session_id,agent_use_id,mutation_fingerprint,enrolment_id,os_version,before_deadline,after_deadline,reason)
 SELECT $1::uuid,NULLIF($2,'')::uuid,$3::uuid,$4::text,enrolment_id::uuid,os_version,before_deadline,after_deadline,reason
 FROM unnest($5::text[],$6::text[],$7::text[],$8::text[],$9::text[]) AS approved(enrolment_id,os_version,before_deadline,after_deadline,reason) ON CONFLICT DO NOTHING`, session.UserID, session.ID, session.AgentUseID(), fingerprint, enrolments, versions, before, after, reasons)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != int64(len(acks)) {
			return &Conflict{plan.Required, fingerprint}
		}
	}
	if len(plan.Floors) > 0 {
		enrolments, versions, deadlines := make([]string, len(plan.Floors)), make([]string, len(plan.Floors)), make([]string, len(plan.Floors))
		for i, f := range plan.Floors {
			enrolments[i], versions[i], deadlines[i] = f.EnrolmentID, f.Version, f.Deadline
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_update_deadline_floors(enrolment_id,os_version,local_deadline)
 SELECT enrolment_id::uuid,os_version,local_deadline FROM unnest($1::text[],$2::text[],$3::text[]) AS floor(enrolment_id,os_version,local_deadline)
 ON CONFLICT(enrolment_id,os_version) DO UPDATE SET local_deadline=EXCLUDED.local_deadline`, enrolments, versions, deadlines); err != nil {
			return err
		}
	}
	if len(acks) > 0 {
		return RequireAcknowledgingWriter(ctx, tx, session)
	}
	return nil
}
