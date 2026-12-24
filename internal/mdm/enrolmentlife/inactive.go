package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// Reviewed retirement of inactive MDM enrolments. There is deliberately no
// background sweeper and no system actor: the owner sets a threshold (default
// off), reads the candidates, then confirms a selection under the same native
// Owner authority every other retirement needs. Each confirmed candidate
// is re-checked, then retired through the existing Service.Retire (receipt,
// tombstones, audit event). Nothing here deletes or erases data.

// ErrInvalid is returned for settings or a confirmation outside the documented
// bounds. It is distinct from ErrConflict, which is a state clash.
var ErrInvalid = errors.New("MDM inactive retirement input invalid")

// InactiveBounds are the owner-settable day limits. They come from
// api/admin-api-limits.v1.json and are never defined here.
type InactiveBounds struct {
	MinimumDays, MaximumDays int
}

// Valid reports whether the bounds are usable; a zero value is not.
func (b InactiveBounds) Valid() bool {
	return b.MinimumDays > 0 && b.MaximumDays >= b.MinimumDays
}

// ThresholdValid accepts 0 (feature off) or a value inside the bounds.
func (b InactiveBounds) ThresholdValid(days int) bool {
	return b.Valid() && (days == 0 || (days >= b.MinimumDays && days <= b.MaximumDays))
}

// InactiveCutoff is the instant at or before which a last check-in counts as
// inactive for the given threshold. A non-positive threshold has no cutoff.
func InactiveCutoff(now time.Time, thresholdDays int) (time.Time, bool) {
	if thresholdDays <= 0 {
		return time.Time{}, false
	}
	return now.UTC().Add(-time.Duration(thresholdDays) * 24 * time.Hour), true
}

type InactiveSettings struct {
	ThresholdDays        int         `json:"thresholdDays"`
	ExcludedGroupIDs     []uuid.UUID `json:"excludedGroupIds"`
	Revision             int64       `json:"revision"`
	UpdatedAt            *time.Time  `json:"updatedAt"`
	UpdatedByOwnerUserID *uuid.UUID  `json:"updatedByOwnerUserId"`
}

type InactiveSettingsUpdate struct {
	OwnerUserID, SessionID uuid.UUID
	ThresholdDays          int
	ExcludedGroupIDs       []uuid.UUID
	ExpectedRevision       int64
}

type InactiveCandidate struct {
	EnrolmentID  uuid.UUID `json:"enrolmentId"`
	Platform     *string   `json:"platform"`
	LastSeenAt   time.Time `json:"lastSeenAt"`
	InactiveDays int       `json:"inactiveDays"`
}

type InactiveCandidateList struct {
	Enabled       bool                `json:"enabled"`
	ThresholdDays int                 `json:"thresholdDays"`
	EvaluatedAt   time.Time           `json:"evaluatedAt"`
	Cutoff        *time.Time          `json:"cutoff"`
	Candidates    []InactiveCandidate `json:"candidates"`
	Truncated     bool                `json:"truncated"`
	// WithheldUnprovenMembership counts inactive enrolments held back because
	// an exclusion is configured and their group membership cannot be proven.
	WithheldUnprovenMembership int `json:"withheldUnprovenMembership"`
}

// Candidate evaluation states. Only inactiveCandidate may be retired.
const (
	inactiveCandidate    = "candidate"
	inactiveActive       = "checked-in-since"
	inactiveRetired      = "already-retired"
	inactiveExcluded     = "excluded"
	inactiveUnproven     = "membership-unproven"
	inactiveIneligible   = "ineligible"
	inactiveThresholdOff = "threshold-off"
)

type InactiveApplyOutcome struct {
	EnrolmentID uuid.UUID          `json:"enrolmentId"`
	Outcome     string             `json:"outcome"`
	Reason      string             `json:"reason,omitempty"`
	Receipt     *RetirementReceipt `json:"receipt,omitempty"`
}

type InactiveApplyResult struct {
	EvaluatedAt time.Time              `json:"evaluatedAt"`
	Outcomes    []InactiveApplyOutcome `json:"outcomes"`
	// Halted names why the remaining enrolments were not attempted: the session
	// lost authority ("forbidden") or the store became unavailable. Empty when
	// every enrolment was processed.
	Halted string `json:"halted,omitempty"`
}

type InactiveApplyRequest struct {
	OwnerUserID, SessionID uuid.UUID
	// Key is the caller's Idempotency-Key. Each enrolment's retirement derives
	// its own key from it, so one confirmation cannot be replayed as another.
	Key          string
	EnrolmentIDs []uuid.UUID
}

// InactivityGuard asks Retire to prove, inside its own transaction and under the
// device-channel lock, that the target is still an inactive-retirement candidate
// at Now: the threshold, the exclusions, the last check-in and the last MDM
// connect are all read again there. A connect that committed after the candidate
// list or the confirm-time check was read is therefore seen, and one that starts
// later waits on the same lock until the retirement commits and is then refused.
// The settings row is held shared meanwhile, so a threshold or exclusion change
// cannot slip in between the check and the commit either.
type InactivityGuard struct {
	// Now is the instant the inactivity cutoff is measured from.
	Now time.Time
}

// InactivityRefusal is Retire's answer when its guard no longer holds. State is
// the classification (checked-in-since, excluded, membership-unproven,
// already-retired, ineligible or threshold-off). It satisfies ErrConflict.
type InactivityRefusal struct{ State string }

func (r *InactivityRefusal) Error() string {
	return "MDM enrolment is no longer an inactive candidate: " + r.State
}
func (r *InactivityRefusal) Is(target error) bool { return target == ErrConflict }

func (g InactivityGuard) require(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if g.Now.IsZero() {
		return ErrUnavailable
	}
	state, err := classifyInactive(ctx, tx, id, g.Now, true)
	if err != nil {
		return err
	}
	if state != inactiveCandidate {
		return &InactivityRefusal{State: state}
	}
	return nil
}

// InactiveRetirer is the existing retirement service.
type InactiveRetirer interface {
	Retire(context.Context, RetirementRequest) (RetirementReceipt, error)
}

// inactiveBackend is the stored-state seam. Every method re-authorises the
// native Owner session inside its own transaction.
type inactiveBackend interface {
	settings(ctx context.Context, owner, session uuid.UUID) (InactiveSettings, error)
	update(ctx context.Context, update InactiveSettingsUpdate) (InactiveSettings, error)
	list(ctx context.Context, owner, session uuid.UUID, cutoff time.Time, limit int) (candidates []InactiveCandidate, withheld int, truncated bool, err error)
	// evaluate reads the threshold inside its own transaction, so a change made
	// since the confirmation began is honoured for every enrolment.
	evaluate(ctx context.Context, owner, session uuid.UUID, id uuid.UUID, now time.Time) (string, error)
}

type InactiveConfig struct {
	Pool    *pgxpool.Pool
	Bounds  InactiveBounds
	Retirer InactiveRetirer
	// Audit records settings changes. Nil takes the appender of a Retirer that
	// is the lifecycle Service, which already holds one.
	Audit audit.Appender
	// PageItems caps the candidate list, the exclusion list and one
	// confirmation; it is the existing Owner API page limit.
	PageItems int
	// Now is the injected clock for inactivity; nil means the wall clock.
	Now func() time.Time
}

type InactiveRetirement struct {
	backend inactiveBackend
	bounds  InactiveBounds
	retirer InactiveRetirer
	page    int
	// now is the node's own clock, compared with last-seen times other nodes
	// stored. The threshold is in whole days, so skew moves a device in or out
	// of the list by seconds, and an owner confirms every retirement.
	now func() time.Time
}

func NewInactiveRetirement(config InactiveConfig) (*InactiveRetirement, error) {
	if config.Pool == nil || config.Retirer == nil || !config.Bounds.Valid() || config.PageItems <= 0 {
		return nil, ErrUnavailable
	}
	appender := config.Audit
	if appender == nil {
		if source, ok := config.Retirer.(interface{ auditAppender() audit.Appender }); ok {
			appender = source.auditAppender()
		}
	}
	if appender == nil {
		return nil, ErrUnavailable
	}
	return newInactiveRetirement(postgresInactive{pool: config.Pool, audit: appender}, config), nil
}

func newInactiveRetirement(backend inactiveBackend, config InactiveConfig) *InactiveRetirement {
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &InactiveRetirement{backend: backend, bounds: config.Bounds, retirer: config.Retirer, page: config.PageItems, now: now}
}

func sameIDSet(a, b []uuid.UUID) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[uuid.UUID]struct{}, len(a))
	for _, id := range a {
		seen[id] = struct{}{}
	}
	for _, id := range b {
		if _, ok := seen[id]; !ok {
			return false
		}
	}
	return true
}

func ownerSession(owner, session uuid.UUID) bool { return owner != uuid.Nil && session != uuid.Nil }

func (s *InactiveRetirement) Settings(ctx context.Context, owner, session uuid.UUID) (InactiveSettings, error) {
	if s == nil || s.backend == nil {
		return InactiveSettings{}, ErrUnavailable
	}
	if !inactiveReadActor(ctx, owner, session) {
		return InactiveSettings{}, ErrForbidden
	}
	return s.backend.settings(ctx, owner, session)
}

// SetSettings validates the threshold and exclusions, then stores them under
// optimistic concurrency on ExpectedRevision. Zero turns the feature off.
func (s *InactiveRetirement) SetSettings(ctx context.Context, update InactiveSettingsUpdate) (InactiveSettings, error) {
	if s == nil || s.backend == nil {
		return InactiveSettings{}, ErrUnavailable
	}
	if !inactiveReadActor(ctx, update.OwnerUserID, update.SessionID) {
		return InactiveSettings{}, ErrForbidden
	}
	if !s.bounds.ThresholdValid(update.ThresholdDays) || update.ExpectedRevision < 0 || len(update.ExcludedGroupIDs) > s.page {
		return InactiveSettings{}, ErrInvalid
	}
	groups := make([]uuid.UUID, 0, len(update.ExcludedGroupIDs))
	seen := map[uuid.UUID]bool{}
	for _, id := range update.ExcludedGroupIDs {
		if id == uuid.Nil || seen[id] {
			return InactiveSettings{}, ErrInvalid
		}
		seen[id] = true
		groups = append(groups, id)
	}
	sortIDs(groups)
	update.ExcludedGroupIDs = groups
	return s.backend.update(ctx, update)
}

// Candidates lists, for review, the enrolments inactive past the threshold.
// With the threshold off it returns an empty list and reads nothing else.
func (s *InactiveRetirement) Candidates(ctx context.Context, owner, session uuid.UUID) (InactiveCandidateList, error) {
	if s == nil || s.backend == nil {
		return InactiveCandidateList{}, ErrUnavailable
	}
	if !inactiveReadActor(ctx, owner, session) {
		return InactiveCandidateList{}, ErrForbidden
	}
	settings, err := s.backend.settings(ctx, owner, session)
	if err != nil {
		return InactiveCandidateList{}, err
	}
	now := s.now().UTC()
	list := InactiveCandidateList{ThresholdDays: settings.ThresholdDays, EvaluatedAt: now, Candidates: []InactiveCandidate{}}
	cutoff, enabled := InactiveCutoff(now, settings.ThresholdDays)
	if !enabled {
		return list, nil
	}
	list.Enabled = true
	list.Cutoff = &cutoff
	list.Candidates, list.WithheldUnprovenMembership, list.Truncated, err = s.backend.list(ctx, owner, session, cutoff, s.page)
	if err != nil {
		return InactiveCandidateList{}, err
	}
	if list.Candidates == nil {
		list.Candidates = []InactiveCandidate{}
	}
	for i := range list.Candidates {
		list.Candidates[i].InactiveDays = int(now.Sub(list.Candidates[i].LastSeenAt) / (24 * time.Hour))
	}
	return list, nil
}

// Apply retires the confirmed enrolments. Each is re-evaluated at confirm time
// against the current threshold, exclusions and last check-in: a device that
// checked in since the list was read, an excluded or already-retired one, or
// one whose membership cannot be proven is skipped and reported, never retired.
// An eligible one is retired exactly once through the existing retirement
// service, which writes the receipt and the audit event. The same test runs
// again inside that service's transaction (InactivityGuard), so a connect
// between the check and the retirement skips the device too.
func (s *InactiveRetirement) Apply(ctx context.Context, r InactiveApplyRequest) (InactiveApplyResult, error) {
	if s == nil || s.backend == nil || s.retirer == nil {
		return InactiveApplyResult{}, ErrUnavailable
	}
	if !inactiveReadActor(ctx, r.OwnerUserID, r.SessionID) {
		return InactiveApplyResult{}, ErrForbidden
	}
	if len(r.Key) < 16 || len(r.Key) > 128 || len(r.EnrolmentIDs) == 0 || len(r.EnrolmentIDs) > s.page {
		return InactiveApplyResult{}, ErrInvalid
	}
	ids := append([]uuid.UUID(nil), r.EnrolmentIDs...)
	sortIDs(ids)
	for i, id := range ids {
		if id == uuid.Nil || (i > 0 && ids[i-1] == id) {
			return InactiveApplyResult{}, ErrInvalid
		}
	}
	settings, err := s.backend.settings(ctx, r.OwnerUserID, r.SessionID)
	if err != nil {
		return InactiveApplyResult{}, err
	}
	now := s.now().UTC()
	if _, enabled := InactiveCutoff(now, settings.ThresholdDays); !enabled {
		// Default off: nothing is evaluated and nothing is retired.
		return InactiveApplyResult{}, ErrConflict
	}
	result := InactiveApplyResult{EvaluatedAt: now, Outcomes: make([]InactiveApplyOutcome, 0, len(ids))}
	retired := 0
	halt := func(reason string) {
		if result.Halted == "" {
			result.Halted = reason
		}
	}
	for _, id := range ids {
		if result.Halted != "" {
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "not-attempted", Reason: result.Halted})
			continue
		}
		state, err := s.backend.evaluate(ctx, r.OwnerUserID, r.SessionID, id, now)
		if errors.Is(err, ErrForbidden) {
			halt("forbidden")
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "not-attempted", Reason: "forbidden"})
			continue
		}
		if err != nil {
			halt("unavailable")
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "not-attempted", Reason: "unavailable"})
			continue
		}
		if state != inactiveCandidate {
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "skipped", Reason: state})
			continue
		}
		digest, fingerprint := Digests(inactiveItemKey(r.OwnerUserID, r.Key, id), &id)
		if agent, ok := auth.AdmittedAgent(ctx); ok {
			digest = auth.OperationDigest(agent, string(digest[:]))
		}
		receipt, err := s.retirer.Retire(ctx, RetirementRequest{
			IssueRequest: IssueRequest{OwnerUserID: r.OwnerUserID, SessionID: r.SessionID, IdempotencyDigest: digest, RequestFingerprint: fingerprint},
			EnrolmentID:  id,
			// The check above is only an early exit; this one is atomic with the
			// retirement.
			Guard: &InactivityGuard{Now: now},
		})
		var refused *InactivityRefusal
		switch {
		case errors.As(err, &refused):
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "skipped", Reason: refused.State})
		case err == nil:
			receipt := receipt
			retired++
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "retired", Receipt: &receipt})
		case errors.Is(err, ErrForbidden):
			halt("forbidden")
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "not-attempted", Reason: "forbidden"})
		case errors.Is(err, ErrConflict):
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "skipped", Reason: "retirement-refused"})
		default:
			halt("unavailable")
			result.Outcomes = append(result.Outcomes, InactiveApplyOutcome{EnrolmentID: id, Outcome: "not-attempted", Reason: "unavailable"})
		}
	}
	// A session that lost authority before anything was retired is a plain 403.
	// After a committed retirement the Owner must still see what happened.
	if result.Halted == "forbidden" && retired == 0 {
		return InactiveApplyResult{}, ErrForbidden
	}
	return result, nil
}

func inactiveItemKey(owner uuid.UUID, key string, id uuid.UUID) string {
	sum := sha256.Sum256([]byte("brewmdm.mdm-inactive-retire.item/v1\x00" + owner.String() + "\x00" + key + "\x00" + id.String()))
	return hex.EncodeToString(sum[:])
}

// postgresInactive is the PostgreSQL backend.
type postgresInactive struct {
	pool  *pgxpool.Pool
	audit audit.Appender
}

var inactiveReadMarker = sha256.Sum256([]byte("brewmdm.mdm-inactive-retire.read/v1"))

func (p postgresInactive) begin(ctx context.Context, owner, session uuid.UUID, operations ...string) (pgx.Tx, time.Time, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		cancel()
		return nil, time.Time{}, nil, ErrUnavailable
	}
	now, err := requireLifecycleAuthority(ctx, tx, IssueRequest{OwnerUserID: owner, SessionID: session, IdempotencyDigest: inactiveReadMarker, RequestFingerprint: inactiveReadMarker}, operations...)
	if err != nil {
		_ = tx.Rollback(context.Background())
		cancel()
		return nil, time.Time{}, nil, err
	}
	return tx, now, func() { _ = tx.Rollback(context.Background()); cancel() }, nil
}

func readSettings(ctx context.Context, tx pgx.Tx) (InactiveSettings, error) {
	return readSettingsLocked(ctx, tx, false)
}

// readSettingsLocked with shared set holds the settings row FOR SHARE until the
// transaction ends, which blocks a concurrent settings update (it takes the row
// FOR UPDATE before it touches the exclusions).
func readSettingsLocked(ctx context.Context, tx pgx.Tx, shared bool) (InactiveSettings, error) {
	var out InactiveSettings
	lock := ""
	if shared {
		lock = " FOR SHARE"
	}
	err := tx.QueryRow(ctx, `SELECT threshold_days,revision,updated_by_user_id,updated_at FROM mdm_inactive_retirement_settings WHERE singleton`+lock).Scan(&out.ThresholdDays, &out.Revision, &out.UpdatedByOwnerUserID, &out.UpdatedAt)
	if err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	if out.UpdatedAt != nil {
		at := out.UpdatedAt.UTC()
		out.UpdatedAt = &at
	}
	rows, err := tx.Query(ctx, `SELECT group_id FROM mdm_inactive_retirement_excluded_groups ORDER BY group_id::text`)
	if err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	defer rows.Close()
	out.ExcludedGroupIDs = []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			return InactiveSettings{}, ErrUnavailable
		}
		out.ExcludedGroupIDs = append(out.ExcludedGroupIDs, id)
	}
	if rows.Err() != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	return out, nil
}

func (p postgresInactive) settings(ctx context.Context, owner, session uuid.UUID) (InactiveSettings, error) {
	tx, _, done, err := p.begin(ctx, owner, session, inactiveReadAgentOperation, inactiveCandidatesAgentOperation, inactiveApplyAgentOperation)
	if err != nil {
		return InactiveSettings{}, err
	}
	defer done()
	return readSettings(ctx, tx)
}

func (p postgresInactive) update(ctx context.Context, u InactiveSettingsUpdate) (InactiveSettings, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	req := IssueRequest{OwnerUserID: u.OwnerUserID, SessionID: u.SessionID, IdempotencyDigest: inactiveReadMarker, RequestFingerprint: inactiveReadMarker}
	if _, err = requireLifecycleAuthority(ctx, tx, req, inactiveWriteAgentOperation); err != nil {
		return InactiveSettings{}, err
	}
	var revision int64
	if err = tx.QueryRow(ctx, `SELECT revision FROM mdm_inactive_retirement_settings WHERE singleton FOR UPDATE`).Scan(&revision); err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	if revision != u.ExpectedRevision {
		return InactiveSettings{}, ErrConflict
	}
	if len(u.ExcludedGroupIDs) > 0 {
		var found, dynamic int
		if err = tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE EXISTS(SELECT 1 FROM device_group_rules r WHERE r.group_id=g.id)) FROM device_groups g WHERE g.id=ANY($1::uuid[])`, u.ExcludedGroupIDs).Scan(&found, &dynamic); err != nil {
			return InactiveSettings{}, ErrUnavailable
		}
		// Only static groups are exclusions: a dynamic group's membership is a
		// fact-freshness verdict, not a stored list this check can rely on.
		if found != len(u.ExcludedGroupIDs) || dynamic != 0 {
			return InactiveSettings{}, ErrInvalid
		}
	}
	now, err := requireLifecycleAuthority(ctx, tx, req, inactiveWriteAgentOperation)
	if err != nil {
		return InactiveSettings{}, err
	}
	before, err := readSettings(ctx, tx)
	if err != nil {
		return InactiveSettings{}, err
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_inactive_retirement_settings SET threshold_days=$1,revision=revision+1,updated_by_user_id=$2,updated_at=$3 WHERE singleton`, u.ThresholdDays, u.OwnerUserID, now); err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `DELETE FROM mdm_inactive_retirement_excluded_groups`); err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	for _, id := range u.ExcludedGroupIDs {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_inactive_retirement_excluded_groups(group_id) VALUES($1)`, id); err != nil {
			return InactiveSettings{}, ErrUnavailable
		}
	}
	out, err := readSettings(ctx, tx)
	if err != nil {
		return InactiveSettings{}, err
	}
	// One value-free event per kind of change, in the same transaction, so a
	// stored change without its audit event cannot commit. A save that changes
	// neither records nothing.
	var entries []audit.Entry
	if before.ThresholdDays != out.ThresholdDays {
		entry, entryErr := audit.NewMDMInactiveRetirementThresholdChanged(u.OwnerUserID, out.Revision, now.UTC())
		if entryErr != nil {
			return InactiveSettings{}, ErrUnavailable
		}
		entries = append(entries, entry)
	}
	if !sameIDSet(before.ExcludedGroupIDs, out.ExcludedGroupIDs) {
		entry, entryErr := audit.NewMDMInactiveRetirementExclusionsChanged(u.OwnerUserID, out.Revision, now.UTC())
		if entryErr != nil {
			return InactiveSettings{}, ErrUnavailable
		}
		entries = append(entries, entry)
	}
	for _, entry := range entries {
		if p.audit == nil || p.audit.Append(ctx, tx, entry) != nil {
			return InactiveSettings{}, ErrUnavailable
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return InactiveSettings{}, ErrUnavailable
	}
	return out, nil
}

// inactiveClassified yields one row per device-channel enrolment with its state
// against $1 (the cutoff). Activity is the newest of any enrolment's last
// Authenticate/TokenUpdate and last MDM connect (Idle polls included) on the
// device channel, so a user channel or a daily connect keeps the device active.
// Exclusion works only through a verified agent correlation (a high-confidence
// one is a heuristic and counts as unproven) and the group's current stored
// revision. With any exclusion configured, a
// device without such a correlation, or any exclusion that has since become a
// dynamic group, is unproven and withheld (fail closed).
const inactiveClassified = `WITH cfg AS (
  SELECT EXISTS(SELECT 1 FROM mdm_inactive_retirement_excluded_groups) AS configured,
         EXISTS(SELECT 1 FROM mdm_inactive_retirement_excluded_groups x JOIN device_group_rules r ON r.group_id=x.group_id) AS dynamic
), device AS (
  SELECT e.id, e.device_channel_id, d.platform,
    GREATEST(
      (SELECT max(x.last_seen_at) FROM mdm_enrolments x WHERE x.device_channel_id=e.device_channel_id),
      (SELECT max(c.last_connect_at) FROM mdm_enrolments x JOIN mdm_enrolment_connects c ON c.enrolment_id=x.id WHERE x.device_channel_id=e.device_channel_id)) AS last_seen_at,
    EXISTS(SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id) AS retired,
    (SELECT c.agent_device_id FROM mdm_agent_device_correlations c WHERE c.device_channel_id=e.device_channel_id AND c.status='verified') AS agent
  FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
  WHERE e.user_channel_id IS NULL AND e.enrolment_type IN ('device','user-enrollment-device')
), classified AS (
  SELECT device.id, device.platform, device.last_seen_at, device.retired,
    CASE
      WHEN device.retired THEN 'already-retired'
      WHEN device.last_seen_at > $1 THEN 'checked-in-since'
      WHEN NOT cfg.dynamic AND device.agent IS NOT NULL AND EXISTS(
        SELECT 1 FROM mdm_inactive_retirement_excluded_groups x JOIN device_groups g ON g.id=x.group_id
        JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
        WHERE m.endpoint_id=device.agent) THEN 'excluded'
      WHEN cfg.configured AND (cfg.dynamic OR device.agent IS NULL) THEN 'membership-unproven'
      ELSE 'candidate'
    END AS state
  FROM device CROSS JOIN cfg
)`

func (p postgresInactive) list(ctx context.Context, owner, session uuid.UUID, cutoff time.Time, limit int) ([]InactiveCandidate, int, bool, error) {
	tx, _, done, err := p.begin(ctx, owner, session, inactiveCandidatesAgentOperation)
	if err != nil {
		return nil, 0, false, err
	}
	defer done()
	var withheld int
	if err = tx.QueryRow(ctx, inactiveClassified+` SELECT count(*) FROM classified WHERE state='membership-unproven'`, cutoff).Scan(&withheld); err != nil {
		return nil, 0, false, ErrUnavailable
	}
	rows, err := tx.Query(ctx, inactiveClassified+` SELECT id,platform,last_seen_at FROM classified WHERE state='candidate' ORDER BY last_seen_at,id::text LIMIT $2`, cutoff, limit+1)
	if err != nil {
		return nil, 0, false, ErrUnavailable
	}
	defer rows.Close()
	var out []InactiveCandidate
	for rows.Next() {
		var c InactiveCandidate
		if err = rows.Scan(&c.EnrolmentID, &c.Platform, &c.LastSeenAt); err != nil {
			return nil, 0, false, ErrUnavailable
		}
		c.LastSeenAt = c.LastSeenAt.UTC()
		out = append(out, c)
	}
	if rows.Err() != nil {
		return nil, 0, false, ErrUnavailable
	}
	truncated := len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return out, withheld, truncated, nil
}

func (p postgresInactive) evaluate(ctx context.Context, owner, session uuid.UUID, id uuid.UUID, now time.Time) (string, error) {
	tx, _, done, err := p.begin(ctx, owner, session, inactiveApplyAgentOperation)
	if err != nil {
		return "", err
	}
	defer done()
	return classifyInactive(ctx, tx, id, now, false)
}

// classifyInactive reads the threshold and the exclusions, then classifies one
// device-channel enrolment, all inside tx. With lock set the settings row stays
// share-locked until tx ends.
func classifyInactive(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time, lock bool) (string, error) {
	settings, err := readSettingsLocked(ctx, tx, lock)
	if err != nil {
		return "", err
	}
	cutoff, enabled := InactiveCutoff(now, settings.ThresholdDays)
	if !enabled {
		return inactiveThresholdOff, nil
	}
	var state string
	err = tx.QueryRow(ctx, inactiveClassified+` SELECT state FROM classified WHERE id=$2`, cutoff, id).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return inactiveIneligible, nil
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return state, nil
}

func inactiveReadActor(ctx context.Context, owner, session uuid.UUID) bool {
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		return session == uuid.Nil && owner != uuid.Nil && actor.UserID == owner.String()
	}
	return ownerSession(owner, session)
}
