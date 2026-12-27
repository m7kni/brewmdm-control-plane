package cohort

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// WithdrawalRequest names exactly one configuration (a declaration id or a
// profile PayloadIdentifier) and the cohort preview that the owner saw. The
// preview is the staleness witness for the whole operation: any registered
// source (declaration assignments, profile assignments, layer claims, cohort
// grants, groups and facts) that moved after the preview refuses it.
type WithdrawalRequest struct {
	DeclarationID     string
	PayloadIdentifier string
	PreviewID         string
	// SetToken is the digest PreviewWithdrawal returned over the exact target
	// set. The withdrawal refuses when the set it finds under its locks differs.
	SetToken string
	// DeadlineAcknowledgements are the exact update-deadline approvals the
	// withdrawal presents; see WithdrawalDeadlineFingerprint.
	DeadlineAcknowledgements []updateenforcement.Acknowledgement
}

// Closed classes of a refused withdrawal. Each maps to its own wire code.
var (
	// ErrIdempotencyMismatch: the Idempotency-Key was used for a different request.
	ErrIdempotencyMismatch = errors.New("idempotency key was used for a different withdrawal request")
	// ErrTooLarge: the target set exceeds the cohort target bound.
	ErrTooLarge = errors.New("withdrawal target set exceeds the target bound")
	// ErrLayerClaimCited: a layer claim cites a declaration and cannot be retracted.
	ErrLayerClaimCited = errors.New("a layer claim cites this declaration")
	// ErrRemovalRights: a target's issued rights do not allow profile removal.
	ErrRemovalRights = errors.New("a target does not permit profile removal")
)

// WithdrawalPreview is the exact target set a withdrawal would remove, with the
// token that binds a later withdrawal to it. It changes nothing.
type WithdrawalPreview struct {
	ConfigurationKind string           `json:"configurationKind"`
	Configuration     string           `json:"configuration"`
	Devices           int              `json:"devices"`
	Targets           WithdrawalCounts `json:"targets"`
	SetToken          string           `json:"setToken"`
	// UpdateDeadlines names every update-deadline obligation the withdrawal
	// would create. Always an array; empty when none.
	UpdateDeadlines []updateenforcement.Extension `json:"updateDeadlines"`
}

// WithdrawalCounts is the number of targets withdrawn per kind. A group layer
// claim counts once however many devices it reaches.
type WithdrawalCounts struct {
	Direct int `json:"direct"`
	Layer  int `json:"layer"`
	Cohort int `json:"cohort"`
}

// WithdrawalResult is the stored response of one withdrawal. PreviewedDevices
// is the distinct device count the preview fenced: no registered source moved
// between the preview and this operation, so it equals the devices withdrawn.
type WithdrawalResult struct {
	ReceiptID         string           `json:"receiptId"`
	ConfigurationKind string           `json:"configurationKind"`
	Configuration     string           `json:"configuration"`
	PreviewID         string           `json:"previewId"`
	PublicationID     *string          `json:"publicationId"`
	PreviewedDevices  int              `json:"previewedDevices"`
	Withdrawn         WithdrawalCounts `json:"withdrawn"`
	WithdrawnAt       time.Time        `json:"withdrawnAt"`
	// Older receipts contain counts only. New receipts include one row per
	// withdrawn assignment, not a claim about device-observed removal.
	TargetOutcomes []WithdrawalTargetOutcome `json:"targetOutcomes,omitempty"`
}

// WithdrawalTargetOutcome names an enrolment for a direct or cohort target,
// or the assignment ID for a layer claim. A cohort target is scoped to its
// workload so two grants on one enrolment remain distinct.
type WithdrawalTargetOutcome struct {
	Kind       string    `json:"kind"`
	TargetID   uuid.UUID `json:"targetId"`
	WorkloadID string    `json:"workloadId,omitempty"`
}

// Withdrawer withdraws one configuration from every direct, layer and cohort
// target as one audited operation. Each target kind is withdrawn by its own
// existing primitive; nothing is deleted outside them. Cohort grants become
// withdrawal grants whose native effect the ordinary materialiser performs,
// exactly as for a published withdrawal.
type Withdrawer struct {
	service  *Service
	appender audit.Appender
	operator *declarative.OperatorService
	// Tests inject a concurrent writer just before the fence. Production
	// constructors never set it.
	beforeFence func(context.Context, pgx.Tx) error
}

// NewWithdrawer needs the declaration operator service: a direct declaration
// unassign writes that service's per-enrolment receipt and audit entry.
func NewWithdrawer(service *Service, appender audit.Appender, operator *declarative.OperatorService) (*Withdrawer, error) {
	if service == nil || appender == nil || operator == nil {
		return nil, ErrUnavailable
	}
	return &Withdrawer{service: service, appender: appender, operator: operator}, nil
}

type withdrawalConfiguration struct {
	kind        string
	reference   string
	declaration uuid.UUID
	profileIDs  []uuid.UUID
}

type withdrawalHead struct {
	Workload   string
	Enrolment  uuid.UUID
	Generation string
	Revision   string
	Receipt    string
	Kind       Kind
}

type withdrawalLayerClaim struct {
	ID         uuid.UUID
	Device     uuid.UUID
	Enrolments []uuid.UUID
}

type withdrawalTargets struct {
	Direct []uuid.UUID
	Layers []withdrawalLayerClaim
	Heads  []withdrawalHead
}

func (t withdrawalTargets) enrolments() []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	for _, id := range t.Direct {
		seen[id] = true
	}
	for _, claim := range t.Layers {
		if claim.Device != uuid.Nil {
			seen[claim.Device] = true
		}
		for _, id := range claim.Enrolments {
			seen[id] = true
		}
	}
	for _, head := range t.Heads {
		seen[head.Enrolment] = true
	}
	out := make([]uuid.UUID, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}

func (t withdrawalTargets) workloads() []string {
	seen := map[string]bool{}
	for _, head := range t.Heads {
		seen[head.Workload] = true
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (t withdrawalTargets) fingerprint() string {
	sum := sha256.Sum256(mustJSON(t))
	return hex.EncodeToString(sum[:])
}

func (t withdrawalTargets) counts() WithdrawalCounts {
	return WithdrawalCounts{Direct: len(t.Direct), Layer: len(t.Layers), Cohort: len(t.Heads)}
}

func (t withdrawalTargets) outcomes() []WithdrawalTargetOutcome {
	rows := make([]WithdrawalTargetOutcome, 0, len(t.Direct)+len(t.Layers)+len(t.Heads))
	for _, target := range t.Direct {
		rows = append(rows, WithdrawalTargetOutcome{Kind: "direct", TargetID: target})
	}
	for _, target := range t.Layers {
		rows = append(rows, WithdrawalTargetOutcome{Kind: "layer", TargetID: target.ID})
	}
	for _, target := range t.Heads {
		rows = append(rows, WithdrawalTargetOutcome{Kind: "cohort", TargetID: target.Enrolment, WorkloadID: target.Workload})
	}
	return rows
}

// token binds a withdrawal to one exact configuration and target set.
func (t withdrawalTargets) token(c withdrawalConfiguration) string {
	sum := withdrawalDigest("brewmdm.configuration-withdrawal-set/v1", c.kind, c.reference, t.fingerprint())
	return hex.EncodeToString(sum[:])
}

func validSetToken(token string) bool {
	if len(token) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(token)
	return err == nil && token == strings.ToLower(token)
}

// PreviewWithdrawal reads the exact target set a withdrawal of the
// configuration would remove: the count per kind, the distinct devices and a
// token over the set. It writes nothing and takes the cohort preview's read
// authority.
func (w *Withdrawer) PreviewWithdrawal(ctx context.Context, session auth.Session, request WithdrawalRequest) (WithdrawalPreview, error) {
	if w == nil || w.service == nil {
		return WithdrawalPreview{}, ErrUnavailable
	}
	kind, reference, err := request.configuration()
	if err != nil {
		return WithdrawalPreview{}, ErrInvalid
	}
	s := w.service
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	var result WithdrawalPreview
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.timeouts(ctx, tx); err != nil {
			return err
		}
		if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		configuration, err := resolveWithdrawalConfiguration(ctx, tx, kind, reference)
		if err != nil {
			return err
		}
		targets, err := discoverWithdrawalTargets(ctx, tx, configuration)
		if err != nil {
			return err
		}
		devices := targets.enrolments()
		if uint64(len(devices)) > s.limits.Targets {
			return ErrTooLarge
		}
		deadlines, err := projectWithdrawalDeadlines(ctx, tx, configuration, targets)
		if err != nil {
			return err
		}
		result = WithdrawalPreview{ConfigurationKind: kind, Configuration: reference, Devices: len(devices), Targets: targets.counts(), SetToken: targets.token(configuration), UpdateDeadlines: deadlines}
		return nil
	})
	return result, err
}

// WithdrawAll runs the whole operation in one transaction under the target
// mutation lock, writes one receipt and one audit event, and keeps the
// configuration and every revision. A replay with the same Idempotency-Key and
// request returns the stored result and withdraws nothing again.
func (w *Withdrawer) WithdrawAll(ctx context.Context, session auth.Session, request WithdrawalRequest, key string) (WithdrawalResult, error) {
	if w == nil || w.service == nil || w.appender == nil {
		return WithdrawalResult{}, ErrUnavailable
	}
	kind, reference, err := request.configuration()
	if err != nil || !canonicalid.Valid(request.PreviewID) || !validSetToken(request.SetToken) || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || strings.TrimSpace(key) != key || updateenforcement.ValidateAcknowledgementInput(request.DeadlineAcknowledgements) != nil {
		return WithdrawalResult{}, ErrInvalid
	}
	actor, sid, err := writerIDs(session)
	if err != nil {
		return WithdrawalResult{}, err
	}
	s := w.service
	idempotency := withdrawalDigest("brewmdm.configuration-withdrawal-idempotency/v1", actor.String(), key)
	if session.AgentGrant != nil {
		idempotency = withdrawalDigest("brewmdm.agent-configuration-withdrawal-idempotency/v1", actor.String(), session.AgentGrant.TokenID.String(), key)
		// Give native adapter receipts the same credential separation without
		// changing browser receipt keys.
		key = hex.EncodeToString(idempotency[:])
	}
	fingerprint := withdrawalDigest("brewmdm.configuration-withdrawal-request/v1", kind, reference, request.PreviewID, request.SetToken)
	// An acknowledged request is a different request: replaying its key without
	// (or with other) approvals is a mismatch, never a second withdrawal.
	deadlineFingerprint := WithdrawalDeadlineFingerprint(kind, reference, request.PreviewID, request.SetToken)
	if len(request.DeadlineAcknowledgements) > 0 {
		fingerprint = withdrawalDigest("brewmdm.configuration-withdrawal-request/v2", kind, reference, request.PreviewID, request.SetToken, string(mustJSON(request.DeadlineAcknowledgements)))
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	var result WithdrawalResult
	err = withSourceLockRetry(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := s.timeouts(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, retentionKey); err != nil {
			return err
		}
		now, err := beginPublicationWriter(ctx, tx, session, actor, sid)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.configuration-withdrawal/"+hex.EncodeToString(idempotency[:])); err != nil {
			return err
		}
		var storedFingerprint, storedResponse []byte
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,response FROM mdm_configuration_withdrawal_receipts WHERE idempotency_digest=$1`, idempotency[:]).Scan(&storedFingerprint, &storedResponse)
		if err == nil {
			if !bytes.Equal(storedFingerprint, fingerprint[:]) {
				return ErrIdempotencyMismatch
			}
			if json.Unmarshal(storedResponse, &result) != nil {
				return ErrUnavailable
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.cohort-preview/"+request.PreviewID); err != nil {
			return err
		}
		var requestRaw []byte
		var snapshot string
		var expires time.Time
		var mintedBy uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT request,source_snapshot::text,expires_at,actor_user_id FROM mdm_cohort_previews WHERE id=$1`, request.PreviewID).Scan(&requestRaw, &snapshot, &expires, &mintedBy); err != nil {
			return err
		}
		if mintedBy != actor {
			return ErrForbidden
		}
		var spent bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_cohort_publications WHERE preview_id=$1) OR EXISTS(SELECT 1 FROM mdm_configuration_withdrawal_receipts WHERE preview_id=$1)`, request.PreviewID).Scan(&spent); err != nil {
			return err
		}
		if spent || !now.Before(expires) {
			return ErrConflict
		}
		if err := requireComparablePreview(ctx, tx, request.PreviewID); err != nil {
			return err
		}
		var previewed Request
		if json.Unmarshal(requestRaw, &previewed) != nil {
			return ErrConflict
		}
		configuration, err := resolveWithdrawalConfiguration(ctx, tx, kind, reference)
		if err != nil {
			return err
		}
		if !configuration.boundBy(previewed) {
			return ErrInvalid
		}

		// Order matches publication: every ordinary lock and write first, the
		// source fence last. Holding the fence for only the tail keeps device
		// check-ins unblocked and leaves two disjoint withdrawals no wait edge.
		before, err := discoverWithdrawalTargets(ctx, tx, configuration)
		if err != nil {
			return err
		}
		enrolments := before.enrolments()
		if uint64(len(enrolments)) > s.limits.Targets {
			return ErrTooLarge
		}
		var scope *mdm.TargetMutationScope
		if len(enrolments) > 0 {
			scope, err = mdm.LockTargetMutationSet(ctx, tx, enrolments)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
		}
		for _, workload := range before.workloads() {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.cohort-workload/"+workload); err != nil {
				return err
			}
		}
		effective, err := lockWithdrawalHeads(ctx, tx, before.Heads)
		if err != nil {
			return err
		}
		for _, head := range before.Heads {
			current := effective[headKey{head.Workload, head.Enrolment.String()}]
			if current == nil || !current.Present || current.Revision != head.Revision {
				return ErrConflict
			}
		}
		// The set found under the locks must be the set the owner saw.
		locked, err := discoverWithdrawalTargets(ctx, tx, configuration)
		if err != nil {
			return err
		}
		if locked.fingerprint() != before.fingerprint() || locked.token(configuration) != request.SetToken {
			return ErrConflict
		}

		// A profile withdrawal is a standing change for the whole set.
		// Check it together after the target locks, before retiring any intent.
		if configuration.kind == audit.ConfigurationKindProfile && len(enrolments) > 0 {
			principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockNone)
			if err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return err
			}
			targets := make([]devicescope.Target, len(enrolments))
			for i, id := range enrolments {
				targets[i] = devicescope.Target{Kind: devicescope.TargetEnrolment, ID: id}
			}
			decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal, TokenUse: session.AgentUseID()}, auth.OperationFor("cohort.withdraw.profile", authz.OperationsCreate), targets...)
			if err != nil {
				return err
			}
			if decision.Result != auth.Permit {
				return ErrForbidden
			}
		}

		deadlineBefore, err := updateenforcement.Read(ctx, tx, enrolments)
		if err != nil {
			return deadlineWithdrawalError(err)
		}
		receiptID := uuid.New()
		counts := before.counts()
		var publication *string
		if err := w.withdrawNative(ctx, tx, scope, session, configuration, before, key, now); err != nil {
			return err
		}
		if len(before.Heads) > 0 {
			id, err := w.withdrawGrants(ctx, tx, session, actor, sid, request.PreviewID, before, effective, now)
			if err != nil {
				return err
			}
			publication = &id
		}
		// A withdrawal that would extend or change an effective deadline needs
		// the exact acknowledgement of every extension, bound to this preview
		// and set. Without it the whole operation is refused with the existing
		// deadline-extension conflict, which carries the extensions to approve.
		deadlineAfter, err := updateenforcement.Read(ctx, tx, enrolments)
		if err != nil {
			return deadlineWithdrawalError(err)
		}
		deadlinePlan, err := updateenforcement.Compare(deadlineBefore, deadlineAfter)
		if err != nil {
			return deadlineWithdrawalError(err)
		}
		if err := updateenforcement.Commit(ctx, tx, deadlinePlan, session, request.DeadlineAcknowledgements, deadlineFingerprint); err != nil {
			return deadlineWithdrawalError(err)
		}
		// The fence: nothing registered moved since the preview, and every
		// writer stays out until commit.
		if w.beforeFence != nil {
			if err := w.beforeFence(ctx, tx); err != nil {
				return err
			}
		}
		if err := checkSourcesUnmoved(ctx, tx, snapshot); err != nil {
			return err
		}
		if session.AgentGrant != nil {
			if err := closeAgentPublicationWriter(ctx, tx, session, expires); err != nil {
				return err
			}
		} else if _, err := closeBrowserPublicationWriter(ctx, tx, actor, sid, expires); err != nil {
			return err
		}
		result = WithdrawalResult{ReceiptID: receiptID.String(), ConfigurationKind: kind, Configuration: reference, PreviewID: request.PreviewID, PublicationID: publication, PreviewedDevices: len(enrolments), Withdrawn: counts, WithdrawnAt: now, TargetOutcomes: before.outcomes()}
		response := mustJSON(result)
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_configuration_withdrawal_receipts(id,idempotency_digest,request_fingerprint,actor_user_id,configuration_kind,configuration_ref,preview_id,publication_id,devices,direct_targets,layer_targets,cohort_targets,response,created_at,agent_use_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, receiptID, idempotency[:], fingerprint[:], actor, kind, reference, request.PreviewID, publication, len(enrolments), counts.Direct, counts.Layer, counts.Cohort, response, now, agentUseColumn(session)); err != nil {
			return err
		}
		withdrawal := audit.MDMConfigurationWithdrawal{Receipt: receiptID, Kind: kind, Reference: reference, Preview: uuid.MustParse(request.PreviewID), Devices: len(enrolments), DirectTargets: counts.Direct, LayerTargets: counts.Layer, CohortTargets: counts.Cohort}
		if publication != nil {
			withdrawal.PublicationRef = uuid.MustParse(*publication)
		}
		// Value-free: how many extensions were approved and which mutation they
		// were bound to. The reasons stay in the approval rows.
		if n := len(request.DeadlineAcknowledgements); n > 0 {
			withdrawal.DeadlineAcknowledgements = n
			withdrawal.DeadlineMutationFingerprint = deadlineFingerprint
		}
		entry, err := audit.NewMDMConfigurationWithdrawn(actor, withdrawal, now)
		if err != nil {
			return ErrInvalid
		}
		if err := w.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		if session.AgentGrant == nil {
			return nil
		}
		if err := auth.RecordAgentResource(ctx, tx, receiptID.String()); err != nil {
			return err
		}
		return closeAgentPublicationWriter(ctx, tx, session, expires)
	})
	if err != nil {
		// Lock waits, deadlocks and serialization failures are contention with
		// another writer: a clean stale refusal. A statement timeout or a
		// cancelled statement (57014) is not staleness and stays retryable.
		var pgError *pgconn.PgError
		if errors.As(err, &pgError) && pgError.Code != "57014" && ordinaryContention(err) {
			return WithdrawalResult{}, fmt.Errorf("%w: %w", ErrConflict, err)
		}
		return WithdrawalResult{}, err
	}
	return result, nil
}

// WithdrawalDeadlineFingerprint binds an update-deadline acknowledgement to one
// withdrawal: the configuration, the single-use cohort preview and the exact
// target-set token the owner saw. Another preview or set gives another
// fingerprint, so an approval cannot be replayed onto it.
func WithdrawalDeadlineFingerprint(kind, reference, previewID, setToken string) string {
	return updateenforcement.Fingerprint(struct {
		Operation, Kind, Reference, PreviewID, SetToken string
	}{"configuration-withdrawal", kind, reference, previewID, setToken})
}

// deadlineWithdrawalError keeps the deadline-extension conflict itself (it
// carries the required extensions), classes unreadable continuity as a
// refused withdrawal and an acknowledging actor without the right as forbidden.
func deadlineWithdrawalError(err error) error {
	var conflict *updateenforcement.Conflict
	switch {
	case errors.As(err, &conflict):
		return err
	case errors.Is(err, updateenforcement.ErrAcknowledgementForbidden):
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	case errors.Is(err, updateenforcement.ErrContinuityUnreadable):
		return fmt.Errorf("%w: %w", ErrBlocked, err)
	}
	return err
}

// projectWithdrawalDeadlines names the update-deadline extensions the
// withdrawal would require acknowledging: it removes the policies that leave
// with the targets from the current state and compares. The withdrawal itself
// compares the real after-state, so a projection that missed anything is
// refused there with the exact obligations, never accepted short.
func projectWithdrawalDeadlines(ctx context.Context, tx pgx.Tx, c withdrawalConfiguration, targets withdrawalTargets) ([]updateenforcement.Extension, error) {
	extensions := []updateenforcement.Extension{}
	// Only a declaration can carry an enforcement policy.
	if c.kind != audit.ConfigurationKindDeclaration {
		return extensions, nil
	}
	before, err := updateenforcement.Read(ctx, tx, targets.enrolments())
	if err != nil {
		return nil, deadlineWithdrawalError(err)
	}
	leaving := map[string]bool{}
	for _, enrolment := range targets.Direct {
		leaving[enrolment.String()+"/native/"+c.declaration.String()] = true
	}
	for _, head := range targets.Heads {
		leaving[head.Enrolment.String()+"/cohort/"+head.Workload] = true
	}
	after := updateenforcement.State{Floors: before.Floors}
	for _, policy := range before.Policies {
		if !leaving[policy.EnrolmentID+"/"+policy.Source] {
			after.Policies = append(after.Policies, policy)
		}
	}
	plan, err := updateenforcement.Compare(before, after)
	if err != nil {
		return nil, deadlineWithdrawalError(err)
	}
	return append(extensions, plan.Required...), nil
}

func (r WithdrawalRequest) configuration() (string, string, error) {
	switch {
	case r.DeclarationID != "" && r.PayloadIdentifier == "":
		if !canonicalid.Valid(r.DeclarationID) {
			return "", "", ErrInvalid
		}
		return audit.ConfigurationKindDeclaration, r.DeclarationID, nil
	case r.PayloadIdentifier != "" && r.DeclarationID == "":
		if len(r.PayloadIdentifier) > audit.MaxConfigurationReferenceBytes || strings.ContainsRune(r.PayloadIdentifier, 0) {
			return "", "", ErrInvalid
		}
		return audit.ConfigurationKindProfile, r.PayloadIdentifier, nil
	}
	return "", "", ErrInvalid
}

func withdrawalDigest(domain string, parts ...string) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(domain))
	for _, part := range parts {
		hash.Write([]byte{0})
		hash.Write([]byte(part))
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func resolveWithdrawalConfiguration(ctx context.Context, tx pgx.Tx, kind, reference string) (withdrawalConfiguration, error) {
	configuration := withdrawalConfiguration{kind: kind, reference: reference}
	if kind == audit.ConfigurationKindDeclaration {
		configuration.declaration = uuid.MustParse(reference)
		var origin string
		if err := tx.QueryRow(ctx, `SELECT origin FROM mdm_declarations WHERE id=$1 AND archived_at IS NULL`, configuration.declaration).Scan(&origin); err != nil {
			return configuration, err
		}
		// Reserved origins are owned by their own producers, never by an owner
		// withdrawal.
		if origin != "operator" {
			return configuration, ErrInvalid
		}
		// An enforce-latest source is withdrawn only through its group's
		// prepared cohort publication (BMC-0404 AC3), while it has a group. One
		// whose group is gone (an intent clear cascades the link away) has no
		// prepared publication left, so its delivered enforcement is withdrawn
		// here (BMC-0447).
		reserved, err := declarative.CohortUpdateSourceReservedTx(ctx, tx, configuration.declaration)
		if err != nil {
			return configuration, err
		}
		if reserved {
			orphaned, err := declarative.CohortUpdateSourceOrphanedTx(ctx, tx, configuration.declaration)
			if err != nil {
				return configuration, err
			}
			if !orphaned {
				return configuration, ErrInvalid
			}
		}
		return configuration, nil
	}
	rows, err := tx.Query(ctx, `SELECT id FROM mdm_profiles WHERE profile_identifier=$1 AND archived_at IS NULL ORDER BY id`, reference)
	if err != nil {
		return configuration, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return configuration, err
		}
		configuration.profileIDs = append(configuration.profileIDs, id)
	}
	if err := rows.Err(); err != nil {
		return configuration, err
	}
	if len(configuration.profileIDs) == 0 {
		return configuration, pgx.ErrNoRows
	}
	return configuration, nil
}

// boundBy reports whether the preview was minted for this configuration: one
// of its workloads names this configuration's source.
func (c withdrawalConfiguration) boundBy(request Request) bool {
	for _, proposal := range request.Workloads {
		switch c.kind {
		case audit.ConfigurationKindDeclaration:
			if (proposal.Kind == DeclarationWorkload || proposal.Kind == UpdateWorkload) && proposal.SourceID == c.declaration.String() {
				return true
			}
		default:
			if proposal.Kind != ProfileWorkload {
				continue
			}
			for _, id := range c.profileIDs {
				if proposal.SourceID == id.String() {
					return true
				}
			}
		}
	}
	return false
}

// discoverWithdrawalTargets lists every desired target of the configuration.
// Cohort-owned native objects are not direct or layer targets: they leave with
// their cohort grant. It reads only; callers lock before and fence between two
// calls so the second proves the first.
func discoverWithdrawalTargets(ctx context.Context, tx pgx.Tx, c withdrawalConfiguration) (withdrawalTargets, error) {
	var t withdrawalTargets
	var err error
	if c.kind == audit.ConfigurationKindDeclaration {
		if t.Direct, err = queryUUIDs(ctx, tx, `SELECT enrolment_id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND cohort_workload_id IS NULL AND standing_assignment_id IS NULL ORDER BY enrolment_id`, c.declaration); err != nil {
			return t, err
		}
		// Only all-devices native declarations have a layer authoring and
		// retraction path. Any other layer claim that cites a declaration
		// cannot be retracted by the layer primitive: fail closed.
		var cited bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision JOIN mdm_declaration_revisions d ON d.id=r.declaration_revision_id WHERE r.state='claim' AND a.cohort_workload_id IS NULL AND NOT (a.authoring_kind='native-declaration' AND a.selector_kind='all-devices') AND d.declaration_id=$1)`, c.declaration).Scan(&cited); err != nil {
			return t, err
		}
		if cited {
			return t, ErrLayerClaimCited
		}
		rows, err := tx.Query(ctx, `SELECT a.id FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision JOIN mdm_declaration_revisions d ON d.id=r.declaration_revision_id WHERE r.state='claim' AND a.authoring_kind='native-declaration' AND a.selector_kind='all-devices' AND a.cohort_workload_id IS NULL AND d.declaration_id=$1 ORDER BY a.id`, c.declaration)
		if err != nil {
			return t, err
		}
		for rows.Next() {
			var claim withdrawalLayerClaim
			if err = rows.Scan(&claim.ID); err != nil {
				rows.Close()
				return t, err
			}
			t.Layers = append(t.Layers, claim)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return t, err
		}
		if err = readClaimEnrolments(ctx, tx, t.Layers, `SELECT standing_assignment_id,enrolment_id FROM mdm_declaration_assignments WHERE standing_assignment_id=ANY($1::uuid[]) ORDER BY enrolment_id`); err != nil {
			return t, err
		}
		t.Heads, err = queryWithdrawalHeads(ctx, tx, `r.kind IN ('declaration','update-policy') AND r.body->>'declarationId'=$1`, c.declaration.String())
		return t, err
	}
	if t.Direct, err = queryUUIDs(ctx, tx, `SELECT enrolment_id FROM mdm_profile_assignments WHERE profile_identifier=$1 AND owner='direct' AND desired_present ORDER BY enrolment_id`, c.reference); err != nil {
		return t, err
	}
	rows, err := tx.Query(ctx, `SELECT a.id,COALESCE(a.enrolment_id,'00000000-0000-0000-0000-000000000000'::uuid) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision JOIN mdm_profiles p ON p.id=r.profile_id WHERE r.state='claim' AND a.authoring_kind='profile' AND a.cohort_workload_id IS NULL AND p.profile_identifier=$1 ORDER BY a.id`, c.reference)
	if err != nil {
		return t, err
	}
	for rows.Next() {
		var claim withdrawalLayerClaim
		if err = rows.Scan(&claim.ID, &claim.Device); err != nil {
			rows.Close()
			return t, err
		}
		t.Layers = append(t.Layers, claim)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return t, err
	}
	if err = readClaimEnrolments(ctx, tx, t.Layers, `SELECT cited_id,enrolment_id FROM mdm_layer_enrolment_citations WHERE cited_kind='assignment' AND cited_id=ANY($1::uuid[]) ORDER BY enrolment_id`); err != nil {
		return t, err
	}
	t.Heads, err = queryWithdrawalHeads(ctx, tx, `r.kind='profile' AND EXISTS(SELECT 1 FROM mdm_profiles p WHERE p.id::text=r.body->'proposal'->>'sourceId' AND p.profile_identifier=$1)`, c.reference)
	return t, err
}

// readClaimEnrolments fills in the devices that each claim without a device of
// its own reaches. The query takes the claims and gives (claim, enrolment) pairs.
func readClaimEnrolments(ctx context.Context, tx pgx.Tx, claims []withdrawalLayerClaim, query string) error {
	shared, ids := map[uuid.UUID]*withdrawalLayerClaim{}, []uuid.UUID{}
	for i := range claims {
		if claims[i].Device == uuid.Nil {
			shared[claims[i].ID], ids = &claims[i], append(ids, claims[i].ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, query, ids)
	if err != nil {
		return err
	}
	var id, enrolment uuid.UUID
	_, err = pgx.ForEachRow(rows, []any{&id, &enrolment}, func() error {
		shared[id].Enrolments = append(shared[id].Enrolments, enrolment)
		return nil
	})
	return err
}

func queryUUIDs(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func queryWithdrawalHeads(ctx context.Context, tx pgx.Tx, predicate string, arg string) ([]withdrawalHead, error) {
	rows, err := tx.Query(ctx, `SELECT h.workload_id::text,h.enrolment_id,h.authentication_generation::text,h.effective_revision_id::text,COALESCE(h.native_receipt_id::text,''),r.kind FROM mdm_cohort_target_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.effective_revision_id WHERE h.desired_present AND `+predicate+` ORDER BY h.workload_id,h.enrolment_id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []withdrawalHead
	for rows.Next() {
		var head withdrawalHead
		var kind string
		if err := rows.Scan(&head.Workload, &head.Enrolment, &head.Generation, &head.Revision, &head.Receipt, &kind); err != nil {
			return nil, err
		}
		head.Kind = Kind(kind)
		out = append(out, head)
	}
	return out, rows.Err()
}

// checkSourcesUnmoved is the publication fence. It runs last, after every
// ordinary lock and every write, so the shared source locks are held only for
// the tail of the transaction. Movements made by this transaction itself are
// excluded from the moved check by writer; it keeps no other accounting of its
// own writes, because the native primitives legitimately move many sources.
// Deferred constraints stay deferred and are checked at commit.
func checkSourcesUnmoved(ctx context.Context, tx pgx.Tx, snapshot string) error {
	if _, err := tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		// A source held by another writer refuses the NOWAIT lock: stale. Any
		// other failure (a cancelled or timed-out statement) is not.
		if busy := sourceLockRefusal(err); busy != nil {
			return busy
		}
		return err
	}
	var moved bool
	if err := tx.QueryRow(ctx, movedSinceSnapshotSQL, snapshot).Scan(&moved); err != nil {
		return err
	}
	if moved {
		return ErrConflict
	}
	return nil
}

// withdrawNative withdraws direct declaration, direct profile and layer
// targets through their own primitives, in a stable order.
func (w *Withdrawer) withdrawNative(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, c withdrawalConfiguration, targets withdrawalTargets, key string, now time.Time) error {
	if err := w.withdrawNativeTargets(ctx, tx, scope, session, c, targets, key, now); err != nil {
		return nativeWithdrawalRefusal(err)
	}
	return nil
}

// nativeWithdrawalRefusal gives a primitive's permanent refusal its own closed
// class. Only the class is projected; the primitive's detail stays internal. A
// transient or unknown failure keeps its own type and stays retryable.
func nativeWithdrawalRefusal(err error) error {
	switch {
	case errors.Is(err, ErrConflict), errors.Is(err, ErrForbidden), errors.Is(err, ErrInvalid), errors.Is(err, ErrBlocked), errors.Is(err, ErrUnavailable), errors.Is(err, ErrRemovalRights):
		return err
	case errors.Is(err, profiles.ErrRemovalRights):
		return fmt.Errorf("%w: %w", ErrRemovalRights, err)
	case errors.Is(err, profiles.ErrForbidden), errors.Is(err, layercompose.ErrForbidden), errors.Is(err, declarative.ErrOperatorForbidden):
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	case errors.Is(err, profiles.ErrNotFound), errors.Is(err, profiles.ErrConflict), errors.Is(err, profiles.ErrInvalidDelivery),
		errors.Is(err, declarative.ErrOperatorConflict), errors.Is(err, declarative.ErrOperatorInvalidRequest),
		errors.Is(err, layercompose.ErrNotFound), errors.Is(err, layercompose.ErrConflict), errors.Is(err, layercompose.ErrInvalid),
		errors.Is(err, declarative.ErrDeclarationNotFound), errors.Is(err, mdm.ErrTargetMutationSetChanged):
		return fmt.Errorf("%w: %w", ErrBlocked, err)
	}
	return err
}

func (w *Withdrawer) withdrawNativeTargets(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, c withdrawalConfiguration, targets withdrawalTargets, key string, now time.Time) error {
	m := w.service.materializer
	// A group or all-devices layer claim names no single device and needs no
	// scope; a direct target or a device claim must sit inside it.
	deviceTargets := len(targets.Direct) > 0
	for _, claim := range targets.Layers {
		deviceTargets = deviceTargets || claim.Device != uuid.Nil
	}
	if (len(targets.Layers) > 0 || len(targets.Direct) > 0 && c.kind == audit.ConfigurationKindProfile) && m == nil || deviceTargets && scope == nil {
		return ErrUnavailable
	}
	if c.kind == audit.ConfigurationKindProfile && len(targets.Direct) > 0 {
		if m.ProfileRouting == nil {
			return ErrUnavailable
		}
		if err := m.ProfileRouting.WithdrawDirectAssignmentsTx(ctx, tx, scope, session, targets.Direct, c.reference, key); err != nil {
			return err
		}
	}
	if len(targets.Layers) > 0 {
		if m.Profiles == nil {
			return ErrUnavailable
		}
		claims := make([]layercompose.ClaimRetraction, len(targets.Layers))
		for i, claim := range targets.Layers {
			claimKey := withdrawalDigest("brewmdm.configuration-withdrawal-layer/v1", key, claim.ID.String())
			claims[i] = layercompose.ClaimRetraction{Assignment: claim.ID, Key: hex.EncodeToString(claimKey[:])}
		}
		if err := m.Profiles.RetractClaimsTx(ctx, tx, scope, session, claims); err != nil {
			return err
		}
	}
	// Retract the fleet claims first, so that no evaluation of a manifest can
	// hand a direct declaration's row over to one.
	if c.kind == audit.ConfigurationKindDeclaration && len(targets.Direct) > 0 {
		actor, err := canonicalid.Read(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		if err := w.operator.UnassignInWithdrawalTx(ctx, tx, scope, actor, c.declaration, targets.Direct, key, now); err != nil {
			return err
		}
	}
	return nil
}

// withdrawGrants anchors one publication on the preview and flips every cohort
// target head of the configuration to a withdrawal grant, the same rows a
// published withdrawal writes. Targeting evidence is not re-evaluated: a
// withdrawal never depends on fresh facts. The native effect stays with the
// ordinary materialiser.
func (w *Withdrawer) withdrawGrants(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID, previewID string, targets withdrawalTargets, effective map[headKey]*targetHead, now time.Time) (string, error) {
	publication := uuid.NewString()
	if err := insertPublication(ctx, tx, session, actor, sid, publication, previewID, nil, now); err != nil {
		return "", err
	}
	byWorkload := map[string][]withdrawalHead{}
	for _, head := range targets.Heads {
		byWorkload[head.Workload] = append(byWorkload[head.Workload], head)
	}
	for _, workload := range targets.workloads() {
		var body []byte
		var revisionText, kind string
		if err := tx.QueryRow(ctx, `SELECT r.body,r.revision,r.kind FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id WHERE h.workload_id=$1`, workload).Scan(&body, &revisionText, &kind); err != nil {
			return "", err
		}
		// The withdrawal revision keeps the exact accepted body, so its content
		// revision still verifies; only the grants below are absent.
		revisionID := uuid.NewString()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_cohort_desired_revisions(id,publication_id,workload_id,kind,revision,body)VALUES($1,$2,$3,$4,$5,$6)`, revisionID, publication, workload, kind, revisionText, body); err != nil {
			return "", err
		}
		if _, err := writeHead(ctx, tx, workload, revisionID, publication); err != nil {
			return "", err
		}
		// Every lock is held until commit, so the workload's targets are written
		// in sets, in the order of their heads.
		heads := byWorkload[workload]
		previous, err := revisionNames(ctx, tx, heads)
		if err != nil {
			return "", err
		}
		grants, moves, replaced := make([]targetHead, 0, len(heads)), make([]headMove, 0, len(heads)), make([]string, 0, len(heads))
		decided := make([]decisionRow, 0, len(heads))
		for _, head := range heads {
			current := effective[headKey{head.Workload, head.Enrolment.String()}]
			if current == nil {
				return "", ErrConflict
			}
			previousRevision, ok := previous[current.Revision]
			if !ok {
				return "", ErrConflict
			}
			next := targetHead{Workload: workload, Enrolment: head.Enrolment.String(), Revision: revisionID, Authority: uuid.NewString(), Generation: head.Generation, Present: false, Receipt: current.Receipt}
			grants = append(grants, next)
			moves = append(moves, headMove{old: current, next: next})
			replaced = append(replaced, current.Authority)
			decision := Decision{DeviceID: next.Enrolment, EnrolmentID: next.Enrolment, AuthenticationGeneration: next.Generation, WorkloadID: workload, Kind: head.Kind, Class: Excluded, Delta: Withdraw, PreviousRevision: previousRevision, EffectiveRevisionID: next.Revision, AuthorityID: next.Authority, AuthorityGeneration: next.Generation, PreviousEffectiveRevisionID: current.Revision, PreviousAuthorityID: current.Authority, Reasons: []Reason{{"configuration-withdrawn", publication, previousRevision, "The owner withdrew this configuration from every target."}}, Sources: []Source{}, Observation: "unknown", WithdrawalMeaning: withdrawalMeaning(head.Kind)}
			decided = append(decided, decisionRow{Publication: publication, Workload: workload, Device: next.Enrolment, Enrolment: &next.Enrolment, Generation: &next.Generation, Kind: head.Kind, Class: Excluded, Delta: Withdraw, Previous: &previousRevision, Explanation: decision, EffectiveRevision: &next.Revision, Authority: &next.Authority, AuthorityGeneration: &next.Generation})
		}
		if _, err := insertGrants(ctx, tx, grants, now); err != nil {
			return "", err
		}
		if _, err := supersedeGrants(ctx, tx, replaced); err != nil {
			return "", err
		}
		if _, err := writeTargets(ctx, tx, moves); err != nil {
			return "", err
		}
		if err := insertDecisions(ctx, tx, decided); err != nil {
			return "", err
		}
	}
	return publication, nil
}

// lockWithdrawalHeads locks exactly these target heads, in the order given, in
// one statement and returns them.
func lockWithdrawalHeads(ctx context.Context, tx pgx.Tx, heads []withdrawalHead) (map[headKey]*targetHead, error) {
	if len(heads) == 0 {
		return nil, nil
	}
	workloads, enrolments := make([]string, len(heads)), make([]uuid.UUID, len(heads))
	for i, head := range heads {
		workloads[i], enrolments[i] = head.Workload, head.Enrolment
	}
	rows, err := tx.Query(ctx, `SELECT to_jsonb(h) FROM unnest($1::text[],$2::uuid[]) WITH ORDINALITY AS target(workload,enrolment,position)
 JOIN mdm_cohort_target_heads h ON h.workload_id=target.workload::uuid AND h.enrolment_id=target.enrolment ORDER BY target.position FOR UPDATE OF h`, workloads, enrolments)
	return collectHeads(rows, err)
}

// revisionNames maps the desired revisions of these heads to the content
// revisions that they name.
func revisionNames(ctx context.Context, tx pgx.Tx, heads []withdrawalHead) (map[string]string, error) {
	ids := make([]string, len(heads))
	for i, head := range heads {
		ids[i] = head.Revision
	}
	rows, err := tx.Query(ctx, `SELECT id::text,revision FROM mdm_cohort_desired_revisions WHERE id=ANY($1::text[]::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	var id, name string
	_, err = pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		names[id] = name
		return nil
	})
	return names, err
}
