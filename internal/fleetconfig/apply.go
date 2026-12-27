package fleetconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

const timestampLayout = "2006-01-02T15:04:05.000000Z"

// ApplyRequest names one content-addressed plan. The plan is not persisted
// (contract §1.8): apply recomputes it under lock from the exact bundle bytes
// and the generation time implied by expiresAt, and requires the same digest.
type ApplyRequest struct {
	Bundle         PlanRequest
	PlanDigest     string
	BundleDigest   string
	SourceRevision string
	ExpiresAt      string
}

// ApplyReceipt is immutable once committed; a replay returns its exact bytes.
// It names one actor, a token or a person and their session, and never carries
// bearer material or a digest of it.
type ApplyReceipt struct {
	APIVersion          string          `json:"apiVersion"`
	ReceiptID           string          `json:"receiptId"`
	Instance            string          `json:"instance"`
	SourceRevision      string          `json:"sourceRevision"`
	BundleDigest        string          `json:"bundleDigest"`
	PlanDigest          string          `json:"planDigest"`
	ObservedStateDigest string          `json:"observedStateDigest"`
	TokenID             string          `json:"tokenId,omitempty"`
	TokenScope          string          `json:"tokenScope,omitempty"`
	UserID              string          `json:"userId,omitempty"`
	SessionID           string          `json:"sessionId,omitempty"`
	AppliedAt           string          `json:"appliedAt"`
	Mutations           []ApplyMutation `json:"mutations"`
}
type ApplyMutation struct {
	Kind              string  `json:"kind"`
	Key               string  `json:"key"`
	Action            string  `json:"action"`
	ObservedRevision  *uint64 `json:"observedRevision"`
	ResultingRevision *uint64 `json:"resultingRevision"`
	BeforeSHA256      *string `json:"beforeSha256"`
	AfterSHA256       string  `json:"afterSha256"`
	// PolicyRevision is the complete signed revision a created or updated
	// Brewfile published in this apply; null for every other kind and deletions.
	PolicyRevision *uint64 `json:"policyRevision"`
}
type ApplyOutcome struct {
	Receipt  []byte
	Replayed bool
}

// DecodeApplyRequest reads the plan transport grammar plus four closed string
// members; decoded file bytes still pass through the production codec.
func DecodeApplyRequest(raw []byte) (ApplyRequest, error) {
	bundle, values, err := decodeEnvelope(raw, []string{"planDigest", "bundleDigest", "sourceRevision", "expiresAt"})
	if err != nil {
		return ApplyRequest{}, invalid()
	}
	request := ApplyRequest{Bundle: bundle, PlanDigest: values["planDigest"], BundleDigest: values["bundleDigest"], SourceRevision: values["sourceRevision"], ExpiresAt: values["expiresAt"]}
	if !digestPattern.MatchString(request.PlanDigest) || !digestPattern.MatchString(request.BundleDigest) || !validSourceRevision(request.SourceRevision) {
		return ApplyRequest{}, invalid()
	}
	if _, err := parseTimestamp(request.ExpiresAt); err != nil {
		return ApplyRequest{}, err
	}
	if _, err := bundle.input(); err != nil {
		return ApplyRequest{}, err
	}
	return request, nil
}

// ValidIdempotencyKey bounds the caller key by the limits authority; it is
// digested before storage and never logged.
func ValidIdempotencyKey(key string) bool {
	if !boundsAvailable() || uint64(len(key)) < fleetBounds.IdempotencyKeyMinimumBytes || uint64(len(key)) > fleetBounds.IdempotencyKeyMaximumBytes {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] <= ' ' || key[i] > '~' {
			return false
		}
	}
	return true
}

func parseTimestamp(value string) (time.Time, error) {
	parsed, err := time.Parse(timestampLayout, value)
	if err != nil || parsed.UTC().Format(timestampLayout) != value {
		return time.Time{}, invalid()
	}
	return parsed.UTC(), nil
}

type ApplyService struct {
	pool      *pgxpool.Pool
	limits    Limits
	tokens    *apitoken.Service
	groups    *groups.Service
	brewfiles *brewfile.Service
	policy    *policy.Service
	audit     audit.Appender
	// assignments is nil when MDM is off. Profile assignments are then refused.
	assignments *layercompose.Authoring
	// definitions is nil when MDM is off. ADE definitions are then refused.
	definitions *adeprofile.Service
	settings    *runtimesettings.Store
	// packages and apps are nil when MDM is off. Their assignments are then refused.
	packages *pkgcatalogue.Service
	apps     *appsbooks.CatalogueService
}

// UsePackageAssignments supplies the package catalogue before the service is mounted.
func (service *ApplyService) UsePackageAssignments(writer *pkgcatalogue.Service) {
	service.packages = writer
}

// UseAppStoreAssignments supplies the Apps and Books writer before the service is mounted.
func (service *ApplyService) UseAppStoreAssignments(writer *appsbooks.CatalogueService) {
	service.apps = writer
}

// UseADEDefinitions supplies the ADE writer before the service is mounted.
func (service *ApplyService) UseADEDefinitions(writer *adeprofile.Service) {
	service.definitions = writer
}

// UseProfileAssignments supplies the MDM writer before the service is mounted.
func (service *ApplyService) UseProfileAssignments(writer *layercompose.Authoring) {
	service.assignments = writer
}

func NewApplyService(pool *pgxpool.Pool, limits Limits, tokens *apitoken.Service, groupService *groups.Service, brewfileService *brewfile.Service, policyService *policy.Service, appender audit.Appender) (*ApplyService, error) {
	if !boundsAvailable() || pool == nil || limits.MaximumTargets <= 0 || tokens == nil || groupService == nil || brewfileService == nil || policyService == nil || appender == nil {
		return nil, errors.New("fleet configuration apply dependencies required")
	}
	return &ApplyService{pool: pool, limits: limits, tokens: tokens, groups: groupService, brewfiles: brewfileService, policy: policyService, audit: appender, settings: runtimesettings.NewStore(pool, runtimesettings.Shipped)}, nil
}

// Preflight refuses an unusable bearer before the route reads a request body.
func (service *ApplyService) Preflight(ctx context.Context, presentation string) error {
	return service.tokens.PreflightApply(ctx, presentation)
}

// applyActor is the one actor of an apply: a token, or a person and their
// session. user is the person in both cases.
type applyActor struct {
	user uuid.UUID
	// token, scope and use are set for an apply token and an agent credential.
	token, use uuid.UUID
	scope      apitoken.Scope
	// session is set for a person in the console.
	session uuid.UUID
}

// Apply executes exactly one recomputed plan in one SERIALIZABLE transaction,
// or changes nothing. Token errors are returned as apitoken errors.
func (service *ApplyService) Apply(ctx context.Context, presentation, idempotencyKey string, request ApplyRequest) (ApplyOutcome, error) {
	if service == nil || !ValidIdempotencyKey(idempotencyKey) {
		return ApplyOutcome{}, invalid()
	}
	var admitted apitoken.Actor
	return service.apply(ctx, idempotencyKey, request, func(ctx context.Context) (*pgxpool.Conn, func(), error) {
		// Admission (rate, last use, use audit) commits on its own short
		// transaction and returns its connection before the business transaction
		// opens, so one apply never holds two pooled connections.
		var err error
		if admitted, err = service.tokens.AdmitApply(ctx, presentation); err != nil {
			return nil, nil, err
		}
		conn, err := service.pool.Acquire(ctx)
		if err != nil {
			return nil, nil, failure("unavailable")
		}
		return conn, conn.Release, nil
	}, func(ctx context.Context, tx pgx.Tx) (applyActor, error) {
		// Every apply, publishing or not, re-locks the exact token and its minter
		// (active Owner, apply capability, native credential) in this transaction.
		if err := service.tokens.RevalidateApplyInTx(ctx, tx, presentation, admitted); err != nil {
			return applyActor{}, err
		}
		token, e1 := canonicalid.Read(admitted.TokenID)
		minter, e2 := canonicalid.Read(admitted.MintedByUserID)
		if e1 != nil || e2 != nil {
			return applyActor{}, failure("unavailable")
		}
		return applyActor{user: minter, token: token, use: admitted.UseID, scope: apitoken.FleetConfigApply}, nil
	}, nil)
}

// ApplyConsole applies the plan a person reviewed in the console, or that their
// agent credential names. A person needs a recent sign-in. It takes only the
// bytes of the server's latest comparison with the saved repository, so the
// recorded commit is one the server read. Policy publication stays with apply
// tokens, so a bundle that holds a Brewfile is refused. A plan from Git never
// holds one.
func (service *ApplyService) ApplyConsole(ctx context.Context, session auth.Session, idempotencyKey string, request ApplyRequest) (ApplyOutcome, error) {
	if service == nil || !ValidIdempotencyKey(idempotencyKey) {
		return ApplyOutcome{}, invalid()
	}
	return service.apply(ctx, idempotencyKey, request, func(ctx context.Context) (*pgxpool.Conn, func(), error) {
		// Nobody can save another repository, branch or environment until
		// this apply has ended.
		conn, release, err := service.settings.HoldGitConnection(ctx)
		if err != nil {
			return nil, nil, failure("unavailable")
		}
		return conn, release, nil
	}, func(ctx context.Context, tx pgx.Tx) (applyActor, error) {
		user, err := canonicalid.Read(session.UserID)
		if err != nil {
			return applyActor{}, ErrForbidden
		}
		actor := applyActor{user: user}
		if grant := session.AgentGrant; grant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, authz.FleetConfigApply, true)
			actor.token, actor.use, actor.scope = grant.TokenID, grant.UseID, apitoken.AgentOperations
		} else {
			var now time.Time
			if actor.session, err = canonicalid.Read(session.ID); err != nil {
				return applyActor{}, ErrForbidden
			}
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				return applyActor{}, transactionFailure(err)
			}
			err = auth.RequireFleetAdministrativeCapability(ctx, tx, user, actor.session, now, true, authz.FleetConfigApply)
		}
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return applyActor{}, ErrForbidden
		}
		if err != nil {
			return applyActor{}, transactionFailure(err)
		}
		return actor, nil
	}, func(ctx context.Context, tx pgx.Tx, bundle ValidatedBundle) (string, error) {
		connection, err := service.settings.GitConnectionTx(ctx, tx)
		if err != nil {
			return "", failure("unavailable")
		}
		return comparedCommit(ctx, tx, connection, bundle)
	})
}

// comparedCommit returns the commit of the server's latest successful comparison
// of the saved connection when that comparison planned exactly this bundle. A
// newer comparison, another repository, branch or environment, or none is a
// stale plan.
func comparedCommit(ctx context.Context, tx pgx.Tx, connection runtimesettings.GitConnection, bundle ValidatedBundle) (string, error) {
	digest, err := hex.DecodeString(bundle.BundleDigest)
	if err != nil {
		return "", failure("unavailable")
	}
	var commit string
	err = tx.QueryRow(ctx, `SELECT commit_sha FROM fleet_config_git_refresh
WHERE repository=$1 AND ref=$2 AND environment=$3 AND bundle_digest=$4 AND commit_sha IS NOT NULL`, connection.Repository, connection.Ref, connection.Environment, digest).Scan(&commit)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", failure("stale-plan")
	}
	if err != nil {
		return "", transactionFailure(err)
	}
	if commit != bundle.Fleet.SourceRevision {
		return "", failure("stale-plan")
	}
	return commit, nil
}

// apply runs one plan. admit runs before the transaction opens and gives the
// connection to open it on, and authorize returns the actor from inside it.
// reviewed is set for the console route: it returns the commit the server itself
// compared for this bundle.
func (service *ApplyService) apply(ctx context.Context, idempotencyKey string, request ApplyRequest, admit func(context.Context) (*pgxpool.Conn, func(), error), authorize func(context.Context, pgx.Tx) (applyActor, error), reviewed func(context.Context, pgx.Tx, ValidatedBundle) (string, error)) (ApplyOutcome, error) {
	input, err := request.Bundle.input()
	if err != nil {
		return ApplyOutcome{}, err
	}
	codec := Codec{Limits: service.limits}
	bundle, err := codec.DecodeAndCanonicalize(input)
	if err != nil {
		return ApplyOutcome{}, err
	}
	// MDM documents are backup and comparison records. They cannot be adopted
	// as code-owned or written through the generic group/Brewfile executor.
	for _, document := range bundle.Documents {
		if reviewed != nil && document.Resource.Kind == "Brewfile" {
			return ApplyOutcome{}, failure("unrepresentable-resource")
		}
		if mdmExportKind(document.Resource.Kind) {
			return ApplyOutcome{}, failure("unrepresentable-resource")
		}
	}
	expires, err := parseTimestamp(request.ExpiresAt)
	if err != nil {
		return ApplyOutcome{}, err
	}
	generated := expires.Add(-time.Duration(fleetBounds.PlanLifetimeSeconds) * time.Second) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	idempotency := sha256.Sum256(append([]byte("brewmdm.fleet-config.apply-idempotency.v2\x00"), idempotencyKey...))

	ctx, cancel := context.WithTimeout(ctx, time.Duration(fleetBounds.ApplyTimeoutSeconds)*time.Second) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	defer cancel()
	conn, release, err := admit(ctx)
	if err != nil {
		return ApplyOutcome{}, err
	}
	// Registered before the rollback, so it runs after the transaction ends.
	defer release()
	unlock, err := lockConsoleValues(ctx, conn, bundle)
	if err != nil {
		return ApplyOutcome{}, err
	}
	defer unlock()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return ApplyOutcome{}, failure("unavailable")
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	// Applies are serialised by a transaction-scoped namespace lock that never
	// waits: a concurrent apply gets a retryable conflict at once instead of
	// parking a pooled connection. A same-key retry racing a just-committed
	// apply fails closed on the row locks or the receipt key, then replays.
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('brewmdm.fleet-config.apply.v2',0))`).Scan(&locked); err != nil {
		return ApplyOutcome{}, transactionFailure(err)
	}
	if !locked {
		return ApplyOutcome{}, failure("apply-conflict")
	}
	withdrawn, err := service.softwareWithdrawalExits(ctx, tx, bundle)
	if err != nil {
		return ApplyOutcome{}, err
	}
	// One call locks every device that may lose an app, in one order.
	removalScope, err := service.lockAppRemovals(ctx, tx, bundle, withdrawn)
	if err != nil {
		return ApplyOutcome{}, err
	}
	// Take the group writer lease before the actor and namespace row locks.
	// The serializable namespace locks below still reject a stale group snapshot.
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return ApplyOutcome{}, transactionFailure(err)
	}
	actor, err := authorize(ctx, tx)
	if err != nil {
		return ApplyOutcome{}, err
	}
	// The retry digest binds the token, or the person who applies.
	principal := actor.token
	if principal == uuid.Nil {
		principal = actor.user
	}
	requestDigest := applyRequestDigest(principal, request)

	var storedDigest, storedReceipt []byte
	err = tx.QueryRow(ctx, `SELECT request_digest,receipt FROM fleet_config_apply_receipts WHERE idempotency_digest=$1`, idempotency[:]).Scan(&storedDigest, &storedReceipt)
	switch {
	case err == nil:
		if string(storedDigest) != string(requestDigest[:]) {
			return ApplyOutcome{}, failure("idempotency-conflict")
		}
		if err := tx.Commit(ctx); err != nil {
			return ApplyOutcome{}, transactionFailure(err)
		}
		return ApplyOutcome{Receipt: storedReceipt, Replayed: true}, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return ApplyOutcome{}, transactionFailure(err)
	}
	if bundle.BundleDigest != request.BundleDigest || bundle.Fleet.SourceRevision != request.SourceRevision {
		return ApplyOutcome{}, failure("stale-plan")
	}
	// The commit the console's audit record names comes from the server.
	var compared string
	if reviewed != nil {
		if compared, err = reviewed(ctx, tx, bundle); err != nil {
			return ApplyOutcome{}, err
		}
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ApplyOutcome{}, transactionFailure(err)
	}
	if !now.Before(expires) {
		return ApplyOutcome{}, failure("plan-expired")
	}
	if generated.After(now) {
		return ApplyOutcome{}, failure("stale-plan")
	}
	if err := lockNamespace(ctx, tx, bundle); err != nil {
		return ApplyOutcome{}, err
	}
	queryer := transactionQueryer{tx: tx, timestamp: now}
	loader := PostgresLoader{Documents: bundle.Documents, ExpectedInstance: bundle.Fleet.Instance, Adopt: bundle.Fleet.Adopt}
	snapshot, err := loader.Load(ctx, queryer, bundle.Fleet.Scope, service.limits)
	if err != nil {
		return ApplyOutcome{}, staleAdoption(bundle.Fleet.Adopt, err)
	}
	snapshot.GeneratedAt = generated
	plan, err := (Planner{}).PlanSnapshot(ctx, snapshot, bundle)
	if err != nil {
		return ApplyOutcome{}, err
	}
	if plan.PlanDigest != request.PlanDigest || plan.ExpiresAt != request.ExpiresAt {
		return ApplyOutcome{}, failure("stale-plan")
	}
	receiptID := uuid.New()
	live := map[string]LiveResource{}
	for _, resource := range snapshot.Resources {
		live[resource.Key] = resource
	}
	documents := map[string]Document{}
	for _, document := range bundle.Documents {
		documents[document.Resource.Key] = document
	}
	// Recording this apply locks a default or suspended setting the console holds
	// now, whether or not its value changes.
	refusal, err := needsOwner(bundle, live)
	if err != nil {
		return ApplyOutcome{}, err
	}
	if refusal != nil {
		if err := adeprofile.RequireDefaultWriterTx(ctx, tx, actor.user); errors.Is(err, adeprofile.ErrForbidden) {
			return ApplyOutcome{}, refusal
		} else if err != nil {
			return ApplyOutcome{}, transactionFailure(err)
		}
	}
	write := applyWrite{actor: actor.user, token: actor.token, use: actor.use, session: actor.session, receipt: receiptID, assignments: snapshot.assignments, software: snapshot.software, rosters: snapshot.rosters}
	executed, err := service.executeChanges(ctx, tx, write, plan, documents, live)
	if err != nil {
		return ApplyOutcome{}, err
	}
	// Policy publication runs inside this transaction: devices can observe only
	// the complete signed revisions this apply commits, or none of them.
	published, err := service.publishPolicies(ctx, tx, actor.token, actor.user, receiptID, requestDigest[:], executed, documents, live)
	if err != nil {
		return ApplyOutcome{}, err
	}
	deleted, err := service.executeDeletes(ctx, tx, write, plan, live)
	if err != nil {
		return ApplyOutcome{}, err
	}
	executed = append(executed, deleted...)
	if err := checkPrerequisites(ctx, tx, write.software, executed); err != nil {
		return ApplyOutcome{}, err
	}
	// Every group has its new members and every withdrawn assignment has ended,
	// so an app that something else still gives the device stays on it.
	// A token's or agent credential's use joins each removal to this apply's
	// own events, which name the receipt. A person has no use.
	attributed := ctx
	if actor.use != uuid.Nil {
		attributed = audit.WithAgentUse(ctx, actor.use)
	}
	skippedRemovals, err := appsbooks.QueueStaticGroupExits(attributed, tx, removalScope, actor.user, snapshot.appExits)
	if err != nil {
		return ApplyOutcome{}, appRemovalFailure(err)
	}
	// The complete apply must converge: replanning the same bundle against the
	// mutated state is all-noop, or nothing commits.
	// Each adoption is a stored key by now. Adopting an assignment and changing it
	// replaces its row, so the reviewed reference would name the ended one.
	loader.Adopt = nil
	after, err := loader.Load(ctx, queryer, bundle.Fleet.Scope, service.limits)
	if err != nil {
		return ApplyOutcome{}, failure("unavailable")
	}
	after.GeneratedAt = generated
	converged, err := (Planner{}).PlanSnapshot(ctx, after, bundle)
	if err != nil {
		return ApplyOutcome{}, failure("unavailable")
	}
	resulting := map[string]uint64{}
	for _, entry := range converged.Entries {
		if entry.Action != "noop" && entry.Action != "unmanaged" {
			return ApplyOutcome{}, failure("unavailable")
		}
		if entry.ObservedRevision != nil {
			resulting[entry.Key] = *entry.ObservedRevision
		}
	}
	receipt := ApplyReceipt{APIVersion: APIVersion, ReceiptID: receiptID.String(), Instance: plan.Instance, SourceRevision: plan.SourceRevision, BundleDigest: plan.BundleDigest, PlanDigest: plan.PlanDigest, ObservedStateDigest: plan.ObservedStateDigest, AppliedAt: now.UTC().Format(timestampLayout), Mutations: []ApplyMutation{}}
	if actor.token != uuid.Nil {
		receipt.TokenID, receipt.TokenScope = actor.token.String(), string(actor.scope)
	} else {
		receipt.UserID, receipt.SessionID = actor.user.String(), actor.session.String()
	}
	for _, mutation := range executed {
		m := ApplyMutation{Kind: mutation.entry.Kind, Key: mutation.entry.Key, Action: mutation.entry.Action, ObservedRevision: mutation.entry.ObservedRevision, AfterSHA256: hashHex(mutation.entry.After)}
		before := mutation.entry.Before
		if mutation.entry.Action == "delete" && before == nil {
			// A non-portable group has no before document. Bind the receipt
			// to the same internal observation as the reviewed snapshot.
			before = live[mutation.entry.Key].deleteObservation
			if before == nil {
				return ApplyOutcome{}, failure("unavailable")
			}
		}
		if before != nil {
			digest := hashHex(before)
			m.BeforeSHA256 = &digest
		}
		if mutation.entry.Action != "delete" {
			revision, ok := resulting[mutation.entry.Key]
			if !ok {
				return ApplyOutcome{}, failure("unavailable")
			}
			m.ResultingRevision = &revision
		}
		if binding, ok := published[mutation.entry.Key]; ok {
			revision := binding.Revision
			m.PolicyRevision = &revision
		}
		receipt.Mutations = append(receipt.Mutations, m)
	}
	raw, err := CanonicalJSON(receipt)
	if err != nil {
		return ApplyOutcome{}, failure("unavailable")
	}
	if err := recordReceipt(ctx, tx, receiptID, idempotency[:], requestDigest[:], actor, now, plan, raw, receipt.Mutations, executed, published); err != nil {
		return ApplyOutcome{}, err
	}
	if err := recordOwnership(ctx, tx, receiptID, bundle, after); err != nil {
		return ApplyOutcome{}, err
	}
	for _, mutation := range executed {
		var entry audit.Entry
		var err error
		if reviewed == nil {
			entry, err = audit.NewFleetConfigResourceApplied(actor.user.String(), mutation.resourceID, receiptID.String(), actor.token.String(), mutation.entry.Kind, mutation.entry.Key, mutation.entry.Action)
		} else {
			entry, err = audit.NewFleetConfigResourceAppliedInConsole(audit.FleetConfigConsoleApply{
				UserID: actor.user, SessionID: actor.session, AgentTokenID: actor.token, ResourceID: mutation.resourceID, ReceiptID: receiptID.String(),
				Kind: mutation.entry.Kind, Key: mutation.entry.Key, Action: mutation.entry.Action, SourceRevision: compared, PlanDigest: plan.PlanDigest,
			})
		}
		if err != nil {
			return ApplyOutcome{}, failure("unavailable")
		}
		if err := service.audit.Append(attributed, tx, entry); err != nil {
			return ApplyOutcome{}, transactionFailure(err)
		}
	}
	// An agent's use names the receipt it wrote. A token apply records none.
	if reviewed != nil {
		if err := auth.RecordAgentResource(ctx, tx, receiptID.String()); err != nil {
			return ApplyOutcome{}, transactionFailure(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ApplyOutcome{}, transactionFailure(err)
	}
	if skippedRemovals > 0 {
		obs.Logger(ctx).WarnContext(ctx, "fleet configuration apply left out reviewed app removals", "receipt_id", receiptID.String(), "skipped_count", skippedRemovals)
	}
	for _, mutation := range executed {
		if mutation.class == adeDefinitionClass || mutation.class == platformClass {
			service.definitions.Notify()
			break
		}
	}
	return ApplyOutcome{Receipt: raw}, nil
}

func applyRequestDigest(principal uuid.UUID, request ApplyRequest) [sha256.Size]byte {
	p := newPreimage("brewmdm.fleet-config.apply-request.v2")
	p.str(principal.String())
	for _, digest := range []string{request.PlanDigest, request.BundleDigest} {
		raw, _ := hex.DecodeString(digest)
		p.frame(raw)
	}
	p.str(request.SourceRevision)
	p.str(request.ExpiresAt)
	var out [sha256.Size]byte
	copy(out[:], p.h.Sum(nil))
	return out
}

// lockNamespace takes row locks in stable id order before the snapshot is
// read. Under SERIALIZABLE a row changed since the snapshot fails 40001, and a
// browser writer arriving later waits for this commit. policy_state comes after
// the group and Brewfile rows and before any endpoint row, the order every
// policy writer and reader keeps: activation holds policy_state while its
// issuance takes each active endpoint's foreign key, so an apply that locked
// static group members first and published later deadlocked with it (#1417).
func lockNamespace(ctx context.Context, tx pgx.Tx, bundle ValidatedBundle) error {
	if err := lockSoftware(ctx, tx, bundle); err != nil {
		return err
	}
	limit := int64(fleetBounds.SnapshotRowsTotal) + 1 // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	adopted := adoptedIDs(bundle, func(kind string) bool { return kind == gitProfileAssignment })
	for _, lock := range []struct {
		statement string
		args      []any
	}{
		{`SELECT count(*) FROM (SELECT id FROM device_groups ORDER BY id LIMIT $1 FOR UPDATE) locked`, []any{limit}},
		{`SELECT count(*) FROM (SELECT id FROM brewfiles ORDER BY id LIMIT $1 FOR UPDATE) locked`, []any{limit}},
		{`SELECT count(*) FROM (SELECT a.id FROM mdm_layer_assignments a WHERE a.id=ANY($2::uuid[]) OR EXISTS (SELECT 1 FROM fleet_config_resource_keys k WHERE k.resource_class='profile_assignment' AND k.resource_id=a.id) ORDER BY a.id LIMIT $1 FOR UPDATE OF a) locked`, []any{limit, adopted}},
		{`SELECT count(*) FROM (SELECT id FROM fleet_config_ade_definitions ORDER BY id LIMIT $1 FOR UPDATE) locked`, []any{limit}},
	} {
		var count int64
		if err := tx.QueryRow(ctx, lock.statement, lock.args...).Scan(&count); err != nil {
			return transactionFailure(err)
		}
		if count >= limit {
			return failure("unavailable")
		}
	}
	// A static group's profile order has its own row. A console change to it
	// leaves the group's row as it was, so the lock above does not see it.
	declared := []string{}
	for _, document := range bundle.Documents {
		if document.Resource.Kind == "StaticGroup" {
			declared = append(declared, document.Resource.Key)
		}
	}
	if _, err := tx.Exec(ctx, `SELECT group_id FROM mdm_layer_group_priorities WHERE group_id IN (
 SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='group' AND resource_key=ANY($1::text[])) OR group_id=ANY($2::uuid[]) ORDER BY group_id FOR NO KEY UPDATE`,
		declared, adoptedIDs(bundle, func(kind string) bool { return kind == "StaticGroup" })); err != nil {
		return transactionFailure(err)
	}
	if err := policy.EnterPolicyStateWrite(ctx, tx); err != nil {
		return transactionFailure(err)
	}
	var policySingleton bool
	if err := tx.QueryRow(ctx, `SELECT singleton FROM policy_state WHERE singleton FOR UPDATE`).Scan(&policySingleton); err != nil {
		return transactionFailure(err)
	}
	if !policySingleton {
		return failure("unavailable")
	}
	endpoints := []string{}
	for _, document := range bundle.Documents {
		if document.Resource.Kind != "StaticGroup" || document.Resource.DesiredState != "present" {
			continue
		}
		var spec staticSpec
		if decodeSpec(document.Resource, &spec) != nil {
			return failure("unavailable")
		}
		endpoints = append(endpoints, spec.Members...)
	}
	if len(endpoints) > 0 {
		rows, err := tx.Query(ctx, `SELECT id FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, endpoints)
		if err != nil {
			return transactionFailure(err)
		}
		for rows.Next() {
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return transactionFailure(err)
		}
	}
	return nil
}

type executedMutation struct {
	entry      PlanEntry
	resourceID string
	class      string
}

// applyWrite attributes every write of one apply. One of use and session is set.
type applyWrite struct {
	actor, token, use, session, receipt uuid.UUID
	assignments                         map[string]assignmentTarget
	software                            map[string]softwareTarget
	rosters                             map[string]groups.SerialRoster
}

func (service *ApplyService) executeChanges(ctx context.Context, tx pgx.Tx, write applyWrite, plan Plan, documents map[string]Document, live map[string]LiveResource) ([]executedMutation, error) {
	executed := []executedMutation{}
	for _, entry := range plan.Entries {
		if entry.Action != "create" && entry.Action != "update" && entry.Action != "adopt" {
			continue
		}
		document, ok := documents[entry.Key]
		if !ok {
			return nil, failure("unavailable")
		}
		mutation, err := service.mutate(ctx, tx, write, entry, document.Resource, live)
		if err != nil {
			return nil, err
		}
		if entry.Action == "create" || entry.Action == "adopt" {
			if _, err := tx.Exec(ctx, `INSERT INTO fleet_config_resource_keys (resource_key,resource_class,resource_id,receipt_id) VALUES ($1,$2,$3,$4)`, entry.Key, mutation.class, mutation.resourceID, write.receipt); err != nil {
				return nil, transactionFailure(err)
			}
		}
		executed = append(executed, mutation)
	}
	return executed, nil
}

// executeDeletes removes only explicit absent resources, dependants before
// what they reference: reverse registry order.
func (service *ApplyService) executeDeletes(ctx context.Context, tx pgx.Tx, write applyWrite, plan Plan, live map[string]LiveResource) ([]executedMutation, error) {
	executed := []executedMutation{}
	if err := service.withdrawSoftware(ctx, tx, write, plan, live); err != nil {
		return nil, err
	}
	for i := len(plan.Entries) - 1; i >= 0; i-- {
		entry := plan.Entries[i]
		if entry.Action != "delete" {
			continue
		}
		resource, ok := live[entry.Key]
		if !ok || resource.Kind != entry.Kind {
			return nil, failure("unavailable")
		}
		class := resourceClass(entry.Kind)
		if class == "group" {
			id, err := uuid.Parse(resource.ID)
			if err != nil {
				return nil, failure("unavailable")
			}
			if err := groups.RequireGroupScopeEdit(ctx, tx, id, write.actor); err != nil {
				return nil, domainFailure(err)
			}
		}
		if !softwareKind(entry.Kind) {
			if _, err := tx.Exec(ctx, `SELECT fleet_config_delete_resource($1,$2::uuid)`, class, resource.ID); err != nil {
				return nil, deleteFailure(err)
			}
		}
		executed = append(executed, executedMutation{entry: entry, resourceID: resource.ID, class: class})
	}
	// A rollout setting names its target group by value, so no foreign key
	// holds the target. Check after every delete, so that one apply may remove
	// a rollout's own group together with its target.
	for _, mutation := range executed {
		if mutation.class != "group" {
			continue
		}
		groupID, err := canonicalid.Read(mutation.resourceID)
		if err != nil {
			return nil, failure("unavailable")
		}
		targeted, err := runtimesettings.AgentRolloutTargetsGroupTx(ctx, tx, groupID)
		if err != nil {
			return nil, failure("unavailable")
		}
		if targeted {
			return nil, failure("resource-in-use")
		}
	}
	return executed, nil
}

type policyBinding struct {
	PolicyID string
	Revision uint64
}

type brewfileActivation struct {
	key, resourceID string
	source          string
	authoritative   bool
	target          *targetSpec
}

// publishPolicies compiles every created or updated Brewfile with the shared
// browser compiler and publishes through the policy service's single apply
// entry. Fleet-wide Brewfiles fold into one baseline, so one apply never
// leaves an intermediate fleet revision; each scoped Brewfile is one scoped
// activation, as in the console.
func (service *ApplyService) publishPolicies(ctx context.Context, tx pgx.Tx, tokenID, minter, receiptID uuid.UUID, requestDigest []byte, executed []executedMutation, documents map[string]Document, live map[string]LiveResource) (map[string]policyBinding, error) {
	fleet, scoped := []brewfileActivation{}, []brewfileActivation{}
	for _, mutation := range executed {
		if mutation.entry.Kind != "Brewfile" {
			continue
		}
		var spec brewSpec
		if decodeSpec(documents[mutation.entry.Key].Resource, &spec) != nil {
			return nil, failure("unavailable")
		}
		entries := make([]brewfile.StructuredEntry, 0, len(spec.Entries))
		for _, e := range spec.Entries {
			entries = append(entries, brewfile.StructuredEntry{Kind: brewfile.Kind(e.Kind), Value: e.Value})
		}
		document, err := brewfile.CanonicalizeStructured(entries, spec.Authoritative)
		if err != nil {
			return nil, failure("unrepresentable-resource")
		}
		activation := brewfileActivation{key: mutation.entry.Key, resourceID: mutation.resourceID, source: document.CanonicalSource, authoritative: spec.Authoritative, target: spec.Target}
		if spec.Target == nil {
			fleet = append(fleet, activation)
		} else {
			scoped = append(scoped, activation)
		}
	}
	bindings := map[string]policyBinding{}
	publish := func(label string, members []brewfileActivation, selector *policy.Selector) error {
		sets := make([]brewfile.Set, 0, len(members))
		for _, member := range members {
			set := brewfile.Set{ID: member.resourceID, Source: member.source, Authoritative: member.authoritative}
			if selector != nil {
				set.TargetGroup = &brewfile.TargetGroup{GroupID: selector.GroupID, Revision: selector.GroupRevision, Priority: selector.GroupPriority}
			}
			sets = append(sets, set)
		}
		_, authoring, err := brewfile.CompilePublishedTx(ctx, tx, sets)
		if errors.Is(err, brewfile.ErrUnqualifiedContribution) {
			return failure("resource-conflict")
		}
		if errors.Is(err, brewfile.ErrUnavailable) {
			return transactionFailure(err)
		}
		if err != nil {
			return failure("unrepresentable-resource")
		}
		idempotency := sha256.Sum256([]byte("brewmdm.fleet-config.apply-policy.v2\x00" + receiptID.String() + "\x00" + label))
		fingerprint := sha256.Sum256(append(append([]byte("brewmdm.fleet-config.apply-policy-request.v2\x00"), requestDigest...), label...))
		receipt, err := service.policy.PublishForFleetApplyTx(ctx, tx, policy.FleetApplyActivation{TokenID: tokenID.String(), MinterUserID: minter.String(), IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:], Input: authoring, Selector: selector})
		if err != nil {
			return policyFailure(err)
		}
		if receipt.Status != policy.ActivationStatusActivated || receipt.Revision == 0 || receipt.ActivatedByOwnerUserID != minter.String() {
			return failure("unavailable")
		}
		for _, member := range members {
			id, err := canonicalid.Read(member.resourceID)
			if err != nil {
				return failure("unavailable")
			}
			if err := service.brewfiles.RecordCompiledTx(ctx, tx, id, receipt.Revision); err != nil {
				return transactionFailure(err)
			}
			bindings[member.key] = policyBinding{PolicyID: receipt.PolicyID, Revision: receipt.Revision}
		}
		return nil
	}
	if len(fleet) > 0 {
		if err := publish("fleet", fleet, nil); err != nil {
			return nil, err
		}
	}
	for _, member := range scoped {
		target, ok := live[member.target.Key]
		if !ok || target.Kind != member.target.Kind {
			return nil, failure("unrepresentable-resource")
		}
		selector := policy.Selector{Kind: policy.SelectorGroup, GroupID: target.ID, GroupRevision: member.target.Revision, GroupPriority: int(member.target.Priority)}
		if err := publish("brewfile:"+member.key, []brewfileActivation{member}, &selector); err != nil {
			return nil, err
		}
	}
	return bindings, nil
}

func policyFailure(err error) error {
	var conflict *policy.SelectorConflictError
	switch {
	case errors.Is(err, policy.ErrPublishConflict):
		return failure("apply-conflict")
	case errors.As(err, &conflict), errors.Is(err, policy.ErrActivationConflict):
		return failure("resource-conflict")
	case errors.Is(err, policy.ErrActivationInvalid):
		return failure("unrepresentable-resource")
	case errors.Is(err, policy.ErrActivationForbidden):
		return ErrForbidden
	default:
		return failure("unavailable")
	}
}

func (service *ApplyService) mutate(ctx context.Context, tx pgx.Tx, write applyWrite, entry PlanEntry, resource Resource, live map[string]LiveResource) (executedMutation, error) {
	actor := write.actor
	mutation := executedMutation{entry: entry, class: resourceClass(entry.Kind)}
	roster, bySerial := write.rosters[entry.Key]
	var current LiveResource
	if entry.Action == "update" || entry.Action == "adopt" {
		var ok bool
		if current, ok = live[entry.Key]; !ok || current.Kind != entry.Kind {
			return executedMutation{}, failure("unavailable")
		}
		mutation.resourceID = current.ID
		if entry.Action == "adopt" && !bySerial && bytes.Equal(entry.Before, entry.After) {
			return mutation, nil
		}
	} else if entry.Action != "create" {
		return executedMutation{}, failure("unavailable")
	}
	switch entry.Kind {
	case "StaticGroup":
		if spec, ok := serialSpec(resource); ok && bySerial {
			id, err := service.applySerialGroup(ctx, tx, write, entry.Key, spec, roster, current)
			if err != nil {
				return executedMutation{}, err
			}
			mutation.resourceID = id
			break
		}
		var spec staticSpec
		if decodeSpec(resource, &spec) != nil {
			return executedMutation{}, failure("unavailable")
		}
		definition := groups.DefinitionTx{ActorUserID: actor, Name: spec.Name, Description: optionalText(spec.Description), EndpointIDs: spec.Members}
		if entry.Action == "create" {
			id, _, err := service.groups.CreateTx(ctx, tx, definition, nil)
			if err != nil {
				return executedMutation{}, domainFailure(err)
			}
			mutation.resourceID = id.String()
		} else if _, err := service.groups.ReviseTx(ctx, tx, uuid.MustParse(current.ID), definition); err != nil {
			return executedMutation{}, domainFailure(err)
		}
	case "DynamicGroup":
		var spec dynamicSpec
		if decodeSpec(resource, &spec) != nil {
			return executedMutation{}, failure("unavailable")
		}
		definition := groups.DefinitionTx{ActorUserID: actor, Name: spec.Name, Description: optionalText(spec.Description), EndpointIDs: []string{}}
		if entry.Action == "create" {
			id, _, err := service.groups.CreateTx(ctx, tx, definition, &spec.Rule)
			if err != nil {
				return executedMutation{}, domainFailure(err)
			}
			mutation.resourceID = id.String()
			break
		}
		before, err := resourceFromBytes(current.Canonical)
		var old dynamicSpec
		if err != nil || decodeSpec(before, &old) != nil {
			return executedMutation{}, failure("unavailable")
		}
		groupID := uuid.MustParse(current.ID)
		if old.Name != spec.Name || old.Description != spec.Description {
			members, err := service.groups.CurrentEndpointIDsTx(ctx, tx, groupID)
			if err != nil {
				return executedMutation{}, domainFailure(err)
			}
			definition.EndpointIDs = members
			if _, err := service.groups.ReviseTx(ctx, tx, groupID, definition); err != nil {
				return executedMutation{}, domainFailure(err)
			}
		}
		oldRule, e1 := json.Marshal(old.Rule)
		newRule, e2 := json.Marshal(spec.Rule)
		if e1 != nil || e2 != nil {
			return executedMutation{}, failure("unavailable")
		}
		if string(oldRule) != string(newRule) {
			if err := service.groups.SetRuleTx(ctx, tx, groupID, actor, spec.Rule); err != nil {
				return executedMutation{}, domainFailure(err)
			}
		}
	case "Brewfile":
		var spec brewSpec
		if decodeSpec(resource, &spec) != nil {
			return executedMutation{}, failure("unavailable")
		}
		entries := make([]brewfile.StructuredEntry, 0, len(spec.Entries))
		for _, e := range spec.Entries {
			entries = append(entries, brewfile.StructuredEntry{Kind: brewfile.Kind(e.Kind), Value: e.Value})
		}
		document, err := brewfile.CanonicalizeStructured(entries, spec.Authoritative)
		if err != nil {
			return executedMutation{}, failure("unrepresentable-resource")
		}
		input := brewfile.CreateInput{Name: spec.Name, Source: document.CanonicalSource, Authoritative: spec.Authoritative}
		if spec.Target != nil {
			target, ok := live[spec.Target.Key]
			if !ok || target.Kind != spec.Target.Kind {
				return executedMutation{}, failure("unrepresentable-resource")
			}
			input.TargetGroup = &brewfile.TargetGroup{GroupID: target.ID, Revision: spec.Target.Revision, Priority: int(spec.Target.Priority)}
		}
		if entry.Action == "create" {
			set, err := service.brewfiles.CreateTx(ctx, tx, actor, input)
			if err != nil {
				return executedMutation{}, domainFailure(err)
			}
			mutation.resourceID = set.ID
		} else if _, err := service.brewfiles.UpdateTx(ctx, tx, actor, uuid.MustParse(current.ID), input); err != nil {
			return executedMutation{}, domainFailure(err)
		}
	case gitProfileAssignment:
		target, ok := write.assignments[entry.Key]
		if !ok {
			return executedMutation{}, failure("unavailable")
		}
		if service.assignments == nil {
			return executedMutation{}, gitAssignmentRefusal(entry.Key, "device management is not configured here")
		}
		if target.groupID == uuid.Nil {
			id, err := createdGroup(ctx, tx, resource)
			if err != nil {
				return executedMutation{}, err
			}
			target.groupID = id
		}
		input := layercompose.GroupProfileTx{ActorUserID: actor, ActorSessionID: write.session, TokenUseID: write.use, GroupID: target.groupID, ProfileID: target.profileID, IdempotencyKey: write.receipt.String() + "\x00" + entry.Key}
		if entry.Action != "create" {
			input.AssignmentID, input.ExpectedRevision = uuid.MustParse(current.ID), int64(current.Revision) // #nosec G115 -- read from a positive bigint.
		}
		id, err := service.assignments.ApplyGroupProfileTx(ctx, tx, input)
		if err != nil {
			return executedMutation{}, assignmentFailure(entry.Key, err)
		}
		mutation.resourceID = id.String()
	case gitPackageAssignment, gitAppStoreAssignment:
		id, err := service.applySoftware(ctx, tx, write, resource)
		if err != nil {
			return executedMutation{}, err
		}
		mutation.resourceID = id
	case gitADEDefinition:
		id, err := service.applyADEDefinition(ctx, tx, write, entry, resource, current)
		if err != nil {
			return executedMutation{}, err
		}
		mutation.resourceID = id
	case gitSetting:
		id, err := applySetting(ctx, tx, write, resource)
		if err != nil {
			return executedMutation{}, err
		}
		mutation.resourceID = id
	case gitPlatformDefault:
		id, err := service.applyPlatformDefault(ctx, tx, write, resource)
		if err != nil {
			return executedMutation{}, err
		}
		mutation.resourceID = id
	default:
		return executedMutation{}, failure("unavailable")
	}
	if !canonicalid.Valid(mutation.resourceID) {
		return executedMutation{}, failure("unavailable")
	}
	return mutation, nil
}

func recordReceipt(ctx context.Context, tx pgx.Tx, receiptID uuid.UUID, idempotency, requestDigest []byte, actor applyActor, now time.Time, plan Plan, raw []byte, mutations []ApplyMutation, executed []executedMutation, published map[string]policyBinding) error {
	decode := func(value string) []byte { b, _ := hex.DecodeString(value); return b }
	var tokenID, tokenScope, sessionID any
	if actor.token != uuid.Nil {
		tokenID, tokenScope = actor.token, string(actor.scope)
	} else {
		sessionID = actor.session
	}
	if _, err := tx.Exec(ctx, `INSERT INTO fleet_config_apply_receipts (id,idempotency_digest,request_digest,token_id,token_scope,session_id,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		receiptID, idempotency, requestDigest, tokenID, tokenScope, sessionID, actor.user, plan.Instance, plan.SourceRevision, decode(plan.PlanDigest), decode(plan.BundleDigest), decode(plan.ObservedStateDigest), now, raw); err != nil {
		return transactionFailure(err)
	}
	for i, mutation := range mutations {
		var before []byte
		if mutation.BeforeSHA256 != nil {
			before = decode(*mutation.BeforeSHA256)
		}
		var observed, resulting any
		if mutation.ObservedRevision != nil {
			observed = int64(*mutation.ObservedRevision) // #nosec G115 -- revisions are positive bigint values read from PostgreSQL.
		}
		if mutation.ResultingRevision != nil {
			resulting = int64(*mutation.ResultingRevision) // #nosec G115 -- revisions are positive bigint values read from PostgreSQL.
		}
		var policyID, policyRevision any
		if binding, ok := published[mutation.Key]; ok {
			policyID = binding.PolicyID
			policyRevision = int64(binding.Revision) // #nosec G115 -- policy revisions are positive bigint values.
		}
		if _, err := tx.Exec(ctx, `INSERT INTO fleet_config_apply_mutations (receipt_id,ordinal,resource_key,kind,action,resource_id,observed_revision,resulting_revision,before_sha256,after_sha256,policy_id,policy_revision) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			receiptID, i, mutation.Key, mutation.Kind, mutation.Action, executed[i].resourceID, observed, resulting, before, decode(mutation.AfterSHA256), policyID, policyRevision); err != nil {
			return transactionFailure(err)
		}
	}
	return nil
}

func resourceClass(kind string) string {
	switch kind {
	case "Brewfile":
		return "brewfile"
	case gitProfileAssignment:
		return profileAssignmentClass
	case gitADEDefinition:
		return adeDefinitionClass
	case gitSetting:
		return settingClass
	case gitPlatformDefault:
		return platformClass
	case gitPackageAssignment:
		return codeownership.PackageAssignment
	case gitAppStoreAssignment:
		return codeownership.AppStoreAssignment
	default:
		return "group"
	}
}

func optionalText(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func domainFailure(err error) error {
	var limit groups.TargetLimitError
	switch {
	case errors.Is(err, groups.ErrForbidden):
		return ErrForbidden
	case errors.As(err, &limit), errors.Is(err, groups.ErrConflict):
		return failure("resource-conflict")
	case errors.Is(err, groups.ErrNotFound), errors.Is(err, brewfile.ErrNotFound):
		return failure("stale-plan")
	case errors.Is(err, groups.ErrInvalid), errors.Is(err, brewfile.ErrInvalidInput):
		return failure("unrepresentable-resource")
	default:
		return failure("unavailable")
	}
}

func assignmentFailure(key string, err error) error {
	switch {
	case errors.Is(err, layercompose.ErrStaleRevision), errors.Is(err, layercompose.ErrNotFound):
		return failure("stale-plan")
	case errors.Is(err, layercompose.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, profiles.ErrProfileUUIDReused):
		return gitAssignmentRefusal(key, "a device in this group already had different content under this profile's UUID. Give the new revision its own PayloadUUID")
	case errors.Is(err, layercompose.ErrConflict):
		return failure("resource-conflict")
	case errors.Is(err, layercompose.ErrInvalid):
		return gitAssignmentRefusal(key, "this profile cannot be assigned to a group")
	default:
		return transactionFailure(err)
	}
}

func deleteFailure(err error) error {
	if errors.Is(groups.RuleReferenceDeleteError(err), groups.ErrGroupInUse) {
		return failure("resource-in-use")
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return failure("resource-in-use")
	}
	return transactionFailure(err)
}

// transactionFailure maps serialization and deadlock aborts to a retryable
// concurrent-write conflict; every other database error is unavailable.
func transactionFailure(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01" || pgErr.Code == "55P03" || pgErr.Code == "23505") {
		return failure("apply-conflict")
	}
	return failure("unavailable")
}
