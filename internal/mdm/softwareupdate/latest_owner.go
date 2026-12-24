package softwareupdate

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	// ErrLatestRequestInvalid is a request the owner routes refuse before any
	// state is read or written.
	ErrLatestRequestInvalid = errors.New("invalid enforce-latest request")
	// ErrLatestForbidden is a session without the live, fresh authority the
	// operation needs.
	ErrLatestForbidden = errors.New("enforce-latest operation is not permitted")
	// ErrLatestConflict is a request that was valid but no longer fits the
	// stored state: a stale intent revision, or a catalogue that is not current.
	ErrLatestConflict = errors.New("enforce-latest state conflict")
	// The three reasons a resolution is refused as a conflict, each also a
	// ErrLatestConflict, so the owner is told which one it was.
	errLatestCatalogueNotCurrent = fmt.Errorf("%w: the update catalogue is not current", ErrLatestConflict)
	errLatestDevicesPartial      = fmt.Errorf("%w: the device list is partial", ErrLatestConflict)
	errLatestIntentMoved         = fmt.Errorf("%w: the intent changed during resolution", ErrLatestConflict)
)

// LatestOwner is the owner-facing service over the enforce-latest intents. Every
// call re-authorises the session inside its own transaction; nothing here
// contacts a device. The resolution it stores is only the cohort's accepted
// target: publication into a cohort workload revision stays with the cohort
// publish path and its continuity floor.
type LatestOwner struct {
	pool    *pgxpool.Pool
	devices LatestDeviceSource
	timeout time.Duration
	reasons uint64
	// keyed admits one keyed re-resolution at a time in this process. Each holds
	// its key's lock on one connection while its cohorts use another, so the
	// route never needs more than two pool connections for them, however many
	// callers arrive.
	keyed chan struct{}
}

// LatestDeviceSource reads each cohort's devices (their hardware identifier and
// reported OS version) inside the caller's transaction. The resolver groups a
// cohort by hardware, so a cohort is never resolved without them: a hardware-
// blind target could name a release some member cannot install. The boolean is
// false when the device list was cut at the target bound and so is partial.
type LatestDeviceSource interface {
	LatestDevices(ctx context.Context, tx pgx.Tx) (map[string][]LatestDevice, bool, error)
}

// LatestRoleDeviceSource is the narrower reader a source may also offer so a
// re-resolution does not read every cohort's devices for each cohort it stores.
// LatestDevicesComplete answers only whether the list fits the target bound, in
// one query; LatestRoleDevices reads one cohort's devices alone. A source that
// offers neither is read in full with LatestDevices.
type LatestRoleDeviceSource interface {
	LatestDevicesComplete(ctx context.Context, tx pgx.Tx) (bool, error)
	LatestRoleDevices(ctx context.Context, tx pgx.Tx, role string) ([]LatestDevice, bool, error)
}

// NewLatestOwner binds the service to the application pool and the device
// source. Its operation timeout and acknowledgement reason bound come from the
// cohort limits file, the same source the resolver's own acknowledgement check
// reads.
func NewLatestOwner(pool *pgxpool.Pool, devices LatestDeviceSource) (*LatestOwner, error) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil || pool == nil || devices == nil || limits.OperationTimeoutSeconds == 0 || limits.OperationTimeoutSeconds > math.MaxInt32 {
		return nil, errors.New("enforce-latest owner service requires a pool, a device source and limits")
	}
	// #nosec G115 -- checked above MaxInt32.
	return &LatestOwner{pool: pool, devices: devices, timeout: time.Duration(limits.OperationTimeoutSeconds) * time.Second, reasons: limits.ReasonUTF8Bytes, keyed: make(chan struct{}, 1)}, nil
}

// LatestRoleState is one cohort as the owner sees it: the stored intent with its
// compare-and-set revisions, the target already accepted, and what the intent
// resolves to against the current catalogue right now (nil with no intent).
type LatestRoleState struct {
	Role               string            `json:"role"`
	GroupPriority      *int32            `json:"groupPriority,omitempty"`
	GroupName          *string           `json:"groupName,omitempty"`
	Intent             *LatestIntent     `json:"intent"`
	IntentRevision     int64             `json:"intentRevision"`
	IntentSetAt        *time.Time        `json:"intentSetAt"`
	ResolutionRevision int64             `json:"resolutionRevision"`
	Accepted           *ResolvedUpdate   `json:"accepted"`
	Preview            *LatestResolution `json:"preview"`
	// Groups and HeldDevices are the preview's hardware groups, one enforcement
	// each, and the devices no group could place. Both are lists, empty without
	// an intent.
	Groups      []LatestGroup      `json:"groups"`
	HeldDevices []LatestHeldDevice `json:"heldDevices"`
	// StoredGroups is what is persisted for each hardware group (its accepted
	// target, pending hold, acknowledged extension, hardware and whether it is
	// vacated), highest key first. A preview group with no stored entry is not
	// stored yet: its deadline is fixed when the cohort is next resolved.
	StoredGroups []LatestGroupRecord `json:"storedGroups"`
	Error        string              `json:"error"`
}

// LatestOwnerView is the owner read. Complete is false when the intents could
// not all be resolved against a current catalogue, so the reader never takes a
// stale or partial preview for the whole truth.
type LatestOwnerView struct {
	AsOf      time.Time         `json:"asOf"`
	Catalogue CatalogueState    `json:"catalogue"`
	Complete  bool              `json:"complete"`
	Roles     []LatestRoleState `json:"roles"`
}

// LatestSetRequest replaces a cohort's intent. ExpectedRevision is the intent
// revision the owner read (0 when none exists); any other value is refused
// without writing.
type LatestSetRequest struct {
	Role             string
	GroupPriority    *int32
	Intent           LatestIntent
	ExpectedRevision int64
}

// LatestResolveRequest triggers re-resolution of every stored intent against the
// current catalogue. Acknowledgements accept one exact held extension per cohort.
// A cohort that keeps to its major version takes it from the OS version each
// of its devices reports; the request supplies none.
type LatestResolveRequest struct {
	Acknowledgements map[string]LatestAcknowledgement
	// Key is the caller's Idempotency-Key, 16 to 128 characters. A call that
	// repeats a key it already completed, with the same request, returns the
	// response that call returned; the same key with another request is a
	// conflict. Empty means no replay (a direct caller that wants none).
	Key string
}

// The two outcomes of one cohort in a re-resolution. Each cohort is its own
// transaction, so the call can commit one and refuse another; the result names
// which, and a cohort's failure never describes the others.
const (
	// LatestOutcomeCommitted: the cohort's transaction committed, so its
	// resolution (and any audit fact) is stored exactly as reported.
	LatestOutcomeCommitted = "committed"
	// LatestOutcomeRefused: nothing was stored for the cohort; Error says why.
	LatestOutcomeRefused = "refused"
)

// LatestCohortResult is one cohort's resolution and whether it was committed.
type LatestCohortResult struct {
	RoleLatestResolution
	Outcome string `json:"outcome"`
}

// LatestResolveResult is what each cohort resolved to, in role order.
type LatestResolveResult struct {
	AsOf      time.Time            `json:"asOf"`
	Catalogue CatalogueState       `json:"catalogue"`
	Roles     []LatestCohortResult `json:"roles"`
}

func latestSessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	actor, errActor := canonicalid.Read(session.UserID)
	sid, errSession := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || errActor != nil || errSession != nil {
		return uuid.Nil, uuid.Nil, ErrLatestForbidden
	}
	return actor, sid, nil
}

func knownLatestRole(role string) bool {
	for _, known := range LatestRoles {
		if known == role {
			return true
		}
	}
	return false
}

func (o *LatestOwner) run(ctx context.Context, options pgx.TxOptions, operation func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	return store.WithTx(ctx, o.pool, options, func(tx pgx.Tx) error { return operation(ctx, tx) })
}

// requireLatestWriter is the browser authority: a live routine session with
// operations.create, the same bar as a cohort publication.
func requireLatestWriter(ctx context.Context, tx pgx.Tx, actor, sid uuid.UUID) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sid, now, authz.OperationsCreate); err != nil {
		return time.Time{}, ErrLatestForbidden
	}
	return now, nil
}

// readLatestCatalogue returns the snapshot the daily poller last accepted and
// its state, by the same rule the update preview uses: current only when the
// latest reserved poll succeeded by the database clock. An absent or
// unparseable snapshot is unavailable, never an error.
func readLatestCatalogue(ctx context.Context, tx pgx.Tx) (*Catalogue, CatalogueState, error) {
	var body []byte
	var fetched time.Time
	var lastError *string
	var current bool
	err := tx.QueryRow(ctx, `SELECT snapshot.body,snapshot.fetched_at,state.last_error_code,
 COALESCE(state.last_success_at>=state.last_attempt_at AND snapshot.fetched_at<=statement_timestamp(),false)
 FROM mdm_software_update_catalogue_state state JOIN mdm_software_update_catalogue_snapshots snapshot ON snapshot.id=state.current_snapshot_id WHERE state.singleton`).Scan(&body, &fetched, &lastError, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, CatalogueState{State: "unavailable"}, nil
	}
	if err != nil {
		return nil, CatalogueState{}, err
	}
	catalogue, parseErr := ParseLatestCatalogue(body)
	if parseErr != nil {
		return nil, CatalogueState{State: "unavailable"}, nil
	}
	state := CatalogueState{State: "current", FetchedAt: &fetched, LastErrorCode: lastError}
	if lastError != nil || !current {
		state.State = "unknown"
	}
	return &catalogue, state, nil
}

func roleStateOf(stored StoredLatest, groups []LatestGroupRecord) LatestRoleState {
	intent, setAt := stored.Intent.Normalized(), stored.IntentSetAt
	if groups == nil {
		groups = []LatestGroupRecord{}
	}
	return LatestRoleState{Role: stored.Role, GroupPriority: stored.GroupPriority, GroupName: stored.GroupName, Intent: &intent, IntentRevision: stored.IntentRevision, IntentSetAt: &setAt, ResolutionRevision: stored.ResolutionRevision, Accepted: stored.Prior, Groups: []LatestGroup{}, HeldDevices: []LatestHeldDevice{}, StoredGroups: groups}
}

// View reads every cohort's intent, its accepted target and the live preview of
// what the intent resolves to, from one repeatable-read snapshot. It writes and
// sends nothing.
func (o *LatestOwner) View(ctx context.Context, session auth.Session) (LatestOwnerView, error) {
	var view LatestOwnerView
	err := o.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsRead); err != nil {
			return ErrLatestForbidden
		}
		catalogue, state, err := readLatestCatalogue(ctx, tx)
		if err != nil {
			return err
		}
		stored, err := LoadLatest(ctx, tx, false)
		if err != nil {
			return err
		}
		var devices map[string][]LatestDevice
		var devicesComplete bool
		if len(stored) == 0 {
			// With no intents there are no previews. The view still reports
			// whether the fleet fits the resolver's target limit.
			devicesComplete, err = o.devicesComplete(ctx, tx)
		} else {
			devices, devicesComplete, err = o.devices.LatestDevices(ctx, tx)
		}
		if err != nil {
			return err
		}
		view = LatestOwnerView{AsOf: now, Catalogue: state, Complete: devicesComplete, Roles: make([]LatestRoleState, 0, len(LatestRoles))}
		inputs := make([]RoleLatestInput, 0, len(stored))
		byRole := map[string]LatestRoleState{}
		for _, item := range stored {
			groups, err := LoadLatestGroups(ctx, tx, item.Role)
			if err != nil {
				return err
			}
			byRole[item.Role] = roleStateOf(item, groups)
			inputs = append(inputs, RoleLatestInput{Role: item.Role, Intent: item.Intent, IntentSetAt: item.IntentSetAt, Prior: item.Prior, Devices: nonNilDevices(devices[item.Role]), StoredGroups: groups})
		}
		resolved := map[string]RoleLatestResolution{}
		for _, item := range buildLatestPreview(PreviewInput{Now: now, Catalogue: catalogue, Latest: inputs, MacLatestDeviceListPartial: !devicesComplete}, state.State) {
			resolved[item.Role] = item
		}
		scopes := append([]string{}, LatestRoles...)
		for _, item := range stored {
			if LatestDeviceGroup(item.Role) {
				scopes = append(scopes, item.Role)
			}
		}
		for _, role := range scopes {
			entry, present := byRole[role]
			if !present {
				entry = LatestRoleState{Role: role, Groups: []LatestGroup{}, HeldDevices: []LatestHeldDevice{}, StoredGroups: []LatestGroupRecord{}}
			} else if item, ok := resolved[role]; ok {
				preview := item.Resolution
				entry.Preview, entry.Error = &preview, item.Error
				entry.Groups, entry.HeldDevices = nonNilGroups(item.Groups), nonNilHeld(item.HeldDevices)
			}
			if present && (entry.Preview == nil || entry.Error != "" || state.State != "current") {
				view.Complete = false
			}
			view.Roles = append(view.Roles, entry)
		}
		return nil
	})
	return view, err
}

// Set creates or replaces one cohort's intent. It is a compare-and-set on the
// intent revision, serialised per cohort, and writes its audit fact in the same
// transaction. Saving the values already stored changes and audits nothing.
func (o *LatestOwner) Set(ctx context.Context, session auth.Session, request LatestSetRequest) (LatestRoleState, error) {
	var actor, sid uuid.UUID
	var err error
	if session.AgentGrant != nil {
		// A grant has no session: the issuer is the actor and the grant is
		// rechecked in the write transaction.
		if actor, err = canonicalid.Read(session.UserID); err != nil || session.ID != "" || session.Scope != "" {
			return LatestRoleState{}, ErrLatestForbidden
		}
	} else if actor, sid, err = latestSessionIDs(session); err != nil {
		return LatestRoleState{}, err
	}
	group := LatestDeviceGroup(request.Role)
	if !ValidLatestScope(request.Role) || request.ExpectedRevision < 0 ||
		group != (request.GroupPriority != nil) || (group && *request.GroupPriority < 0) {
		return LatestRoleState{}, ErrLatestRequestInvalid
	}
	intent := request.Intent.Normalized()
	if intent.Validate() != nil {
		return LatestRoleState{}, ErrLatestRequestInvalid
	}
	var result LatestRoleState
	err = o.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.update-latest/"+request.Role); err != nil {
			return err
		}
		var now time.Time
		var err error
		if session.AgentGrant != nil {
			if err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
				return ErrLatestForbidden
			}
			if now, err = store.DatabaseNow(ctx, tx); err != nil {
				return err
			}
		} else if now, err = requireLatestWriter(ctx, tx, actor, sid); err != nil {
			return err
		}
		before, err := LoadLatest(ctx, tx, true, request.Role)
		if err != nil {
			return err
		}
		var revision int64
		if len(before) == 1 {
			revision = before[0].IntentRevision
		}
		if request.ExpectedRevision != revision {
			return ErrLatestConflict
		}
		if group && (len(before) == 0 || *request.GroupPriority > 0) {
			var exists bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=$1)`, request.Role).Scan(&exists); err != nil {
				return err
			}
			if !exists || (len(before) == 0 && *request.GroupPriority == 0) {
				return ErrLatestConflict
			}
		}
		if err = setLatestIntent(ctx, tx, request.Role, intent, request.GroupPriority, actor, now); err != nil {
			return err
		}
		after, err := LoadLatest(ctx, tx, false, request.Role)
		if err != nil {
			return err
		}
		if len(after) != 1 {
			return ErrLatestNotFound
		}
		if after[0].IntentRevision != revision {
			entry, err := audit.NewMDMUpdateLatestIntentSetEvent(actor.String(), request.Role, after[0].Intent.DelayDays, after[0].Intent.DeadlineTime, after[0].Intent.Normalized().MajorUpgrades, after[0].IntentRevision, after[0].GroupPriority)
			if err != nil {
				return err
			}
			if err = audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
				return err
			}
			if session.AgentGrant != nil {
				// The intent has no id of its own: link the use to the audit
				// event this write created.
				var event uuid.UUID
				if err = tx.QueryRow(ctx, `SELECT event_id FROM api_agent_domain_events WHERE use_event_id=$1`, session.AgentGrant.UseID).Scan(&event); err != nil {
					return err
				}
				if err = auth.RecordAgentResource(ctx, tx, event.String()); err != nil {
					return err
				}
			}
		}
		groups, err := LoadLatestGroups(ctx, tx, request.Role)
		if err != nil {
			return err
		}
		result = roleStateOf(after[0], groups)
		return nil
	})
	return result, err
}

// validateResolve refuses malformed input before any state is read. An
// acknowledgement must be an exact, well-formed hold with a bounded
// reason; the resolver then accepts it only against the hold it recomputes.
func (o *LatestOwner) validateResolve(request LatestResolveRequest) error {
	for role, ack := range request.Acknowledgements {
		if !ValidLatestScope(role) || !validAcknowledgementShape(ack) || strings.TrimSpace(ack.Reason) == "" || !utf8.ValidString(ack.Reason) || uint64(len(ack.Reason)) > o.reasons {
			return ErrLatestRequestInvalid
		}
	}
	return nil
}

func validAcknowledgementShape(ack LatestAcknowledgement) bool {
	if !updateenforcement.ValidVersion(ack.Version) {
		return false
	}
	for _, deadline := range []string{ack.BeforeDeadline, ack.AfterDeadline} {
		if _, err := time.Parse(deviceLocalLayout, deadline); err != nil || len(deadline) != len(deviceLocalLayout) {
			return false
		}
	}
	return true
}

// Resolve re-resolves every stored cohort against the current catalogue and
// stores each LatestResolved outcome, one transaction per cohort so one cohort's
// failure never rolls back another's. A catalogue that is not current resolves
// nothing: it is refused, not guessed from. A held cohort stays on its prior
// target and reports the exact hold an owner or admin may acknowledge; an
// acknowledgement that matched is audited in the transaction that stored it.
// A retained receipt replays for the same browser actor or the same bearer
// token; the same key with a different request in that scope is a conflict.
func (o *LatestOwner) Resolve(ctx context.Context, session auth.Session, request LatestResolveRequest) (LatestResolveResult, error) {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return LatestResolveResult{}, ErrLatestForbidden
	}
	if err = o.validateResolve(request); err != nil {
		return LatestResolveResult{}, err
	}
	receipt, err := receiptFor(actor, session, request)
	if err != nil {
		return LatestResolveResult{}, err
	}
	if receipt == nil {
		return o.resolve(ctx, session, actor, sid, request, nil)
	}
	return o.resolveUnderKey(ctx, session, actor, sid, request, receipt)
}

func (o *LatestOwner) resolve(ctx context.Context, session auth.Session, actor, sid uuid.UUID, request LatestResolveRequest, receipt *resolveReceipt) (LatestResolveResult, error) {
	var err error
	var replayed *LatestResolveResult
	var catalogue *Catalogue
	var state CatalogueState
	var roles []string
	intents := map[string]LatestIntent{}
	err = o.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := requireLatestResolutionWriter(ctx, tx, session, actor, sid, len(request.Acknowledgements) > 0); err != nil {
			return err
		}
		var err error
		// A repeat of a completed call is answered from its receipt, after the same
		// authority a fresh call needs and before anything is read or resolved.
		if receipt != nil {
			if replayed, err = receipt.find(ctx, tx); err != nil || replayed != nil {
				return err
			}
		}
		if catalogue, state, err = readLatestCatalogue(ctx, tx); err != nil {
			return err
		}
		stored, err := LoadLatest(ctx, tx, false)
		if err != nil {
			return err
		}
		for _, item := range stored {
			roles = append(roles, item.Role)
			intents[item.Role] = item.Intent.Normalized()
		}
		var complete bool
		if complete, err = o.devicesComplete(ctx, tx); err != nil {
			return err
		}
		if !complete {
			// A partial device list could place a device in the wrong group.
			return errLatestDevicesPartial
		}
		return nil
	})
	if err != nil {
		return LatestResolveResult{}, err
	}
	if replayed != nil {
		return *replayed, nil
	}
	if catalogue == nil || state.State != "current" {
		return LatestResolveResult{}, errLatestCatalogueNotCurrent
	}
	result := LatestResolveResult{Catalogue: state, Roles: make([]LatestCohortResult, 0, len(roles))}
	forbidden := 0
	unconfirmed := false
	for _, role := range roles {
		item, now, err := o.resolveRole(ctx, session, actor, sid, role, request)
		outcome := LatestOutcomeCommitted
		if errors.Is(err, errLatestCommitUnconfirmed) {
			// Nothing can truthfully be called refused for this cohort. Keep
			// attempting the others, but return a dependency failure below and
			// never persist a guessed response under the request's key.
			unconfirmed = true
			continue
		}
		if err != nil {
			// A cohort that failed is reported on its own: the cohorts before it
			// committed and the ones after it are still tried.
			if errors.Is(err, ErrLatestForbidden) {
				forbidden++
			}
			item = RoleLatestResolution{Role: role, Intent: intents[role], Resolution: LatestResolution{State: LatestUnresolved, Reason: "this cohort could not be re-resolved"}, Groups: []LatestGroup{}, HeldDevices: []LatestHeldDevice{}, Error: latestFailureText(err)}
		}
		if item.Error != "" {
			outcome = LatestOutcomeRefused
		}
		if now.After(result.AsOf) {
			result.AsOf = now
		}
		result.Roles = append(result.Roles, LatestCohortResult{RoleLatestResolution: item, Outcome: outcome})
	}
	if unconfirmed {
		return LatestResolveResult{}, errLatestCommitUnconfirmed
	}
	if len(roles) > 0 && forbidden == len(roles) {
		// Every cohort was refused for lack of authority, so nothing committed
		// and a plain refusal is the whole truth. With any other mix the owner
		// still sees each cohort's own outcome.
		return LatestResolveResult{}, ErrLatestForbidden
	}
	if result.AsOf.IsZero() {
		result.AsOf = time.Now().UTC()
	}
	if receipt != nil {
		// A call in which no cohort committed changed nothing, so there is nothing
		// to replay: its key stays free for a retry once the cause has passed.
		for _, cohort := range result.Roles {
			if cohort.Outcome == LatestOutcomeCommitted {
				return o.recordResolveReceipt(ctx, receipt, result)
			}
		}
	}
	return result, nil
}

// latestFailureText is the closed text a cohort's failure is reported with;
// a database error never reaches the owner.
func latestFailureText(err error) string {
	switch {
	case errors.Is(err, errLatestCatalogueNotCurrent):
		return errLatestCatalogueNotCurrent.Error()
	case errors.Is(err, errLatestDevicesPartial):
		return errLatestDevicesPartial.Error()
	case errors.Is(err, errLatestIntentMoved):
		return errLatestIntentMoved.Error()
	case errors.Is(err, ErrLatestConflict):
		return ErrLatestConflict.Error()
	case errors.Is(err, ErrLatestForbidden):
		return "the session is no longer permitted to re-resolve this cohort"
	case errors.Is(err, ErrLatestNotFound):
		return ErrLatestNotFound.Error()
	default:
		return "re-resolution failed"
	}
}

// requireLatestResolutionWriter keeps the same live predicate for a fresh
// evaluation and its receipt. A bearer locks its exact grant and issuer; a
// browser locks its original session authority. Both use the same Owner/Admin
// gate for acknowledgements.
func requireLatestResolutionWriter(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID, acknowledging bool) (time.Time, error) {
	if session.AgentGrant != nil {
		var err error
		if acknowledging {
			err = updateenforcement.RequireAcknowledgingWriter(ctx, tx, session)
		} else {
			err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
		}
		if err != nil {
			return time.Time{}, ErrLatestForbidden
		}
		return store.DatabaseNow(ctx, tx)
	}
	now, err := requireLatestWriter(ctx, tx, actor, sid)
	if err != nil {
		return time.Time{}, err
	}
	if acknowledging {
		if err := updateenforcement.RequireAcknowledgingWriter(ctx, tx, session); err != nil {
			return now, ErrLatestForbidden
		}
	}
	return now, nil
}

func (o *LatestOwner) resolveRole(ctx context.Context, session auth.Session, actor, sid uuid.UUID, role string, request LatestResolveRequest) (RoleLatestResolution, time.Time, error) {
	var item RoleLatestResolution
	var at time.Time
	var txid string
	err := o.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		ack, acknowledging := request.Acknowledgements[role]
		now, err := requireLatestResolutionWriter(ctx, tx, session, actor, sid, acknowledging)
		at = now
		if err != nil {
			return err
		}
		stored, err := LoadLatest(ctx, tx, true, role)
		if err != nil {
			return err
		}
		if len(stored) != 1 {
			return ErrLatestNotFound
		}
		current := stored[0]
		// The catalogue and the cohort's devices are read again under this
		// cohort's row lock, so a target is never stored from inputs that moved
		// since the call began: a stale catalogue or a partial device list
		// refuses this cohort instead.
		catalogue, state, err := readLatestCatalogue(ctx, tx)
		if err != nil {
			return err
		}
		if catalogue == nil || state.State != "current" {
			return errLatestCatalogueNotCurrent
		}
		devices, complete, err := o.roleDevices(ctx, tx, role)
		if err != nil {
			return err
		}
		if !complete {
			return errLatestDevicesPartial
		}
		var acknowledgement *LatestAcknowledgement
		if acknowledging {
			acknowledgement = &ack
		}
		var saved bool
		if item, saved, err = resolveAndStoreLatest(ctx, tx, current, *catalogue, now, nonNilDevices(devices[role]), acknowledgement); err != nil || item.Error != "" {
			return err
		}
		revision := current.ResolutionRevision
		if saved {
			if err = tx.QueryRow(ctx, `SELECT resolution_revision FROM mdm_update_latest_intents WHERE role=$1`, current.Role).Scan(&revision); err != nil {
				return err
			}
		}
		// Bind both facts to the actor just checked here, not to an inherited
		// audit context. This is also the source for direct service callers.
		auditCtx := audit.LatestResolutionAuditContext(ctx, session.AgentUseID())
		if err = appendLatestResolutionFacts(auditCtx, tx, actor, sid, current.Role, revision, saved, item); err != nil {
			return err
		}
		// Only a completed body has a transaction ID. After this successful
		// statement the only remaining operation is COMMIT, whose reply can
		// be lost after the database committed the resolution and its audit.
		return tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&txid)
	})
	if errors.Is(err, ErrLatestIntentChanged) {
		err = errLatestIntentMoved
	}
	if err != nil && txid != "" {
		err = o.reconcileLatestCommit(ctx, txid, err)
	}
	return item, at, err
}

func appendLatestResolutionFacts(ctx context.Context, tx pgx.Tx, actor, sid uuid.UUID, scope string, revision int64, saved bool, item RoleLatestResolution) error {
	appender := audit.NewPostgresAppender()
	if acknowledged := acknowledgedHold(item); acknowledged != nil {
		entry, err := audit.NewMDMUpdateLatestHoldAcknowledgedEvent(actor.String(), scope, acknowledged.Version, acknowledged.BeforeDeadline, acknowledged.AfterDeadline)
		if err != nil {
			return err
		}
		if err = appender.Append(ctx, tx, entry); err != nil {
			return err
		}
	}
	entry, err := audit.NewMDMUpdateLatestResolutionCommittedEvent(actor, sid, scope, revision, saved)
	if err != nil {
		return err
	}
	return appender.Append(ctx, tx, entry)
}

// acknowledgedHold is the extension this resolution accepted, on the cohort or
// on one of its hardware groups (a grouped cohort has none of its own). One
// acknowledgement covers one exact hold, so at most one is accepted.
func acknowledgedHold(item RoleLatestResolution) *LatestHold {
	if acknowledged := item.Resolution.Acknowledged; acknowledged != nil && item.Resolution.State == LatestResolved {
		return acknowledged
	}
	for _, group := range item.Groups {
		if acknowledged := group.Resolution.Acknowledged; acknowledged != nil && group.Resolution.State == LatestResolved {
			return acknowledged
		}
	}
	return nil
}

func nonNilDevices(devices []LatestDevice) []LatestDevice {
	if devices == nil {
		return []LatestDevice{}
	}
	return devices
}

func nonNilGroups(groups []LatestGroup) []LatestGroup {
	if groups == nil {
		return []LatestGroup{}
	}
	return groups
}

func nonNilHeld(held []LatestHeldDevice) []LatestHeldDevice {
	if held == nil {
		return []LatestHeldDevice{}
	}
	return held
}

// LatestDevicesByRole partitions managed devices into their selected policy
// scopes. Missing facts stay unknown for the hardware resolver.
func LatestDevicesByRole(devices []DeviceInput) map[string][]LatestDevice {
	result := make(map[string][]LatestDevice, len(LatestRoles))
	for _, role := range LatestRoles {
		result[role] = []LatestDevice{}
	}
	for _, device := range devices {
		key := latestDeviceScope(device)
		if ValidLatestScope(key) {
			result[key] = append(result[key], latestDevice(device))
		}
	}
	return result
}
