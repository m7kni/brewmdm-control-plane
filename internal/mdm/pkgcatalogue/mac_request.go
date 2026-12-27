package pkgcatalogue

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// An ask on one Mac (#2944). A one-off install and a self-service install have no
// assignment to come back to, so an ask whose item runs scripts is recorded, and
// the sweep takes it from step to step under the rules an assignment follows: exit
// code 0 before the package goes, inventory that shows the version before the
// post-install script runs. A person asked once, so a script gets one try: a
// failure ends the ask, and asking again is the retry.

const (
	MacInstall   = "install"
	MacUninstall = "uninstall"
)

// How an ask ended. The rest of its history is in its steps and its delivery.
const (
	MacRequestDone         = "done"
	MacRequestScriptFailed = "script-failed"
	MacRequestNotInstalled = "not-installed"   // the Mac refused the package, or inventory never showed it
	MacRequestStillThere   = "still-installed" // the uninstall script passed and later inventory still shows the app
	MacRequestChanged      = "changed"         // the item, its approval, the offer or the Mac changed first
	MacRequestExpired      = "expired"         // the Mac did not answer in time
	// The agent credential or requester that asked, or approved the request, was
	// revoked or expired, or lost the authority, before the package or the script went.
	MacRequestCredentialEnded = "credential-ended" // #nosec G101 -- an end reason, not a credential.
	// The target Mac left the requester's permitted device scope before release.
	MacRequestScopeEnded = "scope-ended"
	// The offer or assignment authorising a scoped install ended before release.
	MacRequestOfferEnded = "offer-ended"
)

// What an open ask waits for.
const (
	MacRequestWaiting          = "waiting"
	MacRequestWaitingForScript = "waiting-for-script"
	MacRequestPackageSent      = "package-sent"
)

// requestWindow is how long each part of an ask waits for the Mac. It is as long
// as an install command lives.
const requestWindow = 7 * 24 * time.Hour

// macRequestRows is how many asks the console lists for an item.
const macRequestRows = 20

type macRequest struct {
	user                                              pgtype.UUID // The requester or approver of this work.
	id, item, revision, enrolment, generation, device uuid.UUID
	selfService, offer                                pgtype.UUID
	agentUse                                          pgtype.UUID // the credential use that asked or approved, if an agent did
	kind, version                                     string
	postinstall                                       bool // the package was sent and owes a post-install script
	createdAt                                         time.Time
	closedAt                                          *time.Time
	reason                                            string // "" while open
}

// MacRequest is one ask as the console lists it.
type MacRequest struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	EnrolmentID string `json:"enrolmentId"`
	*inventory.DeviceNames
	RevisionID    string       `json:"revisionId"`
	TargetVersion string       `json:"targetVersion"`
	SelfService   bool         `json:"selfService"`
	State         string       `json:"state"`
	RequestedAt   time.Time    `json:"requestedAt"`
	EndedAt       *time.Time   `json:"endedAt"`
	Scripts       []ScriptStep `json:"scripts"`
}

// MacRequests lists an item's asks, newest first.
type MacRequests struct {
	Items []MacRequest `json:"items"`
}

// runnableScripts is the Mac that would run these scripts now. It refuses when an
// approval no longer stands or the Mac cannot run scripts, so that a person learns
// it when they ask.
func (s *Service) runnableScripts(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, scripts ...*ItemScript) (uuid.UUID, error) {
	for _, script := range scripts {
		if script != nil && script.State != ScriptApproved {
			return uuid.Nil, ErrScriptApproval
		}
	}
	device, err := scriptDevice(ctx, tx, s.policyKeys, enrolment)
	if err == nil && device == uuid.Nil {
		err = ErrScriptAgent
	}
	return device, err
}

// installScripts are the scripts that go around one install on one Mac.
type installScripts struct {
	pre, post *ItemScript
	device    uuid.UUID
}

// readInstallScripts refuses an install while another ask for the item is open on
// the Mac, such as an uninstall.
func (s *Service) readInstallScripts(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID) (installScripts, error) {
	if open, err := macRequestOpen(ctx, tx, item, enrolment); err != nil {
		return installScripts{}, err
	} else if open {
		return installScripts{}, errMacAskOpen
	}
	attached, err := readItemScripts(ctx, tx, item)
	if err != nil || attached == nil || (attached.PreInstall == nil && attached.PostInstall == nil) {
		return installScripts{}, err
	}
	out := installScripts{pre: attached.PreInstall, post: attached.PostInstall}
	out.device, err = s.runnableScripts(ctx, tx, enrolment, out.pre, out.post)
	return out, err
}

// recordInstall stores an install that runs scripts. With a pre-install script it
// starts that script, and the sweep sends the package later under the ask's id.
// Without one the package was just sent and the ask has the id of that delivery.
func recordInstall(ctx context.Context, tx pgx.Tx, r macRequest, scripts installScripts, now time.Time) error {
	r.kind, r.device, r.postinstall = MacInstall, scripts.device, scripts.pre == nil
	if err := insertMacRequest(ctx, tx, r, now); err != nil || scripts.pre == nil {
		return err
	}
	return startRequestStep(ctx, tx, r, StagePreInstall, scripts.pre, nil, now)
}

// insertMacRequest refuses a second open ask for the item on the Mac. It first ends
// the step of an assignment that no longer covers the Mac, which would block the ask.
func insertMacRequest(ctx context.Context, tx pgx.Tx, r macRequest, now time.Time) error {
	if err := settleAssignmentStep(ctx, tx, r.item, r.enrolment, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_mac_requests(id,kind,item_id,revision_id,enrolment_id,authentication_generation,device_id,self_service_request_id,runs_postinstall,agent_use_id,created_at,checked_at,requested_by_user_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11,$12)`, r.id, r.kind, r.item, r.revision, r.enrolment, r.generation, r.device, r.selfService, r.postinstall, r.agentUse, now, r.user)
	return mapUnique(err)
}

func startRequestStep(ctx context.Context, tx pgx.Tx, r macRequest, stage string, script *ItemScript, delivery *uuid.UUID, now time.Time) error {
	choice, err := script.choice()
	if err != nil {
		return err
	}
	return insertScriptStep(ctx, tx, scriptStep{revision: r.revision, generation: r.generation, device: r.device, stage: stage, script: choice}, r.item, r.enrolment, delivery, pgconv.ZeroToNullUUID(r.id), now)
}

// auditScriptAsk records who asked one Mac to run a script of this item.
func (s *Service) auditScriptAsk(ctx context.Context, tx pgx.Tx, session auth.Session, r macRequest, script *ItemScript, now time.Time) error {
	who, err := packageActor(session)
	if err != nil {
		return err
	}
	choice, err := script.choice()
	if err != nil {
		return err
	}
	fact := audit.ManagedScript{Event: audit.ManagedScriptRunRequested, Actor: who.user, Session: who.session, AgentCredential: who.token,
		Script: choice.ScriptID, Revision: choice.Revision, DeviceCount: 1, Item: r.item, Enrolment: r.enrolment, At: now}
	fact.AgentUse = session.TokenUseID().UUID
	entry, err := audit.NewManagedScript(fact)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}

const macRequestSelect = `SELECT r.id,r.kind,r.item_id,r.revision_id,r.enrolment_id,r.authentication_generation,r.device_id,r.self_service_request_id,ask.offer_id,
 v.target_version,r.runs_postinstall,r.created_at,r.closed_at,COALESCE(r.closed_reason,''),r.agent_use_id,COALESCE(r.requested_by_user_id,(SELECT actor_user_id FROM api_token_audit_events WHERE id=r.agent_use_id AND operation='use'))
 FROM mdm_package_catalogue_mac_requests r
 JOIN mdm_package_catalogue_revisions v ON v.item_id=r.item_id AND v.id=r.revision_id
 LEFT JOIN mdm_self_service_requests ask ON ask.id=r.self_service_request_id`

func scanMacRequest(row pgx.CollectableRow) (macRequest, error) {
	var r macRequest
	return r, row.Scan(&r.id, &r.kind, &r.item, &r.revision, &r.enrolment, &r.generation, &r.device, &r.selfService, &r.offer,
		&r.version, &r.postinstall, &r.createdAt, &r.closedAt, &r.reason, &r.agentUse, &r.user)
}

// macRequestOpen reports whether a person's ask holds the item on this Mac. An
// assignment starts nothing while it does.
func macRequestOpen(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID) (bool, error) {
	var open bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_package_catalogue_mac_requests WHERE item_id=$1 AND enrolment_id=$2 AND closed_at IS NULL)`, item, enrolment).Scan(&open)
	return open, err
}

// RequestedPostinstall is where the post-install script of a package that a person asked
// for stands: pending, failed, or "" when none is owed. After the ask has ended, an
// assignment of the item may still run it.
func RequestedPostinstall(ctx context.Context, tx pgx.Tx, delivery uuid.UUID) (string, error) {
	var waits bool
	err := tx.QueryRow(ctx, `SELECT r.closed_at IS NULL OR EXISTS (SELECT 1 FROM mdm_package_catalogue_script_steps st
  WHERE st.delivery_id=r.id AND st.stage='post-install' AND st.closed_at IS NULL)
 FROM mdm_package_catalogue_mac_requests r
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.postinstall_script_id IS NOT NULL AND i.retired_at IS NULL
 WHERE r.id=$1 AND r.runs_postinstall AND r.closed_reason IS DISTINCT FROM 'done'
 AND NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_script_steps st
  WHERE st.delivery_id=r.id AND st.stage='post-install' AND st.closed_reason='passed')`, delivery).Scan(&waits)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", nil
	case err != nil:
		return "", err
	case waits:
		return StatePostinstallPending, nil
	}
	return StatePostinstallFailed, nil
}

// ReadMacRequests lists the latest asks for the item that run scripts.
func (s *Service) ReadMacRequests(ctx context.Context, session auth.Session, itemID uuid.UUID) (MacRequests, error) {
	who, err := browserActor(session)
	if err != nil {
		return MacRequests{}, err
	}
	if itemID == uuid.Nil {
		return MacRequests{}, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return MacRequests{}, err
	}
	out := MacRequests{Items: []MacRequest{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, sc, err := who.resolveScope(ctx, tx, session, opCatalogueMacRequests, authz.FleetRead, auth.LockNone)
		if err != nil {
			return err
		}
		if sc.restricted {
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		if _, err := loadCatalogueItem(ctx, tx, itemID, false); err != nil {
			return err
		}
		var rows pgx.Rows
		if sc.restricted {
			rows, err = tx.Query(ctx, `WITH `+visibleEnrolmentsCTE("$3", "$4", "$5")+`
`+macRequestSelect+`
 JOIN visible_enrolments ve ON ve.enrolment_id=r.enrolment_id
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE r.item_id=$1 AND (
   EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments a WHERE `+approvedAssignmentCoversSQL("ve.enrolment_id")+`)
   OR EXISTS (SELECT 1 FROM mdm_self_service_offers o WHERE `+approvedOfferCoversSQL("ve.enrolment_id")+`)
 ) ORDER BY r.created_at DESC,r.id LIMIT $2`, itemID, macRequestRows, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg())
		} else {
			rows, err = tx.Query(ctx, macRequestSelect+` WHERE r.item_id=$1 ORDER BY r.created_at DESC,r.id LIMIT $2`, itemID, macRequestRows)
		}
		if err != nil {
			return err
		}
		requests, err := pgx.CollectRows(rows, scanMacRequest)
		if err != nil {
			return err
		}
		for _, r := range requests {
			item, err := r.view(ctx, tx, now, limits)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, item)
		}
		return nameMacRequests(ctx, tx, out.Items)
	})
	if err != nil {
		return MacRequests{}, err
	}
	return out, nil
}

func nameMacRequests(ctx context.Context, tx pgx.Tx, requests []MacRequest) error {
	if len(requests) == 0 {
		return nil
	}
	ids := make([]string, 0, len(requests))
	for _, request := range requests {
		ids = append(ids, request.EnrolmentID)
	}
	slices.Sort(ids)
	display, err := inventory.ReadEnrolmentDisplay(ctx, tx, slices.Compact(ids))
	if err != nil {
		return err
	}
	for i := range requests {
		if identity, ok := display[requests[i].EnrolmentID]; ok {
			names := identity.DeviceNames
			requests[i].DeviceNames = &names
		}
	}
	return nil
}

func (r macRequest) view(ctx context.Context, tx pgx.Tx, now time.Time, limits Limits) (MacRequest, error) {
	steps, err := readScriptSteps(ctx, tx, r.item, r.enrolment, pgconv.ZeroToNullUUID(r.id), now, limits.SweepHistoryRows)
	if err != nil {
		return MacRequest{}, err
	}
	out := MacRequest{ID: r.id.String(), Kind: r.kind, EnrolmentID: r.enrolment.String(), RevisionID: r.revision.String(), TargetVersion: r.version,
		SelfService: r.selfService.Valid, State: r.reason, RequestedAt: r.createdAt.UTC(), Scripts: latestSteps(steps, r.generation, nil)}
	if out.Scripts == nil {
		out.Scripts = []ScriptStep{}
	}
	if r.closedAt != nil {
		at := r.closedAt.UTC()
		out.EndedAt = &at
	}
	if r.reason == "" {
		out.State, err = openRequestState(ctx, tx, r, steps)
	}
	return out, err
}

func openRequestState(ctx context.Context, tx pgx.Tx, r macRequest, steps []scriptStep) (string, error) {
	// Until the sweep has stored a result, nothing has followed from it.
	if len(steps) > 0 && (steps[0].reason == "" || steps[0].unstored) {
		return MacRequestWaitingForScript, nil
	}
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, []uuid.UUID{r.id})
	if err != nil {
		return "", err
	}
	if _, sent := statuses[r.id]; sent {
		return MacRequestPackageSent, nil
	}
	return MacRequestWaiting, nil
}

// advanceMacRequests takes each open ask one step, the one checked longest ago
// first. It spends at most half of a tick, so asks and assignments both move.
func (worker *AssignmentSweep) advanceMacRequests(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, worker.limits.SweepTickBudget/2)
	defer cancel()
	var started time.Time
	if err := worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) (err error) {
		started, err = storepkg.DatabaseNow(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	var failures []error
	for range worker.limits.ReconcileEnrolments {
		var id, item, enrolment uuid.UUID
		// The visit commits on its own, so an ask that fails cannot hold the others.
		err := worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `UPDATE mdm_package_catalogue_mac_requests SET checked_at=clock_timestamp() WHERE id=(
 SELECT id FROM mdm_package_catalogue_mac_requests WHERE closed_at IS NULL AND checked_at<$1 ORDER BY checked_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
 RETURNING id,item_id,enrolment_id`, started).Scan(&id, &item, &enrolment)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		})
		if err == nil && id != uuid.Nil {
			err = worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
				return worker.advanceMacRequest(ctx, tx, id, item, enrolment)
			})
		}
		if ctx.Err() != nil {
			break // The rest are first in line at the next tick.
		}
		if err != nil && !deferrableSweepTarget(err) {
			failures = append(failures, err)
		}
		if id == uuid.Nil {
			break
		}
	}
	return errors.Join(failures...)
}

// requestProgress is one locked ask and what is known about it.
type requestProgress struct {
	worker *AssignmentSweep
	tx     pgx.Tx
	scope  *mdmboundary.TargetMutationScope // nil once the Mac is gone
	item   catalogueItem
	r      macRequest
	steps  []scriptStep               // newest first
	sent   *appinstall.DeliveryStatus // nil until the package was sent
	now    time.Time
}

func (worker *AssignmentSweep) advanceMacRequest(ctx context.Context, tx pgx.Tx, id, itemID, enrolment uuid.UUID) error {
	p := requestProgress{worker: worker, tx: tx}
	var err error
	p.scope, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		p.scope = nil
	} else if err != nil {
		return err
	}
	if p.item, err = loadCatalogueItem(ctx, tx, itemID, true); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, macRequestSelect+` WHERE r.id=$1 AND r.closed_at IS NULL FOR UPDATE OF r`, id)
	if err != nil {
		return err
	}
	if p.r, err = pgx.CollectExactlyOneRow(rows, scanMacRequest); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if err := lockScriptSteps(ctx, tx, itemID, enrolment); err != nil {
		return err
	}
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, []uuid.UUID{id})
	if err != nil {
		return err
	}
	if status, sent := statuses[id]; sent {
		p.sent = &status
	}
	if p.now, err = storepkg.DatabaseNow(ctx, tx); err != nil {
		return err
	}
	if p.steps, err = readScriptSteps(ctx, tx, itemID, enrolment, pgconv.ZeroToNullUUID(id), p.now, worker.limits.SweepHistoryRows); err != nil {
		return err
	}
	reason, err := p.next(ctx)
	if err != nil || reason == "" {
		return err
	}
	return p.close(ctx, reason)
}

// next does what the ask allows now. It returns how the ask ended, or "" while
// it goes on.
func (p *requestProgress) next(ctx context.Context) (string, error) {
	if p.scope == nil {
		return MacRequestChanged, nil
	}
	attached, err := readItemScripts(ctx, p.tx, p.item.id)
	if err != nil {
		return "", err
	}
	if attached == nil {
		attached = &ItemScripts{}
	}
	stands, err := askAllowed(ctx, p.tx, p.item, p.r, p.sent != nil)
	if err != nil {
		return "", err
	}
	var checked *macDeliveryOutcome
	if len(p.steps) > 0 && p.steps[0].reason == "" {
		open := &p.steps[0]
		if !open.issued {
			expires := p.r.scriptDeadline(open.stage, p.sent)
			if expires.IsZero() {
				return MacRequestChanged, nil
			}
			outcome, err := p.r.checkDelivery(ctx, p.tx, p.sent != nil, expires)
			if err != nil {
				return "", err
			}
			checked = &outcome
			switch outcome.delivery.Result {
			case auth.Defer:
				return "", nil
			case auth.Close:
				open.close(StepSuperseded, nil, p.now)
				if err := endScriptStep(ctx, p.tx, open); err != nil {
					return "", err
				}
				if err := p.auditDelivery(ctx, outcome); err != nil {
					return "", err
				}
				return macRequestClosedReason(outcome.delivery.Reason), nil
			}
			mac, err := observation.ReadReportingDevice(ctx, p.tx, p.r.enrolment)
			if err != nil {
				return "", err
			}
			if !stands || mac.ID != p.r.device || !attached.stage(open.stage).runs(open.script) {
				open.close(StepSuperseded, nil, p.now)
			}
		}
		if open.reason == "" {
			return "", nil
		}
	}
	if len(p.steps) > 0 && p.steps[0].unstored {
		open := &p.steps[0]
		if err := endScriptStep(ctx, p.tx, open); err != nil {
			return "", err
		}
		if open.failed() {
			return MacRequestScriptFailed, nil
		}
	}
	switch {
	case !stands:
		return MacRequestChanged, nil
	case p.r.kind == MacUninstall:
		return p.uninstall(ctx, attached.Uninstall)
	case p.sent != nil:
		return p.installed(ctx, attached.PostInstall)
	}
	return p.install(ctx, attached, checked)
}

type macDeliveryOutcome struct {
	pending  auth.Pending
	delivery auth.Delivery
	personal bool
}

func macRequestClosedReason(deliveryReason string) string {
	switch deliveryReason {
	case string(audit.AccessDeliveryScopeEnded):
		return MacRequestScopeEnded
	case string(audit.AccessDeliveryOfferEnded):
		return MacRequestOfferEnded
	case string(audit.AccessDeliveryExpired):
		return MacRequestExpired
	default:
		return MacRequestCredentialEnded
	}
}

func (p *requestProgress) auditDelivery(ctx context.Context, outcome macDeliveryOutcome) error {
	if !outcome.personal {
		return nil
	}
	entry, err := auth.DeliveryAuditEntry(outcome.pending, outcome.delivery, p.now)
	if err != nil {
		return err
	}
	return p.worker.catalogue.appender.Append(ctx, p.tx, entry)
}

// askAllowed reports whether what the person asked for may still go on. It is the one
// rule for the sweep and the signer. sent means the package has gone.
func askAllowed(ctx context.Context, tx pgx.Tx, item catalogueItem, r macRequest, sent bool) (bool, error) {
	if item.retired || item.route != RouteCommand {
		return false, nil
	}
	reason, generation, err := eligibility(ctx, tx, r.enrolment)
	if err != nil || reason != "" || generation != r.generation {
		return false, err
	}
	var approved bool
	if err := tx.QueryRow(ctx, `SELECT approved_at IS NOT NULL AND retired_at IS NULL FROM mdm_package_catalogue_revisions WHERE item_id=$1 AND id=$2`, r.item, r.revision).Scan(&approved); err != nil || !approved {
		return false, err
	}
	if held, err := nativeDeliveryHeld(ctx, tx, r.enrolment, item.bundle); err != nil || held {
		return false, err
	}
	if r.kind == MacUninstall {
		// An assignment made since wants the app back.
		owners, err := standingAssignments(ctx, tx, r.item, r.enrolment)
		return err == nil && len(owners) == 0, err
	}
	if !r.offer.Valid || sent {
		return true, nil
	}
	// As when it was asked for: the offer still reaches this Mac on this enrolment.
	if current, err := deviceEnrolment(ctx, tx, r.device); err != nil || current != r.enrolment {
		return false, err
	}
	return observation.OfferCovers(ctx, tx, r.offer.Bytes, r.device, r.enrolment)
}

// scriptDeadline recovers the same window that runScript used when it queued
// the step. Requeueing an uncollected script never starts another window.
func (r macRequest) scriptDeadline(stage string, sent *appinstall.DeliveryStatus) time.Time {
	if stage != StagePostInstall {
		return r.createdAt.Add(requestWindow)
	}
	if sent == nil {
		return time.Time{}
	}
	outcome, at := attemptOutcome(*sent, nil)
	if outcome != "verified" && outcome != "not-verified" {
		return time.Time{}
	}
	if at != nil {
		return at.Add(requestWindow)
	}
	return sent.Queued.At.Add(requestWindow)
}

// stepAllowed adds the Mac that would run the script, which must still be the one that
// was asked, on the same enrolment, and runs the shared non-blocking handoff check
// for personal requests.
func (r macRequest) stepAllowed(ctx context.Context, tx pgx.Tx, item catalogueItem, sent bool, expires time.Time) (bool, error) {
	mac, err := observation.ReadReportingDevice(ctx, tx, r.enrolment)
	if err != nil || mac.ID != r.device {
		return false, err
	}
	if allowed, err := askAllowed(ctx, tx, item, r, sent); err != nil || !allowed {
		return false, err
	}
	outcome, err := r.checkDelivery(ctx, tx, sent, expires)
	if err != nil {
		return false, err
	}
	return outcome.delivery.Result == auth.Allow, nil
}

// checkDelivery rechecks the requester, agent credential use, device scope and
// (for limited callers before the package is sent) live approved offer or
// assignment coverage inside one non-blocking savepoint via auth.CheckDeliveryWith.
// A device self-service request without an approver is authorised by its offer.
func (r macRequest) checkDelivery(ctx context.Context, tx pgx.Tx, sent bool, expires time.Time) (macDeliveryOutcome, error) {
	if !r.user.Valid && !r.agentUse.Valid {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return macDeliveryOutcome{}, err
		}
		if !expires.After(now) {
			return macDeliveryOutcome{delivery: auth.Delivery{Result: auth.Close, Reason: string(audit.AccessDeliveryExpired)}}, nil
		}
		return macDeliveryOutcome{
			delivery: auth.Delivery{Result: auth.Allow, Reason: string(audit.AccessDeliveryAllowed)},
			personal: false,
		}, nil
	}
	var userID uuid.UUID
	if r.user.Valid {
		userID = r.user.Bytes
	}
	var tokenUse uuid.NullUUID
	if r.agentUse.Valid {
		tokenUse = uuid.NullUUID{UUID: r.agentUse.Bytes, Valid: true}
	}
	target := devicescope.Target{Kind: devicescope.TargetEnrolment, ID: r.enrolment}
	var op auth.Operation
	var extra auth.DeliveryProductCheck
	var fleet authz.Capability
	if r.kind == MacUninstall {
		fleet = authz.SoftwareManage
		op = auth.OperationFor("mdm.package-catalogue.uninstall.deliver", fleet)
	} else {
		op = auth.OperationFor(auth.OpKeyPackageInstallDelivery, authz.OperationsCreate, authz.FleetRead)
		extra = func(ctx context.Context, sp pgx.Tx, actor auth.Actor, decision auth.Delivery) (auth.Delivery, error) {
			// CheckDeliveryWith has verified the exact use. Selected tokens
			// still need an offer for post-install and fleet-scoped work.
			var selected bool
			if tokenUse.Valid {
				if err := sp.QueryRow(ctx, `SELECT actor_user_id IS NULL FROM api_token_audit_events WHERE id=$1 AND operation='use'`, tokenUse.UUID).Scan(&selected); err != nil {
					return auth.Delivery{}, err
				}
			}
			if !selected {
				if sent {
					return decision, nil
				}
				sc, err := scopeForActor(ctx, sp, actor, op)
				if err != nil {
					return auth.Delivery{}, err
				}
				if !sc.restricted {
					return decision, nil
				}
			}
			approvalID, covered, err := enrolmentCoveredByItemOfferOrAssignment(ctx, sp, r.item, r.revision, r.enrolment, true)
			if err != nil {
				return auth.Delivery{}, err
			}
			if !covered {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryOfferEnded),
					Evidence: auth.Evidence{Target: target, TokenUse: tokenUse},
				}, nil
			}
			decision.Evidence.Approval = uuid.NullUUID{UUID: approvalID, Valid: true}
			return decision, nil
		}
	}
	pending := auth.Pending{
		RequestID:       r.id,
		UserID:          userID,
		TokenUse:        tokenUse,
		Operation:       op,
		FleetCapability: fleet,
		Target:          target,
		ExpiresAt:       expires,
	}
	fetchDeadline, _ := ctx.Deadline()
	delivery, err := auth.CheckDeliveryWith(ctx, tx, pending, fetchDeadline, extra)
	if err != nil {
		return macDeliveryOutcome{}, err
	}
	return macDeliveryOutcome{pending: pending, delivery: delivery, personal: true}, nil
}

// install sends the package once its pre-install script has passed. That pass is
// for this ask, so it lets this one package through. The post-install script must
// still be approved, or the package would arrive without it.
func (p *requestProgress) install(ctx context.Context, attached *ItemScripts, prior *macDeliveryOutcome) (string, error) {
	if attached.PostInstall != nil && attached.PostInstall.State != ScriptApproved {
		return MacRequestChanged, nil
	}
	pass, reason, err := p.runScript(ctx, StagePreInstall, attached.PreInstall, nil, p.r.createdAt)
	if err != nil || pass == nil {
		return reason, err
	}
	// The pass says nothing about a Mac that has another agent now.
	if changed, err := p.agentChanged(ctx); err != nil {
		return "", err
	} else if changed {
		return MacRequestChanged, nil
	}
	var outcome macDeliveryOutcome
	if prior != nil {
		outcome = *prior
	} else {
		outcome, err = p.r.checkDelivery(ctx, p.tx, false, p.r.createdAt.Add(requestWindow))
		if err != nil {
			return "", err
		}
	}
	switch outcome.delivery.Result {
	case auth.Defer:
		return "", nil
	case auth.Close:
		if err := p.auditDelivery(ctx, outcome); err != nil {
			return "", err
		}
		return macRequestClosedReason(outcome.delivery.Reason), nil
	}
	if busy, err := enterpriseDeliveryInProgress(ctx, p.tx, p.r.enrolment, p.item.bundle, true); err != nil || busy {
		return p.expired(p.r.createdAt), err
	}
	// A Mac that no longer meets the package's macOS minimum gets nothing.
	if err := requirePackageMinimum(ctx, p.tx, p.r.revision, p.r.enrolment); errors.Is(err, ErrConflict) {
		return MacRequestChanged, nil
	} else if err != nil {
		return "", err
	}
	if p.r.selfService.Valid {
		awaitsInventory, err := deliverable(ctx, p.tx, p.item, p.r.enrolment, p.r.revision, p.r.version, p.worker.limits)
		if errors.Is(err, ErrConflict) {
			return MacRequestChanged, nil
		}
		if err != nil {
			return "", err
		}
		if awaitsInventory {
			return p.expired(p.r.createdAt), p.worker.requestInventory(ctx, p.tx, p.scope, p.r.enrolment, p.r.generation, p.now)
		}
	}
	if _, err := p.worker.producer.CreateRequestedTx(ctx, p.tx, p.scope, p.r.id); errors.Is(err, appinstall.ErrForbidden) || errors.Is(err, appinstall.ErrNotFound) {
		return MacRequestChanged, nil // Refused before anything was queued.
	} else if err != nil {
		return "", err
	}
	if err := p.auditDelivery(ctx, outcome); err != nil {
		return "", err
	}
	if err := usePreinstallPass(ctx, p.tx, pass.id, p.r.id); err != nil {
		return "", err
	}
	if _, err := p.tx.Exec(ctx, `UPDATE mdm_package_catalogue_mac_requests SET runs_postinstall=$2 WHERE id=$1`, p.r.id, attached.PostInstall != nil); err != nil {
		return "", err
	}
	if p.r.selfService.Valid {
		return "", recordFulfilment(ctx, p.tx, p.r.selfService.Bytes, p.r.id, p.r.generation, p.now)
	}
	return "", nil
}

// installed waits for the Mac's own evidence of the package, then runs the
// post-install script that the item had when the package was sent. A script that
// was detached since is no longer owed.
func (p *requestProgress) installed(ctx context.Context, post *ItemScript) (string, error) {
	since := p.sent.Queued.At
	outcome, at := attemptOutcome(*p.sent, nil)
	owed := p.r.postinstall && post != nil
	switch {
	case outcome == "in-progress":
		return p.expired(since), nil
	case outcome != "verified" && (outcome != "not-verified" || !owed):
		return MacRequestNotInstalled, nil
	case at != nil:
		since = *at
	}
	// One pass is enough for the package, whatever has happened to the script since.
	if !owed || slices.ContainsFunc(p.steps, func(step scriptStep) bool { return step.follows(p.r.id) && step.reason == StepPassed }) {
		return MacRequestDone, nil
	}
	// The delivery's check accepts either version field. The item names one. An answer
	// from before the Mac took the package may describe what it had already.
	taken := p.sent.Acknowledgement.At
	if taken == nil {
		return MacRequestNotInstalled, nil
	}
	shown, err := satisfiedSince(ctx, p.tx, p.item, p.r.enrolment, &desiredRevision{targetVersion: p.r.version}, *taken, outcome == "verified", p.worker.limits, false)
	if err != nil {
		return "", err
	}
	if !shown {
		// The delivery's check needs the exact version, so it misses an app that updated
		// itself first. The rule for what a Mac owes does not.
		seen, err := observeAssignment(ctx, p.tx, p.r.enrolment, p.item, p.worker.limits, false)
		if err != nil {
			return "", err
		}
		if shown, err = packageShown(ctx, p.tx, p.r.item, p.r.enrolment, seen, p.r.version, taken, p.worker.limits); err != nil {
			return "", err
		}
	}
	if !shown {
		return MacRequestNotInstalled, nil
	}
	_, reason, err := p.runScript(ctx, StagePostInstall, post, &p.r.id, since)
	return reason, err
}

// runScript returns the script's pass. Without one it asks the Mac to run the
// script, again if the Mac never collected it, or says why the ask is over.
func (p *requestProgress) runScript(ctx context.Context, stage string, script *ItemScript, delivery *uuid.UUID, since time.Time) (*scriptStep, string, error) {
	if script == nil || script.State != ScriptApproved {
		return nil, MacRequestChanged, nil
	}
	choice, err := script.choice()
	if err != nil {
		return nil, "", err
	}
	for i := range p.steps {
		if step := &p.steps[i]; step.stage == stage && step.script == choice && step.reason == StepPassed {
			return step, "", nil
		}
	}
	outcome, err := p.r.checkDelivery(ctx, p.tx, p.sent != nil, since.Add(requestWindow))
	if err != nil {
		return nil, "", err
	}
	switch outcome.delivery.Result {
	case auth.Defer:
		return nil, "", nil
	case auth.Close:
		if err := p.auditDelivery(ctx, outcome); err != nil {
			return nil, "", err
		}
		return nil, macRequestClosedReason(outcome.delivery.Reason), nil
	}
	if reason := p.expired(since); reason != "" {
		return nil, reason, nil
	}
	if changed, err := p.agentChanged(ctx); err != nil {
		return nil, "", err
	} else if changed {
		return nil, MacRequestChanged, nil
	}
	device, err := scriptDevice(ctx, p.tx, p.worker.catalogue.policyKeys, p.r.enrolment)
	if err != nil || device == uuid.Nil {
		return nil, "", err
	}
	// A script that an assignment started for this item finishes first, unless that
	// assignment has ended.
	if err := settleAssignmentStep(ctx, p.tx, p.r.item, p.r.enrolment, p.now); err != nil {
		return nil, "", err
	}
	var busy bool
	if err := p.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_package_catalogue_script_steps WHERE item_id=$1 AND enrolment_id=$2 AND closed_at IS NULL)`, p.r.item, p.r.enrolment).Scan(&busy); err != nil || busy {
		return nil, "", err
	}
	if err := p.auditDelivery(ctx, outcome); err != nil {
		return nil, "", err
	}
	return nil, "", startRequestStep(ctx, p.tx, p.r, stage, script, delivery, p.now)
}

// agentChanged reports that the ask can never run its scripts: the enrolment has another
// agent now, or the agent that was asked is paired with another enrolment. An agent with
// no pairing may come back, so the ask waits for it.
func (p *requestProgress) agentChanged(ctx context.Context) (bool, error) {
	mac, err := observation.ReadReportingDevice(ctx, p.tx, p.r.enrolment)
	if err != nil || mac.ID != uuid.Nil {
		return err == nil && mac.ID != p.r.device, err
	}
	current, err := deviceEnrolment(ctx, p.tx, p.r.device)
	return err == nil && current != uuid.Nil && current != p.r.enrolment, err
}

func (p *requestProgress) expired(since time.Time) string {
	if p.now.After(since.Add(requestWindow)) {
		return MacRequestExpired
	}
	return ""
}

// close ends the ask. A step is still open only when the Mac is gone.
func (p *requestProgress) close(ctx context.Context, reason string) error {
	if len(p.steps) > 0 {
		last := &p.steps[0]
		switch {
		case last.reason != "":
		case last.issued:
			last.close(StepNoResult, nil, p.now)
		default:
			last.close(StepSuperseded, nil, p.now)
		}
		if last.unstored {
			if err := endScriptStep(ctx, p.tx, last); err != nil {
				return err
			}
		}
	}
	if _, err := p.tx.Exec(ctx, `UPDATE mdm_package_catalogue_mac_requests SET closed_at=$2,closed_reason=$3 WHERE id=$1 AND closed_at IS NULL`, p.r.id, p.now, reason); err != nil {
		return err
	}
	switch reason {
	case MacRequestScriptFailed, MacRequestStillThere, MacRequestExpired:
		return recordRetryExhausted(ctx, p.tx, p.r.enrolment, p.r.id)
	}
	return nil
}
