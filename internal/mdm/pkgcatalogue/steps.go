package pkgcatalogue

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Stages of a package that run a script.
const (
	StagePreInstall  = protocol.ScriptWorkV1PackageStagePreInstall
	StagePostInstall = protocol.ScriptWorkV1PackageStagePostInstall
	StageUninstall   = protocol.ScriptWorkV1PackageStageUninstall
)

// How a script step stands. The last group is why it failed. Only an exit code of
// 0, reported by the Mac, is a pass.
const (
	StepWaiting    = "waiting"    // the Mac has not collected the script
	StepSent       = "sent"       // the Mac was given the script; there is no result yet
	StepPassed     = "passed"     // the script ended with exit code 0
	StepNotIssued  = "not-issued" // the Mac never collected it in time, so it did not run; asked again
	StepSuperseded = "superseded" // the package or the approval changed before the Mac collected it

	StepFailed                 = "failed" // the script ended with another exit code
	StepTimedOut               = protocol.ScriptWorkV1OutcomeTimedOut
	StepSignalled              = protocol.ScriptWorkV1OutcomeSignalled
	StepInterrupted            = protocol.ScriptWorkV1OutcomeInterrupted
	StepInterpreterUnavailable = protocol.ScriptWorkV1OutcomeInterpreterUnavailable
	StepStartFailed            = protocol.ScriptWorkV1OutcomeStartFailed
	StepNoResult               = "no-result" // the Mac collected it and did not report in time
)

// resultGrace is how long after a script could last have finished the server waits
// for its result. A missing result is a failure, never a pass.
//
// A Mac that was offline may upload a result for 28 days, and the script's run
// history keeps it. It does not reopen the step. A pass says that the Mac is ready
// for the package now, and one that arrives days later no longer shows that. The
// step has failed, so the script runs again under the usual limit on attempts.
const resultGrace = time.Hour

// ScriptStep is the latest run of one of the item's scripts on one Mac.
type ScriptStep struct {
	ID             string     `json:"id"`
	Stage          string     `json:"stage"`
	ScriptID       string     `json:"scriptId"`
	ScriptRevision int64      `json:"scriptRevision"`
	State          string     `json:"state"`
	ExitCode       *int       `json:"exitCode"`
	QueuedAt       time.Time  `json:"queuedAt"`
	EndedAt        *time.Time `json:"endedAt"`
	// Retryable means the attempts are spent and a person may allow more.
	Retryable bool `json:"retryable"`
}

type scriptStep struct {
	id, revision, generation, device, request uuid.UUID
	delivery                                  pgtype.UUID
	stage                                     string
	script                                    ScriptChoice
	createdAt, expiresAt                      time.Time
	timeout                                   time.Duration
	issued                                    bool
	outcome                                   *string // of the reported run
	reportedExit                              *int16
	reportedAt                                *time.Time
	reason                                    string // "" while open
	exit                                      *int16
	closedAt                                  *time.Time
	reset                                     bool
	unstored                                  bool // it has ended, and its row does not say so yet
}

func (s *scriptStep) close(reason string, exit *int16, at time.Time) {
	s.reason, s.exit, s.closedAt, s.unstored = reason, exit, &at, true
}

// failed reports an end that uses up an attempt.
func (s scriptStep) failed() bool {
	switch s.reason {
	case StepFailed, StepTimedOut, StepSignalled, StepInterrupted, StepInterpreterUnavailable, StepStartFailed, StepNoResult:
		return true
	}
	return false
}

// follows reports a post-install step of this package.
func (s scriptStep) follows(delivery uuid.UUID) bool {
	return s.stage == StagePostInstall && s.delivery.Valid && s.delivery.Bytes == delivery
}

// end is how an open step ended, or "" while the Mac may still answer. It needs
// the Mac's own report for a pass. The time the server received the report decides
// whether it counts, so the answer does not depend on when this is asked.
func (s scriptStep) end(now time.Time) (string, *int16, time.Time) {
	deadline := s.expiresAt.Add(s.timeout + resultGrace)
	switch {
	case s.outcome != nil && s.reportedAt != nil && !s.reportedAt.After(deadline):
		if *s.outcome != protocol.ScriptWorkV1OutcomeExited {
			return *s.outcome, nil, *s.reportedAt
		}
		if s.reportedExit != nil && *s.reportedExit == 0 {
			return StepPassed, s.reportedExit, *s.reportedAt
		}
		return StepFailed, s.reportedExit, *s.reportedAt
	case !s.issued && s.reportedAt == nil && now.After(s.expiresAt):
		return StepNotIssued, nil, now
	case now.After(deadline):
		return StepNoResult, nil, now
	}
	return "", nil, time.Time{}
}

func (s scriptStep) status() ScriptStep {
	out := ScriptStep{ID: s.id.String(), Stage: s.stage, ScriptID: s.script.ScriptID.String(), ScriptRevision: s.script.Revision, State: s.reason, QueuedAt: s.createdAt.UTC()}
	switch {
	case s.reason != "":
	case s.issued:
		out.State = StepSent
	default:
		out.State = StepWaiting
	}
	if s.exit != nil {
		code := int(*s.exit)
		out.ExitCode = &code
	}
	if s.closedAt != nil {
		at := s.closedAt.UTC()
		out.EndedAt = &at
	}
	return out
}

// lockScriptSteps keeps the signer from issuing an open step while its fate is
// decided. The caller holds the target lock and evaluates after this.
func lockScriptSteps(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT 1 FROM mdm_package_catalogue_script_steps WHERE item_id=$1 AND enrolment_id=$2 AND closed_at IS NULL FOR UPDATE`, item, enrolment)
	return err
}

// readScriptSteps returns the item's steps on this enrolment, newest first: those
// of one ask, or those of its assignments when request is not set. At most one is
// open, and it is the newest. This is the only reading of what a step came to: a step
// that the Mac answered, or whose time is over, has ended here even when its row is
// still open. Decide from these steps, never from closed_reason.
// The limit is for each stage, so repeats of one never hide the other's last result.
func readScriptSteps(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, request pgtype.UUID, now time.Time, limit int) ([]scriptStep, error) {
	rows, err := tx.Query(ctx, `SELECT st.id,st.revision_id,st.authentication_generation,st.device_id,st.request_id,st.delivery_id,st.stage,st.script_id,st.script_revision,
 st.created_at,q.expires_at,r.timeout_milliseconds,
 st.closed_at IS NULL AND EXISTS (SELECT 1 FROM script_work_documents d JOIN script_work_entries e ON e.document_id=d.id
  WHERE d.device_id=st.device_id AND e.entry_id=st.request_id),
 run.outcome,run.exit_code,run.received_at,COALESCE(st.closed_reason,''),st.exit_code,st.closed_at,st.retry_reset
 FROM (SELECT id,row_number() OVER (PARTITION BY stage ORDER BY created_at DESC,id) AS nth
  FROM mdm_package_catalogue_script_steps WHERE item_id=$1 AND enrolment_id=$2 AND mac_request_id IS NOT DISTINCT FROM $3) newest
 JOIN mdm_package_catalogue_script_steps st ON st.id=newest.id
 JOIN managed_script_run_requests q ON q.id=st.request_id
 JOIN managed_script_revisions r ON r.script_id=st.script_id AND r.revision=st.script_revision
 LEFT JOIN script_work_runs run ON st.closed_at IS NULL AND run.device_id=st.device_id AND run.entry_id=st.request_id AND run.spent
 WHERE newest.nth<=$4 ORDER BY st.created_at DESC,st.id`, item, enrolment, request, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (scriptStep, error) {
		var out scriptStep
		var timeout int64
		err := row.Scan(&out.id, &out.revision, &out.generation, &out.device, &out.request, &out.delivery, &out.stage, &out.script.ScriptID, &out.script.Revision,
			&out.createdAt, &out.expiresAt, &timeout, &out.issued, &out.outcome, &out.reportedExit, &out.reportedAt, &out.reason, &out.exit, &out.closedAt, &out.reset)
		out.timeout = time.Duration(timeout) * time.Millisecond
		if err != nil || out.reason != "" {
			return out, err
		}
		if reason, exit, at := out.end(now); reason != "" {
			out.close(reason, exit, at)
		}
		return out, nil
	})
}

// scriptGate is what the item's scripts allow on one Mac. The evaluation only
// reads; the reconciler and the sweep store it.
type scriptGate struct {
	ended     *scriptStep // the open step, when it has ended
	start     string      // the stage to start now
	choice    ScriptChoice
	device    uuid.UUID
	delivery  *uuid.UUID // the package that a post-install step follows
	revision  uuid.UUID  // the version of the package that the script goes with
	pass      uuid.UUID  // the pre-install pass that lets the package go
	spent     *scriptStep
	inventory bool // another attempt waits for newer inventory
	after     bool // the item has a post-install script
	// unfinished means the Mac has a package whose post-install script still has to
	// pass before the assignment is met.
	unfinished bool
	// stands means the open step may run, or run on. The signer gives the Mac a
	// script only then.
	stands bool
}

func (e *evaluation) hold(state string) {
	e.decision = decision{state: state, updating: e.decision.updating}
}

// evaluateScripts puts the item's scripts around the decision to send a package.
// It runs last, so a script starts only when the package could go now.
//
// Before a package goes, its pre-install script must pass on this Mac for this
// package revision. One pass lets one package through. After inventory shows the
// wanted version, the post-install script of that delivery must pass before the
// assignment is verified. An acknowledgement starts nothing. A script whose
// approval no longer stands, or a Mac that cannot run scripts, holds the package.
func (s *Service) evaluateScripts(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, now time.Time, limits Limits, scheduled bool, out *evaluation) error {
	attached, err := readItemScripts(ctx, tx, item)
	if err != nil {
		return err
	}
	steps, err := readScriptSteps(ctx, tx, item, enrolment, pgtype.UUID{}, now, limits.SweepHistoryRows)
	if err != nil {
		return err
	}
	asked, err := macRequestOpen(ctx, tx, item, enrolment)
	if err != nil || (attached == nil && len(steps) == 0 && !asked) {
		return err
	}
	if attached == nil {
		attached = &ItemScripts{}
	}
	gate := &out.scripts
	gate.after = attached.PostInstall != nil
	debt, err := readPostinstallDebt(ctx, tx, item, enrolment, out.status.Observation, steps, now, limits)
	if err != nil {
		return err
	}
	// A package that a person asked for counts at any version: once their request has
	// ended, only the assignment is left to run its script.
	gate.unfinished = debt != nil && out.desired != nil && (debt.asked || debt.revision == out.desired.id)
	var open *scriptStep
	if len(steps) > 0 && steps[0].reason == "" {
		open = &steps[0]
		mac, err := observation.ReadReportingDevice(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		gate.stands = mac.ID == open.device && !out.supersedes(*open, *attached, debt)
		if !open.issued && !gate.stands {
			open.close(StepSuperseded, nil, now)
			open = nil
		}
	}
	if len(steps) > 0 && steps[0].unstored {
		gate.ended = &steps[0]
	}
	// An app that has updated itself since still owes the script.
	installed := out.decision.state == StateVerified || out.decision.state == StateNewerInstalled
	switch {
	case asked:
		// A person's install or uninstall of this item goes first on this Mac, and runs
		// its own scripts.
		if out.decision.action != "" || (installed && gate.unfinished) {
			out.hold(StateOtherDelivery)
		}
	case out.decision.action != "":
		since, err := requirementPeriodStart(ctx, tx, item, enrolment, scheduled)
		if err != nil {
			return err
		}
		if err := out.gatePackage(ctx, tx, s.policyKeys, enrolment, attached, open, steps, since, limits); err != nil {
			return err
		}
	case installed && gate.unfinished:
		if err := out.gateInstalled(ctx, tx, s.policyKeys, enrolment, attached.PostInstall, *debt, open, limits); err != nil {
			return err
		}
	}
	out.status.Scripts = latestSteps(steps, out.generation, gate.spent)
	return nil
}

// supersedes reports that a step no longer serves: nothing wants this version on
// this Mac now, the script or its approval changed, or the app is there already. A
// prerequisite, a release date or another delivery holds the package back, not a
// script that was already asked for.
func (e *evaluation) supersedes(step scriptStep, attached ItemScripts, debt *postinstallDebt) bool {
	if e.status.IneligibleReason != nil || e.desired == nil {
		return true
	}
	wanted := e.desired.id
	if debt != nil && debt.asked && step.follows(debt.delivery) {
		wanted = debt.revision
	}
	if step.revision != wanted || step.generation != e.generation || !attached.stage(step.stage).runs(step.script) {
		return true
	}
	switch e.decision.state {
	case StateVerified, StateNewerInstalled, StateNotInstalledUpdateOnly:
		return step.stage == StagePreInstall
	}
	return false
}

// stage is the script that the item runs at this stage, or nil.
func (s ItemScripts) stage(stage string) *ItemScript {
	switch stage {
	case StagePreInstall:
		return s.PreInstall
	case StagePostInstall:
		return s.PostInstall
	}
	return s.Uninstall
}

// postinstallDebt is a package on a Mac whose post-install script has not passed.
type postinstallDebt struct {
	delivery, revision uuid.UUID
	asked              bool         // a person asked for it: their request runs the script while it is open
	ran                []scriptStep // the item's steps that can have paid it, whoever started them
}

// readPostinstallDebt is the one rule for that debt, whoever asked for the package. The
// sweep runs the script that it names, and the assignment and the apps that need this
// one wait for it. Only the last package that
// reached the Mac counts. A package reached it when its own check says so, when its
// script was started, or when packageShown says so from inventory.
// The own check gives up after two hours, so it cannot decide alone. A package that
// the Mac refused did not reach it, nor did one that it was never given or put off.
// The Mac has one command at a time, so what it answers after that it was also asked after.
// steps are those of the item's assignments. An ask has its own, and an assignment
// goes on after them once the ask has ended.
func readPostinstallDebt(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, seen Observation, steps []scriptStep, now time.Time, limits Limits) (*postinstallDebt, error) {
	rows, err := tx.Query(ctx, `SELECT x.delivery_id,x.revision_id,x.asked,x.owed,v.target_version,
 COALESCE(d.acknowledged_at,CASE WHEN answer.status IS DISTINCT FROM 'NotNow' THEN q.sent_at END),d.verification_state='installed'
 FROM (SELECT delivery_id,revision_id,authentication_generation,runs_postinstall AS owed,false AS asked
   FROM mdm_package_catalogue_delivery_attempts WHERE item_id=$1 AND enrolment_id=$2
  UNION ALL
  SELECT id,revision_id,authentication_generation,runs_postinstall AND closed_reason IS DISTINCT FROM 'done',true
   FROM mdm_package_catalogue_mac_requests WHERE item_id=$1 AND enrolment_id=$2 AND kind='install') x
 JOIN mdm_enterprise_application_deliveries d ON d.id=x.delivery_id
 JOIN mdm_package_catalogue_revisions v ON v.item_id=$1 AND v.id=x.revision_id
 JOIN mdm_package_catalogue_items owner ON owner.id=$1 AND owner.postinstall_script_id IS NOT NULL AND owner.retired_at IS NULL
 JOIN mdm_enrolments e ON e.id=$2
 JOIN mdm_devices mac ON mac.device_channel_id=e.device_channel_id AND mac.authentication_generation=x.authentication_generation
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 LEFT JOIN mdm_command_results answer ON answer.queue_id=q.id
 WHERE q.state IS DISTINCT FROM 'failed'
 ORDER BY d.requested_at DESC,d.id DESC LIMIT $3`, item, enrolment, limits.SweepHistoryRows)
	if err != nil {
		return nil, err
	}
	type sentPackage struct {
		postinstallDebt
		owed, installed bool
		version         string
		at              *time.Time
	}
	sent, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentPackage, error) {
		var out sentPackage
		return out, row.Scan(&out.delivery, &out.revision, &out.asked, &out.owed, &out.version, &out.at, &out.installed)
	})
	if err != nil {
		return nil, err
	}
	for _, last := range sent {
		ran := steps
		if last.asked { // The ask has the id of its delivery.
			own, err := readScriptSteps(ctx, tx, item, enrolment, pgconv.ZeroToNullUUID(last.delivery), now, limits.SweepHistoryRows)
			if err != nil {
				return nil, err
			}
			ran = slices.Concat(steps, own)
		}
		if !last.installed && !slices.ContainsFunc(ran, func(step scriptStep) bool { return step.follows(last.delivery) }) {
			if shown, err := packageShown(ctx, tx, item, enrolment, seen, last.version, last.at, limits); err != nil {
				return nil, err
			} else if !shown {
				continue
			}
		}
		if !last.owed || slices.ContainsFunc(ran, func(step scriptStep) bool { return step.follows(last.delivery) && step.reason == StepPassed }) {
			return nil, nil
		}
		last.ran = ran
		return &last.postinstallDebt, nil
	}
	return nil, nil
}

// packageShown reports that inventory from after the Mac took a package shows its
// version, or a newer one: an app may update itself before anyone looks. A newer one
// that the Mac had before it took the package says nothing about the package.
func packageShown(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, seen Observation, version string, taken *time.Time, limits Limits) (bool, error) {
	if seen.State != "reported" || seen.Version == nil || seen.ObservedAt == nil || taken == nil || !seen.ObservedAt.After(*taken) {
		return false, nil
	}
	switch seen.compare(version, limits, observation.CompareAssignmentVersions) {
	case 0:
		return true, nil
	case 1:
	default:
		return false, nil
	}
	app, err := loadCatalogueItem(ctx, tx, item, false)
	if err != nil {
		return false, err
	}
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(result.raw_payload)<=$3 THEN result.raw_payload END FROM mdm_command_results result
 JOIN mdm_commands command ON command.id=result.command_id
 WHERE result.enrolment_id=$1 AND command.request_type='InstalledApplicationList' AND result.status='Acknowledged' AND result.received_at<=$2
 ORDER BY result.received_at DESC,result.queue_id DESC LIMIT 1`, enrolment, *taken, limits.SweepInventoryBytes).Scan(&raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	// The package itself does not say what was there before it.
	known, err := app.macReleasesTx(ctx, tx, version, enrolment, taken.Add(-time.Microsecond))
	if err != nil {
		return false, err
	}
	state, before, _ := observation.ObserveAssignmentApplication(raw, app.bundle, app.versionField, limits.ObservedVersionBytes, known...)
	return state != "reported" || observation.CompareListed(before, version, observation.SharedBuilds(before, known), limits, observation.CompareAssignmentVersions) != 1, nil
}

// runs reports that the approval of exactly this revision still stands.
func (s *ItemScript) runs(choice ScriptChoice) bool {
	return s != nil && s.State == ScriptApproved && s.ScriptID == choice.ScriptID.String() && s.ApprovedRevision == choice.Revision
}

func (s *ItemScript) choice() (ScriptChoice, error) {
	id, err := uuid.Parse(s.ScriptID)
	return ScriptChoice{ScriptID: id, Revision: s.ApprovedRevision}, err
}

func (e *evaluation) gatePackage(ctx context.Context, tx pgx.Tx, keys policy.WrappingKeyProvider, enrolment uuid.UUID, attached *ItemScripts, open *scriptStep, steps []scriptStep, since time.Time, limits Limits) error {
	switch {
	case open != nil && open.stage == StagePreInstall:
		e.hold(StatePreinstallPending)
		return nil
	case open != nil:
		e.hold(StatePostinstallPending)
		return nil
	case attached.PreInstall == nil && attached.PostInstall == nil:
		return nil
	}
	for _, script := range []*ItemScript{attached.PreInstall, attached.PostInstall} {
		if script != nil && script.State != ScriptApproved {
			e.hold(StateScriptApproval)
			return nil
		}
	}
	device, err := scriptDevice(ctx, tx, keys, enrolment)
	if err != nil {
		return err
	}
	if device == uuid.Nil {
		e.hold(StateScriptAgent)
		return nil
	}
	if attached.PreInstall == nil {
		return nil
	}
	choice, err := attached.PreInstall.choice()
	if err != nil {
		return err
	}
	pass, tries, last := budget(steps, func(step scriptStep) bool {
		return step.stage == StagePreInstall && step.revision == e.desired.id && step.generation == e.generation && step.script == choice && !step.createdAt.Before(since)
	})
	if pass != nil && !pass.delivery.Valid {
		e.scripts.pass = pass.id
		return nil
	}
	action := e.decision.action
	e.scripts.revision = e.desired.id
	e.startOrHold(StagePreInstall, StatePreinstallPending, StatePreinstallFailed, choice, device, tries, last, limits)
	if e.scripts.start != "" {
		// The package is still due, so the caller's own checks for it apply first.
		e.decision.action = action
	}
	return nil
}

func (e *evaluation) gateInstalled(ctx context.Context, tx pgx.Tx, keys policy.WrappingKeyProvider, enrolment uuid.UUID, script *ItemScript, debt postinstallDebt, open *scriptStep, limits Limits) error {
	if open != nil {
		e.hold(StatePostinstallPending)
		return nil
	}
	if script.State != ScriptApproved {
		e.hold(StateScriptApproval)
		return nil
	}
	device, err := scriptDevice(ctx, tx, keys, enrolment)
	if err != nil {
		return err
	}
	if device == uuid.Nil {
		e.hold(StateScriptAgent)
		return nil
	}
	choice, err := script.choice()
	if err != nil {
		return err
	}
	// A package that is still owed its script has no pass.
	_, tries, last := budget(debt.ran, func(step scriptStep) bool { return step.follows(debt.delivery) && step.script == choice })
	e.scripts.delivery, e.scripts.revision = &debt.delivery, debt.revision
	e.startOrHold(StagePostInstall, StatePostinstallPending, StatePostinstallFailed, choice, device, tries, last, limits)
	return nil
}

// budget reads steps newest first. It returns the last pass when nothing failed
// after it, or the failures since that pass or since a person allowed more tries.
// last is the newest failure, also when a person allowed more tries after it.
func budget(steps []scriptStep, counts func(scriptStep) bool) (pass *scriptStep, tries int, last *scriptStep) {
	for i := range steps {
		step := &steps[i]
		if !counts(*step) {
			continue
		}
		if step.reason == StepPassed {
			if last == nil {
				return step, 0, nil
			}
			return nil, tries, last
		}
		if !step.failed() {
			continue
		}
		if last == nil {
			last = step
		}
		if step.reset {
			return nil, tries, last
		}
		tries++
	}
	return nil, tries, last
}

func (e *evaluation) startOrHold(stage, pending, failed string, choice ScriptChoice, device uuid.UUID, tries int, last *scriptStep, limits Limits) {
	switch {
	case tries >= limits.AssignmentAttempts:
		e.hold(failed)
		e.scripts.spent = last
	case last != nil && last.closedAt != nil && !e.status.Observation.askedAfter(*last.closedAt):
		// As for a package, another try needs inventory from after the failure.
		e.hold(failed)
		e.scripts.inventory = true
	default:
		e.hold(pending)
		e.scripts.start, e.scripts.choice, e.scripts.device = stage, choice, device
	}
}

// SetPolicyKeys lets the catalogue try the policy signing keys before it starts a
// package script. Without it, every key before a change that was not signed counts
// as lost, and the Macs that hold one get no package with scripts.
func (s *Service) SetPolicyKeys(keys policy.WrappingKeyProvider) { s.policyKeys = keys }

// scriptDevice is the Mac whose agent runs this enrolment's scripts, or uuid.Nil
// when no verified agent has reported a script runner or the server may not sign
// for the key that the runner holds.
func scriptDevice(ctx context.Context, tx pgx.Tx, keys policy.WrappingKeyProvider, enrolment uuid.UUID) (uuid.UUID, error) {
	reporting, err := observation.ReadReportingDevice(ctx, tx, enrolment)
	if err != nil || reporting.ID == uuid.Nil {
		return uuid.Nil, err
	}
	epoch, _, err := policy.ScriptWorkKey(ctx, tx, keys, reporting.ID)
	if err != nil || epoch == 0 {
		return uuid.Nil, err
	}
	return reporting.ID, nil
}

// latestSteps is the newest step of each stage that says something about this Mac.
func latestSteps(steps []scriptStep, generation uuid.UUID, spent *scriptStep) []ScriptStep {
	var out []ScriptStep
	for _, stage := range []string{StagePreInstall, StagePostInstall, StageUninstall} {
		index := slices.IndexFunc(steps, func(step scriptStep) bool {
			return step.stage == stage && step.generation == generation && step.reason != StepSuperseded
		})
		if index < 0 {
			continue
		}
		step := steps[index].status()
		step.Retryable = spent != nil && spent.id == steps[index].id
		out = append(out, step)
	}
	return out
}

// endScriptStep stores how the open step ended and closes its request.
func endScriptStep(ctx context.Context, tx pgx.Tx, step *scriptStep) error {
	if step == nil {
		return nil
	}
	changed, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_script_steps SET closed_at=$2,closed_reason=$3,exit_code=$4 WHERE id=$1 AND closed_at IS NULL`,
		step.id, step.closedAt, step.reason, step.exit)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != 1 {
		return ErrConflict
	}
	step.unstored = false
	reason := "answered"
	switch step.reason {
	case StepNotIssued, StepNoResult:
		reason = "expired"
	case StepSuperseded:
		reason = "approval-ended"
	}
	return managedscript.CloseCatalogueRequest(ctx, tx, step.request, *step.closedAt, reason)
}

// stepOwnedSQL holds while an assignment that the sweep visits still covers the
// Mac of step st. The sweep then decides the step with the rest of the item.
var stepOwnedSQL = `EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments a
 JOIN mdm_package_catalogue_items owner ON owner.id=a.item_id AND owner.delivery_route='command'
 WHERE ` + effectiveAssignmentSQL + ` AND ` + strings.NewReplacer("$1", "st.item_id", "$2", "st.enrolment_id").Replace(observation.StandingCatalogueCoverage) + `)
 AND NOT EXISTS (SELECT 1 FROM mdm_enrolments held JOIN mdm_retired_device_channels gone ON gone.device_channel_id=held.device_channel_id
  WHERE held.id=st.enrolment_id)`

// settleAssignmentStep ends the open step that an assignment started on this Mac,
// if its script answered, its time is over, or no assignment is left to want it. A
// Mac that collected the script may still answer, so its step stays open until then.
// The caller holds the target lock.
func settleAssignmentStep(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, now time.Time) error {
	if err := lockScriptSteps(ctx, tx, item, enrolment); err != nil {
		return err
	}
	steps, err := readScriptSteps(ctx, tx, item, enrolment, pgtype.UUID{}, now, 1)
	if err != nil || len(steps) == 0 {
		return err
	}
	open := &steps[0]
	if open.reason == "" && !open.issued {
		var owned bool
		if err := tx.QueryRow(ctx, `SELECT `+stepOwnedSQL+` FROM mdm_package_catalogue_script_steps st WHERE st.id=$1`, open.id).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			open.close(StepSuperseded, nil, now)
		}
	}
	if !open.unstored {
		return nil
	}
	return endScriptStep(ctx, tx, open)
}

// startScriptStep asks the Mac to run the script that the gate named.
func startScriptStep(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, now time.Time, e evaluation) error {
	gate := e.scripts
	return insertScriptStep(ctx, tx, scriptStep{revision: gate.revision, generation: e.generation, device: gate.device, stage: gate.start, script: gate.choice}, item, enrolment, gate.delivery, pgtype.UUID{}, now)
}

// insertScriptStep queues the run and its step. asked names the ask that the step
// belongs to, if any. A second open step for the item on the Mac is refused.
func insertScriptStep(ctx context.Context, tx pgx.Tx, step scriptStep, item, enrolment uuid.UUID, delivery *uuid.UUID, asked pgtype.UUID, now time.Time) error {
	request, err := managedscript.QueueForCatalogue(ctx, tx, step.device, step.script.ScriptID, step.script.Revision, now)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_script_steps(id,item_id,revision_id,enrolment_id,authentication_generation,device_id,stage,script_id,script_revision,request_id,delivery_id,mac_request_id,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, uuid.New(), item, step.revision, enrolment, step.generation, step.device, step.stage, step.script.ScriptID, step.script.Revision, request, delivery, asked, now)
	return mapUnique(err)
}

// usePreinstallPass ties the pass to the one package it let through.
func usePreinstallPass(ctx context.Context, tx pgx.Tx, pass, delivery uuid.UUID) error {
	if pass == uuid.Nil {
		return nil
	}
	changed, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_script_steps SET delivery_id=$2 WHERE id=$1 AND stage='pre-install' AND closed_reason='passed' AND delivery_id IS NULL`, pass, delivery)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != 1 {
		return errors.New("package catalogue pre-install pass was already used")
	}
	return nil
}
