package appinstall

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The fresh-Mac sequence (#3418): the BrewMDM preparation package creates the
// brewmdm account and Homebrew's owner preference, the official Homebrew
// installer then makes /opt/homebrew owned by that account, and only then can
// the agent package pass its preinstall check. Homebrew's Mac admin guide asks
// for exactly this order. Each step is an ordinary agent delivery on the
// declarative route; the step is told apart by its package identifier.
const (
	StepPreparation = "preparation"
	StepHomebrew    = "homebrew"
	StepAgent       = "agent"
)

// SequenceSteps lists the steps in order.
func SequenceSteps() []string { return []string{StepPreparation, StepHomebrew, StepAgent} }

const (
	// HomebrewPackageIdentifier is the package identifier of Homebrew's official installer.
	HomebrewPackageIdentifier = "sh.brew.homebrew"
	// preparationSuffix ends the preparation package's identifier, which the
	// agent build derives from the agent package's own identifier.
	preparationSuffix = ".homebrew-preparation"
)

// Reasons a held step gives for waiting.
const (
	SequenceWaitingForPreparation = "waiting-for-preparation"
	SequencePreparationFailed     = "preparation-failed"
	SequenceWaitingForHomebrew    = "waiting-for-homebrew"
	SequenceHomebrewFailed        = "homebrew-failed"
)

// SequenceReasons and SequenceStates are the closed vocabularies of the read.
func SequenceReasons() []string {
	return []string{SequenceWaitingForPreparation, SequencePreparationFailed, SequenceWaitingForHomebrew, SequenceHomebrewFailed}
}

// Step states: not asked for in this generation, recorded and waiting for the
// step before it, published to the Mac, or reported by the Mac's package status.
const (
	SequenceNotRequested = "not-requested"
	SequenceHeld         = "held"
	SequenceSent         = "sent"
	SequenceInstalled    = "installed"
	SequenceFailed       = "failed"
)

func SequenceStates() []string {
	return []string{SequenceNotRequested, SequenceHeld, SequenceSent, SequenceInstalled, SequenceFailed}
}

var (
	// ErrHomebrewPin means no Homebrew installer is approved in Settings, or
	// the request is not exactly the approved release.
	ErrHomebrewPin = errors.New("homebrew delivery does not match the approved installer")
	// ErrHomebrewNeedsPreparation means no preparation package was asked for
	// on this Mac since it last enrolled, so nothing would own the prefix.
	ErrHomebrewNeedsPreparation = errors.New("homebrew delivery needs the preparation package first")
	// ErrHomebrewRoute means the Mac cannot take the declarative package route,
	// the only one that reports the installer receipt the next step waits for.
	ErrHomebrewRoute = errors.New("homebrew delivery needs declarative package delivery")
)

// SequenceStep is the step an agent delivery's requested identifier names.
func SequenceStep(identifier string) string {
	switch {
	case identifier == HomebrewPackageIdentifier:
		return StepHomebrew
	case len(identifier) > len(preparationSuffix) && strings.HasSuffix(identifier, preparationSuffix):
		return StepPreparation
	default:
		return StepAgent
	}
}

// stepPredicate is SequenceStep as SQL over a bundle identifier column.
func stepPredicate(step, column string) string {
	homebrew := column + "='" + HomebrewPackageIdentifier + "'"
	preparation := fmt.Sprintf("(length(%[1]s)>%[2]d AND right(%[1]s,%[2]d)='%[3]s')", column, len(preparationSuffix), preparationSuffix)
	switch step {
	case StepHomebrew:
		return homebrew
	case StepPreparation:
		return preparation
	default:
		return "NOT (" + homebrew + " OR " + preparation + ")"
	}
}

// AgentStepPredicate selects agent deliveries proper, leaving out the
// preparation package and Homebrew, for readers of the agent's own progress.
func AgentStepPredicate(column string) string { return stepPredicate(StepAgent, column) }

func prerequisiteOf(step string) string {
	switch step {
	case StepHomebrew:
		return StepPreparation
	case StepAgent:
		return StepHomebrew
	default:
		return ""
	}
}

// HomebrewInstallerURL is the official release download for a version. A
// Homebrew delivery never takes an operator-chosen URL.
func HomebrewInstallerURL(version string) string {
	return "https://github.com/Homebrew/brew/releases/download/" + version + "/Homebrew.pkg"
}

// matchesHomebrewPin requires the official URL, the pinned version, digest and
// size, and one whole-file SHA-256 chunk, so the Mac verifies the bytes
// against the pin before it installs them.
func matchesHomebrewPin(input Input, pin runtimesettings.HomebrewPin) bool {
	p := input.Package
	return pin.Version != "" && input.ExpectedVersion == pin.Version && p.URL == HomebrewInstallerURL(pin.Version) &&
		p.SHA256 == pin.SHA256 && p.Size == pin.Size && int64(p.ChunkSize) == p.Size && len(p.Chunks) == 1 && p.Chunks[0] == pin.SHA256
}

// requireHomebrewPin reads the approved installer in the delivery's own
// transaction, so the check and the write see one value.
func requireHomebrewPin(ctx context.Context, tx pgx.Tx, input Input) error {
	value, err := runtimesettings.HomebrewInstallerPin.Get(ctx, runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx))
	if err != nil {
		return err
	}
	pin, ok := runtimesettings.ParseHomebrewInstallerPin(value)
	if !ok || !matchesHomebrewPin(input, pin) {
		return ErrHomebrewPin
	}
	return nil
}

// stepEvidence is where one step stands on an enrolment in one generation.
type stepEvidence struct {
	state       string // a Sequence* state
	version     string
	requestedAt *time.Time
	installed   *string
	observedAt  *time.Time
}

// decideGate says whether a step may be published now, given the state of the
// step before it. A Homebrew request with no preparation request is refused
// outright: without the preference the installer picks the console user.
// An agent request with no Homebrew request goes at once: Homebrew may be
// present already, and the agent's preinstall still refuses an absent prefix.
func decideGate(step, prerequisite string) (proceed bool, reason string, err error) {
	switch step {
	case StepHomebrew:
		switch prerequisite {
		case SequenceNotRequested:
			return false, "", ErrHomebrewNeedsPreparation
		case SequenceInstalled:
			return true, "", nil
		case SequenceFailed:
			return false, SequencePreparationFailed, nil
		default:
			return false, SequenceWaitingForPreparation, nil
		}
	case StepAgent:
		switch prerequisite {
		case SequenceNotRequested, SequenceInstalled:
			return true, "", nil
		case SequenceFailed:
			return false, SequenceHomebrewFailed, nil
		default:
			return false, SequenceWaitingForHomebrew, nil
		}
	default:
		return true, "", nil
	}
}

// readStepEvidence reads the newest request for a step in this generation: a
// live hold first (a newer request still waiting), else the current declared
// delivery with its package.list state for that exact declaration.
func readStepEvidence(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, step string) (stepEvidence, error) {
	out := stepEvidence{state: SequenceNotRequested}
	var requestedAt time.Time
	err := tx.QueryRow(ctx, `SELECT expected_version, requested_at FROM mdm_agent_package_holds
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND step=$3 AND ended_at IS NULL`, enrolment, generation, step).Scan(&out.version, &requestedAt)
	switch {
	case err == nil:
		out.state, out.requestedAt = SequenceHeld, &requestedAt
		return out, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return stepEvidence{}, err
	}
	var delivery uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id, expected_version, requested_at FROM mdm_agent_package_deliveries
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND route='declaration' AND superseded_at IS NULL AND `+stepPredicate(step, "bundle_identifier")+`
 ORDER BY requested_at DESC, id DESC LIMIT 1`, enrolment, generation).Scan(&delivery, &out.version, &requestedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if step == StepAgent {
			return reportedAgentStep(ctx, tx, enrolment, generation)
		}
		return out, nil
	}
	if err != nil {
		return stepEvidence{}, err
	}
	requestedAt = requestedAt.UTC()
	out.state, out.requestedAt = SequenceSent, &requestedAt
	status, err := ReadSelectedAgentPackage(ctx, tx, delivery, enrolment)
	if err != nil || status == nil || !status.IntentCurrent {
		return out, err
	}
	switch {
	case status.InstalledVersion != nil:
		out.state, out.installed, out.observedAt = SequenceInstalled, status.InstalledVersion, status.ObservedAt
	case status.PackageState != nil && *status.PackageState == "failed":
		out.state, out.observedAt = SequenceFailed, status.ObservedAt
	}
	return out, nil
}

// An agent hold can end without a declaration because the Mac already reports
// that version or newer. Show that evidence, not an inferred installation.
func reportedAgentStep(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) (stepEvidence, error) {
	out := stepEvidence{state: SequenceNotRequested}
	var version string
	var requestedAt time.Time
	err := tx.QueryRow(ctx, `SELECT expected_version, requested_at FROM mdm_agent_package_holds
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND bundle_identifier=$3 AND outcome='expired'
 ORDER BY requested_at DESC, id DESC LIMIT 1`, enrolment, generation, productionAgentPackage).Scan(&version, &requestedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	pkg, err := reportedProductionAgent(ctx, tx, enrolment, version)
	if err == nil && pkg != nil {
		out = stepEvidence{state: SequenceInstalled, version: version, requestedAt: &requestedAt, installed: pkg.Version, observedAt: &pkg.ObservedAt}
	}
	return out, err
}

// SequenceStepStatus is one step of the fresh-Mac sequence in the current
// authentication generation. Reason says why a held step waits.
type SequenceStepStatus struct {
	Step             string     `json:"step"`
	State            string     `json:"state"`
	Reason           *string    `json:"reason"`
	RequestedVersion *string    `json:"requestedVersion"`
	InstalledVersion *string    `json:"installedVersion"`
	RequestedAt      *time.Time `json:"requestedAt"`
	ObservedAt       *time.Time `json:"observedAt"`
}

// ReadAgentPackageSequenceTx reads the three steps for one enrolment and
// generation in the caller's authorised snapshot. It answers nil when neither
// the preparation package nor Homebrew was asked for in this generation: the
// Mac is not using the sequence, and the agent goes as it always has.
func ReadAgentPackageSequenceTx(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) ([]SequenceStepStatus, error) {
	if tx == nil || enrolment == uuid.Nil || generation == uuid.Nil {
		return nil, ErrInvalidDelivery
	}
	evidence := map[string]stepEvidence{}
	for _, step := range SequenceSteps() {
		found, err := readStepEvidence(ctx, tx, enrolment, generation, step)
		if err != nil {
			return nil, err
		}
		evidence[step] = found
	}
	if evidence[StepPreparation].state == SequenceNotRequested && evidence[StepHomebrew].state == SequenceNotRequested {
		return nil, nil
	}
	out := make([]SequenceStepStatus, 0, len(evidence))
	for _, step := range SequenceSteps() {
		found := evidence[step]
		status := SequenceStepStatus{Step: step, State: found.state, RequestedAt: found.requestedAt, InstalledVersion: found.installed, ObservedAt: found.observedAt}
		if found.version != "" {
			version := found.version
			status.RequestedVersion = &version
		}
		if found.state == SequenceHeld {
			_, reason, err := decideGate(step, evidence[prerequisiteOf(step)].state)
			if err != nil || reason == "" {
				if step == StepHomebrew {
					reason = SequenceWaitingForPreparation
				} else {
					reason = SequenceWaitingForHomebrew
				}
			}
			status.Reason = &reason
		}
		out = append(out, status)
	}
	return out, nil
}

// holdForPrerequisiteTx records a later step instead of publishing it while
// the step before it is asked for but not yet reported installed. A new
// request for a step replaces any request for it that is still waiting. It
// reports whether the request was held.
func holdForPrerequisiteTx(ctx context.Context, tx pgx.Tx, session auth.Session, input Input, step string, id, enrolment, generation uuid.UUID, manifestURL string, chunksJSON []byte, result *AgentDelivery) (bool, error) {
	if prerequisiteOf(step) == "" {
		return false, nil
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_agent_package_holds SET ended_at=$3, outcome='superseded'
 WHERE enrolment_id=$1 AND step=$2 AND ended_at IS NULL`, enrolment, step, now); err != nil {
		return false, err
	}
	prerequisite, err := readStepEvidence(ctx, tx, enrolment, generation, prerequisiteOf(step))
	if err != nil {
		return false, err
	}
	proceed, _, err := decideGate(step, prerequisite.state)
	if err != nil || proceed {
		return false, err
	}
	var useID *uuid.UUID
	if session.AgentGrant != nil {
		useID = &session.AgentGrant.UseID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_agent_package_holds(id,enrolment_id,authentication_generation,step,manifest_url,package_url,package_sha256,package_size,chunk_size,chunk_sha256s,bundle_identifier,expected_version,agent_use_id,requested_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,0),$10::jsonb,$11,$12,$13,$14)`, id, enrolment, generation, step, manifestURL, input.Package.URL, input.Package.SHA256[:], input.Package.Size, input.Package.ChunkSize, chunksJSON, input.BundleIdentifier, input.ExpectedVersion, useID, now); err != nil {
		return false, err
	}
	*result = AgentDelivery{ID: id.String(), Route: "declaration", ManifestURL: manifestURL, BundleIdentifier: input.BundleIdentifier, ExpectedVersion: input.ExpectedVersion, State: "held", RequestedAt: now.UTC()}
	return true, nil
}

// releaseBatch bounds one page of the release sweep.
const releaseBatch = 100

// ReleaseHeldAgentPackages publishes each held step whose prerequisite the Mac
// now reports installed, through the same declarative producer as a direct
// request and with the delivery identity the request was audited under. It
// re-checks the enrolment, generation, rights, DDM capability and, for
// Homebrew, the approved installer; a hold that can no longer be met as asked
// ends. It returns how many steps it published. Run by the MDM maintenance sweep.
func (service *Service) ReleaseHeldAgentPackages(ctx context.Context) (int, error) {
	if service == nil || service.pool == nil {
		return 0, ErrInvalidDelivery
	}
	type held struct {
		id, enrolment uuid.UUID
		requestedAt   time.Time
	}
	released := 0
	var failures []error
	after := held{}
	for {
		rows, err := service.pool.Query(ctx, `SELECT id, enrolment_id, requested_at FROM mdm_agent_package_holds
 WHERE ended_at IS NULL AND (requested_at, id) > ($1, $2) ORDER BY requested_at, id LIMIT $3`, after.requestedAt, after.id, releaseBatch)
		if err != nil {
			return released, err
		}
		page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (held, error) {
			var h held
			return h, row.Scan(&h.id, &h.enrolment, &h.requestedAt)
		})
		if err != nil {
			return released, err
		}
		for _, h := range page {
			ok, err := service.releaseHold(ctx, h.id, h.enrolment)
			if ctx.Err() != nil {
				return released, ctx.Err()
			}
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if ok {
				released++
			}
		}
		if len(page) < releaseBatch {
			return released, errors.Join(failures...)
		}
		after = page[len(page)-1]
	}
}

// errHoldEnded rolls back a release attempt whose hold must end instead.
type errHoldEnded struct{ outcome string }

func (e errHoldEnded) Error() string { return "agent package hold ended: " + e.outcome }

func (service *Service) releaseHold(ctx context.Context, id, enrolment uuid.UUID) (bool, error) {
	released := false
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Lock the Mac as a direct request does, then the hold. The Mac must
		// still be the one asked for, with the rights the request needed.
		var rights *int64
		var current pgtype.UUID
		err = tx.QueryRow(ctx, `SELECT r.rights_mask, d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL FOR UPDATE OF e,d`, enrolment).Scan(&rights, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return endHoldsOf(ctx, tx, enrolment, id)
		}
		if err != nil {
			return err
		}
		var step, manifestURL string
		var generation uuid.UUID
		var digest []byte
		var chunksJSON []byte
		var useID *uuid.UUID
		input := Input{EnrolmentID: enrolment.String()}
		err = tx.QueryRow(ctx, `SELECT step, authentication_generation, manifest_url, package_url, package_sha256, package_size, COALESCE(chunk_size,0), chunk_sha256s, bundle_identifier, expected_version, agent_use_id
 FROM mdm_agent_package_holds WHERE id=$1 AND enrolment_id=$2 AND ended_at IS NULL FOR UPDATE`, id, enrolment).Scan(
			&step, &generation, &manifestURL, &input.Package.URL, &digest, &input.Package.Size, &input.Package.ChunkSize, &chunksJSON, &input.BundleIdentifier, &input.ExpectedVersion, &useID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := requireHoldAgent(ctx, tx, useID); errors.Is(err, auth.ErrSessionUnavailable) {
			return errHoldEnded{"expired"}
		} else if err != nil {
			return err
		}
		if len(digest) != len(input.Package.SHA256) {
			return errHoldEnded{"expired"}
		}
		copy(input.Package.SHA256[:], digest)
		var chunks []string
		if err := json.Unmarshal(chunksJSON, &chunks); err != nil {
			return errHoldEnded{"expired"}
		}
		for _, text := range chunks {
			var chunk [32]byte
			decoded, err := hex.DecodeString(text)
			if err != nil || len(decoded) != len(chunk) {
				return errHoldEnded{"expired"}
			}
			copy(chunk[:], decoded)
			input.Package.Chunks = append(input.Package.Chunks, chunk)
		}
		if !current.Valid || uuid.UUID(current.Bytes) != generation {
			return errHoldEnded{"expired"}
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return err
		}
		right, err := mdmschema.RequiredAccessRight("InstallEnterpriseApplication", target)
		if err != nil {
			return errHoldEnded{"expired"}
		}
		verificationRight, err := mdmschema.RequiredAccessRight("InstalledApplicationList", target)
		if err != nil || rights == nil || !mdmschema.AllowsAccessRight(*rights, right) || !mdmschema.AllowsAccessRight(*rights, verificationRight) {
			return errHoldEnded{"expired"}
		}
		witnessed, err := requireAgentEvidence(ctx, tx, enrolment, target)
		switch {
		case errors.Is(err, ErrAgentUnavailable):
			return nil // Supervision is not witnessed in this generation yet; try again later.
		case errors.Is(err, ErrInvalidDelivery):
			return errHoldEnded{"expired"}
		case err != nil:
			return err
		case witnessed != generation || !target.Supervised:
			return errHoldEnded{"expired"}
		}
		if step == StepHomebrew {
			if err := requireHomebrewPin(ctx, tx, input); errors.Is(err, ErrHomebrewPin) {
				return errHoldEnded{"expired"}
			} else if err != nil {
				return err
			}
		}
		if step == StepAgent && input.BundleIdentifier == productionAgentPackage {
			installed, err := reportedProductionAgent(ctx, tx, enrolment, input.ExpectedVersion)
			if err != nil {
				return err
			}
			if installed != nil {
				return endHold(ctx, tx, id, "expired")
			}
		}
		prerequisite, err := readStepEvidence(ctx, tx, enrolment, generation, prerequisiteOf(step))
		if err != nil {
			return err
		}
		// A held step was only held to wait for its prerequisite; if that
		// prerequisite is no longer live (for example an expired Homebrew hold),
		// never publish the dependent step without it.
		if prerequisite.state == SequenceNotRequested {
			return errHoldEnded{"expired"}
		}
		proceed, _, gateErr := decideGate(step, prerequisite.state)
		if gateErr != nil {
			return errHoldEnded{"expired"}
		}
		if !proceed {
			return nil
		}
		stopped, err := rolloutStoppedTx(ctx, tx, id)
		if err != nil || stopped {
			return err
		}
		manifest, err := input.Package.Manifest(input.BundleIdentifier, input.ExpectedVersion)
		if err != nil {
			return errHoldEnded{"expired"}
		}
		var result AgentDelivery
		// The request was audited when the hold was created.
		if err := service.createNativeAgentTx(ctx, tx, scope, nil, input, id, generation, manifestURL, manifest, chunksJSON, useID, &result); err != nil {
			if errors.Is(err, mdmboundary.ErrAgentPackagePredecessor) || errors.Is(err, ErrAgentConflict) || errors.Is(err, ErrAgentRetryUnconfirmed) {
				return errHoldEnded{"expired"}
			}
			return err
		}
		if err := endHold(ctx, tx, id, "released"); err != nil {
			return err
		}
		released = true
		return nil
	})
	var ended errHoldEnded
	if errors.As(err, &ended) {
		// The attempt rolled back; record why the hold ended on its own.
		return false, storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			return endHold(ctx, tx, id, ended.outcome)
		})
	}
	return released, err
}

// requireHoldAgent stops a held step whose agent credential has been revoked or
// has expired, or whose issuer no longer qualifies, and holds both until the
// publication commits. A step a person or the server asked for has no use.
func requireHoldAgent(ctx context.Context, tx pgx.Tx, useID *uuid.UUID) error {
	if useID == nil {
		return nil
	}
	return auth.RequireAgentUse(ctx, tx, *useID, authz.SoftwareManage, true)
}

// rolloutStoppedTx reports whether a held step belongs to the automatic
// sequence of a Mac that is no longer in a group with automatic agent rollout
// on. The step keeps waiting and continues if the setting is turned on again.
// A step a person asked for does not depend on the setting. The audit event
// recorded with the request says which it was.
func rolloutStoppedTx(ctx context.Context, tx pgx.Tx, hold uuid.UUID) (bool, error) {
	var stopped bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events request
  WHERE request.occurred_at=held.requested_at AND request.subject_id=held.enrolment_id
  AND request.event_type='mdm.application.delivery-requested'
  AND request.data->>'deliveryId'=held.id::text AND request.data->>'actorKind'='fresh-mac-sequence')
 AND NOT `+runtimesettings.AgentRolloutCoversEnrolmentSQL+`
 FROM mdm_agent_package_holds held JOIN mdm_enrolments e ON e.id=held.enrolment_id WHERE held.id=$1`, hold).Scan(&stopped)
	return stopped, err
}

// endHoldsOf ends the hold of a Mac that is no longer enabled for delivery.
func endHoldsOf(ctx context.Context, tx pgx.Tx, enrolment, id uuid.UUID) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_agent_package_holds WHERE id=$1 AND enrolment_id=$2 AND ended_at IS NULL)`, id, enrolment).Scan(&exists); err != nil || !exists {
		return err
	}
	return errHoldEnded{"expired"}
}

func endHold(ctx context.Context, tx pgx.Tx, id uuid.UUID, outcome string) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	var enrolment, generation uuid.UUID
	var step string
	err = tx.QueryRow(ctx, `UPDATE mdm_agent_package_holds SET ended_at=$2, outcome=$3
 WHERE id=$1 AND ended_at IS NULL RETURNING enrolment_id, authentication_generation, step`, id, now, outcome).Scan(&enrolment, &generation, &step)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// An expired Homebrew hold leaves a dependent agent hold without its
	// prerequisite: end both in one transaction so the agent is never released
	// without Homebrew or shown held with no reason.
	if outcome == "expired" && step == StepHomebrew {
		_, err = tx.Exec(ctx, `UPDATE mdm_agent_package_holds SET ended_at=$3, outcome='expired'
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND step='agent' AND ended_at IS NULL`, enrolment, generation, now)
		return err
	}
	return nil
}

// FreshMacPackageInput converts an approved preparation or agent package pin
// from Settings into a whole-file SHA-256 verified agent-route Input.
func FreshMacPackageInput(enrolmentID string, pin runtimesettings.FreshMacPackagePin) (Input, bool) {
	if !canonicalid.Valid(enrolmentID) || pin.BundleIdentifier == "" || pin.Version == "" || pin.URL == "" || pin.SHA256 == ([32]byte{}) || pin.Size <= 0 || pin.Size > math.MaxInt32 {
		return Input{}, false
	}
	input := Input{
		EnrolmentID:      enrolmentID,
		BundleIdentifier: pin.BundleIdentifier,
		ExpectedVersion:  pin.Version,
		Package: Package{
			URL:       pin.URL,
			SHA256:    pin.SHA256,
			Size:      pin.Size,
			ChunkSize: int(pin.Size), // #nosec G115 -- bounded to math.MaxInt32 above.
			Chunks:    [][32]byte{pin.SHA256},
		},
	}
	if input.Package.Validate() != nil {
		return Input{}, false
	}
	return input, true
}

// HomebrewPinInput converts the approved Homebrew installer pin from Settings
// into the exact official-URL, whole-file-verified Input accepted by CreateAgent.
func HomebrewPinInput(enrolmentID string, pin runtimesettings.HomebrewPin) (Input, bool) {
	if !canonicalid.Valid(enrolmentID) || pin.Version == "" || pin.SHA256 == ([32]byte{}) || pin.Size <= 0 || pin.Size > math.MaxInt32 {
		return Input{}, false
	}
	input := Input{
		EnrolmentID:      enrolmentID,
		BundleIdentifier: HomebrewPackageIdentifier,
		ExpectedVersion:  pin.Version,
		Package: Package{
			URL:       HomebrewInstallerURL(pin.Version),
			SHA256:    pin.SHA256,
			Size:      pin.Size,
			ChunkSize: int(pin.Size), // #nosec G115 -- bounded to math.MaxInt32 above.
			Chunks:    [][32]byte{pin.SHA256},
		},
	}
	if !matchesHomebrewPin(input, pin) || input.Package.Validate() != nil {
		return Input{}, false
	}
	return input, true
}

type freshMacSequencePolicy struct {
	homebrew runtimesettings.HomebrewPin
	channel  string
}

func readFreshMacSequencePolicy(ctx context.Context, source runtimesettings.Source) (freshMacSequencePolicy, bool, error) {
	brewRaw, err := runtimesettings.HomebrewInstallerPin.Get(ctx, source)
	if err != nil {
		return freshMacSequencePolicy{}, false, err
	}
	brew, ok := runtimesettings.ParseHomebrewInstallerPin(brewRaw)
	if !ok || brew.Size > math.MaxInt32 || brew.SHA256 == ([32]byte{}) {
		return freshMacSequencePolicy{}, false, nil
	}
	channel, err := runtimesettings.FreshMacReleaseChannel.Get(ctx, source)
	return freshMacSequencePolicy{homebrew: brew, channel: channel}, err == nil, err
}

// freshMacBatch bounds one page of the automatic fresh-Mac enrolment sweep.
const freshMacBatch = 100

var errFreshMacNotEligible = errors.New("enrolment is not eligible for the automatic fresh-Mac sequence")

// StartFreshMacSequences automatically starts the ordered fresh-Mac sequence
// (preparation published, Homebrew held for preparation, BrewMDM agent held
// for Homebrew) for each eligible supervised macOS enrolment that is in a group
// with automatic agent rollout on and has no sequence/agent delivery and no
// authenticated agent contact in its current authentication generation. It
// requires an approved Homebrew pin and both
// package assets from the selected public production release. Run by the MDM
// maintenance sweep before ReleaseHeldAgentPackages.
func (service *Service) StartFreshMacSequences(ctx context.Context) (int, error) {
	if service == nil || service.pool == nil {
		return 0, ErrInvalidDelivery
	}
	if service.agentDeclarations == nil {
		return 0, nil
	}
	policy, ok, err := readFreshMacSequencePolicy(ctx, runtimesettings.NewStore(service.pool, runtimesettings.Shipped))
	if err != nil || !ok {
		return 0, err
	}
	var release macReleasePair
	started := 0
	var failures []error
	after := uuid.Nil
	for {
		rows, err := service.pool.Query(ctx, `SELECT e.id FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=e.id
 JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id > $1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 AND d.platform='macos' AND e.supervised IS TRUE AND d.authentication_generation IS NOT NULL
 AND `+runtimesettings.AgentRolloutCoversEnrolmentSQL+`
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id
  AND NOT EXISTS (SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_package_deliveries p WHERE p.enrolment_id=e.id AND p.authentication_generation=d.authentication_generation)
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_package_holds h WHERE h.enrolment_id=e.id AND h.authentication_generation=d.authentication_generation)
 AND NOT EXISTS (SELECT 1 FROM mdm_setup_agent_contacts c WHERE c.enrolment_id=e.id AND c.authentication_generation=d.authentication_generation)
 ORDER BY e.id LIMIT $2`, after, freshMacBatch)
		if err != nil {
			return started, err
		}
		page, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return started, err
		}
		if len(page) > 0 && release.agent.URL == "" {
			release, err = service.resolveFreshMacRelease(ctx, policy.channel)
			if err != nil {
				return started, err
			}
		}
		for _, enrolment := range page {
			ok, err := service.startFreshMacSequence(ctx, enrolment, policy, release)
			if ctx.Err() != nil {
				return started, ctx.Err()
			}
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if ok {
				started++
			}
		}
		if len(page) < freshMacBatch {
			return started, errors.Join(failures...)
		}
		after = page[len(page)-1]
	}
}

func (service *Service) startFreshMacSequence(ctx context.Context, enrolment uuid.UUID, policy freshMacSequencePolicy, release macReleasePair) (bool, error) {
	started := false
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var rights *int64
		var current pgtype.UUID
		err = tx.QueryRow(ctx, `SELECT r.rights_mask, d.authentication_generation
 FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 AND `+runtimesettings.AgentRolloutCoversEnrolmentSQL+`
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id
  AND NOT EXISTS (SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
 FOR UPDATE OF e, d`, enrolment).Scan(&rights, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !current.Valid || uuid.UUID(current.Bytes) == uuid.Nil {
			return nil
		}
		generation := uuid.UUID(current.Bytes)
		// Do not hold enrolment locks while reading GitHub. Check that the
		// policy used for the resolved release still applies before writing.
		currentPolicy, ok, err := readFreshMacSequencePolicy(ctx, runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx))
		if err != nil || !ok || currentPolicy != policy {
			return err
		}
		var skip bool
		err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM mdm_agent_package_deliveries p WHERE p.enrolment_id=$1 AND p.authentication_generation=$2)
 OR EXISTS(SELECT 1 FROM mdm_agent_package_holds h WHERE h.enrolment_id=$1 AND h.authentication_generation=$2)
 OR EXISTS(SELECT 1 FROM mdm_setup_agent_contacts c WHERE c.enrolment_id=$1 AND c.authentication_generation=$2)`, enrolment, generation).Scan(&skip)
		if err != nil || skip {
			return err
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return err
		}
		if !target.Supervised {
			return nil
		}
		right, err := mdmschema.RequiredAccessRight("InstallEnterpriseApplication", target)
		if err != nil {
			return nil
		}
		verificationRight, err := mdmschema.RequiredAccessRight("InstalledApplicationList", target)
		if err != nil || rights == nil || !mdmschema.AllowsAccessRight(*rights, right) || !mdmschema.AllowsAccessRight(*rights, verificationRight) {
			return nil
		}
		witnessed, err := requireAgentEvidence(ctx, tx, enrolment, target)
		if errors.Is(err, ErrAgentUnavailable) || errors.Is(err, ErrInvalidDelivery) {
			return nil
		}
		if err != nil || witnessed != generation {
			return err
		}
		installed, err := reportedProductionAgent(ctx, tx, enrolment, release.agent.Version)
		if err != nil || installed != nil {
			return err
		}
		prepInput, okPrep := FreshMacPackageInput(enrolment.String(), release.preparation)
		brewInput, okBrew := HomebrewPinInput(enrolment.String(), policy.homebrew)
		agentInput, okAgent := FreshMacPackageInput(enrolment.String(), release.agent)
		if !okPrep || !okBrew || !okAgent || SequenceStep(prepInput.BundleIdentifier) != StepPreparation || SequenceStep(brewInput.BundleIdentifier) != StepHomebrew || SequenceStep(agentInput.BundleIdentifier) != StepAgent {
			return nil
		}
		prepManifestURL, prepManifest, prepChunksJSON, err := service.prepareSequenceMaterial(prepInput)
		if err != nil {
			return err
		}
		brewManifestURL, _, brewChunksJSON, err := service.prepareSequenceMaterial(brewInput)
		if err != nil {
			return err
		}
		agentManifestURL, _, agentChunksJSON, err := service.prepareSequenceMaterial(agentInput)
		if err != nil {
			return err
		}
		// Publish preparation first, then record holds for Homebrew and the
		// agent in the same transaction so all three commit or roll back as one.
		var prepResult AgentDelivery
		if err := service.createNativeAgentTx(ctx, tx, scope, nil, prepInput, uuid.New(), generation, prepManifestURL, prepManifest, prepChunksJSON, nil, &prepResult); err != nil {
			if errors.Is(err, ErrAgentUnavailable) || errors.Is(err, mdmboundary.ErrAgentPackagePredecessor) || errors.Is(err, ErrAgentConflict) || errors.Is(err, ErrAgentRetryUnconfirmed) {
				return errFreshMacNotEligible
			}
			return err
		}
		var brewResult, agentResult AgentDelivery
		brewHeld, err := holdForPrerequisiteTx(ctx, tx, auth.Session{}, brewInput, StepHomebrew, uuid.New(), enrolment, generation, brewManifestURL, brewChunksJSON, &brewResult)
		if err != nil {
			return err
		}
		if !brewHeld {
			return errFreshMacNotEligible
		}
		agentHeld, err := holdForPrerequisiteTx(ctx, tx, auth.Session{}, agentInput, StepAgent, uuid.New(), enrolment, generation, agentManifestURL, agentChunksJSON, &agentResult)
		if err != nil {
			return err
		}
		if !agentHeld {
			return errFreshMacNotEligible
		}
		// As with interactive delivery, audit acceptance once, including
		// held requests. Releasing a hold does not create another request.
		for _, request := range []struct {
			result AgentDelivery
			digest [32]byte
		}{
			{prepResult, prepInput.Package.SHA256},
			{brewResult, brewInput.Package.SHA256},
			{agentResult, agentInput.Package.SHA256},
		} {
			result := request.result
			id, err := canonicalid.Read(result.ID)
			if err != nil {
				return err
			}
			entry, err := audit.NewMDMFreshMacDeliveryRequested(audit.MDMApplicationDelivery{
				Enrolment: enrolment, Delivery: id, Agent: true, Declaration: true,
				BundleIdentifier: result.BundleIdentifier, ExpectedVersion: result.ExpectedVersion,
				PackageSHA256: request.digest, At: result.RequestedAt,
			})
			if err != nil {
				return err
			}
			if err := service.appender.Append(ctx, tx, entry); err != nil {
				return err
			}
		}
		started = true
		return nil
	})
	if errors.Is(err, errFreshMacNotEligible) {
		return false, nil
	}
	return started, err
}

func (service *Service) prepareSequenceMaterial(input Input) (string, []byte, []byte, error) {
	manifestID, err := NewID()
	if err != nil {
		return "", nil, nil, err
	}
	manifestURL := service.manifestOrigin + "/mdm/v1/applications/" + manifestID + "/manifest"
	manifest, err := input.Package.Manifest(input.BundleIdentifier, input.ExpectedVersion)
	if err != nil {
		return "", nil, nil, err
	}
	chunks := make([]string, 0, len(input.Package.Chunks))
	for _, chunk := range input.Package.Chunks {
		chunks = append(chunks, hex.EncodeToString(chunk[:]))
	}
	chunksJSON, err := json.Marshal(chunks)
	if err != nil {
		return "", nil, nil, err
	}
	return manifestURL, manifest, chunksJSON, nil
}
