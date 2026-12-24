package enrol

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SoftwareUpdateRequiredCode is Apple's ErrorCodeSoftwareUpdateRequired code
// for the ADE MachineInfo response (macOS 14+).
const SoftwareUpdateRequiredCode = "com.apple.softwareupdate.required"

// errADEMinimumAssignmentUnavailable: the assignment check could not be
// answered. It is never read as "not assigned".
var errADEMinimumAssignmentUnavailable = errors.New("ADE minimum OS: assignment check unavailable")

// ADEMinimumOS enforces the configured macOS floor at the ADE MachineInfo
// POST. The MachineInfo handler calls it once, after the document verifies and
// before push inputs, reservation or profile issue. It never selects a profile
// and never admits a device the floor refuses. iOS and iPadOS pass unchanged.
// Only a serial assigned to this instance's ADE server is refused or recorded
// here; any other MachineInfo continues to the issuer, which refuses it as
// before, so a replayed foreign document never touches a refusal slot. A
// below-floor Mac whose assignment cannot be checked gets an empty 503 and
// nothing is recorded.
type ADEMinimumOS struct {
	owner       *ADEMinimumOS
	pool        *pgxpool.Pool
	preparation *ade.CredentialPreparation
	verifier    *machineinfo.Verifier
	minimum     string
	// minimumSource, when set, is the runtime floor read per MachineInfo
	// (WithMinimumSource); minimum is its fallback.
	minimumSource func(context.Context) string
	refusals      *aderefusal.Repository
	beta          adeBetaMinimum
}

// WithMinimumSource makes each MachineInfo POST read the floor from source,
// the Owner's runtime setting, so a change applies without a restart. The
// empty value means the setting could not be read: the check fails closed
// (503, the Mac retries) rather than fall back below a stored floor. Any other
// value that is not a canonical version within this verifier's OS_VERSION
// budget is ignored and the composed minimum applies.
func (g *ADEMinimumOS) WithMinimumSource(source func(context.Context) string) *ADEMinimumOS {
	if g != nil {
		g.minimumSource = source
	}
	return g
}

// errADEMinimumFloorUnavailable is an unreadable runtime floor: retryable,
// never a verdict and never an admission.
var errADEMinimumFloorUnavailable = errors.New("ADE minimum OS: runtime floor unavailable")

func (g *ADEMinimumOS) currentMinimum(ctx context.Context) (string, error) {
	if g.minimumSource == nil {
		return g.minimum, nil
	}
	value := g.minimumSource(ctx)
	if value == "" {
		return "", errADEMinimumFloorUnavailable
	}
	if g.verifier == nil {
		return g.minimum, nil
	}
	maximum, err := g.verifier.MaximumOSVersionBytes()
	if err != nil || len(value) > maximum || !updateenforcement.ValidVersion(value) {
		return g.minimum, nil
	}
	return value, nil
}

// NewADEMinimumOS is static composition only. The minimum must be a canonical
// version within the SAME verifier's versioned OS_VERSION budget.
func NewADEMinimumOS(pool *pgxpool.Pool, preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier, minimum string) (*ADEMinimumOS, error) {
	if pool == nil || verifier == nil || preparation == nil || !preparation.MatchesConfiguration(pool, preparation.InstanceID()) {
		return nil, ErrIdentityRefused
	}
	maximum, err := verifier.MaximumOSVersionBytes()
	if err != nil {
		return nil, err
	}
	if len(minimum) == 0 || len(minimum) > maximum || !updateenforcement.ValidVersion(minimum) {
		return nil, ErrIdentityRefused
	}
	g := &ADEMinimumOS{pool: pool, preparation: preparation, verifier: verifier, minimum: minimum, refusals: aderefusal.New(pool, maximum)}
	g.owner = g
	return g, nil
}

func (g *ADEMinimumOS) matches(pool *pgxpool.Pool, preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier) bool {
	return g != nil && g.owner == g && g.pool == pool && g.preparation == preparation && g.verifier == verifier && g.refusals != nil
}

// adeMinimumObservation is the signed MachineInfo subset the floor reads.
type adeMinimumObservation struct {
	serial     string
	product    string
	osVersion  string
	canRequest machineinfo.OptionalBool
	deviceID   machineinfo.OptionalString
}

// observe rechecks the original claims with the SAME verifier before reading
// their signed setup observations, as SetupObservations requires.
func (g *ADEMinimumOS) observe(ctx context.Context, claims machineinfo.VerifiedClaims) (adeMinimumObservation, error) {
	if err := g.verifier.Recheck(ctx, claims); err != nil {
		return adeMinimumObservation{}, err
	}
	metadata, setup := claims.Metadata(), claims.SetupObservations()
	return adeMinimumObservation{serial: claims.Serial(), product: metadata.Product, osVersion: metadata.OSVersion, canRequest: setup.CanRequestSoftwareUpdate, deviceID: setup.SoftwareUpdateDeviceID}, nil
}

type adeMinimumOutcome struct {
	admit    bool
	status   int
	refusal  aderefusal.Input
	required bool
}

func (g *ADEMinimumOS) decide(ctx context.Context, o adeMinimumObservation) (adeMinimumOutcome, error) {
	// iOS/iPadOS has no floor; an unclassified product is refused by the
	// issuer's own platform admission, unchanged.
	if device, known := adeDevicePlatform(o.product); !known || device != PlatformMacOS {
		return adeMinimumOutcome{admit: true}, nil
	}
	minimum, err := g.currentMinimum(ctx)
	if err != nil {
		return adeMinimumOutcome{}, err
	}
	refuse := func(status int, in aderefusal.Input) (adeMinimumOutcome, error) {
		in.MinimumOS = minimum
		return adeMinimumOutcome{status: status, refusal: in, required: in.Reason == aderefusal.SoftwareUpdateRequired}, nil
	}
	below := !updateenforcement.ValidVersion(o.osVersion)
	if !below {
		order, err := updateenforcement.CompareVersions(o.osVersion, minimum)
		if err != nil {
			return adeMinimumOutcome{}, err
		}
		below = order < 0
	}
	if !below {
		return adeMinimumOutcome{admit: true}, nil
	}
	assigned, err := g.assigned(ctx, o.serial)
	if err != nil {
		return adeMinimumOutcome{}, err
	}
	if !assigned {
		return adeMinimumOutcome{admit: true}, nil
	}
	if !updateenforcement.ValidVersion(o.osVersion) {
		return refuse(http.StatusForbidden, aderefusal.Input{Reason: aderefusal.OSVersionUnavailable})
	}
	if !o.canRequest.Present || !o.canRequest.Value {
		return refuse(http.StatusForbidden, aderefusal.Input{Reason: aderefusal.UpdateNotSupported, ObservedOS: o.osVersion})
	}
	if !o.deviceID.Present || o.deviceID.Value == "" {
		return refuse(http.StatusForbidden, aderefusal.Input{Reason: aderefusal.UpdateDeviceIDUnavailable, ObservedOS: o.osVersion})
	}
	var catalogue softwareupdate.Catalogue
	var snapshot uuid.UUID
	var current bool
	var now time.Time
	err = store.WithTx(ctx, g.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var e error
		if now, e = store.DatabaseNow(ctx, tx); e != nil {
			return e
		}
		catalogue, snapshot, current, e = softwareupdate.ReadCurrentMacOSCatalogue(ctx, tx)
		return e
	})
	if err != nil || !current {
		// The catalogue is a server-side dependency: retryable, not a verdict.
		return refuse(http.StatusServiceUnavailable, aderefusal.Input{Reason: aderefusal.CatalogueUnavailable, ObservedOS: o.osVersion})
	}
	target, ok := softwareupdate.ADEMinimumTarget(catalogue, o.deviceID.Value, minimum, now)
	if !ok {
		return refuse(http.StatusForbidden, aderefusal.Input{Reason: aderefusal.NoEligibleRelease, ObservedOS: o.osVersion, CatalogueSnapshotID: snapshot})
	}
	return refuse(http.StatusForbidden, aderefusal.Input{Reason: aderefusal.SoftwareUpdateRequired, ObservedOS: o.osVersion, TargetOS: target, CatalogueSnapshotID: snapshot})
}

// assigned is the candidate check the issuer's profile admission makes: the
// serial's synced readback on this instance's current ADE server names a
// locally defined macOS profile. It changes no row, but it is not read-only:
// Prepare, as in the issuer, opens a ReadWrite envelope transaction to decrypt
// the ADE credential. Only an identity refusal, the query's genuine answer, is
// "not assigned" (the request continues to the issuer, which refuses it). Any
// other failure, Prepare's included, is an error and never admits past the
// floor.
func (g *ADEMinimumOS) assigned(ctx context.Context, serial string) (bool, error) {
	if serial == "" {
		return false, nil
	}
	prepared, err := g.preparation.Prepare(ctx)
	if err != nil {
		return false, errADEMinimumAssignmentUnavailable
	}
	defer prepared.Close()
	_, err = assignedADEProfile(ctx, g.pool, prepared.Facts().ServerID, serial, PlatformMacOS)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrIdentityRefused):
		return false, nil
	}
	return false, errADEMinimumAssignmentUnavailable
}

// adeMinimumRefusalRecordFailedLog is the closed log message for a refusal slot
// write that failed. It is not a refusal and carries no error text.
const adeMinimumRefusalRecordFailedLog = "brewmdm.ade.enrol.minimum_os.refusal_record_failed"

// admit reports whether the enrolment may continue to issue unchanged. When it
// returns false it has already written the whole refusal response. Every
// refusal is recorded in its closed-reason slot before the response is sent.
func (g *ADEMinimumOS) admit(w http.ResponseWriter, r *http.Request, o adeMinimumObservation) (bool, obs.Cause) {
	ctx := r.Context()
	body, err := g.betaMinimumBody(ctx, o)
	defer clear(body)
	if err != nil {
		return false, g.refuse(ctx, w, adeMinimumOutcome{}, err)
	}
	if len(body) != 0 {
		// This is private MachineInfo delivery, not the ordinary catalogue
		// refusal record or the ADE web sign-in response.
		cause := obs.CauseADEEnrolMinimumOSUpdateRequired
		g.record(ctx, cause, http.StatusForbidden)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(body)
		return false, cause
	}
	outcome, err := g.decide(ctx, o)
	if err == nil && outcome.admit {
		return true, ""
	}
	return false, g.refuse(ctx, w, outcome, err)
}

// refuse records and renders the same floor outcome for MachineInfo and the
// ADE web view. A dependency outage never becomes an OS verdict.
func (g *ADEMinimumOS) refuse(ctx context.Context, w http.ResponseWriter, outcome adeMinimumOutcome, err error) obs.Cause {
	if err != nil {
		cause := obs.CauseADEEnrolMinimumOSCheckUnavailable
		if errors.Is(err, errADEMinimumAssignmentUnavailable) {
			cause = obs.CauseADEEnrolMinimumOSAssignmentUnavailable
		}
		g.record(ctx, cause, http.StatusServiceUnavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return cause
	}
	if _, err := g.refusals.Record(ctx, outcome.refusal); err != nil {
		// A refusal is never converted into admission when its record fails, and
		// the request is still one refusal: the failed slot write is a closed log
		// line, never a second refusal and never the error text.
		obs.Logger(ctx).WarnContext(ctx, adeMinimumRefusalRecordFailedLog, "brewmdm.surface", string(obs.SurfaceADEEnrol), "brewmdm.step", string(obs.StepADEEnrolMinimumOS))
	}
	cause := minimumOSCause(outcome.refusal.Reason)
	g.record(ctx, cause, outcome.status)
	if !outcome.required {
		w.WriteHeader(outcome.status)
		return cause
	}
	body, err := json.Marshal(schema.ErrorSoftwareupdateRequired{Code: SoftwareUpdateRequiredCode, Details: schema.ErrorSoftwareupdateRequiredDetails{OSVersion: outcome.refusal.TargetOS}})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return cause
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(body)
	return cause
}

// record emits one closed refusal cause on the span, counter and log: the
// floor's reason or an unavailable dependency, never the serial, UDID, device
// identifier, MachineInfo or any version text.
func (g *ADEMinimumOS) record(ctx context.Context, cause obs.Cause, status int) {
	recordADEEnrolRefusal(ctx, obs.Refusal{Step: obs.StepADEEnrolMinimumOS, Cause: cause}, status)
}

// minimumOSCause maps the floor's closed refusal reason to its closed cause.
func minimumOSCause(reason aderefusal.Reason) obs.Cause {
	switch reason {
	case aderefusal.OSVersionUnavailable:
		return obs.CauseADEEnrolMinimumOSVersionUnavailable
	case aderefusal.UpdateNotSupported:
		return obs.CauseADEEnrolMinimumOSUpdateNotSupported
	case aderefusal.UpdateDeviceIDUnavailable:
		return obs.CauseADEEnrolMinimumOSUpdateDeviceUnavailable
	case aderefusal.CatalogueUnavailable:
		return obs.CauseADEEnrolMinimumOSCatalogueUnavailable
	case aderefusal.NoEligibleRelease:
		return obs.CauseADEEnrolMinimumOSNoEligibleRelease
	case aderefusal.SoftwareUpdateRequired:
		return obs.CauseADEEnrolMinimumOSUpdateRequired
	}
	return obs.CauseADEEnrolMinimumOSCheckUnavailable
}
