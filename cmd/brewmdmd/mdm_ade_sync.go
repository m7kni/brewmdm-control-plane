package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// runADESyncCommand assembles each host invocation from the normal authenticated
// PostgreSQL custody reader. No caller supplies a binding or credential path.
// main.go's integration owner registers: mdm-ade <lifecycle subcommand>.
func runADESyncCommand(ctx context.Context, args []string, output io.Writer) (result error) {
	if len(args) == 0 || output == nil {
		return adesync.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return errADEConfiguration
	}
	// A server without Apple MDM refuses before pool, custody, profile file
	// access and transport.
	if process.MDM == nil {
		return errADEDisabled
	}
	if err := validateADELifecycleArguments(args); err != nil {
		return err
	}
	ctx, finishTelemetry, err := startADECommandTelemetry(ctx, process)
	if err != nil {
		return err
	}
	defer finishTelemetry()
	dispatched := false
	defer func() {
		if result != nil && !dispatched {
			recordADECommandFailure(ctx, result)
		}
	}()
	pool, closePool, err := openPool(ctx, process.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return ade.ErrCustodyUnavailable
	}
	defer closePool()
	if verifyDatabaseRole(ctx, pool, "brewmdm_app") != nil {
		return ade.ErrCustodyUnavailable
	}
	if err := preflightCommandWrite(ctx, pool, process); err != nil {
		return err
	}
	custody, err := adeOperatorCustody(ctx, process, pool)
	if err != nil {
		return ade.ErrCustodyUnavailable
	}
	store, err := adesync.NewPostgresStore(pool)
	if err != nil {
		return adesync.ErrUnavailable
	}
	service, clearClient, err := newADELifecycleService(ctx, custody, ade.ClientConfig{UserAgent: "BrewMDM ADE host operator/1", Timeout: 30 * time.Second}, store, process.MDMDeviceOrigin())
	if err != nil {
		return err
	}
	defer clearClient()
	publisher, err := notification.NewPublisher(pool)
	if err != nil {
		return adesync.ErrUnavailable
	}
	reporter, err := adesync.NewScheduleRunner(pool, publisher)
	if err != nil {
		return err
	}
	service.WithFailureReporter(reporter)
	service.WithContactDefaults(adeContactDefaultsSource(runtimeSettingsSource(pool)))
	dispatched = true
	return executeADELifecycle(ctx, service, args, output)
}

// Validate command shape before publishing telemetry or acquiring dependencies.
// File/custody/provider validation remains at its existing authority boundary.
func validateADELifecycleArguments(args []string) error {
	if len(args) == 0 {
		return adesync.ErrInvalid
	}
	switch args[0] {
	case "sync-devices":
		if len(args) != 1 && (len(args) != 2 || args[1] != "--full") {
			return adesync.ErrInvalid
		}
	case "define-profile":
		if len(args) != 4 {
			return adesync.ErrInvalid
		}
		_, err := parseADETarget(args[1], args[2])
		return err
	case "assign-profile":
		if len(args) < 3 {
			return adesync.ErrInvalid
		}
	default:
		return adesync.ErrInvalid
	}
	return nil
}

// newADELifecycleService never exposes its dedicated client for rebinding. Server
// identity and generation come from authenticated metadata at the SAME normal
// reader coordinates used to bind that client. Same-server renewals preserve
// profile identity but force the next device sync to refetch its generation.
func newADELifecycleService(ctx context.Context, source adeOperatorSource, cfg ade.ClientConfig, store adesync.Store, origin string) (*adesync.Service, func(), error) {
	coordinates, err := source.Coordinates(ctx)
	if err != nil {
		return nil, nil, ade.ErrCustodyUnavailable
	}
	account, expiry, err := source.AccountMetadata(ctx, coordinates)
	if err != nil || !ade.ValidServerIdentifier(account.ServerUUID) || expiry.IsZero() {
		return nil, nil, ade.ErrCustodyUnavailable
	}
	client, err := ade.NewClient(cfg, source)
	if err != nil {
		return nil, nil, err
	}
	if err = client.BindCredential(ctx, coordinates); err != nil {
		client.ClearCredential()
		return nil, nil, err
	}
	current, err := source.Coordinates(ctx)
	if err != nil || current != coordinates {
		client.ClearCredential()
		return nil, nil, ade.ErrCustodyUnavailable
	}
	service, err := adesync.New(client, store, adesync.Binding{ServerID: account.ServerUUID, CredentialVersion: coordinates.Version}, origin)
	if err != nil {
		client.ClearCredential()
		return nil, nil, err
	}
	return service, client.ClearCredential, nil
}

// executeADELifecycle accepts no token path, OAuth value, cursor, or file-token
// fallback. It runs only after the host invocation has authenticated custody.
func executeADELifecycle(ctx context.Context, service *adesync.Service, args []string, output io.Writer) (result error) {
	if service == nil || len(args) == 0 || output == nil {
		return adesync.ErrInvalid
	}
	// Sync owns page/run failures; other lifecycle operations report here once.
	defer func() {
		if result != nil && (args[0] != "sync-devices" || errors.Is(result, errADEOutput)) {
			recordADECommandFailure(ctx, result)
		}
	}()
	switch args[0] {
	case "sync-devices":
		if err := validateADELifecycleArguments(args); err != nil {
			return err
		}
		sync := service.SyncWithSummary
		if len(args) == 2 {
			sync = service.FullSyncWithSummary
		}
		summary, err := sync(ctx)
		if err != nil {
			return err
		}
		if json.NewEncoder(output).Encode(summary) != nil {
			return errADEOutput
		}
		return nil
	case "define-profile":
		// define-profile <macos|ios|ipados> <major.minor> <canonical private JSON path>
		if len(args) != 4 {
			return adesync.ErrInvalid
		}
		target, err := parseADETarget(args[1], args[2])
		if err != nil {
			return err
		}
		raw, err := readMDMImportFile(args[3], true)
		if err != nil {
			return errors.New("ADE profile requires a canonical private regular JSON file owned by the process user")
		}
		defer clear(raw)
		p, err := decodeADEHostProfile(raw)
		if err != nil {
			return err
		}
		omitted, err := adeOmittedContactFields(raw)
		if err != nil {
			return err
		}
		// The organisation's support contact fills what the document leaves
		// out, and the output names what it filled. A document that states a
		// field, with null for none, keeps what it states.
		defaulted, err := service.DefaultContact(ctx, &p, omitted)
		if err != nil {
			return err
		}
		id, err := service.Define(ctx, target, p)
		if err != nil {
			return err
		}
		if json.NewEncoder(output).Encode(struct {
			ProfileUUID     string   `json:"profile_uuid"`
			ContactDefaults []string `json:"contact_defaults,omitempty"`
		}{id, defaulted}) != nil {
			return errADEOutput
		}
		return nil
	case "assign-profile":
		// assign-profile <profile UUID> <serial> [<serial> ...]; at most 1000 serials.
		if len(args) < 3 {
			return adesync.ErrInvalid
		}
		result, err := service.Assign(ctx, args[1], args[2:])
		if err != nil {
			return err
		}
		counts := map[string]int{}
		var accepted []string
		for _, serial := range args[2:] {
			state := result.Devices[serial]
			counts[state]++
			if state == "SUCCESS" {
				accepted = append(accepted, serial)
			}
		}
		// The assignment is already durably complete. Readback failure must never
		// escape as an assignment error or replay a successful provider command.
		// Only successful serials need a post-command observation; the existing
		// sync retains sole ownership of cursor recovery and telemetry.
		readbackSyncSucceeded := false
		if len(accepted) > 0 {
			readbackSyncSucceeded = service.SyncAssignmentReadback(ctx, args[1], accepted) == nil
		}
		// A failed read cannot turn a committed external assignment into a retry.
		// Null explicitly means unavailable, never a false current-readback claim.
		var readback *adesync.ReadbackSummary
		if observed, err := service.CurrentReadback(ctx, args[1], args[2:]); err == nil {
			readback = &observed
		} else {
			obs.RecordADEFailure(ctx, obs.StepADEOperator, obs.CauseADEStorageUnavailable, 0)
		}
		// Per-device results remain in the DB. Do not emit serials or private cursors.
		if json.NewEncoder(output).Encode(struct {
			Results               map[string]int           `json:"results"`
			CurrentReadback       *adesync.ReadbackSummary `json:"current_readback"`
			ReadbackScheduled     bool                     `json:"readback_scheduled"`
			ReadbackSyncSucceeded bool                     `json:"readback_sync_succeeded"`
		}{counts, readback, false, readbackSyncSucceeded}) != nil {
			return errADEOutput
		}
		return nil
	default:
		return adesync.ErrInvalid
	}
}
func parseADETarget(platform, version string) (adesync.Target, error) {
	if platform != "macos" && platform != "ios" && platform != "ipados" {
		return adesync.Target{}, adesync.ErrInvalid
	}
	parts := strings.Split(version, ".")
	if len(parts) != 2 {
		return adesync.Target{}, adesync.ErrInvalid
	}
	major, e1 := strconv.Atoi(parts[0])
	minor, e2 := strconv.Atoi(parts[1])
	if e1 != nil || e2 != nil || strconv.Itoa(major) != parts[0] || strconv.Itoa(minor) != parts[1] || major < 1 || major > 27 || minor < 0 || minor > 99 {
		return adesync.Target{}, adesync.ErrInvalid
	}
	return adesync.Target{Platform: platform, Major: major, Minor: minor}, nil
}

// adeProfileRequiredBooleans are the profile keys an operator must state.
var adeProfileRequiredBooleans = [...]string{"is_mdm_removable", "await_device_configured", "is_supervised", "is_mandatory"}

// adeProfileKeys is every JSON tag of ade.ProfileDefinition, read from the type
// so a new field cannot drift from the exact-key guard.
var adeProfileKeys = func() map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeFor[ade.ProfileDefinition]()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		keys[name] = true
	}
	return keys
}()

// adeOmittedContactFields lists the support contact keys a decoded document
// does not mention at all.
func adeOmittedContactFields(raw []byte) ([]string, error) {
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &document) != nil {
		return nil, adesync.ErrInvalid
	}
	var omitted []string
	for _, field := range adesync.ContactFields {
		if _, stated := document[field]; !stated {
			omitted = append(omitted, field)
		}
	}
	return omitted, nil
}

// adeProfileFieldError names which required profile key the operator left out.
// Field is always one of adeProfileRequiredBooleans, never an input value.
type adeProfileFieldError struct{ Field string }

func (e *adeProfileFieldError) Error() string {
	return adesync.ErrInvalid.Error() + ": ADE profile requires an explicit boolean " + e.Field
}
func (e *adeProfileFieldError) Is(target error) bool { return target == adesync.ErrInvalid }

func decodeADEHostProfile(raw []byte) (ade.ProfileDefinition, error) {
	// Duplicate keys are refused rather than letting the last field silently
	// override a reviewed profile URL or skip list. No nested dictionaries are
	// defined by this wire DTO; its decoder also rejects unknown fields.
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return ade.ProfileDefinition{}, adesync.ErrInvalid
	}
	seen := map[string]bool{}
	explicit := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return ade.ProfileDefinition{}, adesync.ErrInvalid
		}
		key, ok := k.(string)
		// encoding/json matches keys case-insensitively and the last wins, so
		// only the exact JSON tags of the wire DTO may appear.
		if !ok || seen[key] || !adeProfileKeys[key] {
			return ade.ProfileDefinition{}, adesync.ErrInvalid
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return ade.ProfileDefinition{}, adesync.ErrInvalid
		}
		// A JSON null decodes into a bool as no change, which is a silent false.
		explicit[key] = string(value) != "null"
	}
	if _, err = d.Token(); err != nil {
		return ade.ProfileDefinition{}, adesync.ErrInvalid
	}
	if _, err = d.Token(); err != io.EOF {
		return ade.ProfileDefinition{}, adesync.ErrInvalid
	}
	// Apple defaults is_mdm_removable to true, but the wire DTO carries plain
	// booleans, so an omitted key would be sent as false. Require all four.
	for _, key := range adeProfileRequiredBooleans {
		if !explicit[key] {
			return ade.ProfileDefinition{}, &adeProfileFieldError{Field: key}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var p ade.ProfileDefinition
	if decoder.Decode(&p) != nil {
		return ade.ProfileDefinition{}, adesync.ErrInvalid
	}
	return p, nil
}
