package appsbooks

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Management app states (#1720, #4391). Apple shows an optional app only inside
// a management app built with its Managed App Distribution framework. The
// Owner names that app in Settings (runtimesettings.ManagementAppBundleID), and
// the check looks for it in the device's current managed app report
// (app.managed.list). Only an app installed as managed is listed there, so an
// app installed some other way reads as not reported. The states are advice:
// they never stop an assignment being published.
const (
	// ManagementAppNotConfigured: Settings names no management app.
	ManagementAppNotConfigured = "not-configured"
	// ManagementAppNotReported: the device's current managed app report does
	// not show the named app installed and managed. A report from an earlier
	// authentication generation is not current, so it counts here.
	ManagementAppNotReported = "not-reported"
	// ManagementAppInstalled: the device's current managed app report shows
	// the named app in the managed state.
	ManagementAppInstalled = "installed"
)

// ReadManagementApp reports whether one enrolment's current managed app report
// shows the management app named in Settings in the managed state. It reads in
// the caller's snapshot and changes nothing.
func ReadManagementApp(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	states, err := readManagementApps(ctx, tx, []uuid.UUID{enrolment})
	if err != nil {
		return "", err
	}
	return states[enrolment], nil
}

// managementAppBundleID is the management app named in Settings, or empty.
func managementAppBundleID(ctx context.Context, tx pgx.Tx) (string, error) {
	return runtimesettings.ManagementAppBundleID.Get(ctx, runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx))
}

// readManagementApps reads the Settings value once and every enrolment's
// current status projection in one batch. Every requested ID has a state.
func readManagementApps(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]string, error) {
	bundle, err := managementAppBundleID(ctx, tx)
	if err != nil {
		return nil, err
	}
	states := make(map[uuid.UUID]string, len(enrolments))
	if bundle == "" {
		for _, id := range enrolments {
			states[id] = ManagementAppNotConfigured
		}
		return states, nil
	}
	facts, err := statusfacts.ReadEnrolments(ctx, tx, enrolments)
	if err != nil {
		return nil, err
	}
	for _, id := range enrolments {
		result := facts[id]
		if result.Err != nil {
			return nil, result.Err
		}
		state, err := managementAppState(bundle, result.DeviceFacts)
		if err != nil {
			return nil, err
		}
		states[id] = state
	}
	return states, nil
}

// observedManagementApp is the iPhone and iPad reading of one batch result. An
// unreadable projection confirms nothing for its own device and never fails a
// read that covers others.
func observedManagementApp(bundle string, result statusfacts.ProjectionResult) string {
	if result.Err != nil {
		return ManagementAppNotReported
	}
	state, err := managementAppState(bundle, result.DeviceFacts)
	if err != nil {
		return ManagementAppNotReported
	}
	return state
}

// readHandheldManagementState is ReadManagementApp with that reading, so the
// rest of an iPhone or iPad's installs stays readable.
func readHandheldManagementState(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	bundle, err := managementAppBundleID(ctx, tx)
	if err != nil || bundle == "" {
		return ManagementAppNotConfigured, err
	}
	facts, err := statusfacts.ReadEnrolments(ctx, tx, []uuid.UUID{enrolment})
	if err != nil {
		return "", err
	}
	return observedManagementApp(bundle, facts[enrolment]), nil
}

// managementAppState reads one current projection. An unreported device has no
// items, so it is not reported.
func managementAppState(bundle string, facts statusfacts.DeviceFacts) (string, error) {
	for _, item := range facts.Items {
		if item.StatusItem != "app.managed.list" || (item.State != "reported" && item.State != "partial") {
			continue
		}
		var apps []struct {
			Identifier string `json:"identifier"`
			State      string `json:"state"`
		}
		if err := json.Unmarshal(item.Value, &apps); err != nil {
			return "", err
		}
		for _, app := range apps {
			if app.Identifier == bundle && app.State == "managed" {
				return ManagementAppInstalled, nil
			}
		}
	}
	return ManagementAppNotReported, nil
}
