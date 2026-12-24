package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

const installApplication = "InstallApplication"

// ErrManagedAppInstallInvalid means the planned payload is not an App Store
// InstallApplication body.
var ErrManagedAppInstallInvalid = errors.New("managed app install payload invalid")

// QueueManagedAppInstall queues a planned InstallApplication for one enrolment.
// The caller has already proved route, licence, rights and ownership under the
// same lifecycle scope (appsbooks.PlanManagedAppTx); this only turns that plan
// into a queued command and returns the queue row, whose state is the outcome.
func QueueManagedAppInstall(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, planned json.RawMessage, at time.Time) (uuid.UUID, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return uuid.Nil, err
	}
	payload, err := installPayload(planned)
	if err != nil {
		return uuid.Nil, err
	}
	_, queueID, err := enqueueAppRemovalCommand(ctx, tx, enrolment, at.Add(DefaultCommandTTL), installApplication, payload, commandorigin.Automatic("managed app assignment"))
	return queueID, err
}

// installPayload decodes the planned JSON into plist-ready values. Numbers must
// stay integers: a float64 would be written as a plist real and Apple would
// refuse the store id.
func installPayload(planned json.RawMessage) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(planned))
	decoder.UseNumber()
	var body map[string]any
	if decoder.Decode(&body) != nil || decoder.More() {
		return nil, ErrManagedAppInstallInvalid
	}
	converted, ok := plistValue(body).(map[string]any)
	if !ok {
		return nil, ErrManagedAppInstallInvalid
	}
	if id, ok := converted["iTunesStoreID"].(int64); !ok || id <= 0 {
		return nil, ErrManagedAppInstallInvalid
	}
	if _, present := converted["RequestType"]; present {
		return nil, ErrManagedAppInstallInvalid
	}
	return converted, nil
}

func plistValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			typed[key] = plistValue(item)
		}
		return typed
	case []any:
		for index, item := range typed {
			typed[index] = plistValue(item)
		}
		return typed
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return integer
		}
		return value
	default:
		return value
	}
}
