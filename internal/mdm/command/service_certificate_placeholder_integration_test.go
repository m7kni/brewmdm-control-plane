//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type recordingMaterialiser struct {
	body  []byte
	err   error
	calls []SecretDelivery
}

func (m *recordingMaterialiser) Materialise(_ context.Context, _ pgx.Tx, delivery SecretDelivery) ([]byte, error) {
	m.calls = append(m.calls, delivery)
	return m.body, m.err
}

func queueInstallProfile(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID, raw []byte) string {
	t.Helper()
	commandID, commandUUID := uuid.New(), uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 day')`, commandID, commandUUID, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'queued')`, uuid.New(), enrolment, commandID); err != nil {
		t.Fatal(err)
	}
	return commandUUID
}

// A service-certificate InstallProfile is stored as its placeholder and is
// sent only as the body its owning materialiser builds at delivery. With no
// owner it parks and is never sent; an ordinary InstallProfile carries its own
// profile and never reaches a materialiser.
func TestInstallProfilePlaceholderIsFilledOnlyAtDelivery(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	placeholder := sealedPlaceholder("InstallProfile")

	parked := seedQueueEnrolment(ctx, t, h, "placeholder-parked")
	queueInstallProfile(ctx, t, h, parked, placeholder)
	destructive := &recordingMaterialiser{err: ErrSecretUnavailable}
	unrouted := NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(SecretMaterialiserRoute{Default: destructive})
	reply, err := unrouted.ReportAndNext(ctx, parked, Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("an unowned placeholder was sent: %+v %v", reply, err)
	}
	var state, reason string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,park_reason FROM mdm_enrolment_queue WHERE enrolment_id=$1`, parked).Scan(&state, &reason); err != nil || state != "parked" || reason != SecretParkReason {
		t.Fatalf("placeholder entry = %s %s %v", state, reason, err)
	}

	routed := seedQueueEnrolment(ctx, t, h, "placeholder-routed")
	commandUUID := queueInstallProfile(ctx, t, h, routed, placeholder)
	owner := &recordingMaterialiser{body: []byte("<plist>delivery-time body</plist>")}
	queue := NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(SecretMaterialiserRoute{Default: destructive, ByRequest: map[string]SecretMaterialiser{"InstallProfile": owner}})
	reply, err = queue.ReportAndNext(ctx, routed, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != commandUUID || !bytes.Equal(reply.Body, owner.body) || !bytes.Equal(reply.Command.Raw, placeholder) {
		t.Fatalf("routed delivery = %+v %v", reply, err)
	}
	if len(owner.calls) != 1 || owner.calls[0].RequestType != "InstallProfile" || len(destructive.calls) != 1 {
		t.Fatalf("materialiser calls owner=%d destructive=%d", len(owner.calls), len(destructive.calls))
	}

	ordinary := seedQueueEnrolment(ctx, t, h, "ordinary-install")
	profile := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Command</key><dict><key>RequestType</key><string>InstallProfile</string></dict></dict></plist>`)
	queueInstallProfile(ctx, t, h, ordinary, profile)
	reply, err = queue.ReportAndNext(ctx, ordinary, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || !bytes.Equal(reply.Body, profile) || len(owner.calls) != 1 {
		t.Fatalf("ordinary InstallProfile = %+v %v (materialiser calls %d)", reply, err, len(owner.calls))
	}
}

func TestSecretMaterialiserRouteFallsBackAndFailsClosed(t *testing.T) {
	destructive := &recordingMaterialiser{body: []byte("d")}
	route := SecretMaterialiserRoute{Default: destructive, ByRequest: map[string]SecretMaterialiser{"InstallProfile": nil}}
	if body, err := route.Materialise(context.Background(), nil, SecretDelivery{RequestType: "DeviceLock"}); err != nil || string(body) != "d" {
		t.Fatalf("default route = %q %v", body, err)
	}
	if _, err := route.Materialise(context.Background(), nil, SecretDelivery{RequestType: "InstallProfile"}); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("nil owner = %v", err)
	}
	if _, err := (SecretMaterialiserRoute{}).Materialise(context.Background(), nil, SecretDelivery{RequestType: "ClearPasscode"}); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("empty route = %v", err)
	}
}
