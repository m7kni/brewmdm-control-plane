package mdmcommandsuite

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// BMC-0133.12: the Owner releases an ADE Mac waiting in Setup Assistant
// through the existing remote-operations route. DeviceConfigured needs an ADE
// enrolment, conflicts while a release is queued, in flight or acknowledged,
// and may replace one that expired (parked) or failed.
func TestMDMRemoteOperationsDeviceConfiguredRelease(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := remoteOperationsRouter(t, "owner")
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	const enrolment = "33333333-3333-4333-8333-333333333333"
	send := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, remoteOperationRequest(token, csrf, body, "device-configured-"+uuid.NewString()))
		return response
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	release := `{"command":"DeviceConfigured"}`

	// A manual (non-ADE) Mac is refused before any effect.
	if response := send(release); response.Code != http.StatusBadRequest {
		t.Fatalf("non-ADE release=%d %s; want 400", response.Code, response.Body.String())
	}
	if response := send(`{"command":"DeviceConfigured","userName":"someone"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("release with userName=%d %s; want 400", response.Code, response.Body.String())
	}
	assertRemoteEffects(t, h, 0)

	exec(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment)
	// An ADE Mac with no Setup Assistant report, or one whose latest signed
	// TokenUpdate says it finished setup, has nothing to release.
	if response := send(release); response.Code != http.StatusConflict {
		t.Fatalf("release without Setup Assistant evidence=%d %s; want 409", response.Code, response.Body.String())
	}
	exec(`INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at) VALUES($1,false,clock_timestamp())`, enrolment)
	if response := send(release); response.Code != http.StatusConflict {
		t.Fatalf("release of a configured Mac=%d %s; want 409", response.Code, response.Body.String())
	}
	assertRemoteEffects(t, h, 0)
	exec(`UPDATE mdm_setup_assistant_states SET awaiting_configuration=true,observed_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment)
	response := send(release)
	if response.Code != http.StatusAccepted {
		t.Fatalf("ADE release=%d %s; want 202", response.Code, response.Body.String())
	}
	var receipt struct {
		EnrolmentID string `json:"enrolmentId"`
		CommandUUID string `json:"commandUuid"`
		Command     string `json:"command"`
		State       string `json:"state"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.EnrolmentID != enrolment || receipt.Command != "DeviceConfigured" || receipt.State != "queued" {
		t.Fatalf("receipt=%s err=%v", response.Body.String(), err)
	}
	var wire []byte
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT c.raw_payload,q.state FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE c.command_uuid=$1 AND c.request_type='DeviceConfigured' AND q.enrolment_id=$2`, receipt.CommandUUID, enrolment).Scan(&wire, &state); err != nil || state != "queued" {
		t.Fatalf("queued release state=%q err=%v", state, err)
	}
	var payload struct {
		CommandUUID string
		Command     map[string]any
	}
	if err := plist.Unmarshal(wire, &payload); err != nil || payload.CommandUUID != receipt.CommandUUID || len(payload.Command) != 1 || payload.Command["RequestType"] != "DeviceConfigured" {
		t.Fatalf("wire=%+v err=%v", payload, err)
	}
	var audited string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT data->>'command' FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND subject_id=$1 AND data->>'commandUuid'=$2`, enrolment, receipt.CommandUUID).Scan(&audited); err != nil || audited != "DeviceConfigured" {
		t.Fatalf("audit command=%q err=%v", audited, err)
	}
	assertRemoteEffects(t, h, 1)

	setState := func(state string) {
		t.Helper()
		exec(`UPDATE mdm_enrolment_queue q SET state=$2,
			parked_at=CASE WHEN $2='parked' THEN clock_timestamp() END,
			park_reason=CASE WHEN $2='parked' THEN 'expired' END,
			updated_at=clock_timestamp()
			FROM mdm_commands c WHERE c.id=q.command_id AND q.enrolment_id=$1 AND c.request_type='DeviceConfigured'`, enrolment, state)
	}
	// A live or acknowledged release holds: no second command.
	for _, state := range []string{"queued", "in_flight", "acknowledged"} {
		setState(state)
		if response := send(release); response.Code != http.StatusConflict {
			t.Fatalf("release while %s=%d %s; want 409", state, response.Code, response.Body.String())
		}
	}
	assertRemoteEffects(t, h, 1)
	// An expired or failed release is replaced, each time with a new command.
	for i, state := range []string{"parked", "failed"} {
		setState(state)
		if response := send(release); response.Code != http.StatusAccepted {
			t.Fatalf("release after %s=%d %s; want 202", state, response.Code, response.Body.String())
		}
		assertRemoteEffects(t, h, i+2)
	}
	setState("failed")
	// Each inactive case starts from the active, releasable row, so its 409
	// is caused by that case alone. Checkout ends the enrolment (and its ADE
	// epoch); a disabled enrolment has no push token.
	var active string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT to_jsonb(e)::text FROM mdm_enrolments e WHERE id=$1`, enrolment).Scan(&active); err != nil {
		t.Fatal(err)
	}
	restore := `UPDATE mdm_enrolments e SET checked_out=r.checked_out,ade=r.ade,enabled=r.enabled,token_update_tally=r.token_update_tally,topic=r.topic,push_magic=r.push_magic,token_hex=r.token_hex
		FROM jsonb_populate_record(NULL::mdm_enrolments,$2::jsonb) r WHERE e.id=$1`
	for _, tc := range []struct{ name, sql string }{
		{"checked-out", `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`},
		{"enabled-false", `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`},
	} {
		exec(restore, enrolment, active)
		exec(tc.sql, enrolment)
		if response := send(release); response.Code != http.StatusConflict {
			t.Fatalf("%s release=%d %s; want 409", tc.name, response.Code, response.Body.String())
		}
	}
	assertRemoteEffects(t, h, 3)
	// Control: the restored row is releasable again, so the refusals above
	// were caused by checkout and disablement.
	exec(restore, enrolment, active)
	if response := send(release); response.Code != http.StatusAccepted {
		t.Fatalf("restored release=%d %s; want 202", response.Code, response.Body.String())
	}
	assertRemoteEffects(t, h, 4)
}

// #4535: the Owner release also takes a supervised iPhone or iPad enrolled by
// automated enrolment that reports it is waiting in Setup Assistant.
func TestMDMRemoteOperationsDeviceConfiguredReleaseMobile(t *testing.T) {
	t.Parallel()
	for _, model := range []string{"iPhone", "iPad"} {
		t.Run(model, func(t *testing.T) {
			router, token, csrf, h, user := mobilePowerRouter(t, model, "owner")
			release := func(want int, when string) *httptest.ResponseRecorder {
				t.Helper()
				response := httptest.NewRecorder()
				router.ServeHTTP(response, remoteOperationRequest(token, csrf, `{"command":"DeviceConfigured"}`, "mobile-release-"+uuid.NewString()))
				if response.Code != want {
					t.Fatalf("%s: release=%d %s; want %d", when, response.Code, response.Body.String(), want)
				}
				return response
			}
			release(http.StatusBadRequest, "not automated enrolment")
			oidcExec(t, h, `UPDATE mdm_enrolments SET ade=true`)
			release(http.StatusConflict, "no Setup Assistant report")
			oidcExec(t, h, `INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at) VALUES($1,false,clock_timestamp())`, mobilePowerEnrolment)
			release(http.StatusConflict, "finished setup")
			oidcExec(t, h, `UPDATE mdm_setup_assistant_states SET awaiting_configuration=true`)
			oidcExec(t, h, `UPDATE mdm_enrolments SET supervised=false`)
			release(http.StatusBadRequest, "unsupervised")
			oidcExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
			assertRemoteEffects(t, h, 0)
			assertMobilePowerQueued(t, h, user, "DeviceConfigured", release(http.StatusAccepted, "awaiting configuration"))
			release(http.StatusConflict, "release already queued")
			assertRemoteEffects(t, h, 1)
		})
	}
}
