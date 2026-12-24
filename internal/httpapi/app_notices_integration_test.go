package httpapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/appsession"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

// The app reads only the notices that still stand, inside the response bound,
// and the device record shows the call it made (#4395).
func TestManagementAppNoticesStayCurrentAndBounded(t *testing.T) {
	ctx := t.Context()
	f := newAppSessionFixture(t)
	ipad, token := f.signIn(t, "fixture-bounded-ipad")
	send := func(body, age, life string, withdrawn bool) string {
		t.Helper()
		id := uuid.New()
		digest := append(bytes.Clone(id[:]), id[:]...)
		f.exec(`INSERT INTO device_messages(id,target_kind,target_id,target_name,title,body,recipient_count,members_without_agent,created_by_user_id,created_by_session_id,created_at,expires_at,idempotency_digest,request_fingerprint,withdrawn_by_user_id,withdrawn_at)
 VALUES($1,'device',$2,'iPad','Restart',$3,1,0,$4,gen_random_uuid(),clock_timestamp()-$5::text::interval,clock_timestamp()-$5::text::interval+$6::text::interval,$7,$7,
  CASE WHEN $8 THEN $4::uuid END,CASE WHEN $8 THEN clock_timestamp() END)`, id, ipad, body, f.user, age, life, digest, withdrawn)
		f.exec(`INSERT INTO mdm_app_notice_recipients(message_id,enrolment_id,authentication_generation)
 SELECT $1,e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, id, ipad)
		return id.String()
	}
	list := func() ([]any, int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, f.origin+appNoticesPath, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		recorder := httptest.NewRecorder()
		f.router.ServeHTTP(recorder, request.WithContext(ctx))
		size := recorder.Body.Len()
		_, body := f.call(t, http.MethodGet, appNoticesPath, token)
		notices, ok := body["notices"].([]any)
		if recorder.Code != http.StatusOK || !ok {
			t.Fatalf("notices answered %d", recorder.Code)
		}
		return notices, size
	}

	current := send("Restart tonight.", "1 hour", "1 day", false)
	gone := map[string]string{
		"expired":   send("Too late.", "2 days", "1 day", false),
		"withdrawn": send("Sent by mistake.", "2 hours", "1 day", true),
	}
	if notices, _ := list(); len(notices) != 1 || notices[0].(map[string]any)["id"] != current {
		t.Fatalf("notices = %v, want only the current one", notices)
	}
	for name, id := range gone {
		if code, _ := f.call(t, http.MethodPost, appNoticesPath+"/"+id+"/read", token); code != http.StatusNotFound {
			t.Errorf("a read receipt for a notice that is %s answered %d, want 404", name, code)
		}
	}

	// The newest are kept when the whole list would pass the bound.
	limits := appsession.LimitsV1()
	const large = 16 << 10
	newest := ""
	for range limits.ResponseMaxBytes/large + 2 {
		newest = send(strings.Repeat("x", large), "1 minute", "1 day", false)
	}
	notices, size := list()
	if size > limits.ResponseMaxBytes || len(notices) < 2 || notices[0].(map[string]any)["id"] != newest {
		t.Fatalf("%d notices in %d bytes, bound %d", len(notices), size, limits.ResponseMaxBytes)
	}

	actor, err := auth.NewStore(f.pool).AuthorizeSession(ctx, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32), auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	records, err := deviceread.NewService(f.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	record, err := records.Enrolment(ctx, actor, ipad.String())
	if err != nil {
		t.Fatal(err)
	}
	if app := record.ManagementApp; app == nil || app.AppVersion == nil || *app.AppVersion != "1.2.3" || app.LastSeenAt.IsZero() {
		t.Fatalf("management app on the device record = %+v", app)
	}
}
