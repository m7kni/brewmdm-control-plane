package deviceread

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The enrolment detail marks a User Enrollment device personally owned and no
// other enrolment, so the console can say what the MDM cannot see.
func TestEnrolmentDetailMarksOnlyUserEnrollmentPersonallyOwned(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startDeviceReadHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[string]uuid.UUID{"user-enrollment-device": uuid.New(), "device": uuid.New()}
	for kind, id := range ids {
		channel := "owned-" + kind
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS','27.0')`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,$3,true,false,'topic','magic','aa',1)`, id, channel, kind)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	}
	user, sid := uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user)
	token, csrf := sha256.Sum256(sid[:]), sha256.Sum256(user[:])
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession, FreshAt: time.Now()}
	// Both channels carry an "uncorrelated" evaluation, as the correlation sweep
	// writes for any device without a match.
	for kind := range ids {
		_, encoded, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{DeviceChannelID: "owned-" + kind, Status: mdm.CorrelationUncorrelated, Confidence: "none"})
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,'uncorrelated','none',$3::jsonb,$4,clock_timestamp())`, uuid.New(), "owned-"+kind, string(encoded), digest[:])
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for kind, id := range ids {
		detail, err := service.Enrolment(ctx, session, id.String())
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		owned := kind == "user-enrollment-device"
		wantCorrelation := "uncorrelated"
		if owned {
			wantCorrelation = "not-applicable"
		}
		if detail.PersonallyOwned != owned || detail.Enrolment.Correlation != wantCorrelation {
			t.Errorf("%s: PersonallyOwned = %v, correlation %q; want %v and %q", kind, detail.PersonallyOwned, detail.Enrolment.Correlation, owned, wantCorrelation)
		}
		page, err := service.Enrolments(ctx, session, "", EnrolmentListAll, limits)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Enrolments {
			if item.EnrolmentID == id.String() && item.Correlation != wantCorrelation {
				t.Errorf("%s: listed correlation %q, want %q", kind, item.Correlation, wantCorrelation)
			}
		}
	}
	// The uncorrelated queue holds the ordinary device and never the personal one.
	queue, err := service.Uncorrelated(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 1 {
		t.Fatalf("uncorrelated queue has %d entries, want only the ordinary device", len(queue))
	}
}
