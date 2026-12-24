package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// An agent credential reads the default time zone's notice as its Owner does,
// with the conflicting profile named (#4536).
func TestAgentGrantReadsTheNamedTimeZoneNotice(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.RuntimeSettings = &httpapi.RuntimeSettingsRoutesConfig{Sessions: kit.sessions, Service: runtimesettings.NewStore(kit.pool, runtimesettings.Shipped), Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, ExpectedOrigin: agentKitOrigin}
	})
	profile, assignment := uuid.New(), uuid.New()
	raw := []byte(`<plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.applicationaccess</string><key>forceAutomaticDateAndTime</key><true/></dict></array></dict></plist>`)
	digest := sha256.Sum256(raw)
	tx, err := kit.h.AdminPool().Begin(kit.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(kit.ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		// Who assigned the profile is outside this read.
		{`SET LOCAL session_replication_role = replica`, nil},
		{`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,$2,$3,'Clock lockdown',$4,$5,ARRAY['com.apple.applicationaccess'],'raw_upload')`, []any{profile, "com.example." + profile.String(), uuid.New(), raw, digest[:]}},
		{`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,display_name,current_revision,created_by_user_id,created_at,selector_platform)
 VALUES($1,'profile','all-devices','fixture',1,$2,clock_timestamp(),'ios')`, []any{assignment, kit.owner.UserID}},
		{`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, []any{assignment, profile, kit.owner.UserID, kit.owner.ID, digest[:]}},
	} {
		if _, err := tx.Exec(kit.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(kit.ctx); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/settings/runtime"
	var view struct{ Notices map[string]string }
	kit.decode(kit.bearer(kit.grant.Secret, http.MethodGet, path, "", ""), &view)
	got := view.Notices[runtimesettings.ADEDefaultTimeZone.Key()]
	if !strings.HasPrefix(got, "An assigned profile forces automatic date and time: Clock lockdown.") {
		t.Fatalf("notice read with an agent credential = %q", got)
	}
}
