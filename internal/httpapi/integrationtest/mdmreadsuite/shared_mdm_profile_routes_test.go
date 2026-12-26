package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func productionSystemExtensionsEditorRouter(t *testing.T, role string) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	ctx := context.Background()
	user, session := uuid.New(), uuid.New()
	token, csrf := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role); err != nil {
		t.Fatal(err)
	}
	tokenDigest, csrfDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('sysext-http-device','macos','Mac','macOS','15.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES('33333333-3333-4333-8333-333333333333','sysext-http-device','sysext-http-device','device','com.apple.mgmt.test','magic','aa',true,1); INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES('33333333-3333-4333-8333-333333333333',8191)`); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "sysext-http-test", Ready: mdmProfileOpenAPIReadiness{}, MDMBuilder: &httpapi.MDMBuilderRoutesConfig{Pool: h.ApplicationPool(), ExpectedOrigin: ownerEnrollmentTestOrigin}, MDMProfiles: &httpapi.MDMProfileRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	return router, token, csrf, h
}

type mdmProfileOpenAPIReadiness struct{}

func (mdmProfileOpenAPIReadiness) Ready(context.Context) error { return nil }

func profileRemovalHTTPDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}
