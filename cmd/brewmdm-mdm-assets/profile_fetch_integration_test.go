package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

func TestMountedProfileFetchReauthorisesOnReceiptConflict(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		revoke bool
	}{
		{name: "revoked by the winning transaction", revoke: true},
		{name: "still authorised after the winning transaction"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testdb.StartWithSchema(t, source)
			ctx := t.Context()
			migration := h.MigrationPool()
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := migration.Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			const origin = "https://assets.example.test"
			raw := []byte("<plist version=\"1.0\">\n<dict/>\n</plist>\n")
			digest := sha256.Sum256(raw)
			der := fixtureContentCertificate(t)
			certDigest := sha256.Sum256(der)
			channel := "fixture-profile-fetch"
			enrolment, profile, declaration, revision, assignment, action := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
			url := origin + "/mdm/v1/profiles/" + profile.String()
			exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,authentication_generation) VALUES($1,'macOS','15.0',gen_random_uuid());
INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($2,$1,$1,'device',true,'topic','magic','aa',1);
INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($3,$4,clock_timestamp()+interval '1 hour',$1);
INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$3);
INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($2,'test');
INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($5,'com.example.fetch',$6,$7,$8,ARRAY['com.example.payload'],'raw_upload');
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($9,'configuration','com.apple.configuration.legacy',$10,'profile_route');
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($11,$9,jsonb_build_object('ProfileURL',$12::text));
UPDATE mdm_declarations SET current_revision_id=$11 WHERE id=$9;
INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($13,$9,$2);
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($14,$2,'com.example.fetch',$5,true,'declarative','declarative_eligible',$8,1,'declarative_apply_pending',$9);
INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $15,$14,1,'declarative_apply',$5,$9,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$11`,
				pgx.QueryExecModeSimpleProtocol, channel, enrolment, certDigest[:], der, profile, uuid.New(), raw, digest[:], declaration,
				"com.brewmdm.profile."+assignment.String(), revision, url, uuid.New(), assignment, action)
			if tc.revoke {
				// Only the first receipt insert fires this fixture trigger. Its commit
				// makes the overlap lose with 40001 and makes stale authority observable.
				// The receipt writer runs the trigger with a pg_catalog-only search path.
				exec(`CREATE FUNCTION public.fixture_revoke_profile_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE public.mdm_scep_identities i SET revoked_at=clock_timestamp() FROM public.mdm_enrolments e
 WHERE e.id=NEW.enrolment_id AND i.device_channel_id=e.device_channel_id;
 RETURN NULL;
END;
$$;
CREATE TRIGGER fixture_revoke_profile_identity AFTER INSERT ON public.mdm_profile_fetch_receipts
 FOR EACH ROW EXECUTE FUNCTION public.fixture_revoke_profile_identity()`)
			}
			handler := trustedMDMContentHandler{authority: "assets.example.test", profiles: profiledelivery.NewHandler(profiledelivery.NewPostgresRepository(h.AssetPool(), origin))}
			request := httptest.NewRequest(http.MethodGet, url, nil)
			unsigned := httptest.NewRecorder()
			handler.ServeHTTP(unsigned, request)
			if unsigned.Code != http.StatusBadRequest || unsigned.Body.Len() != 0 {
				t.Fatal("mounted listener did not refuse the missing certificate")
			}
			responses, overlapped := concurrentProfileFetches(t, h, handler, url, base64.StdEncoding.EncodeToString(der))
			var served, refused int
			for _, res := range responses {
				switch {
				case res.Code == http.StatusOK && bytes.Equal(res.Body.Bytes(), raw):
					served++
				case res.Code == http.StatusBadRequest && res.Body.Len() == 0:
					refused++
				default:
					t.Fatalf("mounted profile response: HTTP %d, %d bytes", res.Code, res.Body.Len())
				}
			}
			if tc.revoke && (served != 1 || refused != 1) {
				t.Fatalf("overlapping profile fetch after revocation: served=%d refused=%d, want one each", served, refused)
			}
			if !tc.revoke && served != 2 {
				t.Fatalf("overlapping authorised profile fetches: served=%d, want two", served)
			}
			if !overlapped {
				t.Fatal("first profile fetches did not overlap at receipt insertion")
			}
			var receipts int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_fetch_receipts WHERE action_id=$1`, action).Scan(&receipts); err != nil || receipts != 1 {
				t.Fatalf("expected one committed fetch receipt, got %d: %v", receipts, err)
			}
		})
	}
}

func concurrentProfileFetches(t *testing.T, h *testdb.Harness, handler http.Handler, url, certificate string) ([]*httptest.ResponseRecorder, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool := h.MigrationPool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	// Block both first inserts after their repeatable-read snapshots are taken.
	if _, err := tx.Exec(ctx, `LOCK TABLE mdm_profile_fetch_receipts IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for range cap(results) {
		go func() {
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Header.Set("X-Forwarded-Tls-Client-Cert", certificate)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			results <- res
		}()
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var waiters int
	for len(results) < cap(results) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE relation='mdm_profile_fetch_receipts'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND mode='RowExclusiveLock' AND NOT granted`).Scan(&waiters); err != nil {
			t.Fatal(err)
		}
		if waiters == cap(results) {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("timed out waiting for both profile fetches at the receipt lock")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	responses := make([]*httptest.ResponseRecorder, 0, cap(results))
	for range cap(results) {
		select {
		case result := <-results:
			responses = append(responses, result)
		case <-ctx.Done():
			t.Fatal("concurrent profile fetch responses did not finish")
		}
	}
	return responses, waiters == cap(results)
}
