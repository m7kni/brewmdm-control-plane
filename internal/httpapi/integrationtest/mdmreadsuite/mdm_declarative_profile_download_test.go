package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
)

func TestFetchedDeclarativeProfileDownloadHTTP(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := productionSystemExtensionsEditorRouter(t, "admin")
	ctx := t.Context()
	migration, pool := h.MigrationPool(), h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := migration.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const enrolment = "33333333-3333-4333-8333-333333333333"
	const origin = "https://assets.example.test"
	const identifier = "com.example.layer-http"
	generation, profile, delivery := uuid.New(), uuid.New(), uuid.New()
	assignment, action, declaration, revision := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	// Include non-canonical whitespace and a synthetic credential setting.
	raw := []byte(strings.Replace(layerHTTPProfile, "<key>Identifier</key>", "<key>SharedSecret</key><string>Synthetic marker</string><key>Identifier</key>", 1) + "\n\n")
	rawDigest := sha256.Sum256(raw)
	der := syntheticFileVaultCertificate(t)
	certificateDigest := sha256.Sum256(der)
	profileURL := origin + "/mdm/v1/profiles/" + profile.String()
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1);
INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id)
 SELECT $3,$4,clock_timestamp()+interval '1 hour',device_channel_id FROM mdm_enrolments WHERE id=$1;
INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT device_channel_id,$3 FROM mdm_enrolments WHERE id=$1;
INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test');
INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
 VALUES($5,$6,$7,'Fixture Profile',$8,$9,ARRAY['com.apple.TCC.configuration-profile-policy'],'raw_upload');
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($10,'configuration','com.apple.configuration.legacy',$11,'profile_route');
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($12,$10,jsonb_build_object('ProfileURL',$13::text));
UPDATE mdm_declarations SET current_revision_id=$12 WHERE id=$10;
INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($14,$10,$1);
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id)
 VALUES($15,$1,$6,$5,true,'declarative','declarative_eligible',$9,1,'declarative_apply_pending',$10);
INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state)
 SELECT $16,$15,1,'declarative_apply',$5,$10,server_token,'acknowledged' FROM mdm_declaration_revisions WHERE id=$12;
INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source,assignment_generation,selected_route,profile_declaration_id)
 VALUES($17,$5,$1,$18,'raw_upload',1,'declarative',$10)`, pgx.QueryExecModeSimpleProtocol, enrolment, generation, certificateDigest[:], der,
		profile, identifier, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", raw, rawDigest[:], declaration, "com.brewmdm.profile."+assignment.String(), revision, profileURL, uuid.New(), assignment, action, delivery, uuid.NewString())
	// Another generation can name the same profile and declaration without a fetch.
	unfetched := uuid.New()
	exec(`INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source,assignment_generation,selected_route,profile_declaration_id)
 VALUES($1,$2,$3,$4,'raw_upload',2,'declarative',$5)`, unfetched, profile, enrolment, uuid.NewString(), declaration)

	listPath := "/api/v1/mdm/profiles/enrolments/" + enrolment
	downloadPath := func(id uuid.UUID) string { return listPath + "/deliveries/" + id.String() + "/mobileconfig" }
	get := func(path string) *httptest.ResponseRecorder {
		req := ownerLogRequestWithCredentials(http.MethodGet, path, nil, token, csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	refuse := func(id uuid.UUID) {
		t.Helper()
		res := get(downloadPath(id))
		if res.Code != http.StatusNotFound || res.Header().Get("Content-Disposition") != "" || strings.Contains(res.Body.String(), "Synthetic marker") {
			t.Fatalf("unproved or out-of-scope declarative download: HTTP %d, want 404 without attachment", res.Code)
		}
	}
	listed := func(want bool) {
		t.Helper()
		var history struct {
			Deliveries []struct {
				ID                uuid.UUID `json:"id"`
				DownloadAvailable bool      `json:"downloadAvailable"`
				DownloadEvidence  string    `json:"downloadEvidence"`
				SentAt            *string   `json:"sentAt"`
			} `json:"deliveries"`
		}
		res := get(listPath)
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &history) != nil || len(history.Deliveries) != 2 {
			t.Fatalf("could not read declarative delivery history: HTTP %d", res.Code)
		}
		for _, row := range history.Deliveries {
			fetched := want && row.ID == delivery
			if row.DownloadAvailable != fetched || (row.DownloadEvidence == "declarative-fetch") != fetched || row.SentAt != nil {
				t.Fatal("history did not distinguish the exact fetched delivery without inventing a dispatch")
			}
		}
	}
	refuse(delivery)
	listed(false)

	device := profiledelivery.NewHandler(profiledelivery.NewPostgresRepository(h.AssetPool(), origin))
	unsigned := httptest.NewRecorder()
	device.ServeHTTP(unsigned, httptest.NewRequest(http.MethodGet, profileURL, nil))
	if unsigned.Code != http.StatusBadRequest {
		t.Fatal("device route served a request without its authenticated certificate")
	}
	refuse(delivery)

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, profileURL, nil)
	req.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(der))
	fetched := httptest.NewRecorder()
	device.ServeHTTP(fetched, req)
	if fetched.Code != http.StatusOK || !bytes.Equal(fetched.Body.Bytes(), raw) {
		t.Fatalf("authenticated device profile fetch: HTTP %d, want 200 with exact stored bytes", fetched.Code)
	}
	download := get(downloadPath(delivery))
	if download.Code != http.StatusOK {
		t.Fatalf("fetched declarative profile download: HTTP %d, want 200", download.Code)
	}
	if !bytes.Equal(download.Body.Bytes(), fetched.Body.Bytes()) || download.Header().Get("Content-Type") != "application/x-apple-aspen-config" ||
		download.Header().Get("Content-Disposition") == "" || download.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("admin download did not return the exact fetched attachment")
	}
	listed(true)
	refuse(unfetched)

	var receipts int
	var binding, installed bool
	if err := pool.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(authentication_generation=$2 AND enrolment_id=$3 AND profile_id=$4 AND declaration_revision_id=$5 AND raw_sha256=$6),false),
 (SELECT effective_profile_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$7)
 FROM mdm_profile_fetch_receipts WHERE action_id=$1`, action, generation, enrolment, profile, revision, rawDigest[:], assignment).Scan(&receipts, &binding, &installed); err != nil || receipts != 1 || !binding || installed {
		t.Fatalf("fetches must leave one exact receipt and no installation evidence: count=%d, err=%v", receipts, err)
	}

	sessionDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT user_id FROM sessions WHERE token_digest=$1)`, sessionDigest[:])
	refuse(delivery)
	listed(false)
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=(SELECT user_id FROM sessions WHERE token_digest=$1)`, sessionDigest[:])
	exec(`UPDATE mdm_profile_assignments SET generation=2 WHERE id=$1`, assignment)
	listed(true) // The old fetch is historical, not the current assignment's file.
	// A deferred apply can have an action and a receipt but no delivery row.
	exec(`DELETE FROM mdm_profile_deliveries WHERE id=$1`, delivery)
	assignmentPath := listPath + "/assignments/" + assignment.String() + "/revisions/1/profiles/" + profile.String() + "/mobileconfig"
	var history struct {
		AssignmentDownloads []struct {
			AssignmentID uuid.UUID `json:"assignmentId"`
			Revision     int64     `json:"revision"`
			ProfileID    uuid.UUID `json:"profileId"`
		} `json:"assignmentDownloads"`
	}
	res := get(listPath)
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &history) != nil || len(history.AssignmentDownloads) != 1 ||
		history.AssignmentDownloads[0].AssignmentID != assignment || history.AssignmentDownloads[0].Revision != 1 || history.AssignmentDownloads[0].ProfileID != profile {
		t.Fatal("history did not expose the fetched assignment without a delivery row")
	}
	if res := get(assignmentPath); res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), raw) {
		t.Fatalf("fetched assignment without delivery row: HTTP %d, want exact bytes", res.Code)
	}
	exec(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$2)`, uuid.New(), enrolment)
	if res := get(assignmentPath); res.Code != http.StatusNotFound || res.Header().Get("Content-Disposition") != "" {
		t.Fatalf("fetched assignment from a prior authentication generation: HTTP %d, want 404", res.Code)
	}
	var audits int
	var attributed bool
	if err := pool.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(e.actor_user_id=s.user_id AND (e.data=jsonb_build_object(
 'schemaVersion',1,'source','delivery','signed',false,'profileId',$2::uuid,'enrolmentId',$3::uuid,'deliveryId',$4::uuid,'sessionId',s.id)
 OR e.data=jsonb_build_object('schemaVersion',1,'source','assignment_revision','signed',false,'profileId',$2::uuid,'assignmentId',$5::uuid,'revision',1,'sessionId',s.id))),false)
 FROM audit_events e CROSS JOIN sessions s WHERE s.token_digest=$1 AND e.subject_id=$2 AND e.event_type='mdm.profile.downloaded'`,
		sessionDigest[:], profile, enrolment, delivery, assignment).Scan(&audits, &attributed); err != nil || audits != 2 || !attributed {
		t.Fatalf("expected two attributed, metadata-only download audits: count=%d, err=%v", audits, err)
	}
}
