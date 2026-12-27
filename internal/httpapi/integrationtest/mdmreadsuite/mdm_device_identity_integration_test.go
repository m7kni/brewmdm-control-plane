package mdmreadsuite

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

type deviceIdentityQueries []string

func (queries *deviceIdentityQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	*queries = append(*queries, data.SQL)
	return ctx
}

func (*deviceIdentityQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestMDMDeviceIdentityHTTPPreservesTargetsAndSkipsDetailQueries(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "operator")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	endpoint, agentOnly := uuid.NewString(), uuid.NewString()
	for _, device := range []struct{ id, name string }{{endpoint, "Linked identity fixture"}, {agentOnly, "Agent-only identity fixture"}} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, device.id, device.name, f.session.UserID)
	}
	evidence := `{"basis":"complete-current-tuple","tuple":"complete"}`
	digest := sha256.Sum256([]byte(evidence))
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),'agent-route-device',$1,'verified','verified',$2::jsonb,$3,clock_timestamp())`, endpoint, evidence, digest[:])
	exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('identity-user','agent-route-device')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type) VALUES(gen_random_uuid(),'agent-route-device:identity-user','agent-route-device','identity-user','user')`)

	var queries deviceIdentityQueries
	cfg := f.h.ApplicationPool().Config()
	cfg.ConnConfig.Tracer = &queries
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sessions := auth.NewStore(f.h.ApplicationPool())
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "identity-view", Ready: mdmRouterReadiness{}, BrowserSessions: sessions, BrowserOrigin: ownerEnrollmentTestOrigin,
		DeviceGroupScopes: sessions,
		MDMDevices:        &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context, id, query string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/devices/"+id+"/mdm"+query, nil, f.token, f.csrf).WithContext(ctx)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if mutate != nil {
			mutate(request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	const identityView = "?view=identity"
	compare := func(ctx context.Context, id string, status int, enrolmentJSON string) {
		t.Helper()
		full := read(ctx, id, "", nil)
		if full.Code != status {
			t.Fatalf("full device read status = %d, want %d: %s", full.Code, status, full.Body)
		}
		if status == http.StatusOK {
			var detail deviceread.Device
			if err := json.Unmarshal(full.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			var ids []string
			if detail.MDM.Status == "observed" && detail.MDM.Correlation != nil && detail.MDM.Correlation.Status == "verified" && detail.MDM.Declarative.Status == "observed" {
				for _, channel := range detail.MDM.Declarative.Channels {
					if channel.Channel == "device" {
						ids = append(ids, channel.EnrolmentID)
					}
				}
			}
			fullTarget := "null"
			if len(ids) == 1 {
				fullTarget = `"` + ids[0] + `"`
			}
			if fullTarget != enrolmentJSON {
				t.Fatalf("full read resolves %s, want %s", fullTarget, enrolmentJSON)
			}
		}
		light := read(ctx, id, identityView, nil)
		if light.Code != status {
			t.Fatalf("identity view status = %d, want %d: %s", light.Code, status, light.Body)
		}
		if status == http.StatusOK {
			want := `{"deviceId":"` + id + `","enrolmentId":` + enrolmentJSON + `}`
			if light.Body.String() != want || light.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("identity view = %s, want %s and no-store", light.Body, want)
			}
		}
	}

	const target = `"` + agentRouteEnrolment + `"`
	compare(f.ctx, endpoint, http.StatusOK, target)
	queries = nil
	read(f.ctx, endpoint, "", nil)
	fullQueries := queries
	queries = nil
	read(f.ctx, endpoint, identityView, nil)
	lightQueries := queries
	t.Logf("dual-channel GET: full=%d SQL statements, identity=%d", len(fullQueries), len(lightQueries))
	if len(lightQueries) >= len(fullQueries) {
		t.Fatalf("identity view did not reduce SQL statements: %d vs full %d", len(lightQueries), len(fullQueries))
	}
	for _, sql := range lightQueries {
		for _, heavy := range []string{"device_fact_observations", "mdm_profile_deliveries", "mdm_declaration_status_facts", "mdm_declaration_assignments", "mdm_enrolment_queue", "mdm_device_escrow"} {
			if strings.Contains(sql, heavy) {
				t.Errorf("identity view loaded detail table %s", heavy)
			}
		}
	}

	compare(f.ctx, agentOnly, http.StatusOK, "null")
	compare(f.ctx, uuid.NewString(), http.StatusNotFound, "")
	exec(`UPDATE mdm_agent_device_correlations SET status='high', confidence='high' WHERE agent_device_id=$1`, endpoint)
	compare(f.ctx, endpoint, http.StatusOK, "null")
	exec(`UPDATE mdm_agent_device_correlations SET status='verified', confidence='verified', evidence_digest=decode(repeat('00',32),'hex') WHERE agent_device_id=$1`, endpoint)
	compare(f.ctx, endpoint, http.StatusServiceUnavailable, "")
	exec(`UPDATE mdm_agent_device_correlations SET evidence_digest=$2 WHERE agent_device_id=$1`, endpoint, digest[:])
	exec(`INSERT INTO mdm_devices(device_channel_id) VALUES('identity-suggested-channel')`)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),'identity-suggested-channel',$1,'high','high',$2::jsonb,$3,clock_timestamp())`, endpoint, evidence, digest[:])
	compare(f.ctx, endpoint, http.StatusServiceUnavailable, "")
	compare(devicescope.WithNarrowed(f.ctx), endpoint, http.StatusOK, target)

	group, scopeSetter := uuid.New(), uuid.New()
	if err := pgx.BeginFunc(f.ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{scopeSetter}},
			{`INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, 'Identity Scope', 1, $2, now(), now())`, []any{group, scopeSetter}},
			{`INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, 'Identity Scope', $2, $3, now())`, []any{group, make([]byte, 32), scopeSetter}},
			{`INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id) VALUES ($1, 1, $2)`, []any{group, endpoint}},
			{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, []any{f.session.UserID, scopeSetter}},
			{`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, []any{f.session.UserID, group}},
		} {
			if _, err := tx.Exec(f.ctx, stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	compare(f.ctx, endpoint, http.StatusOK, target)
	compare(f.ctx, agentOnly, http.StatusNotFound, "")

	for _, query := range []string{"?", "?view", "?view=full", "?other=identity", "?view=identity&view=identity", "?view=identity&extra="} {
		if response := read(f.ctx, endpoint, query, nil); response.Code != http.StatusBadRequest {
			t.Errorf("invalid query %q returned %d", query, response.Code)
		}
	}
	for _, invalid := range []struct{ name, value string }{
		{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Mode", "navigate"},
		{"Content-Type", "application/json"}, {"Content-Encoding", "gzip"},
		{"Idempotency-Key", "synthetic"}, {"Origin", "https://unrelated.example.test"},
	} {
		response := read(f.ctx, endpoint, identityView, func(r *http.Request) { r.Header.Set(invalid.name, invalid.value) })
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid %s returned %d", invalid.name, response.Code)
		}
	}
	if response := read(f.ctx, endpoint, identityView, func(r *http.Request) { r.Header.Del("Cookie") }); response.Code != http.StatusUnauthorized {
		t.Errorf("missing cookies returned %d", response.Code)
	}
}
