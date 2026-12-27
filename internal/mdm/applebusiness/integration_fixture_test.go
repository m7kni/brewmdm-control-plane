package applebusiness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	fixtureServerID = "server-1"
	fixtureADE      = "ADE-SERVER-1"
)

// orgFixture is a synthetic Apple Business tenant. Handlers are swapped per
// pass; every request is counted by path.
type orgFixture struct {
	mu       sync.Mutex
	server   *httptest.Server
	material CredentialMaterial
	org      []string          // orgDevices listing entries, raw JSON
	linked   []string          // device IDs linked to server-1
	assigned map[string]string // overrides for current per-device assignedServer linkage
	detail   map[string]string
	lock     map[string]string
	fail     map[string]int // path -> status to answer instead
	post     http.HandlerFunc
	calls    map[string]int
}

func newOrgFixture(t *testing.T) *orgFixture {
	t.Helper()
	material, _ := fixtureMaterial(t, "org")
	material.ExpiresAt = time.Now().UTC().Add(45 * 24 * time.Hour)
	f := &orgFixture{material: material, assigned: map[string]string{}, detail: map[string]string{}, lock: map[string]string{}, fail: map[string]int{}, calls: map[string]int{}}
	f.server = newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls[r.Method+" "+r.URL.Path]++
		status, failing := f.fail[r.URL.Path]
		org, linked := append([]string(nil), f.org...), append([]string(nil), f.linked...)
		devicePath := strings.TrimPrefix(r.URL.Path, "/v1/orgDevices/")
		lockID := strings.TrimSuffix(devicePath, "/activationLockStatus")
		assignedID := strings.TrimSuffix(devicePath, "/relationships/assignedServer")
		detail, lock, post := f.detail[devicePath], f.lock[lockID], f.post
		assigned := f.assigned[assignedID]
		f.mu.Unlock()
		if failing {
			w.WriteHeader(status)
			return
		}
		switch {
		case r.URL.Path == "/auth/oauth2/token":
			replyJSON(w, validTokenJSON)
		case r.URL.Path == "/v1/orgDevices":
			replyJSON(w, `{"data":[`+strings.Join(org, ",")+`]}`)
		case r.URL.Path == "/v1/mdmServers/"+fixtureServerID+"/relationships/devices":
			entries := make([]string, 0, len(linked))
			for _, id := range linked {
				entries = append(entries, `{"type":"orgDevices","id":"`+id+`"}`)
			}
			replyJSON(w, `{"data":[`+strings.Join(entries, ",")+`]}`)
		case r.URL.Path == "/v1/orgDeviceActivities" && post != nil:
			post(w, r)
		case strings.HasSuffix(r.URL.Path, "/activationLockStatus"):
			replyJSON(w, `{"data":{"type":"activationLockStatus","id":"`+lockID+`","attributes":`+lock+`}}`)
		case strings.HasSuffix(r.URL.Path, "/relationships/assignedServer"):
			if assigned == "" {
				assigned = `{"data":null}`
				for _, id := range linked {
					if id == assignedID {
						assigned = `{"data":{"type":"mdmServers","id":"` + fixtureServerID + `"}}`
						break
					}
				}
			}
			replyJSON(w, assigned)
		case strings.HasPrefix(r.URL.Path, "/v1/orgDevices/"):
			replyJSON(w, `{"data":{"type":"orgDevices","id":"`+devicePath+`","attributes":`+detail+`}}`)
		default:
			t.Errorf("unexpected fixture request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return f
}

func (f *orgFixture) set(update func(*orgFixture)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	update(f)
}

func (f *orgFixture) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[key]
}

func (f *orgFixture) client(t *testing.T) *Client {
	t.Helper()
	c := fixtureClient(t, f.server, "instance-a", "custody/org", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return f.material, nil
	})
	// The database clock admits deadlines; keep the client's on the same day.
	c.now = time.Now
	return c
}

func orgDevice(id, serial string) string {
	return `{"type":"orgDevices","id":"` + id + `","attributes":{"serialNumber":"` + serial + `","productFamily":"Mac"}}`
}

type orgDatabase struct {
	h    *testdb.Harness
	pool *pgxpool.Pool
}

func startOrgDatabase(t *testing.T) *orgDatabase {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	d := &orgDatabase{h: h, pool: h.ApplicationPool()}
	// The current ADE token custody names the instance's ADE server.
	d.seedReplica(t, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,clock_timestamp()+interval '200 days','synthetic hint',$2,'Synthetic ADE server')`, uuid.New().String(), fixtureADE)
	return d
}

func (d *orgDatabase) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := d.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// seedReplica inserts rows whose foreign-key provenance (ADE custody, bridge
// events, issued identities) is outside this package's contract. CHECK
// constraints and unique indexes still apply.
func (d *orgDatabase) seedReplica(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	tx, err := d.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// enrol seeds a device enrolment with the given serial. With adeServer set
// it was admitted through an active ADE bridge on that ADE server.
func (d *orgDatabase) enrol(t *testing.T, serial, adeServer string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	channel := "APPLE-BUSINESS-" + strings.ToUpper(id.String())
	d.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'macos','Mac','macOS','15.1',$2,$3)`, channel, uuid.New(), serial)
	d.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel)
	if adeServer == "" {
		return id
	}
	challenge := sha256.Sum256([]byte("challenge" + id.String()))
	digest := sha256.Sum256([]byte("digest" + id.String()))
	d.seedReplica(t, `INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
VALUES($1,$2,'postgres:mdm-ade-token',$3,'SYNTHETICPROFILE',$4,$5,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$6,$6,$6,'{}'::jsonb,8191,now(),now()+interval '15 minutes')`, challenge[:], adeServer, uuid.New(), serial, channel, digest[:])
	d.seedReplica(t, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
VALUES($1,$2,$3,$4,1,'active',$5,$5,$4,$6,clock_timestamp())`, challenge[:], adeServer, serial, channel, digest[:], id)
	return id
}

// session seeds a fresh general browser session for a user of the role.
func (d *orgDatabase) session(t *testing.T, role string) auth.Session {
	t.Helper()
	user, identity, session := uuid.New(), uuid.New(), uuid.New()
	d.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	testdb.SeedStartupBoundIdentity(t.Context(), t, d.h.MigrationPool(), identity, user)
	token := sha256.Sum256([]byte("token" + session.String()))
	csrf := sha256.Sum256([]byte("csrf" + session.String()))
	d.exec(t, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, identity, token[:], csrf[:])
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: auth.GeneralSession}
}

// captureLogs routes the standard and structured loggers into one buffer for
// the test, so a secret written by any code path under test is seen.
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buffer := &lockedBuffer{}
	previousDefault, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.SetOutput(buffer)
	t.Cleanup(func() {
		slog.SetDefault(previousDefault)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	return buffer
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// secretMarkers are the synthetic credential values; none may appear in any
// log, audit value, row or error.
func (f *orgFixture) secretMarkers() []string {
	return []string{fixtureBearer, f.material.ClientID, f.material.KeyID, "PRIVATE KEY", f.material.Version, "client_assertion", "custody/org"}
}

func assertNoSecrets(t *testing.T, where, text string, markers []string) {
	t.Helper()
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			t.Errorf("%s contains a synthetic credential value", where)
		}
	}
}

// databaseText concatenates every Apple Business row and every audit value.
func (d *orgDatabase) databaseText(t *testing.T) string {
	t.Helper()
	var text string
	if err := d.h.MigrationPool().QueryRow(context.Background(), `SELECT concat_ws(' ',
 (SELECT string_agg(row_to_json(x)::text,' ') FROM apple_business_org_devices x),
 (SELECT string_agg(row_to_json(x)::text,' ') FROM apple_business_sync_state x),
 (SELECT string_agg(row_to_json(x)::text,' ') FROM apple_business_activities x),
 (SELECT string_agg(row_to_json(x)::text,' ') FROM apple_business_activity_devices x),
 (SELECT string_agg(row_to_json(x)::text,' ') FROM apple_business_credential_observations x),
 (SELECT string_agg(row_to_json(x)::text,' ') FROM audit_events x))`).Scan(&text); err != nil {
		t.Fatal(err)
	}
	return text
}
