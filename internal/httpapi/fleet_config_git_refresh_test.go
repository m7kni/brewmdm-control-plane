package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type gitCredentialKey struct{}

func (gitCredentialKey) WithDEK(_ context.Context, use func([]byte) error) error {
	return use(make([]byte, 32))
}

// privateGitSource answers as GitHub does for a private repository: without the
// token the repository does not exist, and a wrong token is refused.
type privateGitSource struct {
	token  string
	groups string
	reads  int
}

func (g *privateGitSource) RoundTrip(r *http.Request) (*http.Response, error) {
	g.reads++
	status, body := http.StatusOK, "[]"
	switch r.Header.Get("Authorization") {
	case "Bearer " + g.token:
		switch strings.TrimPrefix(r.URL.Path, "/repos/example/config/") {
		case "commits/main":
			body = strings.Repeat("a", 40)
		case "contents/base/groups.json":
			body = g.groups
		}
	case "":
		status = http.StatusNotFound
	default:
		status = http.StatusUnauthorized
	}
	if r.URL.Host != "api.github.com" {
		status = http.StatusForbidden
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// gitConnectionFixture serves the Git connection routes for one signed-in Owner.
type gitConnectionFixture struct {
	*fleetApplyFixture
	pool    *pgxpool.Pool
	cipher  endpointsecret.Cipher
	service *fleetconfig.Service
	router  http.Handler
}

func newGitConnectionFixture(t *testing.T) *gitConnectionFixture {
	t.Helper()
	return connectGitFixture(newFleetApplyFixture(t))
}

func connectGitFixture(base *fleetApplyFixture) *gitConnectionFixture {
	f := &gitConnectionFixture{fleetApplyFixture: base}
	f.pool = f.h.ApplicationPool()
	cipher, err := endpointsecret.NewAESGCMCipher(gitCredentialKey{}, rand.Reader)
	f.must(err)
	f.cipher = cipher
	// The cookies call sends. The router checks them itself.
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x31}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	_, err = f.pool.Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, f.owner.ID, token[:], csrf[:])
	f.must(err)
	f.router = f.composeWith(false, f.configureGitConnection)
	return f
}

func (f *gitConnectionFixture) configureGitConnection(config *RouterConfig) {
	credential := runtimesettings.NewGitCredential(f.pool, f.cipher)
	f.service = config.FleetConfig.Service
	f.service.UseGitCredential(credential)
	// The router mounts runtime settings only beside browser sessions.
	config.BrowserOrigin, config.BrowserSessions = "https://console.example.test", auth.NewStore(f.pool)
	config.RuntimeSettings = &RuntimeSettingsRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: runtimesettings.NewStore(f.pool, runtimesettings.Shipped),
		Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, GitCredential: credential, ExpectedOrigin: "https://console.example.test",
	}
}

func (f *gitConnectionFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *gitConnectionFixture) call(method, path, body string, want int) string {
	f.t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	addOwnerWaveTwoCredentials(request)
	if method != http.MethodGet {
		request.Header.Set("Origin", "https://console.example.test")
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	if response.Code != want {
		f.t.Fatalf("%s %s = %d %s, want %d", method, path, response.Code, response.Body, want)
	}
	return response.Body.String()
}

func (f *gitConnectionFixture) status() fleetconfig.GitRefreshStatus {
	f.t.Helper()
	var out fleetconfig.GitRefreshStatus
	f.must(json.Unmarshal([]byte(f.call(http.MethodGet, gitRefreshPath, "", http.StatusOK)), &out))
	return out
}

func (f *gitConnectionFixture) connect() {
	f.t.Helper()
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"prod"`} {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
		f.must(err)
	}
}

// A scheduled refresh reads a private repository with the saved token, compares
// only, and keeps its last result when a later read fails.
func TestGitRefreshReadsPrivateRepositoryAndKeepsTheLastResult(t *testing.T) {
	t.Parallel()
	f := newGitConnectionFixture(t)
	pool, cipher, service := f.pool, f.cipher, f.service
	must, call, status := f.must, f.call, f.status

	const token = "synthetic-repository-token" // #nosec G101 -- synthetic fixture material.
	source := &privateGitSource{token: token, groups: "[" + gitGroup("macs", "Macs", "arm64") + "]"}
	refresh := func() {
		t.Helper()
		must(service.RefreshGit(f.ctx, source))
	}
	overdue := func() {
		t.Helper()
		_, err := pool.Exec(f.ctx, `UPDATE fleet_config_git_refresh SET attempted_at=attempted_at-interval '2 hours',observed_at=observed_at-interval '2 hours',failing_since=failing_since-interval '2 hours'`)
		must(err)
	}

	refresh()
	if source.reads != 0 || status().Connected {
		t.Fatal("an installation with no saved repository read GitHub")
	}
	f.connect()
	refresh()
	if got := status().Refresh; got == nil || got.Cause != fleetconfig.GitRefreshNotFound || got.FailingSince == nil || got.ObservedAt != nil {
		t.Fatalf("private repository without a token = %+v", got)
	}
	refresh()
	if source.reads != 1 {
		t.Fatalf("a comparison that was not due read GitHub: %d reads", source.reads)
	}

	// Saving the token makes a comparison due at once.
	saved := call(http.MethodPut, gitCredentialPath, `{"expectedRevision":0,"token":"`+token+`"}`, http.StatusOK)
	call(http.MethodPut, gitCredentialPath, `{"expectedRevision":0,"token":"other"}`, http.StatusConflict)
	call(http.MethodPut, gitCredentialPath, `{"expectedRevision":1,"token":"two words"}`, http.StatusBadRequest)
	refresh()
	good := status().Refresh
	if good == nil || good.FailingSince != nil || good.Commit != strings.Repeat("a", 40) || len(good.Resources) != 1 || good.Resources[0] != (fleetconfig.GitRefreshRow{Kind: "DynamicGroup", Key: "macs", Action: "create"}) {
		t.Fatalf("refresh with the token = %+v", good)
	}

	// The repository now refuses the token. The last result stays, marked.
	overdue()
	before := status().Refresh
	source.token = "rotated-elsewhere"
	refresh()
	stale := status().Refresh
	if stale.Cause != fleetconfig.GitRefreshAccessRefused || stale.FailingSince == nil || stale.Commit != good.Commit || !stale.ObservedAt.Equal(*before.ObservedAt) || len(stale.Resources) != 1 {
		t.Fatalf("failed refresh = %+v", stale)
	}
	source.token = token
	overdue()
	refresh()
	if got := status().Refresh; got.FailingSince != nil || got.Cause != "" {
		t.Fatalf("recovered refresh = %+v", got)
	}

	// A result of another connection is neither shown nor kept.
	_, err := pool.Exec(f.ctx, `UPDATE runtime_settings SET value='"preprod"'::jsonb WHERE key='fleet.git.environment'`)
	must(err)
	if status().Refresh != nil {
		t.Fatal("a comparison of the earlier environment is still shown")
	}
	source.token = "rotated-elsewhere"
	refresh()
	if got := status().Refresh; got == nil || got.Commit != "" || got.ObservedAt != nil || len(got.Resources) != 0 {
		t.Fatalf("first refresh of a new connection = %+v", got)
	}

	var groups, receipts int
	var stored, audited string
	must(pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM device_groups),(SELECT count(*) FROM fleet_config_apply_receipts),
 (SELECT value::text FROM runtime_settings WHERE key='fleet.git.credential'),
 (SELECT string_agg(data::text,'') FROM audit_events WHERE event_type='settings.runtime.changed')`).Scan(&groups, &receipts, &stored, &audited))
	if groups != 0 || receipts != 0 {
		t.Fatalf("a comparison changed this installation: %d groups, %d receipts", groups, receipts)
	}
	settings := call(http.MethodGet, "/api/v1/settings/runtime", "", http.StatusOK)
	for name, text := range map[string]string{"save response": saved, "read response": call(http.MethodGet, gitCredentialPath, "", http.StatusOK), "row": stored, "audit": audited, "settings list": settings} {
		if strings.Contains(text, token) || name == "settings list" && strings.Contains(text, "fleet.git.credential") {
			t.Fatalf("the %s holds the token", name)
		}
	}
	if !strings.Contains(audited, "configured") {
		t.Fatal("saving the token was not audited")
	}
	call(http.MethodPut, gitCredentialPath, `{"expectedRevision":1,"token":null}`, http.StatusOK)
	if opened, err := runtimesettings.NewGitCredential(pool, cipher).Token(f.ctx); err != nil || opened != "" {
		t.Fatalf("removed token = %t, %v", opened != "", err)
	}
}

func TestGitProposalTokenIsSealedAndSeparate(t *testing.T) {
	t.Parallel()
	f := newGitConnectionFixture(t)
	f.connect()
	credential := runtimesettings.NewGitCredential(f.pool, f.cipher)
	const proposal = "synthetic-proposal"
	save := f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":0,"token":"`+proposal+`"}`, http.StatusOK)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":0,"token":null}`, http.StatusConflict)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":"two words"}`, http.StatusBadRequest)
	var stored, audited string
	f.must(f.pool.QueryRow(f.ctx, `SELECT value::text,
(SELECT string_agg(data::text,'') FROM audit_events WHERE event_type='settings.runtime.changed')
FROM runtime_settings WHERE key='fleet.git.proposal'`).Scan(&stored, &audited))
	settings := f.call(http.MethodGet, "/api/v1/settings/runtime", "", http.StatusOK)
	read := f.call(http.MethodGet, gitProposalTokenPath, "", http.StatusOK)
	if strings.Contains(save+read+stored+audited+settings, proposal) || strings.Contains(settings, "fleet.git.proposal") || !strings.Contains(audited, "fleet.git.proposal") || !strings.Contains(read, `"saved":true`) {
		t.Fatal("proposal token leaked or presence was not reported and audited")
	}
	if value, err := credential.ProposalToken(f.ctx, "example/config"); err != nil || value != proposal {
		t.Fatal("could not open the sealed proposal token")
	}
	if value, err := credential.ProposalToken(f.ctx, "example/elsewhere"); err == nil || value != "" {
		t.Fatal("proposal token opened for another repository")
	}
	if value, err := credential.Token(f.ctx); err != nil || value != "" {
		t.Fatal("proposal token was available for reads")
	}
	f.call(http.MethodPut, gitCredentialPath, `{"expectedRevision":0,"token":"synthetic-read"}`, http.StatusOK)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":null}`, http.StatusOK)
	if value, err := credential.ProposalToken(f.ctx, "example/config"); err != nil || value != "" {
		t.Fatal("removed proposal token is available")
	}
	if value, err := credential.Token(f.ctx); err != nil || value != "synthetic-read" {
		t.Fatal("removing proposal token affected the read token")
	}
	_, err := f.pool.Exec(f.ctx, `UPDATE runtime_settings SET value=(SELECT value FROM runtime_settings WHERE key='fleet.git.credential') WHERE key='fleet.git.proposal'`)
	f.must(err)
	if _, err := credential.ProposalToken(f.ctx, "example/config"); err == nil {
		t.Fatal("a copied read envelope opened as a proposal token")
	}
}

func TestGitProposalTokenRequiresRepository(t *testing.T) {
	t.Parallel()
	f := newGitConnectionFixture(t)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":0,"token":"fixture-publish"}`, http.StatusBadRequest)
	if read := f.call(http.MethodGet, gitProposalTokenPath, "", http.StatusOK); !strings.Contains(read, `"saved":false`) {
		t.Fatal("saved an unbound proposal token")
	}
}

func TestGitProposalTokenRequiresFreshSession(t *testing.T) {
	t.Parallel()
	f := newGitConnectionFixture(t)
	f.connect()
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":0,"token":"fixture-publish"}`, http.StatusOK)
	_, err := f.pool.Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, f.owner.ID)
	f.must(err)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":"fixture-other"}`, http.StatusForbidden)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":null}`, http.StatusForbidden)
	if value, err := runtimesettings.NewGitCredential(f.pool, f.cipher).ProposalToken(f.ctx, "example/config"); err != nil || value != "fixture-publish" {
		t.Fatal("stale session changed the proposal token")
	}
}

func TestGitProposalTokenReportsChangedRepository(t *testing.T) {
	t.Parallel()
	f := newGitConnectionFixture(t)
	f.connect()
	check := func(revision int64, saved, needsReplacement bool) {
		t.Helper()
		var view struct {
			Revision                int64
			Saved, NeedsReplacement bool
		}
		f.must(json.Unmarshal([]byte(f.call(http.MethodGet, gitProposalTokenPath, "", http.StatusOK)), &view))
		if view.Revision != revision || view.Saved != saved || view.NeedsReplacement != needsReplacement {
			t.Fatalf("proposal token view = %+v, want revision %d saved %v needsReplacement %v", view, revision, saved, needsReplacement)
		}
	}
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":0,"token":"fixture-publish"}`, http.StatusOK)
	check(1, true, false)
	_, err := f.pool.Exec(f.ctx, `UPDATE runtime_settings SET value='"example/another"', revision=revision+1 WHERE key='fleet.git.repository'`)
	f.must(err)
	check(1, true, true)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":"fixture-other"}`, http.StatusOK)
	check(2, true, false)
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":2,"token":null}`, http.StatusOK)
	check(3, false, false)
}
