package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// Route the fixed GitHub origin to a real HTTP server. Never let a test
// request escape to another host, even after an upstream redirect.
type proposalTransport struct{ host string }

func (p proposalTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
		return nil, errors.New("unexpected origin")
	}
	local := r.Clone(r.Context())
	local.URL.Scheme, local.URL.Host = "http", p.host
	return http.DefaultTransport.RoundTrip(local)
}

func TestGitGroupProposalThroughRouter(t *testing.T) {
	t.Parallel()
	f := newGitConnectionFixture(t)
	f.connect()
	var original fleetconfig.Resource
	f.must(json.Unmarshal([]byte(gitGroup("macs", "Macs", "arm64")), &original))
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"macs"}}, applyResource{"DynamicGroup", "macs", original.Spec})
	if resp := f.post("apply", f.apply.Secret, "git-proposal-apply-01", applyBody(bundle, f.planOf(bundle)), nil); resp.Code != 200 {
		t.Fatalf("apply: %d %s", resp.Code, resp.Body)
	}
	var id string
	f.must(f.pool.QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='macs'`).Scan(&id))
	setRole := func(role string) {
		_, err := f.h.MigrationPool().Exec(f.ctx, `WITH person AS (UPDATE users SET display_name='Example Editor',display_name_source='scim',display_name_updated_at=now() WHERE id=$2 RETURNING id)
			UPDATE access_assignments SET role=$1 FROM person WHERE user_id=person.id`, role, f.owner.UserID)
		f.must(err)
	}
	setRole("owner")
	f.call(http.MethodPut, gitCredentialPath, `{"expectedRevision":0,"token":"fixture-read"}`, 200)
	route := "/api/v1/fleet-config/git-groups/" + id + "/proposal"
	if reason := f.call(http.MethodGet, route, "", 422); !strings.Contains(reason, "proposal token") {
		t.Fatal("missing token was not explained")
	}
	f.call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":0,"token":"fixture-publish"}`, 200)

	var mu sync.Mutex
	head, tree, changedTree, commit := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	other := gitGroup("other", "Other", "arm64")
	base := "[" + other + ", " + gitGroup("macs", "Shared Macs", "arm64") + "]"
	overlay := "[]"
	var branch, editedFile, editedContent string
	wantAuthor := "Example Editor"
	var refuse, advance, redirect bool
	var reads, writes int
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/redirect-target" {
			t.Error("followed a provider redirect on a token-bearing write")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/repos/example/config/")
		if r.Method == http.MethodGet {
			reads++
			path = strings.TrimPrefix(path, "/repos/example/another/")
			if r.Header.Get("Authorization") != "Bearer fixture-read" {
				t.Error("wrong read credential")
			}
			switch path {
			case "branches/main":
				_, _ = fmt.Fprintf(w, `{"name":"main","commit":{"sha":"%s","commit":{"tree":{"sha":"%s"}}}}`, head, tree)
			case "contents/base/groups.json", "contents/environments/prod/groups.json":
				if r.URL.Query().Get("ref") != head {
					t.Error("unpinned file read")
				}
				if path == "contents/base/groups.json" {
					_, _ = io.WriteString(w, base)
				} else {
					_, _ = io.WriteString(w, overlay)
				}
			default:
				t.Errorf("unexpected GET %s", path)
			}
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-publish" {
			t.Error("unexpected method or write credential")
		}
		writes++
		if redirect {
			w.Header().Set("Location", "/redirect-target")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(raw), id) || strings.Contains(string(raw), f.owner.UserID) || strings.Contains(string(raw), "fixture-") {
			t.Error("unsafe GitHub payload")
		}
		if refuse {
			http.Error(w, "private upstream diagnostic", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusCreated)
		switch path {
		case "git/trees":
			var req struct {
				Base string `json:"base_tree"`
				Tree []struct{ Path, Content string }
			}
			if json.Unmarshal(raw, &req) != nil || req.Base != tree || len(req.Tree) != 1 {
				t.Error("unexpected tree")
				return
			}
			editedFile, editedContent = req.Tree[0].Path, req.Tree[0].Content
			_, _ = fmt.Fprintf(w, `{"sha":"%s"}`, changedTree)
		case "git/commits":
			type identity struct{ Name, Email string }
			var req struct {
				Parents           []string
				Tree              string
				Author, Committer identity
			}
			if json.Unmarshal(raw, &req) != nil || req.Tree != changedTree || len(req.Parents) != 1 || req.Parents[0] != head || req.Author != (identity{wantAuthor, "brewmdm@noreply.invalid"}) || req.Committer != req.Author {
				t.Error("wrong parent, tree or author")
			}
			_, _ = fmt.Fprintf(w, `{"sha":"%s"}`, commit)
			if advance {
				head = strings.Repeat("9", 40)
			}
		case "git/refs":
			var req struct{ Ref, SHA string }
			if json.Unmarshal(raw, &req) != nil || req.SHA != commit || !strings.HasPrefix(req.Ref, "refs/heads/brewmdm/proposal-") || req.Ref == "refs/heads/"+branch {
				t.Error("did not create a fresh branch at the new commit")
			}
			branch = strings.TrimPrefix(req.Ref, "refs/heads/")
			_, _ = fmt.Fprintf(w, `{"ref":%q,"object":{"sha":"%s"}}`, req.Ref, commit)
		case "pulls":
			var req struct{ Head, Base string }
			if json.Unmarshal(raw, &req) != nil || req.Head != branch || req.Base != "main" || req.Head == "" {
				t.Error("wrong pull request branches")
			}
			_, _ = io.WriteString(w, `{"number":17,"html_url":"https://elsewhere.invalid"}`)
		default:
			t.Errorf("unexpected write %s", path)
		}
	}))
	t.Cleanup(host.Close)
	dest, err := url.Parse(host.URL)
	f.must(err)
	f.router = f.composeWith(false, func(config *RouterConfig) {
		f.configureGitConnection(config)
		config.FleetConfig.UseGitTransport(proposalTransport{dest.Host})
		config.FleetConfig.Sessions = auth.NewStore(f.pool)
		config.APITokens = &APITokenRoutesConfig{Sessions: auth.NewStore(f.pool), Service: f.tokens, ExpectedOrigin: "https://console.example.test"}
	})
	call := f.call
	read := func() fleetconfig.GitDraft {
		var draft fleetconfig.GitDraft
		f.must(json.Unmarshal([]byte(call(http.MethodGet, route, "", 200)), &draft))
		return draft
	}
	post := func(d fleetconfig.GitDraft, target string, want int) string {
		raw, err := json.Marshal(fleetconfig.GitEdit{Revision: d.Revision, Target: target, Spec: json.RawMessage(`{"name":"New Macs","rule":{"predicate":{"fact":"architecture","op":"equals","value":"x86_64"}}}`)})
		f.must(err)
		return call(http.MethodPost, route, string(raw), want)
	}
	draft := read()
	local := `{"revision":"` + draft.Revision + `","target":"base","spec":{"name":"Studio","rule":{"predicate":{"fact":"custodian","op":"equals","value":"private-value"}}}}`
	if reason := f.call(http.MethodPost, route, local, 422); !strings.Contains(reason, "Custodian") || strings.Contains(reason, "private-value") {
		t.Fatal("the refusal must identify the condition without its value")
	}
	// Even a new draft from an identical branch in a different repository
	// must not carry the original repository's proposal token.
	_, err = f.pool.Exec(f.ctx, `UPDATE runtime_settings SET value='"example/another"', revision=revision+1 WHERE key='fleet.git.repository'`)
	f.must(err)
	if reason := post(read(), "base", 422); !strings.Contains(reason, "proposal token") {
		t.Fatal("missing explanation for a token bound to a different repository")
	}
	_, err = f.pool.Exec(f.ctx, `UPDATE runtime_settings SET value='"example/config"', revision=revision+1 WHERE key='fleet.git.repository'`)
	f.must(err)
	if !draft.Shared || !strings.Contains(string(draft.Spec), "Shared Macs") {
		t.Fatal("editor did not start with the shared Git definition")
	}
	setRole("operator")
	post(draft, "base", 403)
	setRole("admin")
	post(draft, "preprod", 400)
	mu.Lock()
	head = strings.Repeat("e", 40)
	mu.Unlock()
	post(draft, "base", 409)
	mu.Lock()
	if writes != 0 {
		t.Error("unauthorised or stale edit reached GitHub")
	}
	redirect = true
	mu.Unlock()
	draft = read()
	post(draft, "base", 422)
	mu.Lock()
	if writes != 1 {
		t.Error("expected a single write to the redirecting provider")
	}
	redirect = false
	refuse = true
	mu.Unlock()
	if msg := post(draft, "base", 422); !strings.Contains(msg, "GitHub") || strings.Contains(msg, "private upstream") {
		t.Fatal("unsafe or unexplained GitHub failure")
	}
	mu.Lock()
	refuse = false
	advance = true
	mu.Unlock()
	post(draft, "base", 409)
	mu.Lock()
	if branch != "" {
		t.Error("created a branch after the saved branch moved")
	}
	advance = false
	mu.Unlock()
	draft = read()
	verify := func(d fleetconfig.GitDraft, target, file string) {
		reply := post(d, target, 201)
		var result fleetconfig.GitPullRequest
		f.must(json.Unmarshal([]byte(reply), &result))
		if result.URL != "https://github.com/example/config/pull/17" || result.AuditIncomplete {
			t.Fatalf("result = %s", reply)
		}
		mu.Lock()
		defer mu.Unlock()
		if editedFile != file || !strings.Contains(editedContent, "New Macs") || !strings.Contains(editedContent, "x86_64") || strings.Contains(editedContent, "Shared Macs") || strings.Contains(editedContent, other) != (target == "base") {
			t.Errorf("unexpected content for %s: %s", editedFile, editedContent)
		}
		var count, success int
		f.must(f.pool.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE data->>'pullRequest'='17') FROM audit_events
 WHERE event_type='fleet-config.group.proposal' AND subject_id=$1 AND actor_user_id=$2 AND data->>'target'=$3 AND data->>'proposalId'=$4`, id, f.owner.UserID, target, strings.TrimPrefix(branch, "brewmdm/proposal-")).Scan(&count, &success))
		if count != 2 || success != 1 {
			t.Error("missing intent or result in audit")
		}
	}
	verify(draft, "prod", "environments/prod/groups.json")
	setRole("owner")
	verify(draft, "base", "base/groups.json")
	mu.Lock()
	overlay = "[" + gitGroup("macs", "Prod Macs", "arm64") + "]"
	head = strings.Repeat("f", 40)
	mu.Unlock()
	draft = read()
	if draft.Shared || !strings.Contains(string(draft.Spec), "Prod Macs") {
		t.Fatal("override did not win")
	}
	post(draft, "base", 400)
	verify(draft, "prod", "environments/prod/groups.json")
	agent := f.mint(f.owner, apitoken.AgentOperations)
	call = func(method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+agent.Secret)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("agent %s proposal = %d %s, want %d", method, rec.Code, rec.Body, want)
		}
		return rec.Body.String()
	}
	// A live Owner grant reaches both routes. The token response never
	// returns the credential, even to the Owner who supplied it.
	if view := call(http.MethodGet, gitProposalTokenPath, "", 200); !strings.Contains(view, `"saved":true`) || strings.Contains(view, "fixture-publish") {
		t.Fatal("wrong proposal token view")
	}
	verify(read(), "prod", "environments/prod/groups.json")
	_, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE users SET display_name=NULL,display_name_source=NULL,display_name_updated_at=NULL WHERE id=$1`, f.owner.UserID)
	f.must(err)
	mu.Lock()
	wantAuthor = "BrewMDM agent"
	mu.Unlock()
	verify(read(), "prod", "environments/prod/groups.json")
	var linked int
	f.must(f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events a
 JOIN api_agent_domain_events l ON l.event_id=a.id JOIN api_token_audit_events u ON u.id=l.use_event_id
 WHERE a.event_type='fleet-config.group.proposal' AND a.subject_id=$1 AND a.actor_user_id=$2 AND u.actor_token_id=$3`, id, f.owner.UserID, agent.Token.ID).Scan(&linked))
	if linked != 4 {
		t.Fatalf("agent-linked proposal audit events = %d, want both intents and results", linked)
	}
	// The Owner's authority is checked at use. Even an Admin who could
	// propose in a browser cannot keep using a former Owner's grant.
	draft = read()
	mu.Lock()
	beforeReads, beforeWrites := reads, writes
	mu.Unlock()
	refused := func(want int) {
		t.Helper()
		call(http.MethodGet, route, "", want)
		post(draft, "prod", want)
		call(http.MethodGet, gitProposalTokenPath, "", want)
		call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":"fixture-replacement"}`, want)
		call(http.MethodPut, gitProposalTokenPath, `{"expectedRevision":1,"token":null}`, want)
	}
	// Issue #89 (docs/design/roles-and-scoped-access/design.md step 07): Owners
	// and Admins may back agent credentials on fleet-config/governance routes;
	// losing both roles (demoted to Operator) ends agent use immediately.
	setRole("operator")
	refused(http.StatusForbidden)
	setRole("owner")
	f.must(f.tokens.Revoke(f.ctx, f.owner, agent.Token.ID))
	refused(http.StatusUnauthorized)
	agent = f.mint(f.owner, apitoken.AgentOperations)
	_, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, agent.Token.ID)
	f.must(err)
	refused(http.StatusUnauthorized)
	// A scoped apply token cannot stand in for an agent credential.
	agent = f.apply
	refused(http.StatusForbidden)
	mu.Lock()
	if reads != beforeReads || writes != beforeWrites {
		t.Error("a refused caller reached the Git provider")
	}
	mu.Unlock()
	var savedRevision int
	f.must(f.pool.QueryRow(f.ctx, `SELECT revision FROM runtime_settings WHERE key='fleet.git.proposal'`).Scan(&savedRevision))
	if savedRevision != 1 {
		t.Fatal("a refused caller changed the proposal token")
	}
	var name string
	var revision, receipts int
	f.must(f.pool.QueryRow(f.ctx, `SELECT name,current_revision,(SELECT count(*) FROM fleet_config_apply_receipts) FROM device_groups WHERE id=$1`, id).Scan(&name, &revision, &receipts))
	if name != "Macs" || revision != 1 || receipts != 1 {
		t.Fatalf("proposal changed live state: %s %d %d", name, revision, receipts)
	}
}
