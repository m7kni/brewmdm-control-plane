package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

func TestGitAssignmentProposalThroughRouter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ kind, file, class, original, change, live, mode string }{
		{"PackageAssignment", "package-assignments", codeownership.PackageAssignment, `"installerIdentifier":"com.example.editor","versionPolicy":"follow-approved"`, `"mode":"update-only"`, `SELECT count(*) FROM mdm_package_catalogue_assignments WHERE id=$1 AND mode=$2`, "update-only"},
		{"AppStoreAssignment", "app-store-assignments", codeownership.AppStoreAssignment, `"adamId":"` + gitSoftwareAdam + `","pricingParam":"` + gitSoftwarePricing + `"`, `"installMode":"optional","removeOnUnassign":true`, `SELECT count(*) FROM mdm_apps_books_group_assignments WHERE id=$1 AND install_mode=$2`, "optional"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			c := newGitSoftwareConsole(t)
			var approved string
			original := `{"groupKey":"office",` + tc.original + `}`
			doc := gitSoftware(tc.kind, "office-app", original)
			if tc.class == codeownership.PackageAssignment {
				_, approved = c.revision(c.item("com.example.editor", "command"), 1, true)
				c.packages(doc)
			} else {
				c.location(5)
				c.apps(doc)
			}
			c.must(c.applyPlan(c.planned("office-app create")))
			id := c.bound("office-app")
			c.seed(`UPDATE users SET display_name='Example Editor',display_name_source='scim',display_name_updated_at=now() WHERE id=$1`, c.owner.UserID)
			f := connectGitFixture(c.fleetApplyFixture)
			route := "/api/v1/fleet-config/git-" + tc.file + "/" + id.String() + "/proposal"
			if !strings.Contains(f.call("GET", route, "", 422), "proposal token") {
				t.Fatal("missing token was not explained")
			}
			f.call("PUT", gitProposalTokenPath, `{"expectedRevision":0,"token":"fixture-publish"}`, 200)
			var mu sync.Mutex
			base := "base/" + tc.file + ".json"
			local := "environments/preprod/" + tc.file + ".json"
			head := strings.Repeat("a", 40)
			files := map[string]string{base: "[" + doc + "]"}
			var file, content string
			var writes int
			host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				path := strings.TrimPrefix(r.URL.Path, "/repos/example/config/")
				if r.Method == "GET" {
					if r.Header.Get("Authorization") != "" {
						t.Error("unexpected read token")
					}
					if path == "branches/main" {
						_, _ = fmt.Fprintf(w, `{"name":"main","commit":{"sha":"%s","commit":{"tree":{"sha":"%s"}}}}`, head, head)
						return
					}
					if raw, ok := files[strings.TrimPrefix(path, "contents/")]; ok {
						_, _ = io.WriteString(w, raw)
					} else {
						w.WriteHeader(404)
					}
					return
				}
				writes++
				raw, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture-publish" || strings.Contains(string(raw), id.String()) || strings.Contains(string(raw), c.groups["office"].String()) {
					t.Error("unexpected provider write")
				}
				w.WriteHeader(201)
				switch path {
				case "git/trees":
					var req struct {
						Tree []struct{ Path, Content string }
					}
					if json.Unmarshal(raw, &req) != nil || len(req.Tree) != 1 {
						t.Error("bad tree")
						return
					}
					file, content = req.Tree[0].Path, req.Tree[0].Content
					_, _ = fmt.Fprintf(w, `{"sha":%q}`, head)
				case "git/commits":
					_, _ = fmt.Fprintf(w, `{"sha":%q}`, strings.Repeat("b", 40))
				case "git/refs":
					var ref struct{ Ref, SHA string }
					if json.Unmarshal(raw, &ref) != nil || !strings.HasPrefix(ref.Ref, "refs/heads/brewmdm/proposal-") {
						t.Error("bad branch")
					}
					_, _ = fmt.Fprintf(w, `{"ref":%q,"object":{"sha":%q}}`, ref.Ref, ref.SHA)
				case "pulls":
					_, _ = io.WriteString(w, `{"number":17}`)
				default:
					t.Errorf("unexpected write %s", path)
				}
			}))
			t.Cleanup(host.Close)
			dest, err := url.Parse(host.URL)
			c.must(err)
			f.router = f.composeWith(false, func(config *RouterConfig) {
				config.FleetConfig.UseGitTransport(proposalTransport{dest.Host})
				config.FleetConfig.Sessions = auth.NewStore(f.pool)
			})
			read := func(shared bool) string {
				var draft struct {
					Revision string
					Shared   bool
					Spec     json.RawMessage
				}
				c.must(json.Unmarshal([]byte(f.call("GET", route, "", 200)), &draft))
				if draft.Shared != shared || !strings.Contains(string(draft.Spec), "office") {
					t.Fatalf("draft %+v", draft)
				}
				return draft.Revision
			}
			changed := strings.TrimSuffix(original, "}") + "," + tc.change + "}"
			post := func(rev, target, spec string, want int) string {
				return f.call("POST", route, fmt.Sprintf(`{"revision":%q,"target":%q,"spec":%s}`, rev, target, spec), want)
			}
			rev := read(true)
			post(rev, "preprod", strings.Replace(changed, "office", "design", 1), 422)
			post(rev, "preprod", strings.TrimSuffix(changed, "}")+`,"deviceId":"local"}`, 422)
			if tc.class == codeownership.PackageAssignment {
				post(rev, "preprod", strings.TrimSuffix(changed, "}")+`,"prerequisiteInstallerIdentifier":"unknown-package"}`, 422)
			}
			mu.Lock()
			head = strings.Repeat("e", 40)
			mu.Unlock()
			post(rev, "preprod", changed, 409)
			rev = read(true)
			for i, target := range []string{"base", "preprod"} {
				var pull fleetconfig.GitPullRequest
				c.must(json.Unmarshal([]byte(post(rev, target, changed, 201)), &pull))
				if pull.URL != "https://github.com/example/config/pull/17" || pull.AuditIncomplete {
					t.Fatalf("pull %+v", pull)
				}
				mu.Lock()
				want := base
				if target != "base" {
					want = local
				}
				var got, wantDoc any
				if writes != 4*(i+1) || file != want || json.Unmarshal([]byte(content), &got) != nil || json.Unmarshal([]byte("["+gitSoftware(tc.kind, "office-app", changed)+"]"), &wantDoc) != nil || !reflect.DeepEqual(got, wantDoc) {
					t.Errorf("writes %d file %s contents %s", writes, file, content)
				}
				mu.Unlock()
				if c.count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.assignment.proposal' AND subject_id=$1 AND actor_user_id=$2 AND data->>'kind'=$3 AND data->>'target'=$4`, id, c.owner.UserID, tc.kind, target) != 2 || c.count(tc.live, id, "required") != 1 {
					t.Fatal("expected both audit entries and unchanged installation")
				}
			}
			mu.Lock()
			files[local] = files[base]
			proposed := content
			mu.Unlock()
			post(read(false), "base", changed, 400)
			// Merge the exact proposed override into the fake repository.
			// Planning still leaves the live policy in place.
			c.source.files[local] = proposed
			c.source.commit = strings.Repeat("f", 40)
			plan := c.planned("office-app update")
			if c.count(tc.live, id, "required") != 1 {
				t.Fatal("planning changed the live assignment")
			}
			c.must(c.applyPlan(plan))
			updated := c.bound("office-app")
			route = "/api/v1/fleet-config/git-" + tc.file + "/" + updated.String() + "/proposal"
			if c.count(tc.live, updated, tc.mode) != 1 {
				t.Fatal("applying the reviewed file did not update the assignment")
			}
			if tc.class == codeownership.PackageAssignment {
				// Git can reference a revision and prerequisite not yet present here.
				// Changing either one should validate only the new reference.
				c.item("com.example.helper", "command")
				spec := func(pin, prerequisite string) string {
					return fmt.Sprintf(`{"groupKey":"office","installerIdentifier":"com.example.editor","versionPolicy":"fixed","contentDigest":%q,"prerequisiteInstallerIdentifier":%q}`, pin, prerequisite)
				}
				missing := strings.Repeat("0", 64)
				mu.Lock()
				files[local] = "[" + gitSoftware(tc.kind, "office-app", spec(missing, "com.example.future")) + "]"
				mu.Unlock()
				revision := read(false)
				post(revision, "preprod", spec(strings.Repeat("1", 64), "com.example.future"), 422)
				post(revision, "preprod", spec(missing, "com.example.unknown"), 422)
				post(revision, "preprod", spec(approved, "com.example.future"), 201)
				post(revision, "preprod", spec(missing, "com.example.helper"), 201)
			}
			c.suspend(tc.class, updated)
			f.call("GET", route, "", 422)
		})
	}
}
