package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// gitSourceHook runs a step while a comparison reads the repository.
type gitSourceHook struct {
	source *privateGitSource
	during func()
}

func (h gitSourceHook) RoundTrip(r *http.Request) (*http.Response, error) {
	h.during()
	return h.source.RoundTrip(r)
}

// A signed push to the saved repository and branch makes a comparison due.
// Every other delivery changes nothing, and none of them applies configuration.
func TestGitWebhookAsksForAComparisonOnly(t *testing.T) {
	f := newGitConnectionFixture(t)
	f.connect()
	source := &privateGitSource{token: "synthetic-repository-token", groups: "[" + gitGroup("macs", "Macs", "arm64") + "]"}
	f.call(http.MethodPut, gitCredentialPath, `{"expectedRevision":0,"token":"synthetic-repository-token"}`, http.StatusOK)
	compared := func() bool {
		t.Helper()
		before := source.reads
		f.must(f.service.RefreshGit(f.ctx, source))
		return source.reads > before
	}
	if !compared() || compared() {
		t.Fatal("the fixture did not settle into waiting for the next hour")
	}

	sign := func(secret, body string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(body))
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	deliver := func(event, signature, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, gitWebhookDeliveryPath, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-GitHub-Event", event)
		if signature != "" {
			request.Header.Set("X-Hub-Signature-256", signature)
		}
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		return response
	}
	const push = `{"ref":"refs/heads/main","repository":{"full_name":"Example/config"}}`

	oversized := `{"padding":"` + strings.Repeat("x", int(fleetRouteBounds.RootBytes)) + `"}` // #nosec G115 -- the limits file rejects values at or above MaxInt64.
	// The table below repeats this with a secret saved: the answers must match, so
	// that an unsigned caller cannot learn whether a webhook is set up.
	if got := deliver("push", sign("another", push), oversized); got.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized unsigned delivery with no secret saved = %d %s", got.Code, got.Body)
	}
	// Without a saved secret even a delivery signed with an empty key is refused.
	if got := deliver("push", sign("", push), push); got.Code != http.StatusUnauthorized {
		t.Fatalf("delivery with no secret saved = %d %s", got.Code, got.Body)
	}

	var created runtimesettings.GitWebhookView
	f.must(json.Unmarshal([]byte(f.call(http.MethodPut, gitWebhookPath, `{"expectedRevision":0,"enabled":true}`, http.StatusOK)), &created))
	if !created.Saved || created.Revision != 1 || len(created.Secret) < 26 {
		t.Fatalf("created webhook: saved %t, revision %d, secret of %d characters", created.Saved, created.Revision, len(created.Secret))
	}
	f.call(http.MethodPut, gitWebhookPath, `{"expectedRevision":0,"enabled":true}`, http.StatusConflict)

	for name, test := range map[string]struct {
		event, signature, body string
		code                   int
		result                 string
	}{
		"no signature":       {"push", "", push, http.StatusUnauthorized, ""},
		"wrong secret":       {"push", sign("another", push), push, http.StatusUnauthorized, ""},
		"changed body":       {"push", sign(created.Secret, push), push + " ", http.StatusUnauthorized, ""},
		"no push":            {"push", sign(created.Secret, `[]`), `[]`, http.StatusBadRequest, ""},
		"too large":          {"push", sign(created.Secret, oversized), oversized, http.StatusRequestEntityTooLarge, ""},
		"too large, wrong":   {"push", sign("another", push), oversized, http.StatusRequestEntityTooLarge, ""},
		"ping":               {"ping", sign(created.Secret, `{}`), `{}`, http.StatusAccepted, "ready"},
		"another event":      {"issues", sign(created.Secret, push), push, http.StatusAccepted, "ignored"},
		"another branch":     {"push", sign(created.Secret, strings.Replace(push, "main", "draft", 1)), strings.Replace(push, "main", "draft", 1), http.StatusAccepted, "ignored"},
		"another repository": {"push", sign(created.Secret, strings.Replace(push, "config", "other", 1)), strings.Replace(push, "config", "other", 1), http.StatusAccepted, "ignored"},
	} {
		got := deliver(test.event, test.signature, test.body)
		if got.Code != test.code || test.result != "" && !strings.Contains(got.Body.String(), `"`+test.result+`"`) {
			t.Fatalf("%s = %d %s, want %d %s", name, got.Code, got.Body, test.code, test.result)
		}
		if compared() {
			t.Fatalf("%s made a comparison due", name)
		}
	}

	for range 2 {
		if got := deliver("push", sign(created.Secret, push), push); got.Code != http.StatusAccepted || !strings.Contains(got.Body.String(), `"queued"`) {
			t.Fatalf("signed push = %d %s", got.Code, got.Body)
		}
	}
	// A comparison that is interrupted leaves the push waiting, and so does one
	// that a newer push overtakes.
	interrupted, cancel := context.WithCancel(f.ctx)
	if err := f.service.RefreshGit(interrupted, gitSourceHook{source, cancel}); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted comparison = %v", err)
	}
	f.must(f.service.RefreshGit(f.ctx, gitSourceHook{source, func() { deliver("push", sign(created.Secret, push), push) }}))
	if !compared() {
		t.Fatal("a signed push did not make a comparison due")
	}
	if compared() {
		t.Fatal("two pushes before one comparison made two comparisons")
	}
	if got := f.status().Refresh; got == nil || got.FailingSince != nil || len(got.Resources) != 1 {
		t.Fatalf("comparison after a push = %+v", got)
	}

	var groups, receipts int
	var stored, audited string
	f.must(f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM device_groups),(SELECT count(*) FROM fleet_config_apply_receipts),
 (SELECT value::text FROM runtime_settings WHERE key='fleet.git.webhook'),
 (SELECT string_agg(data::text,'') FROM audit_events WHERE event_type='settings.runtime.changed')`).Scan(&groups, &receipts, &stored, &audited))
	if groups != 0 || receipts != 0 {
		t.Fatalf("a delivery changed this installation: %d groups, %d receipts", groups, receipts)
	}
	settings := f.call(http.MethodGet, "/api/v1/settings/runtime", "", http.StatusOK)
	for name, text := range map[string]string{"read response": f.call(http.MethodGet, gitWebhookPath, "", http.StatusOK), "row": stored, "audit": audited, "settings list": settings} {
		if strings.Contains(text, created.Secret) || name == "settings list" && strings.Contains(text, "fleet.git.webhook") {
			t.Fatalf("the %s holds the secret", name)
		}
	}

	// Without a repository token a push waits, because the requests share a small
	// hourly allowance. It is not dropped.
	f.call(http.MethodPut, gitCredentialPath, `{"expectedRevision":1,"token":null}`, http.StatusOK)
	if !compared() {
		t.Fatal("removing the token did not make a comparison due")
	}
	aged := func(age string) {
		t.Helper()
		_, err := f.pool.Exec(f.ctx, `UPDATE fleet_config_git_refresh SET attempted_at=clock_timestamp()-$1::interval,observed_at=observed_at-interval '2 hours',failing_since=failing_since-interval '2 hours'`, age)
		f.must(err)
	}
	// The saved token row must be older than the last comparison.
	_, err := f.pool.Exec(f.ctx, `UPDATE runtime_settings SET updated_at=updated_at-interval '2 hours' WHERE key='fleet.git.credential'`)
	f.must(err)
	aged("35 minutes")
	if compared() {
		t.Fatal("a comparison without a push did not wait for the hour")
	}
	aged("55 minutes")
	if got := deliver("push", sign(created.Secret, push), push); got.Code != http.StatusAccepted || compared() {
		t.Fatalf("push without a token = %d, or it was compared at once", got.Code)
	}
	aged("65 minutes")
	if !compared() || compared() {
		t.Fatal("the waiting push did not lead to exactly one comparison")
	}

	// A replaced secret stops working, and so does a removed one.
	var replaced runtimesettings.GitWebhookView
	f.must(json.Unmarshal([]byte(f.call(http.MethodPut, gitWebhookPath, `{"expectedRevision":1,"enabled":true}`, http.StatusOK)), &replaced))
	if got := deliver("push", sign(created.Secret, push), push); got.Code != http.StatusUnauthorized {
		t.Fatalf("delivery signed with the replaced secret = %d", got.Code)
	}
	if got := deliver("ping", sign(replaced.Secret, `{}`), `{}`); got.Code != http.StatusAccepted {
		t.Fatalf("delivery signed with the new secret = %d", got.Code)
	}
	if removed := f.call(http.MethodPut, gitWebhookPath, `{"expectedRevision":2,"enabled":false}`, http.StatusOK); strings.Contains(removed, "secret") {
		t.Fatal("removing the webhook answered with a secret")
	}
	if got := deliver("push", sign(replaced.Secret, push), push); got.Code != http.StatusUnauthorized || compared() {
		t.Fatalf("delivery after removal = %d", got.Code)
	}
}
