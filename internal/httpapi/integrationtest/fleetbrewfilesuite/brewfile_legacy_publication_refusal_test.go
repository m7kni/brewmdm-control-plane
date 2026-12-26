package fleetbrewfilesuite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type legacyPublicationHTTPFixture struct {
	f           *fleetApplyFixture
	service     *brewfile.Service
	router      http.Handler
	credentials auth.SessionCredentials
}

func newLegacyPublicationHTTPFixture(t *testing.T) *legacyPublicationHTTPFixture {
	t.Helper()
	f := newFleetApplyFixture(t)
	service := brewfile.NewService(f.h.ApplicationPool(), f.policy)
	router := chi.NewRouter()
	if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return &legacyPublicationHTTPFixture{f: f, service: service, router: router, credentials: removalBrowserCredentials(f)}
}

func (x *legacyPublicationHTTPFixture) call(method, path, body string) *httptest.ResponseRecorder {
	r := endpointSecretOwnerRequest(method, path, body)
	if method == http.MethodGet {
		r.Header.Del("Content-Type")
	}
	r.Header.Del("Cookie")
	addBrowserSessionCredentials(r, x.credentials.SessionToken, x.credentials.CSRFToken)
	if strings.HasSuffix(path, "/activate") {
		r.Header.Set("Idempotency-Key", uuid.NewString())
	}
	w := httptest.NewRecorder()
	x.router.ServeHTTP(w, r)
	return w
}

func (x *legacyPublicationHTTPFixture) legacy(name string, target *brewfile.TargetGroup, head uint64) brewfile.Set {
	x.f.t.Helper()
	b, err := x.service.Create(x.f.ctx, x.f.owner, brewfile.CreateInput{Name: name, Source: "brew \"git\"\n", TargetGroup: target})
	if err != nil {
		x.f.t.Fatal(err)
	}
	w := x.call(http.MethodPost, "/api/v1/brewfiles/"+b.ID+"/activate", fmt.Sprintf(`{"expectedRevision":%d}`, head))
	if w.Code != 200 {
		x.f.t.Fatalf("seed publication=%d %s", w.Code, w.Body.String())
	}
	if _, err = x.f.h.MigrationPool().Exec(x.f.ctx, `UPDATE brewfile_policy_contributions SET authoritative=NULL WHERE brewfile_id=$1`, b.ID); err != nil {
		x.f.t.Fatal(err)
	}
	return b
}

func legacyAdoptionPath(id string) string { return "/api/v1/brewfiles/" + id + "/publication-adoption" }

func (x *legacyPublicationHTTPFixture) review(id string) brewfile.LegacyPublicationReview {
	x.f.t.Helper()
	w := x.call(http.MethodGet, legacyAdoptionPath(id), "")
	if w.Code != 200 {
		x.f.t.Fatalf("review=%d %s", w.Code, w.Body.String())
	}
	var r brewfile.LegacyPublicationReview
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		x.f.t.Fatal(err)
	}
	return r
}

func legacyAdoptionBody(r brewfile.LegacyPublicationReview) string {
	return fmt.Sprintf(`{"expectedConfigurationRevision":%d,"observedLegacyPolicyRevision":%d,"sourceDigest":%q,"reviewed":true}`, r.ConfigurationRevision, r.ObservedLegacyPolicyRevision, r.SourceDigest)
}

func (x *legacyPublicationHTTPFixture) witness() string {
	return x.f.witness("brewfile") + x.f.witness("policy_")
}

func TestBrewfileLegacyPublicationRefusalsHTTP(t *testing.T) {
	t.Parallel()
	x := newLegacyPublicationHTTPFixture(t)
	b := x.legacy("Legacy", nil, 0)
	review := x.review(b.ID)
	body := legacyAdoptionBody(review)
	before := x.witness()
	for _, raw := range []string{strings.Replace(body, `"reviewed":true`, `"reviewed":false`, 1), strings.Replace(body, `"reviewed":true`, `"reviewed":true,"reviewed":true`, 1), strings.Replace(body, review.SourceDigest, strings.Repeat("0", 64), 1)} {
		w := x.call(http.MethodPost, legacyAdoptionPath(b.ID), raw)
		if w.Code != 400 && w.Code != 409 {
			t.Fatalf("invalid/unreviewed input=%d %s", w.Code, w.Body.String())
		}
		if x.witness() != before {
			t.Fatal("refused review changed custody or policy")
		}
	}
	// A failed receipt write cannot change any source/publication state.
	if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `REVOKE INSERT ON brewfile_legacy_publication_adoptions FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	w := x.call(http.MethodPost, legacyAdoptionPath(b.ID), body)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("receipt failure=%d %s", w.Code, w.Body.String())
	}
	if x.witness() != before {
		t.Fatal("receipt failure changed custody or policy")
	}
	if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `GRANT INSERT ON brewfile_legacy_publication_adoptions TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	// A saved change after preview rejects the exact old source version.
	err := store.WithTx(x.f.ctx, x.f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := x.service.UpdateTx(x.f.ctx, tx, uuid.MustParse(x.f.owner.UserID), uuid.MustParse(b.ID), brewfile.CreateInput{Name: b.Name + " renamed", Source: "brew \"git\"\n"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	before = x.witness()
	w = x.call(http.MethodPost, legacyAdoptionPath(b.ID), body)
	if w.Code != 409 || x.witness() != before {
		t.Fatalf("stale review=%d mutated=%v", w.Code, x.witness() != before)
	}
	review = x.review(b.ID)
	w = x.call(http.MethodPost, legacyAdoptionPath(b.ID), legacyAdoptionBody(review))
	if w.Code != 201 {
		t.Fatalf("current review=%d %s", w.Code, w.Body.String())
	}
	var mode *bool
	if err := x.f.h.ApplicationPool().QueryRow(x.f.ctx, `SELECT authoritative FROM brewfile_policy_contributions WHERE brewfile_id=$1`, b.ID).Scan(&mode); err != nil || mode != nil {
		t.Fatalf("historical NULL changed: %v err=%v", mode, err)
	}
	before = x.witness()
	if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `UPDATE brewfile_legacy_publication_adoptions SET source=$2 WHERE brewfile_id=$1`, b.ID, []byte("brew \"curl\"\n")); err == nil {
		t.Fatal("adoption history was mutable")
	}
	if x.witness() != before {
		t.Fatal("immutable refusal changed receipt")
	}
	w = x.call(http.MethodPost, legacyAdoptionPath(b.ID), legacyAdoptionBody(review))
	if w.Code != 409 || x.witness() != before {
		t.Fatal("duplicate adoption rewrote the accepted source")
	}
}

func TestBrewfileLegacyPublicationKeepsUnknownRefusals(t *testing.T) {
	t.Parallel()
	t.Run("one adoption cannot qualify another legacy row", func(t *testing.T) {
		x := newLegacyPublicationHTTPFixture(t)
		unknown := x.legacy("Unreviewed", nil, 0)
		// Establish both genuine publications before introducing the legacy gap.
		if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `UPDATE brewfile_policy_contributions SET authoritative=false WHERE brewfile_id=$1`, unknown.ID); err != nil {
			t.Fatal(err)
		}
		selected := x.legacy("Selected", nil, 1)
		if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=$1`, unknown.ID); err != nil {
			t.Fatal(err)
		}
		w := x.call(http.MethodPost, legacyAdoptionPath(selected.ID), legacyAdoptionBody(x.review(selected.ID)))
		if w.Code != 201 {
			t.Fatalf("adopt=%d %s", w.Code, w.Body.String())
		}
		if err := store.WithTx(x.f.ctx, x.f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := x.service.UpdateTx(x.f.ctx, tx, uuid.MustParse(x.f.owner.UserID), uuid.MustParse(selected.ID), brewfile.CreateInput{Name: selected.Name, Source: "brew \"wget\"\n", Authoritative: true})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		before := x.witness()
		w = x.call(http.MethodPost, "/api/v1/brewfiles/"+selected.ID+"/activate", `{"expectedRevision":2}`)
		if w.Code != 409 || x.witness() != before {
			t.Fatalf("unrelated unknown publication=%d mutated=%v", w.Code, x.witness() != before)
		}
	})
	t.Run("current fleet draft does not establish an old scoped selector", func(t *testing.T) {
		x := newLegacyPublicationHTTPFixture(t)
		group := x.f.consoleGroup("Former group", x.f.endpoint())
		b := x.legacy("Scoped legacy", &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 10}, 0)
		if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=$1`, b.ID); err != nil {
			t.Fatal(err)
		}
		if err := store.WithTx(x.f.ctx, x.f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := x.service.UpdateTx(x.f.ctx, tx, uuid.MustParse(x.f.owner.UserID), uuid.MustParse(b.ID), brewfile.CreateInput{Name: b.Name, Source: "brew \"wget\"\n"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		before := x.witness()
		w := x.call(http.MethodGet, legacyAdoptionPath(b.ID), "")
		if w.Code != 409 || x.witness() != before {
			t.Fatalf("unknown old selector=%d mutated=%v", w.Code, x.witness() != before)
		}
	})
}

func TestBrewfileLegacyPublicationOwnershipAndCapabilityHTTP(t *testing.T) {
	t.Parallel()
	x := newLegacyPublicationHTTPFixture(t)
	bundle := x.f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "managed", removalSpec("Managed legacy", "git")})
	response := x.f.post("apply", x.f.apply.Secret, "managed-legacy-initial-key", applyBody(bundle, x.f.planOf(bundle)), nil)
	if response.Code != 200 {
		t.Fatalf("managed setup=%d %s", response.Code, response.Body.String())
	}
	var id string
	if err := x.f.h.ApplicationPool().QueryRow(x.f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='managed'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `UPDATE brewfile_policy_contributions SET authoritative=NULL WHERE brewfile_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	body := legacyAdoptionBody(x.review(id))
	before := x.witness()
	response = x.call(http.MethodPost, legacyAdoptionPath(id), body)
	if response.Code != 409 || !strings.Contains(response.Body.String(), "code-owned") || x.witness() != before {
		t.Fatalf("managed adoption=%d %s", response.Code, response.Body.String())
	}
	if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, x.f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	response = x.call(http.MethodPost, legacyAdoptionPath(id), body)
	if response.Code != 403 || x.witness() != before {
		t.Fatalf("lost capability adoption=%d %s", response.Code, response.Body.String())
	}
}

func TestBrewfileLegacyPublicationRefusesExpiredAuthorityAfterWait(t *testing.T) {
	t.Parallel()
	x := newLegacyPublicationHTTPFixture(t)
	b := x.legacy("Waited review", nil, 0)
	body := legacyAdoptionBody(x.review(b.ID))
	ctx, cancel := context.WithTimeout(x.f.ctx, 15*time.Second)
	defer cancel()
	blocker, err := x.f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	var blockerPID int
	if err = blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	if _, err = blocker.Exec(ctx, `SELECT id FROM brewfiles WHERE id=$1 FOR UPDATE`, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = x.f.h.MigrationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds',absolute_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1`, x.f.owner.ID); err != nil {
		t.Fatal(err)
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- x.call(http.MethodPost, legacyAdoptionPath(b.ID), body) }()
	// Observe the real blocked acquisition, rather than sleeping and assuming it.
	for {
		var waiting bool
		if err = x.f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case w := <-result:
			t.Fatalf("did not wait: %d %s", w.Code, w.Body.String())
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err = x.f.h.MigrationPool().Exec(ctx, `SELECT pg_sleep(2.1)`); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case w := <-result:
		if w.Code != http.StatusForbidden {
			t.Fatalf("expired waited review=%d %s", w.Code, w.Body.String())
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var count int
	if err = x.f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM brewfile_legacy_publication_adoptions`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired review count=%d err=%v", count, err)
	}
}
