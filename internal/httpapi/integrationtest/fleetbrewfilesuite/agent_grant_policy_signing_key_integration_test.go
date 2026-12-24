package fleetbrewfilesuite

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

// The profile download is not under test, it only has to be mountable.
type unusedTrustProfile struct{ httpapi.AgentTrustProfile }

// An Owner's full-access credential changes and retires the policy signing key
// in the Owner's name. A credential with another scope only, and one whose
// issuer is no longer an Owner, cannot.
func TestAgentGrantChangesThePolicySigningKey(t *testing.T) {
	t.Parallel()
	const keys = "/api/v1/policy/signing-key"
	var service *policy.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		wrapping, err := policy.NewStaticWrappingKeyProvider(1, bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		service = policy.NewService(kit.pool, wrapping, audit.NewPostgresAppender())
		config.PolicySigningKey = &httpapi.PolicySigningKeyRoutesConfig{Sessions: kit.sessions, Service: service, Profile: unusedTrustProfile{}, ExpectedOrigin: agentKitOrigin}
	})
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, agentKitOrigin); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(kit.ctx, kit.pool, func(tx pgx.Tx) error {
		_, err := service.LockEnrollmentPolicyCommitment(kit.ctx, tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}

	narrow, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "export only", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	without := append(kit.lostOwnerGrants(), narrow)
	for _, step := range []struct{ route, path, body, event string }{
		{"POST " + keys + "/change", keys + "/change", `{"epoch":1}`, "policy.signing-key.changed"},
		{"POST " + keys + "/{epoch}/retire", keys + "/1/retire", `{}`, "policy.signing-key.retired"},
	} {
		if step.path == keys+"/1/retire" {
			// Both Owner entry points see the same empty page before retirement.
			const page = keys + "?devicesForEpoch=1"
			for actor, response := range map[string]*httptest.ResponseRecorder{
				"session":    kit.console(http.MethodGet, page, "", ""),
				"credential": kit.bearer(kit.grant.Secret, http.MethodGet, page, "", ""),
			} {
				if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `{"epoch":1,"items":[],"nextCursor":null}` {
					t.Fatalf("Owner %s device page: HTTP %d, %s", actor, response.Code, response.Body)
				}
			}
		}
		before := kit.snapshot("policy_signing_roots", "policy_key_changes", "policy_state", "audit_events")
		for i, credential := range without {
			if w := kit.bearer(credential.Secret, http.MethodPost, step.path, step.body, ""); w.Code != http.StatusForbidden {
				t.Errorf("%s with credential %d that lacks policy.activate = %d %s, want 403", step.route, i, w.Code, w.Body)
			}
		}
		kit.unchanged(before)

		if w := kit.bearer(kit.grant.Secret, http.MethodPost, step.path, step.body, ""); w.Code != http.StatusOK {
			t.Fatalf("%s with the Owner's credential = %d %s, want 200", step.route, w.Code, w.Body)
		}
		kit.attributed(step.route, instance)
		kit.domainEvent(step.route, step.event, "")
		var credential string
		var session bool
		if err := kit.pool.QueryRow(kit.ctx, `SELECT data->>'agentCredentialId',data ? 'sessionId' FROM audit_events WHERE event_type=$1`, step.event).Scan(&credential, &session); err != nil || credential != kit.grant.Token.ID || session {
			t.Fatalf("%s audit names credential %q, session %t: %v", step.route, credential, session, err)
		}
	}

	var status struct {
		Keys []struct {
			Epoch int64
			State string
		}
	}
	w := kit.bearer(kit.grant.Secret, http.MethodGet, keys, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("read the keys = %d %s", w.Code, w.Body)
	}
	kit.decode(w, &status)
	if len(status.Keys) != 2 || status.Keys[0].Epoch != 2 || status.Keys[0].State != "active" || status.Keys[1].State != "retired" {
		t.Fatalf("keys = %+v", status.Keys)
	}
}
