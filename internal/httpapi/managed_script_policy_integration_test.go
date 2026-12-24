package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func mountScriptPolicy(t *testing.T, f versionLockReaderHTTPFixture) mountedReadinessPostgresFixture {
	t.Helper()
	ready, _ := mountScriptPolicyService(t, f)
	return ready
}

func mountScriptPolicyService(t *testing.T, f versionLockReaderHTTPFixture) (mountedReadinessPostgresFixture, *policy.Service) {
	t.Helper()
	ctx := t.Context()
	app := f.h.ApplicationPool()
	var instance string
	if err := f.h.MigrationPool().QueryRow(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test', agent_origin=$1 WHERE singleton RETURNING instance_id::text`, readinessOrigin).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_enrollment_claims
		(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,
		 endpoint_update_variant,device_identity_custody,status,created_at,expires_at)
		SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(device_id)),public_key,sha256(public_key),
		 'Version lock fixture','test','system-keychain-root-helper/v1','approved',clock_timestamp(),clock_timestamp()+interval '1 hour'
		FROM device_keys WHERE id=$1`, f.keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO managed_script_readiness (device_id,instance_id) VALUES ($1,$2)`, f.deviceID, instance); err != nil {
		t.Fatal(err)
	}
	material := sha256.Sum256([]byte("ordinary delivery fixture"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	service := policy.NewService(app, keys, audit.NewPostgresAppender())
	authority := NewAgentSessionAuthorizer(app)
	if err := MountAgentWaveTwoRoutes(f.router, AgentWaveTwoRoutesConfig{
		Authority: authority, Policy: service, Inventory: NewAgentInventoryHTTPService(nil), Compliance: NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	activateScriptFixtureTerms(t, f, service, 0, []string{"homebrew/core/git"})
	ingress := managedscript.NewIngress(app)
	return mountedReadinessPostgresFixture{handler: mountScriptReadinessFixture(t, ingress, ingress, authority),
		instance: uuid.MustParse(instance), device: uuid.MustParse(f.deviceID), generation: uuid.New()}, service
}

func activateScriptFixtureTerms(t *testing.T, f versionLockReaderHTTPFixture, service *policy.Service, previous uint64, required []string) {
	t.Helper()
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	formulae := open
	formulae.Required = required
	input, err := policy.NewAuthoringInputWithTerms(formulae, open, &[]string{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("ordinary delivery activation " + required[0]))
	activation, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, previous, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(t.Context(), activation); err != nil {
		t.Fatal(err)
	}
}

func TestManagedScriptAcknowledgementKeepsOrdinaryPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newVersionLockReaderHTTPFixture(t)
	readiness := mountScriptPolicy(t, f)
	app := f.h.ApplicationPool()
	library := managedscript.NewService(app)
	script, err := library.Create(ctx, f.owner, managedscript.CreateInput{Name: "Read-only fixture", Draft: managedscript.Draft{
		Interpreter: "zsh", Body: ":", ExecutionContext: managedscript.ContextRoot, TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := library.RunNow(ctx, f.owner, script.ID, []string{f.deviceID}, 1); err != nil {
		t.Fatal(err)
	}
	const scripts = deviceauthv2.ManagedScriptsReaderCapabilityV2
	legacy := f.session(t, "scripts-v2", deviceauthv2.ReaderCapabilityCandidateSchemaIDV4, []string{scripts})
	readers := []string{deviceauthv2.LocalHomebrewWritesReaderCapabilityV1, scripts}
	modern := f.session(t, "scripts-v9", deviceauthv2.ReaderCapabilityCandidateSchemaIDV6, readers)
	readiness.bearer = legacy
	inspection := readiness.expect(t, map[string]string{"operation": "inspect"}, map[string]string{"state": "pending"}, true)
	publication := uuid.NewString()
	readiness.expect(t, map[string]string{"operation": "acknowledge", "inspectionId": inspection, "publicationId": publication},
		map[string]string{"state": "eligible", "publicationId": publication}, false)

	for _, tc := range []struct{ name, token string }{{"v2", legacy}, {"v9", modern}} {
		t.Run(tc.name, func(t *testing.T) {
			fetch := func() []byte {
				t.Helper()
				req := httptest.NewRequest(http.MethodGet, "/agent/v1/policy/effective", nil)
				req.Header.Set("Authorization", "Bearer "+tc.token)
				response := httptest.NewRecorder()
				f.router.ServeHTTP(response, req)
				if response.Code != http.StatusOK {
					t.Fatalf("effective policy status = %d, want 200", response.Code)
				}
				return response.Body.Bytes()
			}
			raw := fetch()
			var body struct{ Payload map[string]json.RawMessage }
			if json.Unmarshal(raw, &body) != nil || body.Payload["managedScripts"] != nil {
				t.Fatal("expected ordinary policy without a script grant")
			}
			var required []string
			if tc.name == "v2" {
				bundle, err := protocol.DecodeEffectivePolicyTransportV2(raw)
				if err != nil || len(bundle.Signatures) != 1 {
					t.Fatalf("expected signed v2 policy: %v", err)
				}
				required = bundle.Payload.Formulae.Required
			} else {
				bundle, err := protocol.DecodeEffectivePolicyTransportV9(raw, readers)
				if err != nil || len(bundle.Signatures) != 1 {
					t.Fatalf("expected signed v9 policy: %v", err)
				}
				required = bundle.Payload.Formulae.Required
			}
			if len(required) != 1 || required[0] != "homebrew/core/git" || !bytes.Equal(raw, fetch()) {
				t.Fatal("ordinary package terms or cached policy changed")
			}
			var pending, grants int
			if err := app.QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_script_run_requests WHERE device_id=$1 AND completed_at IS NULL AND expires_at>clock_timestamp()),
				(SELECT count(*) FROM managed_script_issuances WHERE device_id=$1)`, f.deviceID).Scan(&pending, &grants); err != nil || pending != 1 || grants != 0 {
				t.Fatalf("pending=%d grants=%d, want 1 and 0: %v", pending, grants, err)
			}
		})
	}
}
