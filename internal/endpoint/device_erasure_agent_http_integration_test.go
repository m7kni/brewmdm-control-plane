package endpoint_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestDeviceErasureHTTPAgentPermissionAndAudit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, _ := seedFirstOIDCHTTPActor(t, fixture, "owner")
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	tokens = tokens.EnableReadScopes()
	mint := func(scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		credential, err := tokens.Mint(ctx, auth.Session{
			UserID: owner.userID.String(), ID: owner.sessionID.String(), Scope: auth.GeneralSession,
		}, apitoken.MintInput{Name: "erasure test " + string(scope), Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatalf("mint synthetic credential with %s: %v", scope, err)
		}
		return credential
	}
	operations, readOnly := mint(apitoken.AgentOperations), mint(apitoken.FleetRead)
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, owner.sessionID); err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewStore(pool)
	erasure := device.NewErasureService(pool, audit.NewPostgresAppender())
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: erasureHTTPReady{}, OIDCSessionAuthority: true,
		APITokens: &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: erasureHTTPTestOrigin},
		DeviceErasure: &httpapi.DeviceErasureRoutesConfig{
			Sessions: sessions, Service: erasure, ExpectedOrigin: erasureHTTPTestOrigin,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const name = "Synthetic retired endpoint"
	const serial = "SYNTHETIC-SERIAL"
	target, other := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{target, other} {
		if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
			(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at)
			VALUES ($1,$2,'macos','/opt/homebrew','test','revoked',$3,statement_timestamp(),statement_timestamp())`, id, name, owner.userID); err != nil {
			t.Fatalf("seed revoked fixture endpoint: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `WITH observation AS (
		INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
		VALUES ($1,$2,statement_timestamp(),statement_timestamp(),$3,jsonb_build_object('hardware',jsonb_build_object('serialNumber',$4::text)))
		RETURNING id,device_id,collected_at,accepted_at
	)
	INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)
	SELECT device_id,id,collected_at,accepted_at FROM observation`, uuid.New(), target, fixedDigest(0x48), serial); err != nil {
		t.Fatalf("seed synthetic serial fact: %v", err)
	}

	post := func(credential apitoken.Minted, id uuid.UUID, confirmation string, status int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+id.String()+"/erase", strings.NewReader(confirmation))
		r.Header.Set("Authorization", "Bearer "+credential.Secret)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("erase with synthetic %s credential: status=%d, want %d; body=%s", credential.Token.Name, w.Code, status, w.Body.String())
		}
	}
	const confirmation = `{"confirmDeviceName":"` + name + `"}`
	post(operations, target, confirmation, http.StatusOK)
	post(readOnly, other, confirmation, http.StatusForbidden)
	post(operations, other, `{"confirmDeviceName":"Wrong name"}`, http.StatusConflict)

	// Separate actual bearer admission from the write to model loss of authority
	// while a request is in flight, without racing two database transactions.
	admission, err := tokens.AdmitAgent(ctx, operations.Secret, "POST /api/v1/devices/{deviceId}/erase")
	if err != nil {
		t.Fatalf("admit synthetic credential before demotion: %v", err)
	}
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner.userID); err != nil {
		t.Fatal(err)
	}
	post(operations, other, confirmation, http.StatusForbidden)
	admittedCtx := auth.WithAdmittedAgent(ctx, auth.Session{
		UserID:     admission.MintedByUserID,
		AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admission.TokenID), UseID: admission.UseID},
	})
	if _, err := erasure.Erase(admittedCtx, device.ErasureRequest{
		UserID: admission.MintedByUserID, DeviceID: other.String(), ConfirmDeviceName: name,
	}); !errors.Is(err, device.ErrDeviceErasureForbidden) {
		t.Fatalf("already-admitted credential after issuer demotion: %v, want forbidden", err)
	}

	var erased, remaining, factRemains bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM managed_endpoints WHERE id=$1),
		EXISTS (SELECT 1 FROM managed_endpoints WHERE id=$2 AND status='revoked' AND name=$3),
		EXISTS (SELECT 1 FROM device_fact_observations WHERE device_id=$1)`, target, other, name).Scan(&erased, &remaining, &factRemains); err != nil {
		t.Fatal(err)
	}
	if !erased || !remaining || factRemains {
		t.Fatalf("synthetic fixture state: erased=%t other retained=%t erased fact retained=%t", erased, remaining, factRemains)
	}
	if got := erasedEvents(t, fixture); got != 1 {
		t.Fatalf("device.erased events = %d, want one", got)
	}
	var attributed bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM audit_events AS event
		JOIN api_agent_domain_events AS link ON link.event_id=event.id
		JOIN api_token_audit_events AS token_use ON token_use.id=link.use_event_id
		WHERE event.event_type='device.erased' AND event.subject_id=$1 AND event.actor_user_id=$2
		AND event.data=jsonb_build_object('schemaVersion',1,'serialNumber',$3::text)
		AND token_use.operation='use' AND token_use.actor_user_id=$2 AND token_use.actor_token_id=$4
		AND token_use.request_operation='POST /api/v1/devices/{deviceId}/erase'
	)`, target, owner.userID, serial, operations.Token.ID).Scan(&attributed); err != nil {
		t.Fatal(err)
	}
	if !attributed {
		t.Fatal("erasure audit does not record the exact synthetic target, serial, issuer and credential use")
	}
}

func TestDeviceErasureHTTPAgentAdmitsAdminAndSurvivingOwnerToAdmin(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, connectionID := seedFirstOIDCHTTPActor(t, fixture, "owner")
	admin := seedSiblingOIDCHTTPActor(t, fixture, connectionID, "admin")
	demoted := seedSiblingOIDCHTTPActor(t, fixture, connectionID, "owner")
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	mintAgent := func(actor erasureHTTPActor, name string) apitoken.Minted {
		t.Helper()
		credential, err := tokens.Mint(ctx, auth.Session{
			UserID: actor.userID.String(), ID: actor.sessionID.String(), Scope: auth.GeneralSession,
		}, apitoken.MintInput{Name: name, Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatalf("mint agent credential %s: %v", name, err)
		}
		return credential
	}
	adminCred := mintAgent(admin, "admin-erasure-agent")
	survivingCred := mintAgent(demoted, "owner-to-admin-erasure-agent")
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, demoted.userID); err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewStore(pool)
	erasure := device.NewErasureService(pool, audit.NewPostgresAppender())
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: erasureHTTPReady{}, OIDCSessionAuthority: true,
		APITokens: &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: erasureHTTPTestOrigin},
		DeviceErasure: &httpapi.DeviceErasureRoutesConfig{
			Sessions: sessions, Service: erasure, ExpectedOrigin: erasureHTTPTestOrigin,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const name = "Synthetic retired endpoint"
	const confirmation = `{"confirmDeviceName":"` + name + `"}`
	adminTarget, survivingTarget, operatorTarget := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{adminTarget, survivingTarget, operatorTarget} {
		if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
			(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at)
			VALUES ($1,$2,'macos','/opt/homebrew','test','revoked',$3,statement_timestamp(),statement_timestamp())`, id, name, owner.userID); err != nil {
			t.Fatalf("seed revoked fixture endpoint: %v", err)
		}
	}

	post := func(credential apitoken.Minted, id uuid.UUID, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+id.String()+"/erase", strings.NewReader(confirmation))
		r.Header.Set("Authorization", "Bearer "+credential.Secret)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("erase with %s: status=%d, want %d; body=%s", credential.Token.Name, w.Code, want, w.Body.String())
		}
	}

	// Both an Admin-issued credential and a surviving Owner -> Admin credential
	// are admitted for device erasure (declared AdministrativePresets()).
	post(adminCred, adminTarget, http.StatusOK)
	post(survivingCred, survivingTarget, http.StatusOK)

	// Losing both Owner and Admin refuses erasure.
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, demoted.userID); err != nil {
		t.Fatal(err)
	}
	post(survivingCred, operatorTarget, http.StatusForbidden)
}
