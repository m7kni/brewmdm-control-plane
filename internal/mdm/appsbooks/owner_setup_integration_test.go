package appsbooks

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestOwnerSetupRegistersExactDedicatedLocationAndRefreshesCatalogue(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	const locationUID = "dedicated-fixture"
	const assetID = "321654"
	var claim *MdmInfo
	claims, reads := 0, 0
	var beforeClaim, afterClaim func()
	providerUnavailable := false
	providerSlow := false
	runtimeExpiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	token := []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":"fixture-private","expDate":"` + runtimeExpiry + `"}`)))
	renewed := []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":"different-fixture","expDate":"` + runtimeExpiry + `"}`)))
	config := bytes.Replace(fixture(t, "service-config.json"), []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	response := func(value any) *http.Response {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}
	}
	transport := roundTrip(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "vpp.itunes.apple.com" || request.URL.Scheme != "https" {
			t.Fatal("unexpected Apps and Books host")
		}
		if request.URL.Path == "/mdm/v2/service/config" {
			if request.Header.Get("Authorization") != "" || request.Method != http.MethodGet {
				t.Fatal("service config received credential")
			}
			if beforeClaim != nil {
				beforeClaim()
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(config))}, nil
		}
		if authorization := request.Header.Get("Authorization"); authorization != "Bearer "+string(token) &&
			(request.Method != http.MethodGet || request.URL.Path != "/mdm/v2/client/config" || authorization != "Bearer "+string(renewed)) {
			t.Fatal("not the exact encoded location token")
		}
		switch request.URL.Path {
		case "/mdm/v2/client/config":
			if request.Method == http.MethodPost {
				if claim != nil {
					t.Fatal("an existing claim must not be rewritten")
				}
				var body struct {
					MdmInfo *MdmInfo `json:"mdmInfo"`
				}
				decoder := json.NewDecoder(request.Body)
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&body); err != nil || body.MdmInfo == nil || !body.MdmInfo.valid() {
					t.Fatal("expected only an exact ownership assertion")
				}
				claim, claims = body.MdmInfo, claims+1
				if afterClaim != nil {
					afterClaim()
				}
			}
			return response(map[string]any{"uId": locationUID, "locationName": "Fixture Campus", "mdmInfo": claim, "tokenExpirationDate": runtimeExpiry}), nil
		case "/mdm/v2/assets":
			reads++
			if providerSlow {
				<-request.Context().Done()
				return nil, request.Context().Err()
			}
			if providerUnavailable {
				return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}
			if request.Method != http.MethodGet || request.URL.RawQuery != "pageIndex=0&unlimited=true" || claim == nil {
				t.Fatal("catalogue refresh lacked owned, bounded asset read")
			}
			return response(map[string]any{"uId": locationUID, "mdmInfo": claim, "currentPageIndex": 0, "totalPages": 1, "size": 1, "versionId": "fixture-assets", "unlimitedAssets": []any{map[string]any{"adamId": assetID, "pricingParam": "STDQ", "productType": "App", "deviceAssignable": true, "supportedPlatforms": []string{"iOS"}}}}), nil
		default:
			t.Fatal("unexpected Apps and Books path")
			return nil, ErrUpstream
		}
	})

	setup, err := NewOwnerSetup(f.c.config, transport, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: token, ExpectedLibraryUID: "unrelated-fixture"}); !errors.Is(err, ErrOwnership) || claims != 0 {
		t.Fatalf("a different location was not refused: %v, %d claims", err, claims)
	}
	agentTokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	agent := func(name string) (context.Context, auth.Session, string) {
		t.Helper()
		minted, err := agentTokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: name, Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		actor, err := agentTokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/apps-catalogue/locations")
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{
			TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate,
		}}
		return auth.WithAdmittedAgent(f.ctx, session), session, actor.TokenID
	}
	deniedCtx, deniedSession, deniedID := agent("revoked before claim admission")
	beforeClaim = func() {
		if err := agentTokens.Revoke(f.ctx, f.session, deniedID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := setup.Register(deniedCtx, deniedSession, RegistrationInput{ContentToken: token}); !errors.Is(err, ErrCustodyForbidden) || claims != 0 {
		t.Fatalf("revocation before admission permitted an Apple claim: %v, claims=%d", err, claims)
	}
	beforeClaim = nil
	invalidatedCtx, invalidatedSession, invalidatedID := agent("revoked while claiming")
	afterClaim = func() {
		var admitted bool
		err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS (
			SELECT 1 FROM mdm_apps_books_registration_dispatches
			WHERE agent_use_id=$1 AND actor_user_id=$2 AND operation='claim' AND provider_verified_at IS NULL)`,
			invalidatedSession.AgentGrant.UseID, uuid.MustParse(invalidatedSession.UserID)).Scan(&admitted)
		if err != nil || !admitted {
			t.Fatalf("Apple write lacked a committed claim admission: %v", err)
		}

		if err := agentTokens.Revoke(f.ctx, f.session, invalidatedID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := setup.Register(invalidatedCtx, invalidatedSession, RegistrationInput{ContentToken: token}); !errors.Is(err, ErrCustodyForbidden) || !errors.Is(err, ErrRegistrationIncomplete) || claims != 1 || reads != 0 {
		t.Fatalf("suspending stale authority at the external/local boundary: %v, claims=%d, reads=%d", err, claims, reads)
	}
	var units int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_units WHERE library_uid=$1`, locationUID).Scan(&units); err != nil || units != 0 {
		t.Fatal("revoked agent committed a local library")
	}

	resumeCtx, resumeSession, _ := agent("recover exact owned setup")
	var pending bool
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS (
		SELECT 1 FROM mdm_apps_books_registration_dispatches
		WHERE agent_use_id=$1 AND provider_verified_at IS NOT NULL AND activated_at IS NULL)`,
		invalidatedSession.AgentGrant.UseID).Scan(&pending)
	if err != nil || !pending {
		t.Fatalf("verified incomplete registration was not retained: %v", err)
	}
	if _, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: renewed}); !errors.Is(err, ErrConflict) || claims != 1 || reads != 0 {
		t.Fatalf("different token recovered an incomplete registration: %v", err)
	}
	receipt, err := setup.Register(resumeCtx, resumeSession, RegistrationInput{ContentToken: token})
	if err != nil || receipt.LibraryUID != locationUID || receipt.AssetRefresh != "recorded" || claims != 1 || reads != 1 {
		t.Fatalf("registration result: %v, claims=%d, reads=%d", err, claims, reads)
	}
	locations, err := setup.Locations(f.ctx, f.session)
	if err != nil || len(locations.Locations) != 1 || locations.Locations[0].LibraryUID != locationUID || locations.Locations[0].DisplayName != "Fixture Campus" {
		t.Fatalf("registration did not default to the Apple location name: %+v, %v", locations, err)
	}
	var activated bool
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS (
		SELECT 1 FROM mdm_apps_books_registration_dispatches
		WHERE agent_use_id=$1 AND unit_id=$2 AND operation='verify' AND activated_at IS NOT NULL)`,
		resumeSession.AgentGrant.UseID, uuid.MustParse(receipt.UnitID)).Scan(&activated)
	if err != nil || !activated {
		t.Fatalf("resumed registration lacked an activation receipt: %v", err)
	}
	var resourceID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, resumeSession.AgentGrant.UseID).Scan(&resourceID); err != nil || resourceID != receipt.UnitID {
		t.Fatal("committed library lacked its exact agent-use linkage")
	}
	replay, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: token})
	if err != nil || replay != receipt || claims != 1 || reads != 2 {
		t.Fatalf("retry result: %v, claims=%d, reads=%d", err, claims, reads)
	}
	if _, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: renewed}); !errors.Is(err, ErrConflict) || claims != 1 || reads != 2 {
		t.Fatalf("initial registration silently accepted token replacement: %v", err)
	}
	var version uuid.UUID
	unitID := uuid.MustParse(receipt.UnitID)
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT credential_version FROM mdm_apps_books_custody_heads WHERE unit_id=$1`, unitID).Scan(&version); err != nil {
		t.Fatal(err)
	}
	interrupted, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := setup.requireMatchingToken(interrupted, unitID, version, token); !errors.Is(err, ErrCustody) {
		t.Fatalf("unavailable custody was reported as a token mismatch: %v", err)
	}
	var encrypted []byte
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT r.sealed FROM mdm_apps_books_custody_heads h JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version WHERE h.unit_id=$1`, receipt.UnitID).Scan(&encrypted); err != nil || bytes.Contains(encrypted, token) || len(encrypted) == 0 {
		t.Fatal("missing or unprotected active custody")
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := NewCatalogueService(f.h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	providerUnavailable = true
	if err := setup.Reconcile(f.ctx); err != nil || reads != 3 {
		t.Fatalf("provider unavailability terminated refresh: %v, reads=%d", err, reads)
	}
	beforeTimeout, err := catalogue.Read(f.ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	var priorAttempt time.Time
	for _, lib := range beforeTimeout.Libraries {
		if lib.UnitID == receipt.UnitID && lib.Asset.LatestAttempt != nil {
			priorAttempt = lib.Asset.LatestAttempt.At
		}
	}
	providerSlow = true
	setup.custody.bounds.RequestSeconds = 1
	if err := setup.Reconcile(f.ctx); err != nil || reads != 4 {
		t.Fatalf("timed-out provider read starved a reconciliation: %v, reads=%d", err, reads)
	}
	view, err := catalogue.Read(f.ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	for _, lib := range view.Libraries {
		if lib.UnitID != receipt.UnitID {
			continue
		}
		if lib.Asset.LatestAttempt == nil || lib.Asset.LatestAttempt.Outcome != CatalogueAttemptUnavailable || !lib.Asset.LatestAttempt.At.After(priorAttempt) {
			t.Fatal("expected a separate provider-unavailable attempt")
		}
		if lib.Asset.Coverage != "partial" || lib.Asset.Snapshot == nil || len(lib.Asset.Snapshot.Rows) != 1 || lib.Asset.Snapshot.Rows[0].AdamID != assetID || !lib.Asset.Snapshot.Rows[0].Licences.Unlimited {
			t.Fatal("unexpected catalogue readback")
		}
		raw, err := json.Marshal(view)
		if err != nil || strings.Contains(string(raw), "fixture-private") || strings.Contains(string(raw), string(token)) {
			t.Fatal("catalogue readback exposed credential data")
		}
		return
	}
	t.Fatal("registered library was missing from catalogue readback")
}

// Owner decision P4 (#1550): registration is the live Apps and Books token
// upload, so every admission on its path keeps the step-up. With a
// proof a day old nothing reaches Apple or the database, and a proof that ages
// between two admissions stops the next one.
func TestOwnerSetupRegistrationKeepsStepUp(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	const locationUID = "step-up-fixture"
	expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	token := []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":"step-up-private","expDate":"` + expiry + `"}`)))
	config := bytes.Replace(fixture(t, "service-config.json"), []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	proof := func(age string) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-$2::interval WHERE id=$1`, f.session.ID, age); err != nil {
			t.Fatal(err)
		}
	}
	var claim *MdmInfo
	calls, claims := 0, 0
	var beforeClaim, afterClaim func()
	setup, err := NewOwnerSetup(f.c.config, roundTrip(func(request *http.Request) (*http.Response, error) {
		calls++
		respond := func(raw []byte) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		}
		body := map[string]any{"uId": locationUID, "locationName": "Fixture Campus", "tokenExpirationDate": expiry}
		switch request.URL.Path {
		case "/mdm/v2/service/config":
			if beforeClaim != nil {
				beforeClaim()
			}
			return respond(config)
		case "/mdm/v2/client/config":
			if request.Method == http.MethodPost {
				var posted struct {
					MdmInfo *MdmInfo `json:"mdmInfo"`
				}
				if err := json.NewDecoder(request.Body).Decode(&posted); err != nil {
					t.Fatal(err)
				}
				claim, claims = posted.MdmInfo, claims+1
				if afterClaim != nil {
					afterClaim()
				}
			}
		case "/mdm/v2/assets":
			body = map[string]any{"uId": locationUID, "currentPageIndex": 0, "totalPages": 1, "size": 0, "versionId": "step-up-assets", "unlimitedAssets": []any{}}
		default:
			t.Fatalf("unexpected Apple path %s", request.URL.Path)
		}
		body["mdmInfo"] = claim
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return respond(raw)
	}), 1)
	if err != nil {
		t.Fatal(err)
	}
	rows := func() int {
		t.Helper()
		var count int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_registration_intents)+(SELECT count(*) FROM mdm_apps_books_registration_dispatches)`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	refused := func(label string, recoverIncomplete, incomplete bool) {
		t.Helper()
		ctx := auth.WithStepUpSignal(f.ctx)
		_, err := setup.Register(ctx, f.session, RegistrationInput{ContentToken: token, ExpectedLibraryUID: locationUID, RecoverIncomplete: recoverIncomplete})
		if !errors.Is(err, ErrCustodyForbidden) || !auth.StepUpRequired(ctx) || errors.Is(err, ErrRegistrationIncomplete) != incomplete {
			t.Fatalf("%s = %v, marked=%t; want a step-up refusal with incomplete=%t", label, err, auth.StepUpRequired(ctx), incomplete)
		}
	}

	proof("1 day")
	refused("aged-proof registration", false, false)
	refused("aged-proof recovery", true, false)
	if calls != 0 || rows() != 0 {
		t.Fatalf("refused registration made %d Apple calls and wrote %d rows, want none", calls, rows())
	}

	proof("0 seconds")
	beforeClaim = func() { proof("1 day") }
	refused("proof aged before claim admission", false, false)
	if claims != 0 || rows() != 0 {
		t.Fatalf("proof aged before claim admission: %d claims, %d rows, want none", claims, rows())
	}

	proof("0 seconds")
	beforeClaim, afterClaim = nil, func() { proof("1 day") }
	refused("proof aged before activation", false, true)
	if claims != 1 {
		t.Fatalf("proof aged before activation made %d claims, want one", claims)
	}
	var units int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_units WHERE library_uid=$1`, locationUID).Scan(&units); err != nil || units != 0 {
		t.Fatalf("proof aged before activation committed %d units (%v), want none", units, err)
	}

	proof("0 seconds")
	afterClaim = nil
	if receipt, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: token}); err != nil || receipt.LibraryUID != locationUID || claims != 1 {
		t.Fatalf("fresh-proof registration = %+v, %v with %d claims, want success on the existing claim", receipt, err, claims)
	}
	proof("1 day")
	settled := calls
	refused("aged-proof exact replay", false, false)
	if calls != settled {
		t.Fatal("aged-proof replay of an active registration reached Apple")
	}
}

func TestOwnerSetupNativeRecoveryRequiresExactProviderOwnership(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	tokenFor := func(marker string, expires time.Time) []byte {
		return []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":"` + marker + `","expDate":"` + expires.UTC().Format(time.RFC3339) + `"}`)))
	}
	for _, state := range []string{"expired", "revoked", "revoked-agent"} {
		t.Run(state, func(t *testing.T) {
			uid := "recover-" + state
			instance := f.c.config.InstanceID
			unitID := uuid.NewSHA1(instance, []byte("brewmdm.apps-books:"+uid))
			unit := Unit{ID: unitID.String(), UID: uid, MdmInfo: MdmInfo{ID: instance.String(), Name: "BrewMDM", Metadata: unitID.String()}}
			later := time.Now().Add(time.Hour)
			oldExpiry := later
			if state == "expired" {
				oldExpiry = time.Now().Add(-time.Minute)
			}
			oldToken := tokenFor("previous", oldExpiry)
			replacement := tokenFor("replacement", later)
			var foreign bool
			reads := 0
			setup, err := NewOwnerSetup(f.c.config, roundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					t.Fatal("recovery attempted an Apple write")
				}
				switch req.URL.Path {
				case "/mdm/v2/client/config":
					reads++
					if req.Header.Get("Authorization") != "Bearer "+string(replacement) {
						return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("{}"))}, nil
					}
					claim := unit.MdmInfo
					if foreign {
						claim.ID = "Microsoft-Intune"
					}
					raw, err := json.Marshal(map[string]any{"uId": uid, "locationName": "Fixture Campus", "mdmInfo": claim, "tokenExpirationDate": later.UTC().Format(time.RFC3339)})
					if err != nil {
						t.Fatal(err)
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
				case "/mdm/v2/service/config":
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(fixture(t, "service-config.json")))}, nil
				default:
					t.Fatal("unexpected Apple endpoint")
					return nil, ErrUpstream
				}
			}), limits.PageItems)
			if err != nil {
				t.Fatal(err)
			}
			recovery := RegistrationInput{ContentToken: replacement, ExpectedLibraryUID: uid, RecoverIncomplete: true}
			if _, err := setup.Register(f.ctx, f.session, recovery); !errors.Is(err, ErrConflict) {
				t.Fatalf("recovery created a registration without a prior intent: %v", err)
			}
			oldDispatch := uuid.New()
			if err := f.c.tx(f.ctx, &f.session, func(tx pgx.Tx, now time.Time) error {
				return setup.admitRegistration(f.ctx, tx, f.session, unit, unitID, oldDispatch, oldToken, oldExpiry, now.Add(-2*time.Minute), true, false)
			}); err != nil {
				t.Fatal(err)
			}
			agent := f.session
			agent.AgentGrant = &auth.AgentGrant{}
			initialReads := reads
			if _, err := setup.Register(f.ctx, agent, recovery); !errors.Is(err, ErrCustodyForbidden) || reads != initialReads {
				t.Fatalf("recovery accepted an unadmitted grant or started an Apple request: %v", err)
			}
			foreign = true
			if _, err := setup.Register(f.ctx, f.session, recovery); !errors.Is(err, ErrOwnership) {
				t.Fatalf("recovery accepted a foreign MDM binding: %v", err)
			}
			foreign = false
			if _, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: oldToken}); err == nil {
				t.Fatal("expired or revoked token completed setup")
			}
			if _, err := setup.Register(f.ctx, f.session, RegistrationInput{ContentToken: replacement}); !errors.Is(err, ErrConflict) {
				t.Fatalf("replacement lacked explicit native recovery: %v", err)
			}
			// An Owner in a browser and the Owner's credential both finish it.
			recoverCtx, recoverer, attributed := f.ctx, f.session, f.session.ID
			if state == "revoked-agent" {
				tokens, err := apitoken.NewService(f.h.ApplicationPool())
				if err != nil {
					t.Fatal(err)
				}
				minted, err := tokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: "recovery", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/apps-catalogue/locations")
				if err != nil {
					t.Fatal(err)
				}
				recoverer = auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
				recoverCtx, attributed = auth.WithAdmittedAgent(f.ctx, recoverer), actor.UseID.String()
				foreign = true
				if _, err := setup.Register(recoverCtx, recoverer, recovery); !errors.Is(err, ErrOwnership) {
					t.Fatalf("agent recovery accepted a foreign MDM binding: %v", err)
				}
				foreign = false
			}
			out, err := setup.Register(recoverCtx, recoverer, recovery)
			if err != nil || out.UnitID != unit.ID {
				t.Fatalf("native recovery failed: %+v %v", out, err)
			}
			var generation int64
			var recoveredBy uuid.UUID
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT candidate_generation,COALESCE(browser_session_id,agent_use_id) FROM mdm_apps_books_registration_dispatches
				WHERE unit_id=$1 AND recovered_candidate_sha256 IS NOT NULL AND activated_at IS NOT NULL`, unitID).Scan(&generation, &recoveredBy); err != nil || generation != 1 || recoveredBy.String() != attributed {
				t.Fatalf("native recovery lacked its exact candidate and audit association: %v", err)
			}
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_apps_books_registration_dispatches SET activated_at=NULL
				WHERE unit_id=$1 AND recovered_candidate_sha256 IS NOT NULL`, unitID); err == nil {
				t.Fatal("activated recovery receipt could be overwritten")
			}
			if _, err := setup.Register(f.ctx, f.session, recovery); !errors.Is(err, ErrConflict) {
				t.Fatalf("recovery changed an active credential: %v", err)
			}
		})
	}
}
