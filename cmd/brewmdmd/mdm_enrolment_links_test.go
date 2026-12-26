package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func seedConsoleRole(t *testing.T, pool *pgxpool.Pool, role, subject string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := pool.Exec(t.Context(), insertFixtureAssignment, id, role); err != nil {
		t.Fatal(err)
	}
	linked, err := pool.Exec(t.Context(), `INSERT INTO oidc_identities(connection_id,issuer,subject,user_id) SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active'`, subject, id)
	if err != nil || linked.RowsAffected() != 1 {
		t.Fatalf("link synthetic account to active issuer: %v", err)
	}
	return id
}

func TestMDMEnrolmentLinksProduction(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	provider := newFixtureIdentityProvider(t)
	provider.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	environment := servingEnvironment(provider.server.URL)
	process, _, err := loadServingConfiguration(environmentLookup(environment))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	// Use the same synthetic wrapping key and version as the serving console.
	// Preparing custody with a different key fails before the route is reached.
	material := process.DEKWrappingKey()
	defer clear(material)
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: process.DEKWrappingKeyVersion, Material: material})
	must(err)
	var instance uuid.UUID
	must(pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance))
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), wrapping, rand.Reader)
	must(err)
	must(envelope.Prepare(ctx))
	factory, err := brewcrypto.NewTxCipherFactory(instance.String(), wrapping)
	must(err)
	directory := filepath.Join(t.TempDir(), "hierarchy")
	must(enrol.BootstrapHierarchy(directory))
	const deviceOrigin = "https://devices.synthetic.invalid"
	process.MDM = &config.MDMConfig{AssetOrigin: "https://assets.example.test", SCEPCASecretReference: filepath.Join(directory, "runtime.json"), SCEPCASecretVersion: "1", DeviceOrigin: deviceOrigin}
	preparation, err := newMDMPreparations(process, pool, factory)
	must(err)
	mdmRoutes, err := newMDMRuntime(process, pool, envelope, preparation.core, preparation.credentials, preparation.escrow, preparation.verifier, nil)
	must(err)
	lifecycle, err := newMDMEnrolmentLifecycleRuntime(process, pool, envelope, auth.NewStore(pool), mdmRoutes, preparation.core)
	must(err)
	var logs bytes.Buffer
	var routes httpapi.RouterConfig
	console := startFirstOwnerConsole(ctx, t, harness, provider, environment, func(config *httpapi.RouterConfig) {
		lifecycle.Sessions = config.BrowserSessions
		config.MDMEnrolmentLifecycle = lifecycle
		config.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		routes = *config
	})
	servingProcess := servingOriginFixtureConfig(t, harness.MigrationPool(), deviceOrigin)
	server, _, err := bindAndAssembleServingServer(ctx, servingProcess, pool, routes, console.waveFour.oidcOnlyServices, servingPortalSources{
		profiles: servingPortalProfiles(lifecycle),
	}, nil)
	must(err)
	console.handler = server.Handler

	console.signIn(oidcOnlySubject)
	const staff, reader = "fixture-link-admin", "fixture-link-auditor"
	adminID := seedConsoleRole(t, pool, "admin", staff)
	seedConsoleRole(t, pool, "auditor", reader)
	admin, auditor := console.signIn(staff), console.signIn(reader)
	const managePath = "/api/v1/mdm/enrolment-links"
	const downloadPath = "/api/v1/user-enrolment/link-profile"
	const key = "synthetic-issue-idempotency"
	post := func(account consoleAccount, path, key, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", firstOwnerOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Idempotency-Key", key)
		if account.session != nil {
			r.AddCookie(account.session)
		}
		if account.csrf != nil {
			r.Header.Set("X-CSRF-Token", account.csrf.Value)
			r.AddCookie(account.csrf)
		}
		return console.record(r)
	}
	download := func(token, origin, site string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+downloadPath, strings.NewReader(url.Values{"token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", site)
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		return console.record(r)
	}
	dbTime := func() time.Time {
		t.Helper()
		var now time.Time
		must(pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now))
		return now
	}
	challenges := func() int {
		t.Helper()
		var count int
		must(pool.QueryRow(ctx, `SELECT count(*) FROM mdm_scep_challenges`).Scan(&count))
		return count
	}
	closed := func(response *httptest.ResponseRecorder, result string) {
		t.Helper()
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/enrol?invitation="+result || response.Header().Get("Cache-Control") != "no-store" || response.Body.Len() != 0 {
			t.Fatalf("download = %d, expected non-secret %s outcome", response.Code, result)
		}
	}

	initial := challenges()
	expires := dbTime().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)
	ios := `{"platform":"iOS","expiresAt":"` + expires + `","maxUses":1}`
	mac := `{"platform":"macOS","expiresAt":"` + expires + `","requireSignIn":true}`
	type creation struct {
		Link struct {
			ID        uuid.UUID `json:"id"`
			CreatedBy uuid.UUID `json:"createdBy"`
		} `json:"link"`
		ShareURL *string `json:"shareUrl"`
	}
	create := func(key, body string) (uuid.UUID, string) {
		t.Helper()
		response := post(admin, managePath, key, body)
		var result creation
		if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
			result.Link.ID == uuid.Nil || result.Link.CreatedBy != adminID || result.ShareURL == nil {
			t.Fatalf("ordinary Admin could not create an uncached link: status=%d", response.Code)
		}
		address, err := url.Parse(*result.ShareURL)
		must(err)
		token, ok := strings.CutPrefix(address.Fragment, "link=")
		if !ok || token == "" || address.Path != "/enrol" || address.Scheme+"://"+address.Host != firstOwnerOrigin || address.RawQuery != "" {
			t.Fatal("invitation bearer was not confined to a canonical browser fragment")
		}
		return result.Link.ID, token
	}
	// Also the red-proof boundary: no link tables or push identity used before
	// the ordinary Admin's POST gets a route response.
	id, token := create(key, ios)
	if challenges() != initial {
		t.Fatal("creating the link minted a challenge before any device opened it")
	}
	for _, request := range []struct {
		actor      consoleAccount
		path, body string
		want       int
	}{
		{auditor, managePath, ios, http.StatusForbidden},
		{consoleAccount{session: admin.session}, managePath, ios, http.StatusUnauthorized},
		{auditor, "/api/v1/mdm/enrolment-profiles", `{"platform":"iOS"}`, http.StatusForbidden},
		{admin, managePath, mac, http.StatusConflict},
	} {
		if r := post(request.actor, request.path, key, request.body); r.Code != request.want {
			t.Fatalf("POST %s = %d, want %d", request.path, r.Code, request.want)
		}
	}
	var replay creation
	response := post(admin, managePath, key, ios)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &replay) != nil || replay.Link.ID != id || replay.ShareURL != nil || strings.Contains(response.Body.String(), token) {
		t.Fatal("exact creation replay disclosed a bearer or changed the link")
	}
	response = console.browserRequest(admin, http.MethodGet, managePath, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), id.String()) || strings.Contains(response.Body.String(), token) {
		t.Fatalf("management list missing link metadata or disclosing bearer: %d", response.Code)
	}
	if response = console.browserRequest(auditor, http.MethodGet, managePath, ""); response.Code != http.StatusForbidden {
		t.Fatalf("Auditor list = %d, want 403", response.Code)
	}
	if response = download(token, "null", "cross-site"); response.Code != http.StatusBadRequest {
		t.Fatalf("cross-site native form = %d, want 400", response.Code)
	}

	// Materialise a real test push identity for the serving profile signer.
	authority := mdmRoutes.SCEP.(*mdmSCEPHandler).authority
	const topic = "com.apple.mgmt.synthetic-link-runtime"
	pushKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	pushKeyDER, err := x509.MarshalPKCS8PrivateKey(pushKey)
	must(err)
	defer clear(pushKeyDER)
	now := dbTime()
	pushCert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic push", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	pushCertDER, err := x509.CreateCertificate(rand.Reader, pushCert, authority.Certificate, &pushKey.PublicKey, authority.Key)
	must(err)
	custody, err := onboarding.NewPostgresCustody(pool, envelope)
	must(err)
	must(custody.ImportExisting(ctx, pushKeyDER, pushCertDER, topic, "synthetic account"))

	verify := func(result *httptest.ResponseRecorder, isMac bool, opened time.Time) [32]byte {
		t.Helper()
		if result.Code != http.StatusOK || result.Header().Get("Content-Type") != "application/x-apple-aspen-config" ||
			result.Header().Get("Cache-Control") != "no-store" || !strings.Contains(result.Header().Get("Content-Disposition"), ".mobileconfig") {
			t.Fatalf("OTA profile status or attachment headers: %d", result.Code)
		}
		defer clear(result.Body.Bytes())
		cms, err := pkcs7.Parse(result.Body.Bytes())
		must(err)
		roots := x509.NewCertPool()
		roots.AddCert(authority.Root)
		must(cms.VerifyWithChainAtTime(roots, opened))
		defer clear(cms.Content)
		var profile struct {
			PayloadContent []struct {
				PayloadType        string
				ServerURL          string
				CheckInURL         string
				AccessRights       int
				ServerCapabilities []string
				PayloadContent     struct{ Challenge, URL string }
			}
		}
		must(plist.Unmarshal(cms.Content, &profile))
		var challenge string
		var foundMDM bool
		for _, payload := range profile.PayloadContent {
			switch payload.PayloadType {
			case "com.apple.security.scep":
				challenge = payload.PayloadContent.Challenge
				if payload.PayloadContent.URL != deviceOrigin+"/mdm/v1/scep" {
					t.Fatal("incorrect device SCEP origin")
				}
			case "com.apple.mdm":
				foundMDM = true
				wantCapabilities := []string{"com.apple.mdm.token"}
				if isMac {
					wantCapabilities = []string{"com.apple.mdm.bootstraptoken", "com.apple.mdm.per-user-connections"}
				}
				if payload.ServerURL != deviceOrigin+"/mdm/v1/connect" || payload.CheckInURL != deviceOrigin+"/mdm/v1/checkin" ||
					!slices.Equal(payload.ServerCapabilities, wantCapabilities) || payload.AccessRights != enrol.AccessRights {
					t.Fatal("incorrect OTA profile variant, device origin or issued rights")
				}
			}
		}
		if !foundMDM || challenge == "" {
			t.Fatal("no MDM payload or SCEP challenge")
		}
		digest := sha256.Sum256([]byte(challenge))
		var issued, expiry time.Time
		var rights int
		must(pool.QueryRow(ctx, `SELECT rights.issued_at, challenge.expires_at, rights.rights_mask FROM mdm_issued_profile_rights rights JOIN mdm_scep_challenges challenge ON challenge.digest=rights.challenge_sha256 WHERE challenge.digest=$1`, digest[:]).Scan(&issued, &expiry, &rights))
		if issued.Before(opened) || expiry.Sub(issued) != 15*time.Minute || rights != enrol.AccessRights || strings.Contains(logs.String(), challenge) {
			t.Fatal("challenge was not freshly issued with the normal lifetime and rights, or it reached logs")
		}
		return digest
	}

	opened := dbTime()
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- download(token, "null", "same-origin") }()
	}
	accepted, denied := <-results, <-results
	if denied.Code == http.StatusOK {
		accepted, denied = denied, accepted
	}
	iosChallenge := verify(accepted, false, opened)
	closed(denied, "closed")
	closed(download(token, firstOwnerOrigin, "same-origin"), "closed")
	if challenges() != initial+1 {
		t.Fatal("one-use link replay reserved another challenge")
	}

	macID, macToken := create("synthetic-signed-link-key", mac)
	closed(download(macToken, firstOwnerOrigin, "same-origin", admin.session), "sign-in")
	linkPortalFixtureAccount(t, pool)
	portal := fixtureCookie(t, portalFixtureSignIn(console), oidc.EnrolmentSessionCookie)
	opened = dbTime()
	firstMac := verify(download(macToken, "null", "same-origin", portal), true, opened)
	opened = dbTime()
	secondMac := verify(download(macToken, firstOwnerOrigin, "same-origin", portal), true, opened)
	if firstMac == secondMac || firstMac == iosChallenge {
		t.Fatal("downloads shared a challenge")
	}
	// Signing in to redeem an invitation must leave the separate personal
	// offer unused. Prove that offer uses the serving signer, not a stub.
	const profilePath = "/api/v1/user-enrolment/profile"
	account := consoleAccount{session: portal}
	opened = dbTime()
	personal := verify(console.browserRequest(account, http.MethodPost, profilePath, ""), true, opened)
	if personal == firstMac || personal == secondMac || personal == iosChallenge {
		t.Fatal("the personal profile reused an invitation challenge")
	}
	var attributable bool
	must(pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM user_enrolment_sign_ins AS sign_in
		JOIN oidc_identities AS identity ON identity.id = sign_in.oidc_identity_id AND identity.user_id = sign_in.user_id
		JOIN users AS person ON person.id = sign_in.user_id
		WHERE sign_in.profile_challenge_sha256 = $1 AND identity.subject = $2 AND NOT EXISTS (SELECT FROM access_assignments WHERE user_id=person.id)
	)`, personal[:], portalFixtureSubject).Scan(&attributable))
	if !attributable {
		t.Fatal("the personal profile challenge is not bound to the roleless person")
	}
	if response := console.browserRequest(account, http.MethodPost, profilePath, ""); response.Code != http.StatusConflict || response.Header().Get("Content-Disposition") != "" {
		t.Fatalf("personal profile replay = %d, want 409 without an attachment", response.Code)
	}

	_, err = harness.AdminPool().Exec(ctx, `UPDATE users SET state='disabled', disabled_at=clock_timestamp() WHERE id=(SELECT user_id FROM oidc_identities WHERE subject=$1)`, portalFixtureSubject)
	must(err)
	closed(download(macToken, firstOwnerOrigin, "same-origin", portal), "refused")
	path := managePath + "/" + macID.String() + "/revoke"
	if response := post(auditor, path, key, "{}"); response.Code != http.StatusForbidden {
		t.Fatalf("Auditor revoke = %d, want 403", response.Code)
	}
	for range 2 {
		if response := post(admin, path, key, "{}"); response.Code != http.StatusNoContent {
			t.Fatalf("Admin revoke or retry = %d, want 204", response.Code)
		}
	}
	closed(download(macToken, firstOwnerOrigin, "same-origin", portal), "closed")
	expiredID, expiredToken := create("synthetic-link-expiry-key", ios)
	_, err = harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolment_links SET created_at=clock_timestamp()-interval '2 hours', expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expiredID)
	must(err)
	closed(download(expiredToken, firstOwnerOrigin, "same-origin"), "closed")
	if challenges() != initial+4 {
		t.Fatal("a refused download created a challenge")
	}

	// The same Admin can issue a profile directly once push custody is ready.
	issued := post(admin, "/api/v1/mdm/enrolment-profiles", "synthetic-profile-issue", `{"platform":"iOS"}`)
	var profileIssue struct {
		Receipt struct {
			Actor uuid.UUID `json:"issuedByOwnerUserId"`
		} `json:"receipt"`
	}
	if issued.Code != http.StatusCreated || json.Unmarshal(issued.Body.Bytes(), &profileIssue) != nil || profileIssue.Receipt.Actor != adminID || challenges() != initial+5 {
		t.Fatalf("direct Admin profile issue did not record the issuer and challenge: HTTP %d", issued.Code)
	}

	var anonymous, signedIn, revoked, unsafe int
	must(pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE event_type='mdm.enrolment-link.used' AND subject_id=$1 AND actor_user_id IS NULL),
		count(*) FILTER (WHERE event_type='mdm.enrolment-link.used' AND subject_id=$2 AND actor_user_id=(SELECT user_id FROM oidc_identities WHERE subject=$3)),
		count(*) FILTER (WHERE event_type='mdm.enrolment-link.revoked' AND subject_id=$2 AND actor_user_id=$4),
		count(*) FILTER (WHERE data <> '{"schemaVersion":1}'::jsonb)
		FROM audit_events WHERE event_type LIKE 'mdm.enrolment-link.%'`, id, macID, portalFixtureSubject, adminID).Scan(&anonymous, &signedIn, &revoked, &unsafe))
	if anonymous != 1 || signedIn != 2 || revoked != 1 || unsafe != 0 {
		t.Fatalf("incorrect redacted audit counts: anonymous=%d signed-in=%d revoke=%d malformed=%d", anonymous, signedIn, revoked, unsafe)
	}
	if !strings.Contains(logs.String(), downloadPath) {
		t.Fatal("request logger did not observe the redemption route")
	}
	for _, bearer := range []string{token, macToken, expiredToken} {
		if strings.Contains(logs.String(), bearer) {
			t.Fatal("logs captured an invitation bearer")
		}
	}
}
