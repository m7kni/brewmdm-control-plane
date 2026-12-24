package userenrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

const issuer = "https://issuer.example.test"

// settingValues holds raw values by key. When a snapshot is required, the
// settings source cannot provide an individual transactional read.
type settingValues struct {
	values          map[string]string
	failing         bool
	requireSnapshot bool
	contactReads    int
}

func (settings *settingValues) Lookup(_ context.Context, key string) (json.RawMessage, bool, error) {
	if settings.failing || settings.requireSnapshot {
		return nil, false, errors.New("settings unavailable")
	}
	value, found := settings.values[key]
	return json.RawMessage(value), found, nil
}

// InTx also lets the same fixture exercise the previous single-key reader.
func (settings *settingValues) InTx(pgx.Tx) runtimesettings.Source { return settings }

func (settings *settingValues) ReadInTx(_ context.Context, _ pgx.Tx, keys ...string) (runtimesettings.Source, error) {
	if settings.failing {
		return nil, runtimesettings.ErrUnavailable
	}
	snapshot := &settingValues{values: make(map[string]string, len(keys))}
	for _, key := range keys {
		if value, ok := settings.values[key]; ok {
			snapshot.values[key] = value
		}
	}
	return snapshot, nil
}

func (settings *settingValues) OrganisationInTx(context.Context, pgx.Tx) (runtimesettings.Organisation, error) {
	settings.contactReads++
	return runtimesettings.Organisation{DisplayName: "Example"}, nil
}

// profiles reserves a real challenge and answers fixed bytes, so the binding is
// to the row SCEP consumes.
type profiles struct{ err error }

func (profiles) LockUserProfileIssuance(context.Context, pgx.Tx) error { return nil }
func (issuer profiles) IssueUserProfileTx(ctx context.Context, tx pgx.Tx, now time.Time) (enrolmentlife.UserProfile, error) {
	if issuer.err != nil {
		return enrolmentlife.UserProfile{}, issuer.err
	}
	_, digest, err := enrol.ReserveProfileIssuance(ctx, tx, enrol.AccessRights, now)
	return enrolmentlife.UserProfile{Signed: []byte("signed-profile"), ChallengeSHA256: digest, ExpiresAt: now.Add(15 * time.Minute)}, err
}

type packages struct{ value *update.InstallPackage }

func (source packages) InstallPackageInTx(context.Context, pgx.Tx) (update.InstallPackage, error) {
	if source.value == nil {
		return update.InstallPackage{}, update.ErrNotFound
	}
	return *source.value, nil
}
func (packages) OpenInstallPackage(context.Context, update.InstallPackage) (update.PackageDownload, error) {
	return update.PackageDownload{Body: io.NopCloser(strings.NewReader("package")), Size: 7}, nil
}

// fixtureAuthority stands in for the OIDC boundary. The real startup binding
// checker has its own PostgreSQL proof; these tests pin every portal caller.
type fixtureAuthority struct{ digest [sha256.Size]byte }

func (source *fixtureAuthority) LockEnrolmentIdentityTx(ctx context.Context, tx pgx.Tx, identity oidc.EnrolmentIdentity) (bool, error) {
	if identity.AuthorityDigest != source.digest {
		return false, nil
	}
	var active bool
	err := tx.QueryRow(ctx, `SELECT provider.state = 'active' AND person.state = 'active' AND identity.state = 'active'
FROM oidc_connections AS provider
JOIN oidc_identities AS identity ON identity.connection_id = provider.id
JOIN users AS person ON person.id = identity.user_id
WHERE person.id = $1 AND identity.id = $2 FOR SHARE OF provider, identity, person`, identity.UserID, identity.IdentityID).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return active, err
}

type fixture struct {
	t          *testing.T
	harness    *testdb.Harness
	settings   *settingValues
	service    *Service
	config     Config
	authority  *fixtureAuthority
	connection uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, harness: testdb.StartWithSchema(t, source), settings: &settingValues{values: map[string]string{}}, connection: uuid.New()}
	// Detached fixtures use their ephemeral schema owner. The app role is
	// deliberately not granted access to the portal table in this draft.
	authorizer, err := endpoint.NewPreauthorizedEnrollmentService(f.harness.MigrationPool(), audit.NewPostgresAppender(), 7, bytes.Repeat([]byte{0x4d}, sha256.Size))
	if err != nil {
		t.Fatal(err)
	}
	f.authority = &fixtureAuthority{digest: sha256.Sum256([]byte("fixture-startup-binding"))}
	f.config = Config{
		Pool: f.harness.MigrationPool(), Audit: audit.NewPostgresAppender(), Settings: f.settings, Authority: f.authority, Profiles: profiles{}, Agents: authorizer,
		Packages: packages{&update.InstallPackage{Version: "1.2.3", Variant: "test", SHA256: sha256.Sum256([]byte("package")), Size: 7}}, AgentOrigin: "https://devices.example.test",
	}
	if f.service, err = New(f.config); err != nil {
		t.Fatal(err)
	}
	f.exec("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'"+issuer+"','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", f.connection)
	return f
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.harness.AdminPool().Exec(f.t.Context(), query, args...); err != nil {
		f.t.Fatalf("%v: %s", err, query)
	}
}

func (f *fixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.harness.AdminPool().QueryRow(f.t.Context(), query, args...).Scan(&n); err != nil {
		f.t.Fatalf("%v: %s", err, query)
	}
	return n
}

// person creates an active user with no console role.
func (f *fixture) person(subject string) oidc.EnrolmentIdentity {
	f.t.Helper()
	person := oidc.EnrolmentIdentity{UserID: uuid.New(), IdentityID: uuid.New(), AuthorityDigest: f.authority.digest}
	f.exec("INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", person.UserID)
	f.exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,$3,$4,$5)", person.IdentityID, f.connection, issuer, subject, person.UserID)
	return person
}

// directory provisions the person over SCIM as a member of groups.
func (f *fixture) directory(person oidc.EnrolmentIdentity, active bool, groups ...string) {
	f.t.Helper()
	id := uuid.New()
	f.exec("INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,deactivated_at) SELECT $1,$2,$2,$3,identity.id,identity.issuer,identity.subject,$5,clock_timestamp(),clock_timestamp(),CASE WHEN $5 THEN NULL ELSE clock_timestamp() END FROM oidc_identities AS identity WHERE identity.id=$4", id, person.UserID.String(), person.UserID, person.IdentityID, active)
	for _, group := range groups {
		f.exec("INSERT INTO scim_group_memberships(external_group_id,scim_identity_id,created_at) VALUES ($1,$2,clock_timestamp())", group, id)
	}
}

func (f *fixture) group(id string) {
	f.t.Helper()
	f.exec("INSERT INTO scim_group_role_mappings(external_group_id,role,configured_by_user_id,created_at,updated_at) SELECT $1,'auditor',id,clock_timestamp(),clock_timestamp() FROM users LIMIT 1", id)
	f.exec("INSERT INTO scim_groups(external_group_id,display_name,created_at,updated_at) VALUES ($1,$1,clock_timestamp(),clock_timestamp())", id)
}

func (f *fixture) signIn(person oidc.EnrolmentIdentity) string {
	f.t.Helper()
	var session oidc.EnrolmentSession
	if err := store.WithTx(f.t.Context(), f.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(f.t.Context(), tx)
		if err != nil {
			return err
		}
		session, err = f.service.RecordSignInTx(f.t.Context(), tx, person, now)
		return err
	}); err != nil {
		f.t.Fatalf("record sign-in: %v", err)
	}
	return session.Token
}

func (f *fixture) refusals(person oidc.EnrolmentIdentity, stage audit.UserEnrolmentStage, reason audit.UserEnrolmentRefusal) int {
	f.t.Helper()
	return f.count("SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused' AND actor_user_id=$1 AND subject_id=$1 AND data->>'stage'=$2 AND data->>'reason'=$3", person.UserID, string(stage), string(reason))
}

// AC1 and AC2: a signed-in person takes one profile and one agent setup, both
// bound to them, and every step is audited.
func TestASignedInPersonTakesOneProfileAndOneAgentSetup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	person := f.person("person")
	token := f.signIn(person)
	if token == "" {
		t.Fatal("an active person was refused")
	}
	if n := f.count("SELECT count(*) FROM audit_events e JOIN user_enrolment_sign_ins s ON s.id=e.subject_id WHERE e.event_type='user-enrolment.signed-in' AND e.actor_user_id=$1 AND s.user_id=$1 AND s.oidc_identity_id=$2", person.UserID, person.IdentityID); n != 1 {
		t.Errorf("sign-in audits = %d, want 1", n)
	}
	if n := f.count("SELECT count(*) FROM sessions"); n != 0 {
		t.Errorf("console sessions = %d, want none", n)
	}
	if n := f.count("SELECT count(*) FROM user_enrolment_sign_ins WHERE encode(token_digest,'escape') LIKE '%'||$1||'%'", token); n != 0 {
		t.Error("the page session token is stored")
	}

	profile, err := f.service.IssueProfile(t.Context(), token)
	if err != nil || string(profile) != "signed-profile" {
		t.Fatalf("profile = %q, %v", profile, err)
	}
	if n := f.count("SELECT count(*) FROM user_enrolment_sign_ins s JOIN mdm_scep_challenges c ON c.digest=s.profile_challenge_sha256 WHERE s.user_id=$1 AND c.consumed_at IS NULL", person.UserID); n != 1 {
		t.Errorf("challenges bound to the person = %d, want 1", n)
	}
	if n := f.count("SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.profile-issued' AND actor_user_id=$1", person.UserID); n != 1 {
		t.Errorf("profile audits = %d, want 1", n)
	}
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("second profile = %v", err)
	}
	if n := f.refusals(person, audit.UserEnrolmentStageProfile, audit.UserEnrolmentAlreadyIssued); n != 1 {
		t.Errorf("second profile refusal audits = %d, want 1", n)
	}

	script, err := f.service.IssueAgentSetup(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	var lookupMAC []byte
	if err := f.harness.AdminPool().QueryRow(t.Context(), "SELECT lookup_mac FROM preauthorized_enrollment_authorizations a WHERE minted_by_user_id=$1 AND state='active' AND maximum_uses=1 AND endpoint_update_variant='test' AND expires_at > clock_timestamp() AND expires_at <= clock_timestamp()+interval '1 hour'", person.UserID).Scan(&lookupMAC); err != nil {
		t.Fatalf("minted authorisation: %v", err)
	}
	carried := regexp.MustCompile(`(?m)^printf '%s' '([A-Za-z0-9_-]{43})'`).FindSubmatch(script)
	if carried == nil {
		t.Fatal("the setup script carries no authorisation")
	}
	capability, err := base64.RawURLEncoding.DecodeString(string(carried[1]))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(endpoint.PreauthorizedEnrollmentLookupMAC(bytes.Repeat([]byte{0x4d}, sha256.Size), 7, capability), lookupMAC) || !bytes.Contains(script, []byte("https://devices.example.test")) {
		t.Error("the setup script does not carry its authorisation and origin")
	}
	if _, err := f.service.IssueAgentSetup(t.Context(), token); !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("second agent setup = %v", err)
	}
	if n := f.refusals(person, audit.UserEnrolmentStageAgent, audit.UserEnrolmentAlreadyIssued); n != 1 {
		t.Errorf("second agent setup refusal audits = %d, want 1", n)
	}
	state, err := f.service.Read(t.Context(), token)
	if err != nil || !state.SignedIn || !state.Profile.Offered || !state.Profile.Issued || !state.Agent.Offered || !state.Agent.Issued || state.AgentVersion != "1.2.3" || state.Organisation.DisplayName != "Example" {
		t.Fatalf("state = %+v, %v", state, err)
	}
}

// AC3: an Owner limits the page to directory groups. Only an active member of
// one of them is admitted, at sign-in and again at every download.
func TestTheOwnerLimitsThePageToDirectoryGroups(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	outsider, member, deactivated, unprovisioned := f.person("outsider"), f.person("member"), f.person("deactivated"), f.person("unprovisioned")
	f.group("staff")
	f.group("contractors")
	f.directory(outsider, true, "contractors")
	f.directory(member, true, "staff")
	f.directory(deactivated, false, "staff")
	f.settings.values["enrolmentPage.scimGroups"] = `["staff"]`
	if f.signIn(member) == "" {
		t.Error("a member of the allowed group was refused")
	}
	for name, refused := range map[string]struct {
		person oidc.EnrolmentIdentity
		reason audit.UserEnrolmentRefusal
	}{
		"another group":       {outsider, audit.UserEnrolmentGroupNotAllowed},
		"no directory record": {unprovisioned, audit.UserEnrolmentGroupNotAllowed},
		"deactivated member":  {deactivated, audit.UserEnrolmentUserInactive},
	} {
		if token := f.signIn(refused.person); token != "" {
			t.Errorf("%s was admitted", name)
		}
		if n := f.refusals(refused.person, audit.UserEnrolmentStageSignIn, refused.reason); n != 1 {
			t.Errorf("%s refusal audits = %d, want 1", name, n)
		}
	}
	// The limit applies to a person already on the page.
	f.settings.values["enrolmentPage.scimGroups"] = "[]"
	token := f.signIn(outsider)
	if state, err := f.service.Read(t.Context(), token); err != nil || !state.Open || !state.SignedIn || !state.Profile.Offered || !state.Agent.Offered {
		t.Fatalf("unrestricted page = %+v, %v", state, err)
	}
	f.settings.values["enrolmentPage.scimGroups"] = `["staff"]`
	if state, err := f.service.Read(t.Context(), token); err != nil || !state.Open || state.SignedIn || state.Profile.Offered || state.Agent.Offered || state.Organisation != (runtimesettings.Organisation{}) {
		t.Errorf("restricted page = %+v, %v", state, err)
	}
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("profile outside the allowed groups = %v", err)
	}
	if _, err := f.service.IssueAgentSetup(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("agent setup outside the allowed groups = %v", err)
	}
	if _, err := f.service.OpenAgentPackage(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("package outside the allowed groups = %v", err)
	}
	if n := f.count("SELECT count(*) FROM preauthorized_enrollment_authorizations"); n != 0 {
		t.Errorf("authorisations minted = %d, want none", n)
	}
}

func TestPortalReadsSavedContactOnlyForAdmittedIdentity(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	person := f.person("person")
	want := runtimesettings.Organisation{DisplayName: "Example", HelpDeskName: "Service desk", SupportEmail: "help@example.test", SupportPhone: "+1 202 555 0100", SupportLink: "https://support.example.test"}
	for key, field := range map[string]string{
		runtimesettings.OrganisationDisplayName.Key():  want.DisplayName,
		runtimesettings.OrganisationHelpDeskName.Key(): want.HelpDeskName,
		runtimesettings.OrganisationSupportEmail.Key(): want.SupportEmail,
		runtimesettings.OrganisationSupportPhone.Key(): want.SupportPhone,
		runtimesettings.OrganisationSupportLink.Key():  want.SupportLink,
	} {
		f.exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES($1,to_jsonb($2::text),1,$3,$4,clock_timestamp())`, key, field, person.UserID, uuid.New())
	}
	f.config.Settings = runtimesettings.NewEnrolmentPageSettings(f.config.Pool)
	var err error
	if f.service, err = New(f.config); err != nil {
		t.Fatal(err)
	}
	if anonymous, err := f.service.Read(t.Context(), ""); err != nil || !anonymous.Open || anonymous.Organisation != (runtimesettings.Organisation{}) || anonymous.SignedIn {
		t.Fatalf("signed-out page = %+v, %v", anonymous, err)
	}
	token := f.signIn(person)
	if state, err := f.service.Read(t.Context(), token); err != nil || !state.SignedIn || state.Organisation != want {
		t.Fatalf("admitted contact = %+v, %v", state, err)
	}
}

func TestRetiredProviderClosesContactAndIssuance(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	token := f.signIn(f.person("person"))
	if token == "" {
		t.Fatal("the active identity did not open a page session")
	}
	f.exec("UPDATE oidc_connections SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1", f.connection)
	if state, err := f.service.Read(t.Context(), token); err != nil || f.settings.contactReads != 0 || state.SignedIn || state.Organisation != (runtimesettings.Organisation{}) || state.Agent.Offered || state.Profile.Offered {
		t.Fatalf("retired provider returned contact or offers: %+v, contact reads %d, %v", state, f.settings.contactReads, err)
	}
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("profile after retirement = %v", err)
	}
	if _, err := f.service.IssueAgentSetup(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("agent setup after retirement = %v", err)
	}
	if _, err := f.service.OpenAgentPackage(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("agent package after retirement = %v", err)
	}
}

func TestChangedAuthorityClosesEveryPortalReadAndIssue(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	token := f.signIn(f.person("person"))
	if token == "" {
		t.Fatal("the verified identity did not open a page session")
	}
	f.authority.digest = sha256.Sum256([]byte("fixture-replaced-binding"))
	if state, err := f.service.Read(t.Context(), token); err != nil || f.settings.contactReads != 0 || state.SignedIn || state.Organisation != (runtimesettings.Organisation{}) || state.Agent.Offered || state.Profile.Offered {
		t.Fatalf("changed authority returned contact or offers: %+v, contact reads %d, %v", state, f.settings.contactReads, err)
	}
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("profile after authority changed = %v", err)
	}
	if _, err := f.service.IssueAgentSetup(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("agent setup after authority changed = %v", err)
	}
	if _, err := f.service.OpenAgentPackage(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("agent package after authority changed = %v", err)
	}
	if n := f.count("SELECT count(*) FROM mdm_scep_challenges"); n != 0 {
		t.Errorf("profile challenges = %d, want none", n)
	}
	if n := f.count("SELECT count(*) FROM preauthorized_enrollment_authorizations"); n != 0 {
		t.Errorf("authorisations = %d, want none", n)
	}
}

type waitingAuthority struct {
	*fixtureAuthority
	waited bool
}

func (source *waitingAuthority) LockEnrolmentIdentityTx(ctx context.Context, tx pgx.Tx, identity oidc.EnrolmentIdentity) (bool, error) {
	active, err := source.fixtureAuthority.LockEnrolmentIdentityTx(ctx, tx, identity)
	if err != nil || !active {
		return active, err
	}
	// The fixture uses the exact stored deadline and the database clock. No
	// coordination with a second process or production clock hook is needed.
	_, err = tx.Exec(ctx, `SELECT pg_sleep_until(expires_at) FROM user_enrolment_sign_ins WHERE user_id=$1`, identity.UserID)
	source.waited = err == nil
	return active, err
}

func TestPortalExpiryAfterAuthorityWaitClosesContactAndIssuance(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"read", "profile", "setup", "package"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t)
			person := f.person("person")
			token := f.signIn(person)
			mustWait := &waitingAuthority{fixtureAuthority: f.authority}
			f.config.Authority = mustWait
			service, err := New(f.config)
			if err != nil {
				t.Fatal(err)
			}
			f.exec(`UPDATE user_enrolment_sign_ins SET expires_at=clock_timestamp()+interval '3 seconds' WHERE user_id=$1`, person.UserID)
			ctx := t.Context()
			switch action {
			case "read":
				state, err := service.Read(ctx, token)
				if err != nil || state.SignedIn || state.Organisation != (runtimesettings.Organisation{}) || state.Agent != (Offer{}) || state.Profile != (Offer{}) || f.settings.contactReads != 0 {
					t.Error("expired session returned or read gated page state")
				}
			case "profile":
				profile, err := service.IssueProfile(ctx, token)
				if !errors.Is(err, ErrSignedOut) || len(profile) != 0 {
					t.Errorf("expired profile request did not fail signed out: %v", err)
				}
			case "setup":
				script, err := service.IssueAgentSetup(ctx, token)
				if !errors.Is(err, ErrSignedOut) || len(script) != 0 {
					t.Errorf("expired setup request did not fail signed out: %v", err)
				}
			case "package":
				pkg, err := service.OpenAgentPackage(ctx, token)
				if pkg.Body != nil {
					_ = pkg.Body.Close()
					t.Error("expired package request returned a body")
				}
				if !errors.Is(err, ErrSignedOut) {
					t.Errorf("expired package request did not fail signed out: %v", err)
				}
			}
			if !mustWait.waited {
				t.Fatal("fixture did not reach the admission wait with a live session")
			}
			if f.count("SELECT count(*) FROM mdm_scep_challenges") != 0 || f.count("SELECT count(*) FROM preauthorized_enrollment_authorizations") != 0 {
				t.Error("expired request left issuance material in the database")
			}
			if action != "read" && f.count("SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused'") != 1 {
				t.Error("terminal download refusal did not commit exactly one audit")
			}
		})
	}
}

func TestUnattributedRefusalStoresOnlyAClosedFact(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, reason := range []oidc.EnrolmentUnattributedRefusal{oidc.EnrolmentProviderCancelled, oidc.EnrolmentVerificationFailed} {
		if err := f.service.RefuseUnattributedSignIn(t.Context(), reason); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]any{"schemaVersion": 1, "stage": "sign-in", "reason": reason})
		if err != nil {
			t.Fatal(err)
		}
		if n := f.count(`SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused'
AND actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NULL AND data=$1::jsonb`, string(payload)); n != 1 {
			t.Errorf("whole fact for %s = %d rows, want 1", reason, n)
		}
	}
	if err := f.service.RefuseUnattributedSignIn(t.Context(), oidc.EnrolmentUnattributedRefusal("other")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open refusal vocabulary: %v", err)
	}
}

func TestAdmissionUsesOnePolicyRead(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	person := f.person("member")
	f.group("staff")
	f.directory(person, true, "staff")
	f.settings.values[runtimesettings.EnrolmentPageEnabled.Key()] = "true"
	f.settings.values[runtimesettings.EnrolmentPageSCIMGroups.Key()] = `["staff"]`
	token := f.signIn(person)
	if token == "" {
		t.Fatal("the group member did not get a page session")
	}
	f.settings.requireSnapshot = true

	if state, err := f.service.Read(t.Context(), token); err != nil || !state.SignedIn || !state.Profile.Offered || !state.Agent.Offered {
		t.Errorf("offers from the policy snapshot = %+v, %v", state, err)
	}
	if profile, err := f.service.IssueProfile(t.Context(), token); err != nil || string(profile) != "signed-profile" {
		t.Errorf("profile from the policy snapshot: %v", err)
	}
	if script, err := f.service.IssueAgentSetup(t.Context(), token); err != nil || len(script) == 0 {
		t.Errorf("agent setup from the policy snapshot: %v", err)
	}
	if session := f.signIn(person); session == "" {
		t.Error("the policy snapshot did not admit a fresh sign-in")
	}
}

// A page an Owner closed, a setting that cannot be read and a deactivated
// person all refuse, and nothing is issued.
func TestThePageFailsClosed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	person := f.person("person")
	token := f.signIn(person)
	f.settings.values["enrolmentPage.enabled"] = "false"
	if again := f.signIn(person); again != "" || f.refusals(person, audit.UserEnrolmentStageSignIn, audit.UserEnrolmentPageOff) != 1 {
		t.Errorf("sign-in on a closed page = %q", again)
	}
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrRefused) {
		t.Errorf("profile from a closed page = %v", err)
	}
	if state, err := f.service.Read(t.Context(), token); err != nil || state.Open || state.SignedIn {
		t.Errorf("closed page = %+v, %v", state, err)
	}
	delete(f.settings.values, "enrolmentPage.enabled")
	f.settings.failing = true
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrUnavailable) {
		t.Errorf("profile with unreadable settings = %v", err)
	}
	f.settings.failing = false
	f.exec("UPDATE users SET state='disabled' WHERE id=$1", person.UserID)
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrRefused) || f.refusals(person, audit.UserEnrolmentStageProfile, audit.UserEnrolmentUserInactive) != 1 {
		t.Errorf("profile for a deactivated person = %v", err)
	}
	if n := f.count("SELECT count(*) FROM mdm_scep_challenges"); n != 0 {
		t.Errorf("challenges = %d, want none", n)
	}
}

// A page session ends when it expires or signs out, and a guess is never one.
func TestAPageSessionEnds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	person := f.person("person")
	expired, ended := f.signIn(person), f.signIn(person)
	f.exec("UPDATE user_enrolment_sign_ins SET created_at=created_at-interval '2 hours', expires_at=expires_at-interval '2 hours' WHERE ctid=(SELECT ctid FROM user_enrolment_sign_ins ORDER BY created_at LIMIT 1)")
	if err := f.service.SignOut(t.Context(), ended); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"expired": expired, "signed out": ended, "guess": strings.Repeat("A", 43), "malformed": "x", "absent": ""} {
		if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrSignedOut) {
			t.Errorf("%s session = %v", name, err)
		}
		if state, err := f.service.Read(t.Context(), token); err != nil || state.SignedIn {
			t.Errorf("%s session reads as %+v, %v", name, state, err)
		}
	}
}

// A verified identity the sign-in could not admit is audited, naming only a
// person this instance knows.
func TestARefusedIdentityIsAudited(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	person := f.person("known")
	f.exec("UPDATE users SET state='disabled' WHERE id=$1", person.UserID)
	for _, subject := range []string{"known", "stranger"} {
		if err := f.service.RefuseSignIn(t.Context(), f.connection, oidc.Identity{Issuer: issuer, Subject: subject}); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.refusals(person, audit.UserEnrolmentStageSignIn, audit.UserEnrolmentUserInactive); n != 1 {
		t.Errorf("known person refusals = %d, want 1", n)
	}
	if n := f.count("SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused' AND actor_user_id IS NULL AND subject_id IS NULL AND data->>'reason'='user-unknown'"); n != 1 {
		t.Errorf("unknown person refusals = %d, want 1", n)
	}
}

// The page offers only what the server has.
func TestThePageOffersWhatTheServerHas(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.config.Profiles, f.config.Packages = nil, packages{}
	var err error
	if f.service, err = New(f.config); err != nil {
		t.Fatal(err)
	}
	token := f.signIn(f.person("person"))
	if state, err := f.service.Read(t.Context(), token); err != nil || !state.SignedIn || state.Profile.Offered || state.Agent.Offered {
		t.Fatalf("state = %+v, %v", state, err)
	}
	if _, err := f.service.IssueProfile(t.Context(), token); !errors.Is(err, ErrNotOffered) {
		t.Errorf("profile = %v", err)
	}
	if _, err := f.service.IssueAgentSetup(t.Context(), token); !errors.Is(err, ErrNotOffered) {
		t.Errorf("agent setup = %v", err)
	}
}
