package oidc

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// enrolmentRecorder records what the sign-in proved and answers session.
type enrolmentRecorder struct {
	session      EnrolmentSession
	err          error
	refuseErr    error
	recorded     []EnrolmentIdentity
	refused      []Identity
	unattributed []EnrolmentUnattributedRefusal
}

func (recorder *enrolmentRecorder) EnrolmentOpen(context.Context) (bool, error) { return true, nil }

func (recorder *enrolmentRecorder) RecordSignInTx(_ context.Context, _ pgx.Tx, identity EnrolmentIdentity, _ time.Time) (EnrolmentSession, error) {
	recorder.recorded = append(recorder.recorded, identity)
	return recorder.session, recorder.err
}

func (recorder *enrolmentRecorder) RefuseSignIn(_ context.Context, _ uuid.UUID, identity Identity) error {
	recorder.refused = append(recorder.refused, identity)
	return recorder.refuseErr
}

func (recorder *enrolmentRecorder) RefuseUnattributedSignIn(_ context.Context, reason EnrolmentUnattributedRefusal) error {
	recorder.unattributed = append(recorder.unattributed, reason)
	return nil
}

func startupEnrolmentFixture(t *testing.T, harness *testdb.Harness, provider *stepUpProvider) (*Service, Connection) {
	t.Helper()
	return bindStartupEnrolmentFixture(t, harness, stepUpService(t, harness, provider))
}

func bindStartupEnrolmentFixture(t *testing.T, harness *testdb.Harness, service *Service) (*Service, Connection) {
	t.Helper()
	ctx := t.Context()
	var current *persistedBinding
	if err := storepkg.WithTx(ctx, harness.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		current, err = readActiveBinding(ctx, tx, true)
		return err
	}); err != nil || current == nil {
		t.Fatalf("seeded provider binding unavailable: %v", err)
	}
	trust := StartupTrust{
		Binding: service.binding, ClientSecret: ClientSecretBinding{Reference: current.connection.ClientSecretReference, VersionLocator: current.connection.ClientSecretVersionLocator},
		AttemptKeyReference: service.attemptKeyReference, EmergencySubject: "reserved-subject", EmergencyClaim: "emergency",
		secretResolver: service.secretResolver, attemptKeys: service.attemptKeyCustody,
		secretVerifier: sha256.Sum256([]byte("fixture-client-verifier")), attemptKeyVerifier: sha256.Sum256([]byte("fixture-attempt-verifier")),
	}
	digest, err := startupTrustDigest(trust, current.connection)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest=$2 WHERE id=$1`, current.id, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO oidc_emergency_selectors(connection_id,subject,claim_name,generation,updated_at) VALUES($1,$2,$3,1,clock_timestamp())`, current.id, trust.EmergencySubject, trust.EmergencyClaim); err != nil {
		t.Fatal(err)
	}
	service.startupBinding = &StartupBinding{trust: trust, connectionID: current.id, trustDigest: digest}
	return service, current.connection
}

func seedRolelessEnrolmentIdentity(t *testing.T, harness *testdb.Harness, service *Service) EnrolmentIdentity {
	t.Helper()
	person := EnrolmentIdentity{UserID: uuid.New(), IdentityID: uuid.New()}
	if _, err := harness.MigrationPool().Exec(t.Context(), `INSERT INTO users(id,state) VALUES($1,'active')`, person.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(t.Context(), `INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES($1,$2,$3,'provider-subject',$4)`, person.IdentityID, service.startupBinding.connectionID, service.binding.Issuer, person.UserID); err != nil {
		t.Fatal(err)
	}
	return person
}

func TestEnrolmentAuthorityRejectsActiveButChangedBindingAndIdentity(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	provider := newStepUpProvider(t)
	service, connection := startupEnrolmentFixture(t, harness, provider)
	person := seedRolelessEnrolmentIdentity(t, harness, service)
	person.AuthorityDigest = enrolmentAuthorityDigest(service.startupBinding, connection, person.UserID, person.IdentityID, "provider-subject")
	factory := &StartupBoundAuthenticationFactory{binding: service.startupBinding}
	check := func(label string, want bool) {
		t.Helper()
		err := storepkg.WithTx(t.Context(), harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			got, err := factory.LockEnrolmentIdentityTx(t.Context(), tx, person)
			if got != want {
				t.Errorf("%s: admitted = %v, want %v", label, got, want)
			}
			return err
		})
		if err != nil {
			t.Fatalf("%s: authority check: %v", label, err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	check("unchanged verified identity", true)
	exec(`UPDATE oidc_identities SET subject='changed-subject' WHERE id=$1`, person.IdentityID)
	check("different subject on an active identity row", false)
	exec(`UPDATE oidc_identities SET subject='provider-subject' WHERE id=$1`, person.IdentityID)
	connection.ConfigRevision++
	newDigest, err := connectionConfigDigest(connection)
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE oidc_connections SET config_revision=$2,config_digest=$3 WHERE id=$1`, service.startupBinding.connectionID, connection.ConfigRevision, newDigest[:])
	check("changed config on an active provider row", false)
	connection.ConfigDigest = newDigest
	person.AuthorityDigest = enrolmentAuthorityDigest(service.startupBinding, connection, person.UserID, person.IdentityID, "provider-subject")
	check("fresh proof of current config", true)
	changedTrust := sha256.Sum256([]byte("fixture-replaced-trust"))
	exec(`UPDATE oidc_connections SET trust_digest=$2 WHERE id=$1`, service.startupBinding.connectionID, changedTrust[:])
	check("process no longer matches startup trust", false)
	if provider.exchanges.Load() != 0 {
		t.Fatal("checking stored authority contacted the synthetic token endpoint")
	}
}

func TestEnrolmentAuditsOnlyConsumedUnattributedAttempts(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	provider := newStepUpProvider(t)
	service, _ := startupEnrolmentFixture(t, harness, provider)
	recorder := &enrolmentRecorder{}
	begin := func() (string, string) {
		t.Helper()
		attempt, err := service.BeginEnrolment(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return provider.expect(t, attempt.URL).Get("state"), attempt.BrowserCorrelation
	}
	state, correlation := begin()
	if err := service.CancelEnrolment(t.Context(), state, correlation, recorder); err != nil {
		t.Fatal(err)
	}
	if err := service.CancelEnrolment(t.Context(), state, correlation, recorder); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("already settled cancellation = %v", err)
	}
	if provider.exchanges.Load() != 0 {
		t.Fatal("cancelled attempt contacted the synthetic issuer")
	}
	state, correlation = begin()
	if _, err := service.CompleteEnrolment(t.Context(), state, "declined-code", correlation, recorder); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("declined exchange = %v", err)
	}
	if !slices.Equal(recorder.unattributed, []EnrolmentUnattributedRefusal{EnrolmentProviderCancelled, EnrolmentVerificationFailed}) || len(recorder.refused) != 0 || len(recorder.recorded) != 0 {
		t.Fatalf("unattributed = %v; attributed reports = %d; sign-ins = %d", recorder.unattributed, len(recorder.refused), len(recorder.recorded))
	}
}

// An enrolment sign-in proves a person with no console role, mints no console
// session, is one attempt and can be completed by no other ceremony (#1574).
func TestEnrolmentSignInProvesAPersonWithoutAConsoleSession(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	provider := newStepUpProvider(t)
	service, connection := startupEnrolmentFixture(t, harness, provider)
	seedRolelessEnrolmentIdentity(t, harness, service)
	ctx := context.Background()
	begin := func() (state, correlation string) {
		t.Helper()
		request, err := service.BeginEnrolment(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return provider.expect(t, request.URL).Get("state"), request.BrowserCorrelation
	}
	count := func(query string) (n int) {
		t.Helper()
		if err := harness.AdminPool().QueryRow(ctx, query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	recorder := &enrolmentRecorder{session: EnrolmentSession{Token: "page-session", ExpiresAt: time.Now().Add(time.Hour)}}
	state, correlation := begin()
	session, err := service.CompleteEnrolment(ctx, state, "authorization-code", correlation, recorder)
	if err != nil || session.Token != "page-session" || len(recorder.recorded) != 1 {
		t.Fatalf("complete = %+v, %v, recorded %d", session, err, len(recorder.recorded))
	}
	var user, identity uuid.UUID
	var role *string
	if err := harness.AdminPool().QueryRow(ctx, "SELECT person.id, identity.id, a.role FROM oidc_identities AS identity JOIN users AS person ON person.id = identity.user_id LEFT JOIN access_assignments a ON a.user_id=person.id WHERE identity.subject = 'provider-subject'").Scan(&user, &identity, &role); err != nil {
		t.Fatal(err)
	}
	proof := enrolmentAuthorityDigest(service.startupBinding, connection, user, identity, "provider-subject")
	if recorder.recorded[0] != (EnrolmentIdentity{UserID: user, IdentityID: identity, AuthorityDigest: proof}) || role != nil {
		t.Fatalf("recorded %+v, want %s %s; role %v", recorder.recorded[0], user, identity, role)
	}
	if n := count("SELECT count(*) FROM sessions"); n != 0 {
		t.Fatalf("console sessions = %d, want none", n)
	}
	if _, err := service.CompleteEnrolment(ctx, state, "authorization-code", correlation, recorder); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("replayed callback = %v", err)
	}

	// The ceremonies never consume each other's attempts, or another browser's.
	state, correlation = begin()
	exchanges := provider.exchanges.Load()
	if _, err := service.CompleteAuthorization(ctx, state, "authorization-code", correlation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sign-in consumed an enrolment attempt: %v", err)
	}
	if _, err := service.CompleteEnrolment(ctx, state, "authorization-code", begunCorrelation(t, service), recorder); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("another browser completed the attempt: %v", err)
	}
	signIn, err := service.BeginAuthorization(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signInState := provider.expect(t, signIn.URL).Get("state")
	if _, err := service.CompleteEnrolment(ctx, signInState, "authorization-code", signIn.BrowserCorrelation, recorder); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("enrolment consumed a sign-in attempt: %v", err)
	}
	if provider.exchanges.Load() != exchanges || len(recorder.recorded) != 1 {
		t.Fatal("a refused ceremony reached the provider or the recorder")
	}
}

func begunCorrelation(t *testing.T, service *Service) string {
	t.Helper()
	request, err := service.BeginEnrolment(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return request.BrowserCorrelation
}

// A verified identity that cannot be admitted is reported to the recorder, and
// a recorder that fails leaves nothing behind.
func TestEnrolmentSignInReportsAnIdentityItCannotAdmit(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	provider := newStepUpProvider(t)
	service, _ := startupEnrolmentFixture(t, harness, provider)
	ctx := context.Background()
	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE oidc_admission_policy SET jit_enabled = true, provider_assignment_restricted = true WHERE singleton"); err != nil {
		t.Fatal(err)
	}
	complete := func(recorder *enrolmentRecorder) (EnrolmentSession, error) {
		t.Helper()
		request, err := service.BeginEnrolment(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return service.CompleteEnrolment(ctx, provider.expect(t, request.URL).Get("state"), "authorization-code", request.BrowserCorrelation, recorder)
	}
	failing := &enrolmentRecorder{err: errors.New("recorder failed")}
	if _, err := complete(failing); !errors.Is(err, ErrUnavailable) || len(failing.refused) != 1 {
		t.Fatalf("failing recorder = %v, refused %d", err, len(failing.refused))
	}
	var users int
	if err := harness.AdminPool().QueryRow(ctx, "SELECT count(*) FROM oidc_identities").Scan(&users); err != nil || users != 0 {
		t.Fatalf("identities after a failed recording = %d, %v", users, err)
	}
	if _, err := complete(&enrolmentRecorder{session: EnrolmentSession{Token: "page-session"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, "UPDATE users SET state = 'disabled'"); err != nil {
		t.Fatal(err)
	}
	disabled := &enrolmentRecorder{session: EnrolmentSession{Token: "page-session"}}
	if session, err := complete(disabled); err != nil || session != (EnrolmentSession{}) || len(disabled.recorded) != 0 || len(disabled.refused) != 1 || disabled.refused[0].Subject != "provider-subject" {
		t.Fatalf("disabled person not refused without a session: error %v, recorded %d, refused %d", err, len(disabled.recorded), len(disabled.refused))
	}
	auditFailed := &enrolmentRecorder{refuseErr: errors.New("refusal audit failed")}
	if session, err := complete(auditFailed); !errors.Is(err, ErrUnavailable) || session != (EnrolmentSession{}) || len(auditFailed.refused) != 1 {
		t.Fatal("a failed refusal audit did not remain a generic failure")
	}
}
