package endpoint_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

// statementFault breaks the database connection as one chosen statement of a
// request starts, so the server sees what a lost database looks like there.
type statementFault struct {
	mu         sync.Mutex
	at, seen   int
	loseCommit bool
	broken     string
}

func (fault *statementFault) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == "rollback" || data.SQL == ";" { // The end of a failed request, and the pool's ping.
		return ctx
	}
	fault.mu.Lock()
	defer fault.mu.Unlock()
	if fault.seen++; fault.seen != fault.at {
		return ctx
	}
	fault.broken = data.SQL
	if fault.loseCommit {
		// The commit takes effect, and only its answer is lost.
		_ = conn.PgConn().Exec(ctx, "commit").Close()
	}
	_ = conn.PgConn().Conn().Close()
	return ctx
}

func (*statementFault) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (fault *statementFault) arm(at int, loseCommit bool) {
	fault.mu.Lock()
	defer fault.mu.Unlock()
	fault.at, fault.seen, fault.loseCommit, fault.broken = at, 0, loseCommit, ""
}

// faultyEnrolment is a server whose database can fail at any statement.
type faultyEnrolment struct {
	*preauthorizedEnrollmentFixture
	fault  *statementFault
	router http.Handler
}

func newFaultyEnrolment(t *testing.T, fixture *preauthorizedEnrollmentFixture) faultyEnrolment {
	t.Helper()
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE brewmdm_instance_identity SET public_origin=$1, agent_origin=$1 WHERE singleton`, erasureHTTPTestOrigin); err != nil {
		t.Fatal(err)
	}
	server := faultyEnrolment{preauthorizedEnrollmentFixture: fixture, fault: &statementFault{}}
	poolConfig := fixture.harness.ApplicationPool().Config()
	poolConfig.ConnConfig.Tracer = server.fault
	pool, err := pgxpool.NewWithConfig(t.Context(), poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	wrappingKey := sha256.Sum256([]byte("synthetic-enrolment-fault"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	config, err := httpapi.NewAgentRoutesConfig(pool, audit.NewPostgresAppender(), policy.NewService(pool, keys, audit.NewPostgresAppender()), erasureHTTPTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if config.PreauthorizedClaims, err = endpoint.NewPreauthorizedEnrollmentPrepareService(pool, 7, fixture.lookupKey); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	server.router = router
	return server
}

// atEveryStatement sends one request again and again, as an agent does after a
// 503. Each time the database fails one statement later, until no statement is
// left and the request gets its real answer, which is returned.
//
// With loseCommit, each commit is also lost after it took effect. The agent
// cannot tell the two apart, so its next request must find the finished work.
func (server faultyEnrolment) atEveryStatement(t *testing.T, step string, loseCommit bool, send func() *httptest.ResponseRecorder, want int) *httptest.ResponseRecorder {
	t.Helper()
	try := func(at int, lost bool) (*httptest.ResponseRecorder, string) {
		server.fault.arm(at, lost)
		response := send()
		broken := server.fault.broken
		server.fault.arm(0, false)
		if broken == "" {
			return response, ""
		}
		var body struct {
			Error     string
			Retryable bool
		}
		// The answer to a token claim has a fixed text and no retryable member.
		if err := json.Unmarshal(response.Body.Bytes(), &body); response.Code != http.StatusServiceUnavailable || err != nil ||
			!body.Retryable && body.Error != "enrollment-reconciliation-unavailable" {
			t.Errorf("%s: database fault at statement %d (lost commit %t) = %d, want 503 retryable: %.90s",
				step, at, lost, response.Code, strings.Join(strings.Fields(broken), " "))
		}
		return response, broken
	}
	for at := 1; ; at++ {
		response, broken := try(at, false)
		if broken == "commit" && loseCommit {
			try(at, true)
		}
		if broken != "" {
			continue
		}
		if at < 4 { // A transaction with one statement has three.
			t.Fatalf("%s: only %d statements reached the database that can fail", step, at-1)
		}
		if response.Code != want {
			t.Fatalf("%s: after the faults = %d %s, want %d", step, response.Code, response.Body, want)
		}
		return response
	}
}

func (server faultyEnrolment) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := server.harness.AdminPool().QueryRow(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%v: %s", err, query)
	}
	return n
}

// faultyAgent is one agent and what is special about the way it enrols.
type faultyAgent struct {
	*claimingMac
	name     string
	platform string // Set for a version 3 claim, which signs commitment v2.
	token    bool
	// decide is the Owner's approval of a claim without a token. It returns the
	// proposal that the agent must send.
	decide func(*testing.T, claimAnswer) []byte
}

func (agent faultyAgent) requestAnyClaim(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	switch {
	case agent.platform != "":
		return agent.requestClaimV3(t, agent.name, agent.platform, endpoint.EnrollmentCustodyFor(agent.platform))
	case agent.token:
		return agent.requestClaim(t, agent.name)
	}
	body, err := json.Marshal(map[string]any{
		"messageType": "interactive-claim-initiation", "protocolVersion": 2, "endpointUpdateVariant": "test",
		"proposedDeviceName": agent.name, "proposedPlacement": nil, "publicKey": agent.publicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	return agent.post(t, "/agent/v1/enrollment/claims", body, nil)
}

// claimProved takes the agent as far as an approved claim, with every fault.
func (server faultyEnrolment) claimProved(t *testing.T, agent faultyAgent) (claimAnswer, []byte) {
	t.Helper()
	want := http.StatusCreated
	if agent.token {
		want = http.StatusOK // The claim that the lost commit made.
	}
	var answer claimAnswer
	claimed := server.atEveryStatement(t, "claim", agent.token, func() *httptest.ResponseRecorder { return agent.requestAnyClaim(t) }, want)
	if err := json.Unmarshal(claimed.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	proof := agent.proof(t, answer)
	server.atEveryStatement(t, "proof", agent.token, func() *httptest.ResponseRecorder {
		return agent.post(t, "/agent/v1/enrollment/complete", proof, answer.credentials())
	}, http.StatusNoContent)
	proposal := platformPrefixProposalBody()
	switch {
	case agent.platform == "linux":
		proposal = []byte(proposalV2Linux)
	case agent.platform != "":
		proposal = []byte(proposalV2MacOS)
	case agent.decide != nil:
		proposal = agent.decide(t, answer)
	}
	return answer, proposal
}

// commit gets a challenge, with every fault, and returns the signed completion.
func (server faultyEnrolment) commit(t *testing.T, agent faultyAgent, answer claimAnswer, proposal []byte) func() *httptest.ResponseRecorder {
	t.Helper()
	issued := server.atEveryStatement(t, "challenge", true, func() *httptest.ResponseRecorder {
		return agent.post(t, "/agent/v1/enrollment/challenges", proposal, answer.credentials())
	}, http.StatusOK)
	var submission []byte
	if agent.platform == "" {
		submission = agent.commitment(t, answer, issued)
	} else {
		challenge, err := enrollmentcommitment.DecodeChallengeTransportV2(issued.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if submission, err = json.Marshal(agent.submissionV2(t, challenge)); err != nil {
			t.Fatal(err)
		}
	}
	headers := answer.credentials()
	headers["Idempotency-Key"] = "enrolment-fault-" + answer.ClaimID
	return func() *httptest.ResponseRecorder {
		return agent.post(t, "/agent/v1/enrollment/complete", submission, headers)
	}
}

func (server faultyEnrolment) approve(t *testing.T, answer claimAnswer, body string) {
	t.Helper()
	readerDecision(t, server.preauthorizedEnrollmentFixture, server.session, answer.ClaimID, uuid.NewString(), body, http.StatusOK)
}

// newMatchedMac is a Mac in device management whose agent claims without a
// token. The Owner approves the claim and picks the Mac it belongs to.
func newMatchedMac(t *testing.T) (faultyEnrolment, faultyAgent) {
	t.Helper()
	server := newFaultyEnrolment(t, newPreauthorizedEnrollmentFixture(t))
	enrol, generation := uuid.New(), uuid.New()
	seedReaderInstallationAt(t, func(sql string, args ...any) {
		t.Helper()
		if tag, err := server.harness.ApplicationPool().Exec(t.Context(), sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture: %s %v %v", sql, tag, err)
		}
	}, server.session.UserID, enrol, generation, 0)
	return server, faultyAgent{claimingMac: newClaimingMac(t, server.router, ""), decide: func(t *testing.T, answer claimAnswer) []byte {
		t.Helper()
		page, _ := confirmationQueueRead(t, server.preauthorizedEnrollmentFixture, 50, nil, http.StatusOK)
		var choice endpoint.ReaderChoice
		if len(page.ReaderChoices) != 1 || json.Unmarshal(page.ReaderChoices[0], &choice) != nil {
			t.Fatalf("%d enrolled Macs offered, want one", len(page.ReaderChoices))
		}
		server.approve(t, answer, `{"readerSelection":"`+choice.Selection+`"}`)
		return pairedBody(t, enrollmentcommitment.ReaderPairProposal{
			InstanceID: answer.InstanceID, ClaimID: answer.ClaimID, DeviceID: answer.DeviceID, KeyID: answer.KeyID,
			EnrolmentID: enrol.String(), AuthenticationGeneration: generation.String(),
		})
	}}
}

// #4812 AC1. An agent ends its enrolment on a 401 and tries again on a 503. So a
// database that fails at any statement of any step answers 503, and the same
// requests then enrol one device and spend one use of the token.
func TestEnrolmentAnswersEveryDatabaseFaultAsRetryable(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		agent func(*testing.T) (faultyEnrolment, faultyAgent)
	}{
		{"Mac with a token", func(t *testing.T) (faultyEnrolment, faultyAgent) {
			server := newFaultyEnrolment(t, newPreauthorizedEnrollmentFixture(t))
			token := mintReusable(t.Context(), t, server.preauthorizedEnrollmentFixture, 1, 2, time.Hour)[0]
			return server, faultyAgent{claimingMac: newClaimingMac(t, server.router, token.Capability), platform: "macos", token: true}
		}},
		{"Linux with a token", func(t *testing.T) (faultyEnrolment, faultyAgent) {
			server := newFaultyEnrolment(t, newPreauthorizedEnrollmentFixture(t))
			token := mintLinuxTokens(t, server.preauthorizedEnrollmentFixture, 1)[0]
			return server, faultyAgent{claimingMac: newClaimingMac(t, server.router, token.Capability), platform: "linux", token: true}
		}},
		{"Mac of a person who signed in", func(t *testing.T) (faultyEnrolment, faultyAgent) {
			person := newUserSignInFixture(t)
			minted, err := person.mint(t)
			if err != nil {
				t.Fatal(err)
			}
			server := newFaultyEnrolment(t, person.preauthorizedEnrollmentFixture)
			return server, faultyAgent{claimingMac: newClaimingMac(t, server.router, minted.Capability), token: true}
		}},
		{"Mac that device management sent a token", func(t *testing.T) (faultyEnrolment, faultyAgent) {
			fixture := newPreauthorizedEnrollmentFixture(t)
			managed := newManagedMac(t.Context(), t, fixture)
			server := newFaultyEnrolment(t, fixture)
			mac := newClaimingMac(t, server.router, managed.capability)
			mac.serialNumber, mac.hardwareUUID = managed.serial, strings.ToLower(managed.channel)
			return server, faultyAgent{claimingMac: mac, token: true}
		}},
		{"Mac that an Owner approves", func(t *testing.T) (faultyEnrolment, faultyAgent) {
			server := newFaultyEnrolment(t, newPreauthorizedEnrollmentFixture(t))
			return server, faultyAgent{claimingMac: newClaimingMac(t, server.router, ""), decide: func(t *testing.T, answer claimAnswer) []byte {
				server.approve(t, answer, "{}")
				return platformPrefixProposalBody()
			}}
		}},
		{"Mac that an Owner matches to its enrolment", newMatchedMac},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server, agent := test.agent(t)
			agent.name = "faulty enrolment"
			answer, proposal := server.claimProved(t, agent)
			complete := server.commit(t, agent, answer, proposal)
			// The first commit took effect and its answer was lost, so the last
			// answer is a replay: it names the device and gives no new session.
			for _, step := range []string{"completion", "completion again"} {
				var completed struct {
					CredentialState string
					Receipt         struct{ DeviceID string }
				}
				response := server.atEveryStatement(t, step, true, complete, http.StatusOK)
				if err := json.Unmarshal(response.Body.Bytes(), &completed); err != nil || completed.CredentialState != "not-reissued" || completed.Receipt.DeviceID != answer.DeviceID {
					t.Fatalf("%s = %q for device %q, %v; want a replay for %q", step, completed.CredentialState, completed.Receipt.DeviceID, err, answer.DeviceID)
				}
			}
			for what, query := range map[string]string{
				"devices":  `SELECT count(*) FROM managed_endpoints`,
				"keys":     `SELECT count(*) FROM device_keys`,
				"sessions": `SELECT count(*) FROM device_sessions`,
				"claims":   `SELECT count(*) FROM device_enrollment_claims WHERE status='consumed'`,
			} {
				if n := server.count(t, query); n != 1 {
					t.Errorf("%s after the retries = %d, want 1", what, n)
				}
			}
			if agent.token {
				if uses, spent := server.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorization_uses`), server.count(t, `SELECT sum(use_count) FROM preauthorized_enrollment_authorizations`); uses != 1 || spent != 1 {
					t.Errorf("token uses after the retries = %d, spent %d, want 1 and 1", uses, spent)
				}
			}
		})
	}
}

// Enrolment does not wait for a Mac that device management is busy with. Not
// getting that lock says nothing about the claim, so the agent tries again.
func TestEnrolmentOfABusyMacIsRetryable(t *testing.T) {
	t.Parallel()
	server, agent := newMatchedMac(t)
	agent.name = "busy Mac"
	var answer claimAnswer
	if err := json.Unmarshal(agent.requestAnyClaim(t).Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if status := agent.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("proof = %d, want 204", status)
	}
	proposal := agent.decide(t, answer)
	whileBusy := func(step string, send func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		t.Helper()
		holder, err := server.harness.ApplicationPool().Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.Rollback(context.Background()) }()
		if err := mdm.LockDeviceChannel(t.Context(), holder, "pair-test"); err != nil {
			t.Fatal(err)
		}
		if response := send(); response.Code != http.StatusServiceUnavailable {
			t.Errorf("%s while the Mac is busy = %d, want 503", step, response.Code)
		}
		if err := holder.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		response := send()
		if response.Code != http.StatusOK {
			t.Fatalf("%s = %d %s, want 200", step, response.Code, response.Body)
		}
		return response
	}
	issued := whileBusy("challenge", func() *httptest.ResponseRecorder {
		return agent.post(t, "/agent/v1/enrollment/challenges", proposal, answer.credentials())
	})
	submission := agent.commitment(t, answer, issued)
	headers := answer.credentials()
	headers["Idempotency-Key"] = "enrolment-busy-mac"
	whileBusy("completion", func() *httptest.ResponseRecorder {
		return agent.post(t, "/agent/v1/enrollment/complete", submission, headers)
	})
}

// The question which Mac the Owner picked is the exception. The agent asks it
// again after a 403 and ends its enrolment on any other failure, so a fault there
// stays a 403.
func TestReaderSelectionFaultKeepsTheAgentAsking(t *testing.T) {
	t.Parallel()
	server, agent := newMatchedMac(t)
	agent.name = "asking Mac"
	var answer claimAnswer
	if err := json.Unmarshal(agent.requestAnyClaim(t).Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if status := agent.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("proof = %d, want 204", status)
	}
	agent.decide(t, answer)
	for at := 1; ; at++ {
		server.fault.arm(at, false)
		response := agent.post(t, "/agent/v1/enrollment/reader-selection", []byte("{}"), answer.credentials())
		broken := server.fault.broken
		server.fault.arm(0, false)
		if broken == "" {
			if response.Code != http.StatusOK || at < 4 {
				t.Fatalf("selection after %d faults = %d, want 200", at-1, response.Code)
			}
			return
		}
		if response.Code != http.StatusForbidden {
			t.Errorf("selection with a fault at statement %d = %d, want 403: %.90s", at, response.Code, broken)
		}
	}
}

// #4812 AC1 and AC2. A refusal that the server records can meet a fault too. The
// fault is a 503, and the refusal keeps its own answer once the database is back.
func TestEnrolmentRefusalSurvivesDatabaseFaults(t *testing.T) {
	t.Parallel()
	server := newFaultyEnrolment(t, newPreauthorizedEnrollmentFixture(t))
	tokens := mintLinuxTokens(t, server.preauthorizedEnrollmentFixture, 3)
	first := newClaimingMac(t, server.router, tokens[0].Capability)
	readyLinuxCompletion(t, *first, tokens[0].Capability, "first machine").enrol(t)

	copied := *first
	copied.capability = tokens[1].Capability
	agent := faultyAgent{claimingMac: &copied, name: "copied machine", platform: "linux", token: true}
	answer, proposal := server.claimProved(t, agent)
	server.atEveryStatement(t, "copied key", true, server.commit(t, agent, answer, proposal), http.StatusUnauthorized)
	if n, _, _, _ := keyAnomalies(t, server.preauthorizedEnrollmentFixture); n != 1 {
		t.Errorf("copied key was recorded %d times, want once", n)
	}

	agent = faultyAgent{claimingMac: newClaimingMac(t, server.router, tokens[2].Capability), name: "first machine", platform: "linux", token: true}
	answer, proposal = server.claimProved(t, agent)
	server.atEveryStatement(t, "name in use", true, server.commit(t, agent, answer, proposal), http.StatusConflict)

	expired := mintLinuxTokensFor(t, server.preauthorizedEnrollmentFixture, "test", 1)
	agent = faultyAgent{claimingMac: newClaimingMac(t, server.router, expired[0].Capability), name: "late machine", platform: "linux", token: true}
	late := agent.claimV3As(t, agent.name, "linux", http.StatusCreated)
	proof := agent.proof(t, late)
	server.expireToken(t, expired[0].ID)
	server.atEveryStatement(t, "proof with an expired token", true, func() *httptest.ResponseRecorder {
		return agent.post(t, "/agent/v1/enrollment/complete", proof, late.credentials())
	}, http.StatusUnauthorized)
	if n := server.count(t, `SELECT use_count FROM preauthorized_enrollment_authorizations WHERE id=$1`, expired[0].ID); n != 0 {
		t.Errorf("the refused proof spent %d uses", n)
	}
	if n := server.count(t, `SELECT count(*) FROM managed_endpoints`); n != 1 {
		t.Errorf("%d devices after the refusals, want the first machine only", n)
	}
}

func (server faultyEnrolment) expireToken(t *testing.T, id string) {
	t.Helper()
	if _, err := server.harness.MigrationPool().Exec(t.Context(), `UPDATE preauthorized_enrollment_authorizations SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

// #4812 AC2. With a working database a refused, spent, expired or wrong
// credential is a 401 at every step that takes one, and all of them read the same.
func TestEnrolmentStillRefusesABadCredential(t *testing.T) {
	t.Parallel()
	server := newFaultyEnrolment(t, newPreauthorizedEnrollmentFixture(t))
	answers := map[string]string{}
	refused := func(what string, response *httptest.ResponseRecorder) {
		t.Helper()
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s = %d %s, want 401", what, response.Code, response.Body)
		}
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		delete(body, "requestId")
		answers[fmt.Sprint(body)] = what
	}
	expireClaim := func(claim string) {
		t.Helper()
		if _, err := server.harness.MigrationPool().Exec(t.Context(), `UPDATE device_enrollment_claims SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`, claim); err != nil {
			t.Fatal(err)
		}
	}
	newAgent := func(capability string) *claimingMac { return newClaimingMac(t, server.router, capability) }
	prove := func(mac *claimingMac, answer claimAnswer) *httptest.ResponseRecorder {
		return mac.post(t, "/agent/v1/enrollment/complete", mac.proof(t, answer), answer.credentials())
	}
	challenge := func(mac *claimingMac, answer claimAnswer) *httptest.ResponseRecorder {
		return mac.post(t, "/agent/v1/enrollment/challenges", []byte(proposalV2Linux), answer.credentials())
	}
	tokens := mintLinuxTokens(t, server.preauthorizedEnrollmentFixture, 4)

	good := newAgent(tokens[0].Capability)
	answer := good.claimV3As(t, "good machine", "linux", http.StatusCreated)
	wrong := answer
	wrong.ClaimSecret = newAgent("").publicKey[:len(answer.ClaimSecret)]
	refused("proof with a wrong secret", prove(good, wrong))
	refused("challenge before the proof", challenge(good, answer))
	if response := prove(good, answer); response.Code != http.StatusNoContent {
		t.Fatalf("proof = %d", response.Code)
	}
	refused("challenge with a wrong secret", challenge(good, wrong))
	submission := good.submissionV2(t, good.challengeV2(t, answer, proposalV2Linux))
	refused("completion with a wrong secret", good.complete(t, wrong, submission))
	forged := submission
	forged.Signature = newAgent("").submissionV2(t, good.challengeV2(t, answer, proposalV2Linux)).Signature
	refused("completion signed with another key", good.complete(t, answer, forged))
	expireClaim(answer.ClaimID)
	refused("challenge for an expired claim", challenge(good, answer))
	refused("completion of an expired claim", good.complete(t, answer, submission))

	owner, err := endpoint.NewPreauthorizedEnrollmentService(server.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, server.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	revoked := newAgent(tokens[1].Capability)
	answer = revoked.claimV3As(t, "revoked machine", "linux", http.StatusCreated)
	if _, err := owner.Revoke(t.Context(), server.session, tokens[1].ID); err != nil {
		t.Fatal(err)
	}
	refused("proof with a revoked token", prove(revoked, answer))

	expired := newAgent(tokens[2].Capability)
	answer = expired.claimV3As(t, "expired machine", "linux", http.StatusCreated)
	server.expireToken(t, tokens[2].ID)
	refused("proof with an expired token", prove(expired, answer))

	spent := newAgent(tokens[3].Capability)
	answer = spent.claimV3As(t, "spent machine", "linux", http.StatusCreated)
	if _, err := server.harness.MigrationPool().Exec(t.Context(), `UPDATE preauthorized_enrollment_authorizations SET state='consumed',use_count=maximum_uses,consumed_at=clock_timestamp() WHERE id=$1`, tokens[3].ID); err != nil {
		t.Fatal(err)
	}
	refused("proof with a spent token", prove(spent, answer))

	if len(answers) != 1 {
		t.Errorf("a refusal tells the caller its reason: %v", answers)
	}
	if n := server.count(t, `SELECT count(*) FROM managed_endpoints`); n != 0 {
		t.Errorf("refused credentials enrolled %d devices", n)
	}
}
