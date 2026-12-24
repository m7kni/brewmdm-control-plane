package posture_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestCheckPolicyGraceNoticeFollowsTheCurrentEnrolmentAndEpisode(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	enrolment := p.Mac(0, 0, posture.GoodMacFacts("false"))
	other := p.Mac(0, 0, posture.GoodMacFacts("true"))
	agent := p.CorrelatedEndpoint(enrolment, "verified")
	group := p.Group("Grace notice devices", []uuid.UUID{enrolment})
	createGraceNoticePolicy(t, p, group, "Grace notice", 2, true)
	holder := seedGraceNoticeHolder(p, enrolment)
	routes := mountGraceNoticeRoutes(t, p, agent)
	commandCounts := func() [4]int {
		return [4]int{
			p.Count(`SELECT count(*) FROM mdm_commands`),
			p.Count(`SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment),
			p.Count(`SELECT count(*) FROM operations`),
			p.Count(`SELECT count(*) FROM operation_schedules`),
		}
	}
	before := commandCounts()
	assertNoticeCount(t, routes.read(t), 0, "before the sweep accepts an episode")

	sweepGraceNotice(t, p)
	verdict := p.Verdict(enrolment)
	if len(verdict.Rules) != 1 || verdict.Rules[0].State != posture.RuleUnknown || verdict.Rules[0].Reason != posture.ReasonGracePeriod {
		t.Fatalf("FileVault rule not in grace: %+v", verdict.Rules)
	}
	first := assertNoticeCount(t, routes.read(t), 1, "first accepted grace start")[0]
	text := strings.ToLower(first.Title + " " + first.Body)
	if !strings.Contains(text, "filevault") || !strings.Contains(text, "turn on") {
		t.Fatalf("notice does not name FileVault and how to fix it: %+v", first)
	}
	if n := p.Count(`SELECT count(*) FROM device_messages WHERE id=$1 AND author_kind='posture-grace' AND created_by_user_id IS NULL AND created_by_session_id IS NULL`, first.ID); n != 1 {
		t.Fatal("notice does not have explicit system authorship")
	}
	if got := routes.report(t, first.ID, devicemessage.EventDisplayed); got.Code != http.StatusOK {
		t.Fatalf("current grace receipt = %d %s", got.Code, got.Body)
	}
	sweepGraceNotice(t, p)
	if replay := assertNoticeCount(t, routes.read(t), 1, "replayed sweep")[0]; replay.ID != first.ID || !replay.Displayed {
		t.Fatalf("replay did not keep the same notice and receipt: %+v", replay)
	}
	if n := p.Count(`SELECT count(*) FROM device_message_recipients WHERE device_id=$1`, agent); n != 1 {
		t.Fatalf("replayed sweep left %d notice recipients, want one", n)
	}

	observeFileVault(p, enrolment, "true")
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 0, "ended episode")
	if got := routes.report(t, first.ID, devicemessage.EventAcknowledged); got.Code != http.StatusNotFound {
		t.Fatalf("ended episode receipt = %d %s", got.Code, got.Body)
	}

	observeFileVault(p, enrolment, "false")
	sweepGraceNotice(t, p)
	second := assertNoticeCount(t, routes.read(t), 1, "new failing episode")[0]
	if second.ID == first.ID {
		t.Fatal("new failure reused the ended episode's notice")
	}
	// A change to the live bearer-to-enrolment link alone must revoke visibility
	// and new receipts, even if the failure clock and policy are unchanged.
	clearCorrelation := `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none'
	 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`
	p.Exec(clearCorrelation, enrolment)
	p.Correlate(other, agent, "verified")
	assertNoticeCount(t, routes.read(t), 0, "wrong current enrolment")
	if got := routes.report(t, second.ID, devicemessage.EventAcknowledged); got.Code != http.StatusNotFound {
		t.Fatalf("wrong enrolment receipt = %d %s", got.Code, got.Body)
	}
	p.Exec(clearCorrelation, other)
	p.Exec(`UPDATE mdm_agent_device_correlations SET agent_device_id=$2,status='verified',confidence='verified'
	 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, agent)
	assertNoticeCount(t, routes.read(t), 0, "correlation restoration must not revive an old notice")

	observeFileVault(p, enrolment, "true")
	sweepGraceNotice(t, p)
	observeFileVault(p, enrolment, "false")
	sweepGraceNotice(t, p)
	third := assertNoticeCount(t, routes.read(t), 1, "new episode on the restored correlation")[0]
	if _, err := p.Pool().Exec(t.Context(), `UPDATE scim_identities SET active=false, deactivated_at=clock_timestamp() WHERE oidc_identity_id=$1`, holder); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Pool().Exec(t.Context(), `UPDATE scim_identities SET active=true, deactivated_at=NULL WHERE oidc_identity_id=$1`, holder); err != nil {
		t.Fatal(err)
	}
	assertNoticeCount(t, routes.read(t), 0, "SCIM reactivation without an intervening poll or sweep")
	if got := routes.report(t, third.ID, devicemessage.EventAcknowledged); got.Code != http.StatusNotFound {
		t.Fatalf("reactivated holder's old receipt = %d %s", got.Code, got.Body)
	}

	observeFileVault(p, enrolment, "true")
	sweepGraceNotice(t, p)
	observeFileVault(p, enrolment, "false")
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 1, "fresh failure after directory reactivation")
	p.Exec(`UPDATE mdm_agent_device_correlations SET agent_device_id=$2,status='high',confidence='high'
	 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, other, agent)
	p.Exec(clearCorrelation, other)
	assertNoticeCount(t, routes.read(t), 0, "clearing a second strong correlation must not revive the old notice")
	if after := commandCounts(); after != before {
		t.Fatalf("grace delivery changed command, queue, operation or schedule counts: before %v, after %v", before, after)
	}
}

func TestCheckPolicyGraceNoticeNamesTheFailedCustomCheck(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	enrolment := p.Mac(0, 0, posture.GoodMacFacts("true"))
	agent := p.CorrelatedEndpoint(enrolment, "verified")
	group := p.Group("Lab Macs", []uuid.UUID{enrolment})
	seedGraceNoticeHolder(p, enrolment)
	routes := mountGraceNoticeRoutes(t, p, agent)
	const checkName = "Free storage floor"
	const fact = "storage_free_gb"
	policy, err := p.Service().CreateCheckPolicy(t.Context(), p.Owner(), posture.CheckPolicyRequest{
		Name: "Lab baseline", Platform: "macos", GroupIDs: []string{group.String()}, GraceDays: 2, NotifyUserDuringGrace: true,
		CustomCheck: &posture.InventoryCheckInput{Name: checkName, Predicate: groups.Predicate{Fact: fact, Op: "greater_than_or_equal", Value: "20"}},
	})
	if err != nil || len(policy.RuleIDs) != 1 {
		t.Fatalf("create custom policy: %+v, %v", policy, err)
	}
	// The correlated Mac's reported 10 GB is below the authored 20 GB floor.
	observation := uuid.New()
	p.Exec(`INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts)
	 VALUES ($1,$2,statement_timestamp(),statement_timestamp(),sha256('fixture facts'),'{"hardware":{"storageFreeBytes":10000000000}}'::jsonb)`, observation, agent)
	p.Exec(`INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at)
	 SELECT device_id,id,collected_at,accepted_at FROM device_fact_observations WHERE id=$1`, observation)

	sweepGraceNotice(t, p)
	rules := p.Verdict(enrolment).Rules
	if len(rules) != 1 || rules[0].RuleID != policy.RuleIDs[0] || rules[0].Reason != posture.ReasonGracePeriod {
		t.Fatalf("custom check was not in grace: %+v", rules)
	}
	message := assertNoticeCount(t, routes.read(t), 1, "first accepted custom check grace start")[0]
	text := message.Title + " " + message.Body
	if !strings.Contains(text, checkName) || !strings.Contains(strings.ToLower(text), "contact your it administrator") {
		t.Fatalf("notice does not name %q and offer a next step: %q", checkName, text)
	}
	if strings.Contains(text, fact) || strings.Contains(text, "10000000000") {
		t.Fatalf("notice includes internal predicate or inventory evidence: %q", text)
	}
}

func TestCheckPolicyGraceNoticeUsesProvenSecurityInfoWhenDeclarativeInputIsUnreadable(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	enrolment := p.Mac(0, 0, posture.GoodMacFacts("null"))
	p.UnprovenProjection(enrolment)
	agent := p.CorrelatedEndpoint(enrolment, "verified")
	group := p.Group("Grace notice devices", []uuid.UUID{enrolment})
	createGraceNoticePolicy(t, p, group, "Notice", 2, true)
	seedGraceNoticeHolder(p, enrolment)
	routes := mountGraceNoticeRoutes(t, p, agent)

	wantRule := func(state posture.RuleState, reason posture.Reason) {
		t.Helper()
		rules := p.Verdict(enrolment).Rules
		if len(rules) != 1 || rules[0].State != state || rules[0].Reason != reason {
			t.Fatalf("FileVault verdict = %+v, want %s/%s", rules, state, reason)
		}
	}
	sweepGraceNotice(t, p)
	wantRule(posture.RuleEvaluationError, posture.ReasonEvaluationFailed)
	assertNoticeCount(t, routes.read(t), 0, "neither source proves that FileVault is off")

	// Leave the failed declarative projection in place. Only the fresh
	// SecurityInfo observation changes, and independently proves a failure.
	observeFileVault(p, enrolment, "false")
	sweepGraceNotice(t, p)
	wantRule(posture.RuleUnknown, posture.ReasonGracePeriod)
	message := assertNoticeCount(t, routes.read(t), 1, "fresh SecurityInfo proves FileVault is off despite unreadable declarative input")[0]
	if !strings.Contains(message.Title, "FileVault") {
		t.Fatalf("notice does not name the independently proved check: %q", message.Title)
	}
	if got := routes.report(t, message.ID, devicemessage.EventDisplayed); got.Code != http.StatusOK {
		t.Fatalf("proved grace receipt = %d %s", got.Code, got.Body)
	}

	// Even a previously accepted notice must stay hidden if neither source
	// can still prove the failure. No intervening sweep retires it for us.
	observeFileVault(p, enrolment, "null")
	wantRule(posture.RuleEvaluationError, posture.ReasonEvaluationFailed)
	assertNoticeCount(t, routes.read(t), 0, "loss of independent evidence")
	if got := routes.report(t, message.ID, devicemessage.EventAcknowledged); got.Code != http.StatusNotFound {
		t.Fatalf("receipt without corroborating evidence = %d %s", got.Code, got.Body)
	}
}

func TestCheckPolicyGraceNoticeIsAtomicAndDoesNotBackfill(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	enrolment := p.Mac(0, 0, posture.GoodMacFacts("false"))
	agent := p.CorrelatedEndpoint(enrolment, "verified")
	group := p.Group("Grace notice devices", []uuid.UUID{enrolment})
	long := createGraceNoticePolicy(t, p, group, "Notice", 2, true)
	short := createGraceNoticePolicy(t, p, group, "Shorter grace without notice", 1, false)
	seedGraceNoticeHolder(p, enrolment)
	routes := mountGraceNoticeRoutes(t, p, agent)
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 0, "only the shorter non-opted-in grace applies")
	if _, err := p.Service().RetireCheckPolicy(t.Context(), p.Owner(), short.ID, short.Revision); err != nil {
		t.Fatal(err)
	}
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 0, "opting in never backfills an already accepted episode")

	observeFileVault(p, enrolment, "true")
	sweepGraceNotice(t, p)
	observeFileVault(p, enrolment, "false")
	// Fail the companion insert after the grace insert, with real app grants.
	p.Exec(`ALTER TABLE device_messages ADD CONSTRAINT fixture_refuse_grace CHECK (author_kind <> 'posture-grace')`)
	if _, err := p.Service().Sweep(t.Context()); err == nil {
		t.Fatal("notice insertion failure did not fail the sweep")
	}
	if n := p.Count(`SELECT count(*) FROM posture_grace_starts WHERE enrolment_id=$1`, enrolment); n != 0 {
		t.Fatalf("notice insertion failure left %d committed grace starts", n)
	}
	p.Exec(`ALTER TABLE device_messages DROP CONSTRAINT fixture_refuse_grace`)
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 1, "retry can accept and queue the same transition")
	if _, err := p.Service().UpdateCheckPolicy(t.Context(), p.Owner(), long.ID, posture.CheckPolicyRequest{
		Name: long.Name, RuleIDs: long.RuleIDs, GroupIDs: []string{group.String()}, ExpectedRevision: long.Revision, GraceDays: 2,
	}); err != nil {
		t.Fatal(err)
	}
	assertNoticeCount(t, routes.read(t), 0, "current revision now opts out, before any sweep")
}

func TestCheckPolicyGraceNoticeDoesNotFallBackToUnassignedMac(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	enrolment := p.Mac(0, 0, posture.GoodMacFacts("false"))
	agent := p.CorrelatedEndpoint(enrolment, "verified")
	group := p.Group("Grace notice devices", []uuid.UUID{enrolment})
	createGraceNoticePolicy(t, p, group, "Notice", 2, true)
	routes := mountGraceNoticeRoutes(t, p, agent)
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 0, "the verified Mac has no current directory holder")
	seedGraceNoticeHolder(p, enrolment)
	sweepGraceNotice(t, p)
	assertNoticeCount(t, routes.read(t), 0, "a new holder does not backfill an existing episode")
}

func createGraceNoticePolicy(t *testing.T, p posture.Harness, group uuid.UUID, name string, days int, notice bool) posture.CheckPolicy {
	t.Helper()
	policy, err := p.Service().CreateCheckPolicy(t.Context(), p.Owner(), posture.CheckPolicyRequest{
		Name: name, Platform: "macos", RuleIDs: []string{"storage-encryption"}, GroupIDs: []string{group.String()}, GraceDays: days, NotifyUserDuringGrace: notice,
	})
	if err != nil {
		t.Fatal(err)
	}
	if policy.NotifyUserDuringGrace != notice {
		t.Fatalf("policy opt-in = %v, want %v", policy.NotifyUserDuringGrace, notice)
	}
	return policy
}

func sweepGraceNotice(t *testing.T, p posture.Harness) {
	t.Helper()
	if _, err := p.Service().Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func observeFileVault(p posture.Harness, enrolment uuid.UUID, value string) {
	p.Exec(`UPDATE mdm_inventory_facts SET observed_at=clock_timestamp(), value=$3::jsonb WHERE enrolment_id=$1 AND path=$2`, enrolment, "SecurityInfo/SecurityInfo/FDE_Enabled", value)
}

func assertNoticeCount(t *testing.T, messages []wire.CompanionNoticesMessageV1, count int, step string) []wire.CompanionNoticesMessageV1 {
	t.Helper()
	if len(messages) != count {
		t.Fatalf("%s: companion read returned %d notices, want %d", step, len(messages), count)
	}
	return messages
}

type graceNoticeRoutes struct {
	router http.Handler
	token  string
}

type graceBrowserStub struct{}

func (graceBrowserStub) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	panic("the device origin must never use the browser session")
}

func mountGraceNoticeRoutes(t *testing.T, p posture.Harness, agent uuid.UUID) graceNoticeRoutes {
	t.Helper()
	key, challenge := uuid.New(), uuid.New()
	token := make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes)
	copy(token, agent[:])
	digest := sha256.Sum256(token)
	p.Exec(`INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at)
	 VALUES ($1,$2,1,'key','active',clock_timestamp())`, key, agent)
	p.Exec(`INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
	 VALUES ($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge, agent, key)
	p.Exec(`INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
	 VALUES (gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, agent, key, challenge, digest[:])

	notices, err := devicemessage.NewService(p.Pool())
	if err != nil {
		t.Fatal(err)
	}
	notices = notices.WithGraceEligibility(p.Service())
	router := chi.NewRouter()
	if err := httpapi.MountCompanionNoticeRoutes(router, httpapi.CompanionNoticeRoutesConfig{
		PublicOrigin: "https://console.example.test", AgentOrigin: "https://agent.example.test", Sessions: graceBrowserStub{}, Sender: notices,
		Agent: httpapi.AgentNoticeRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(p.Pool()), Service: notices},
	}); err != nil {
		t.Fatal(err)
	}
	return graceNoticeRoutes{router: router, token: base64.RawURLEncoding.EncodeToString(token)}
}

const graceLocalUser = `"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}`

func (r graceNoticeRoutes) send(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://agent.example.test"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.token)
	w := httptest.NewRecorder()
	r.router.ServeHTTP(w, req)
	return w
}

func (r graceNoticeRoutes) read(t *testing.T) []wire.CompanionNoticesMessageV1 {
	t.Helper()
	w := r.send(t, "/agent/v1/notices/query", `{"schemaVersion":1,`+graceLocalUser+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("mounted notice query = %d %s", w.Code, w.Body)
	}
	packet, err := wire.DecodeQueryResponseV1(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return packet.Messages
}

func (r graceNoticeRoutes) report(t *testing.T, id, event string) *httptest.ResponseRecorder {
	t.Helper()
	return r.send(t, "/agent/v1/notices/receipts", `{"schemaVersion":1,"messageId":"`+id+`","event":"`+event+`",`+graceLocalUser+`}`)
}

func seedGraceNoticeHolder(p posture.Harness, enrolment uuid.UUID) uuid.UUID {
	// The connection the harness's Owner signed in on; there is only one active.
	const issuer = "https://issuer.testdb.invalid"
	user, identity := uuid.New(), uuid.New()
	p.Exec(`INSERT INTO users (id,state) VALUES ($1,'active')`, user)
	p.Exec(`INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id)
	 SELECT $1,id,issuer,'fixture-holder',$2 FROM oidc_connections WHERE issuer=$3`, identity, user, issuer)
	p.Exec(`INSERT INTO scim_identities (id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
	 SELECT gen_random_uuid(),connection_id,'fixture-holder','fixture-holder',user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp()
	 FROM oidc_identities WHERE id=$1`, identity)
	p.Exec(`INSERT INTO device_directory_assignments (id,target_enrolment_id,kind,provider,subject_id,source,verified,oidc_identity_id,assigned_by_user_id,started_at)
	 VALUES (gen_random_uuid(),$1,'user',$2,'fixture-holder','manual',true,$3,$4,clock_timestamp())`, enrolment, issuer, identity, p.Owner().UserID)
	return identity
}
