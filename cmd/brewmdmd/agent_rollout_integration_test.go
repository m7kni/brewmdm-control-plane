package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/micromdm/plist"
)

// rolloutFixture is the fresh-Mac fixture with the delivery service the daemon
// composes, and a queue that builds secret-bearing commands through it.
type rolloutFixture struct {
	freshMacFixture
	service *agentrollout.Service
	route   mdmcommand.SecretMaterialiser
	queue   *mdmcommand.PostgresQueue
}

func newRolloutFixture(t *testing.T) rolloutFixture {
	t.Helper()
	f := newFreshMacFixture(t)
	if _, err := appschema.BindAgentOrigin(f.ctx, f.h.MigrationPool(), splitDeviceOrigin); err != nil {
		t.Fatal(err)
	}
	service, err := agentrollout.NewService(f.h.ApplicationPool(), agentrollout.Config{
		LookupKey: bytes.Repeat([]byte{0x4d}, 32), LookupKeyVersion: 7, LookupMAC: endpoint.PreauthorizedEnrollmentLookupMAC,
		ApprovalOrigin: "https://console.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	secrets := withAgentRolloutMaterialiser(nil, service)
	if len(secrets) != 1 {
		t.Fatalf("materialisers = %d, want one", len(secrets))
	}
	return rolloutFixture{f, service, secrets[0], mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithSecretMaterialiser(secrets[0])}
}

func (f rolloutFixture) sweep(t *testing.T) {
	t.Helper()
	if err := f.service.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func (f rolloutFixture) installAgent(t *testing.T, mac enrolledMac) {
	t.Helper()
	f.reportPackages(t, mac, map[string]any{"identifier": f.agentID, "version": freshMacFixturePackageVersion, "state": "installed"})
}

type rolloutDelivery struct {
	id, command   uuid.UUID
	attempt       int
	state, reason string
	asked         bool
}

func (f rolloutFixture) deliveries(t *testing.T, mac enrolledMac) []rolloutDelivery {
	t.Helper()
	rows, err := f.h.ApplicationPool().Query(f.ctx, `SELECT id,install_command_id,attempt,state,COALESCE(close_reason,''),owner_requested FROM mdm_agent_rollout_deliveries WHERE enrolment_id=$1 ORDER BY attempt`, mac.enrolment)
	if err != nil {
		t.Fatal(err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (rolloutDelivery, error) {
		var value rolloutDelivery
		err := row.Scan(&value.id, &value.command, &value.attempt, &value.state, &value.reason, &value.asked)
		return value, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func (f rolloutFixture) only(t *testing.T, mac enrolledMac, state, reason string) rolloutDelivery {
	t.Helper()
	found := f.deliveries(t, mac)
	if len(found) != 1 || found[0].state != state || found[0].reason != reason {
		t.Fatalf("deliveries = %+v, want one %s %s", found, state, reason)
	}
	return found[0]
}

func (f rolloutFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var count int
	if err := f.h.MigrationPool().QueryRow(f.ctx, query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// enrolmentSettings reads the agent's managed settings out of an InstallProfile
// command.
func enrolmentSettings(t *testing.T, raw []byte) (domain string, settings map[string]any) {
	t.Helper()
	var command struct {
		Command struct {
			RequestType string
			Payload     []byte
		}
	}
	if err := plist.Unmarshal(raw, &command); err != nil || command.Command.RequestType != "InstallProfile" {
		t.Fatalf("command = %q, %v", command.Command.RequestType, err)
	}
	var profile struct {
		PayloadIdentifier string
		PayloadContent    []struct {
			PayloadType       string
			ManagedEnrollment map[string]any
		}
	}
	if err := plist.Unmarshal(command.Command.Payload, &profile); err != nil || profile.PayloadIdentifier != "app.brewmdm.agent-enrolment" || len(profile.PayloadContent) != 1 {
		t.Fatalf("profile = %+v, %v", profile, err)
	}
	return profile.PayloadContent[0].PayloadType, profile.PayloadContent[0].ManagedEnrollment
}

// TestAgentRolloutSendsOneTokenToAMacInTheGroup is #4139 AC2 on the sending
// side: a Mac with the agent installed, in a group with the setting on, gets
// one token, made when the Mac collects it and stored nowhere.
func TestAgentRolloutSendsOneTokenToAMacInTheGroup(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	outside := f.seedMacOutsideRollout(t, true, true)
	unsupervised := f.seedMac(t, false, true)
	f.installAgent(t, outside)
	f.installAgent(t, unsupervised)

	f.sweep(t)
	if found := f.deliveries(t, mac); len(found) != 0 {
		t.Fatalf("a Mac with no agent installed got %+v", found)
	}
	// Anything the sweep asked the Mac meanwhile is answered before it installs.
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1 AND state='queued'`, mac.enrolment)
	f.installAgent(t, mac)
	f.sweep(t)
	f.sweep(t)
	queued := f.only(t, mac, "queued", "")
	for name, other := range map[string]enrolledMac{"outside every rollout group": outside, "not supervised": unsupervised} {
		if found := f.deliveries(t, other); len(found) != 0 {
			t.Errorf("a Mac %s got %+v", name, found)
		}
	}
	if got := f.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations`); got != 0 {
		t.Fatalf("%d tokens exist before the Mac checked in, want none", got)
	}

	reply, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != queued.command.String() {
		t.Fatalf("reply = %+v, %v; want the enrolment profile", reply.Command, err)
	}
	// Raw is the stored command, which only names the profile. Body is what the
	// Mac receives.
	if !bytes.Equal(reply.Command.Raw, []byte("BREWMDM-SEALED:InstallProfile")) {
		t.Fatal("the stored command is not the placeholder")
	}
	domain, settings := enrolmentSettings(t, reply.Body)
	token, _ := settings["token"].(string)
	secret, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(secret) != 32 || domain != "app.brewmdm.daemon" || settings["origin"] != "https://devices.example.test" || settings["approvalOrigin"] != "https://console.example.test" {
		t.Fatalf("domain=%s, %d settings, %d token bytes, %v", domain, len(settings), len(secret), err)
	}
	f.only(t, mac, "delivered", "")

	// One token for one device, for at most an hour, into the chosen group.
	if got := f.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations token JOIN mdm_agent_rollout_deliveries delivery ON delivery.id=token.managed_delivery_id
 WHERE delivery.id=$1 AND token.target_group_id=delivery.target_group_id AND token.maximum_uses=1 AND token.endpoint_update_variant='production'
 AND token.minted_by_user_id=$2 AND token.expires_at<=clock_timestamp()+interval '1 hour'`, queued.id, f.userID); got != 1 {
		t.Fatalf("matching tokens = %d, want one", got)
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_commands WHERE position($1::bytea IN raw_payload)>0 OR position($2::bytea IN raw_payload)>0`, []byte(token), secret); got != 0 {
		t.Fatal("a stored command holds the token")
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE position($1 IN data::text)>0`, token); got != 0 {
		t.Fatal("an audit event holds the token")
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.agent-rollout.token-delivered' AND subject_id=$1`, mac.enrolment); got != 1 {
		t.Fatalf("token delivery audits = %d, want one", got)
	}

	// The Mac asks again before it answers: it gets another token.
	var again []byte
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		again, err = f.route.Materialise(f.ctx, tx, mdmcommand.SecretDelivery{EnrolmentID: mac.enrolment, CommandID: queued.command, CommandUUID: queued.command.String(), RequestType: "InstallProfile"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, second := enrolmentSettings(t, again); second["token"] == nil || second["token"] == token {
		t.Fatal("a second offer repeated the first token")
	}
}

// TestAgentRolloutAsksAMacForItsAppsSoon is #4543 AC2: a Mac in a rollout
// group with no agent is asked for its installed apps again well inside the
// daily schedule, so an agent installed by hand is enrolled without a manual
// refresh. A Mac outside the group or with an agent record is not.
func TestAgentRolloutAsksAMacForItsAppsSoon(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	outside := f.seedMacOutsideRollout(t, true, true)
	settled := f.seedMac(t, true, true)
	f.exec(t, `UPDATE mdm_devices SET serial_number='SYNTHETIC-SETTLED' WHERE device_channel_id=$1`, settled.channel)
	settledAgent := f.seedAgent(t, "Settled Mac's agent", "SYNTHETIC-SETTLED")
	f.exec(t, `INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}',sha256('{}'),now())`, settled.channel, settledAgent)
	asked := func(target enrolledMac) int {
		t.Helper()
		return f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList'`, target.enrolment)
	}
	// age moves the last ask ten minutes back.
	age := func() {
		t.Helper()
		f.exec(t, `UPDATE mdm_commands SET created_at=created_at-interval '10 minutes' WHERE request_type='InstalledApplicationList'`)
	}
	answer := func(apps ...any) {
		t.Helper()
		reply, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.RequestType != "InstalledApplicationList" {
			t.Fatalf("reply = %+v, %v; want the app list query", reply.Command, err)
		}
		raw, err := plist.Marshal(map[string]any{"CommandUUID": reply.Command.UUID, "Status": "Acknowledged", "UDID": mac.channel, "InstalledApplicationList": apps})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}

	f.sweep(t)
	f.sweep(t)
	if got := asked(mac); got != 1 {
		t.Fatalf("a due Mac was asked for its apps %d times, want once", got)
	}
	answer()
	f.sweep(t)
	if got := asked(mac); got != 1 {
		t.Fatalf("a Mac that has just answered was asked %d times, want once", got)
	}
	age()
	f.sweep(t)
	if got := asked(mac); got != 2 {
		t.Fatalf("a Mac with no agent was asked %d times after ten minutes, want twice", got)
	}
	// #4545 AC3: the agent is the last of 400 apps.
	apps := make([]any, 0, 400)
	for index := range 399 {
		apps = append(apps, map[string]any{"Identifier": fmt.Sprintf("com.example.app%d", index), "Name": "App", "ShortVersion": "1.0", "Version": "100", "BundleSize": 1024, "Installing": false})
	}
	answer(append(apps, map[string]any{"Identifier": "app.brewmdm.app", "Installing": false})...)
	f.sweep(t)
	f.only(t, mac, "queued", "")
	age()
	f.sweep(t)
	if got := asked(mac); got != 2 {
		t.Fatalf("a Mac with a live delivery was asked %d times, want no third", got)
	}
	for name, other := range map[string]enrolledMac{"outside every rollout group": outside, "with an agent record": settled} {
		if got := asked(other); got != 0 {
			t.Errorf("a Mac %s was asked %d times", name, got)
		}
	}
}

// TestAgentRolloutFindsTheAgentByItsDaemon covers a Mac whose app list leaves
// out an app new in /Applications: the agent's daemon alone shows which build
// is there, and the token goes to that build. Another part alone does not.
func TestAgentRolloutFindsTheAgentByItsDaemon(t *testing.T) {
	f := newRolloutFixture(t)
	for daemon, sent := range map[string]bool{"app.brewmdm.daemon": true, "uk.brewmdm.daemon": true, "com.example.daemon": false} {
		mac := f.seedMac(t, true, true)
		f.sweep(t)
		asked, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || asked.Command == nil || asked.Command.RequestType != "InstalledApplicationList" {
			t.Fatalf("%s: reply = %+v, %v; want the app list query", daemon, asked.Command, err)
		}
		raw, err := plist.Marshal(map[string]any{"CommandUUID": asked.Command.UUID, "Status": "Acknowledged", "UDID": mac.channel, "InstalledApplicationList": []any{map[string]any{"Identifier": daemon, "Installing": false}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: asked.Command.UUID, Raw: raw}); err != nil {
			t.Fatal(err)
		}
		f.sweep(t)
		if !sent {
			if found := f.deliveries(t, mac); len(found) != 0 {
				t.Errorf("%s: deliveries = %+v, want none", daemon, found)
			}
			continue
		}
		if found := f.deliveries(t, mac); len(found) != 1 || found[0].state != "queued" {
			t.Errorf("%s: deliveries = %+v, want one queued", daemon, found)
			continue
		}
		offered, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || offered.Command == nil {
			t.Fatalf("%s: reply = %+v, %v; want the enrolment profile", daemon, offered.Command, err)
		}
		if domain, settings := enrolmentSettings(t, offered.Body); domain != daemon || settings["token"] == nil {
			t.Errorf("%s: the token went to %s", daemon, domain)
		}
	}
}

// TestAgentRolloutStopsWithTheSetting closes a sent delivery when its group's
// setting goes off, then takes the profile that carried the token off the Mac.
func TestAgentRolloutStopsWithTheSetting(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.installAgent(t, mac)
	f.sweep(t)
	queued := f.only(t, mac, "queued", "")
	if reply, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil {
		t.Fatalf("reply = %+v, %v", reply.Command, err)
	}

	f.saveRollout(t, f.rollout, uuid.Nil)
	f.sweep(t)
	f.only(t, mac, "closed", "policy-off")
	if got := f.count(t, `SELECT count(*) FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE q.enrolment_id=$1 AND c.request_type='RemoveProfile'`, mac.enrolment); got != 1 {
		t.Fatalf("profile removals = %d, want one", got)
	}
	err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := f.route.Materialise(f.ctx, tx, mdmcommand.SecretDelivery{EnrolmentID: mac.enrolment, CommandID: queued.command, CommandUUID: queued.command.String(), RequestType: "InstallProfile"})
		return err
	})
	if !errors.Is(err, mdmcommand.ErrSecretUnavailable) {
		t.Fatalf("a closed delivery's command: %v, want no profile", err)
	}
	f.sweep(t)
	f.only(t, mac, "closed", "policy-off")
}

// closeLive ends the Mac's running delivery as the sweep would for the reason.
func (f rolloutFixture) closeLive(t *testing.T, mac enrolledMac, reason string) {
	t.Helper()
	f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason=$2,settled_at=clock_timestamp() WHERE enrolment_id=$1 AND state IN ('queued','delivered')`, mac.enrolment, reason)
}

// age moves every delivery of the Mac into the past.
func (f rolloutFixture) age(t *testing.T, mac enrolledMac, by time.Duration) {
	t.Helper()
	f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET created_at=created_at-make_interval(secs=>$2),settled_at=settled_at-make_interval(secs=>$2) WHERE enrolment_id=$1`, mac.enrolment, by.Seconds())
}

// A Mac that is off or updating while its token lasts has not failed, so lapsed
// tokens never stop the server. After the third they are a day apart.
func TestAgentRolloutKeepsTryingAfterALapsedToken(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.installAgent(t, mac)
	lapse := func(attempt int) {
		t.Helper()
		f.sweep(t)
		found := f.deliveries(t, mac)
		if len(found) != attempt || found[attempt-1].state != "queued" {
			t.Fatalf("attempt %d: %+v", attempt, found)
		}
		f.closeLive(t, mac, "expired")
		f.age(t, mac, time.Hour)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		lapse(attempt)
	}
	f.sweep(t)
	if found := f.deliveries(t, mac); len(found) != 3 {
		t.Fatalf("deliveries an hour after the third lapse = %+v, want no fourth yet", found)
	}
	for attempt := 4; attempt <= 5; attempt++ {
		f.age(t, mac, 24*time.Hour)
		lapse(attempt)
	}
}

// TestAgentRolloutStopsAfterRepeatedFailures covers the bounded retry: an agent
// uses the token and does not finish, the server waits, stops after three
// attempts, and an Owner can start another at once.
func TestAgentRolloutStopsAfterRepeatedFailures(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.installAgent(t, mac)
	fail := func() {
		t.Helper()
		f.closeLive(t, mac, "incomplete")
	}
	waited := func() {
		t.Helper()
		f.age(t, mac, time.Hour)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		f.sweep(t)
		found := f.deliveries(t, mac)
		if len(found) != attempt || found[attempt-1].state != "queued" {
			t.Fatalf("attempt %d: %+v", attempt, found)
		}
		if _, err := f.service.Retry(f.ctx, f.session, mac.enrolment.String()); !errors.Is(err, agentrollout.ErrInProgress) {
			t.Fatalf("retry during attempt %d: %v", attempt, err)
		}
		fail()
		f.sweep(t)
		if found := f.deliveries(t, mac); len(found) != attempt {
			t.Fatalf("attempt %d was followed at once: %+v", attempt, found)
		}
		waited()
	}
	f.sweep(t)
	if found := f.deliveries(t, mac); len(found) != 3 {
		t.Fatalf("deliveries after three failures = %+v, want no fourth", found)
	}

	page, err := f.service.ListDeliveries(f.ctx, f.session, f.rollout.String(), "")
	if err != nil || len(page.Items) != 3 || page.Items[0].Attempt != 3 || !page.Items[0].RetryAvailable || page.Items[1].RetryAvailable || page.NextCursor != nil {
		t.Fatalf("list = %+v, %v", page, err)
	}
	view, err := f.service.Retry(f.ctx, f.session, mac.enrolment.String())
	if err != nil || view.Attempt != 4 || !view.OwnerRequested || view.State != "queued" {
		t.Fatalf("Owner retry = %+v, %v", view, err)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.agent-rollout.retry-requested' AND subject_id=$1 AND actor_user_id=$2`, mac.enrolment, f.userID); got != 1 {
		t.Fatalf("retry audits = %d, want one", got)
	}
	// An Owner's retry starts the server's own count again.
	fail()
	waited()
	f.sweep(t)
	if found := f.deliveries(t, mac); len(found) != 5 {
		t.Fatalf("deliveries after an Owner's retry failed = %+v, want a fifth", found)
	}

	outside := f.seedMacOutsideRollout(t, true, true)
	f.installAgent(t, outside)
	if _, err := f.service.Retry(f.ctx, f.session, outside.enrolment.String()); !errors.Is(err, agentrollout.ErrNotEligible) {
		t.Fatalf("retry outside every rollout group: %v", err)
	}
}

// seedAgent stores an active agent device a person approved. A serial number
// is reported in its device facts.
func (f rolloutFixture) seedAgent(t *testing.T, name, serial string) uuid.UUID {
	t.Helper()
	agent := uuid.New()
	f.exec(t, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES ($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, agent, name, f.userID)
	if serial != "" {
		observation, digest := uuid.New(), sha256.Sum256(agent[:])
		f.exec(t, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,jsonb_build_object('hardware',jsonb_build_object('serialNumber',$4::text)))`, observation, agent, digest[:], serial)
		f.exec(t, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, agent, observation)
	}
	return agent
}

func (f rolloutFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

const (
	revokeAgentSQL = `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`
	retireAgentSQL = `UPDATE managed_endpoints SET status='revoked',revoked_at=moment,retired_at=moment,retired_by_owner_user_id=enrollment_approving_owner_user_id
 FROM (SELECT clock_timestamp() AS moment) AS taken WHERE id=$1`
)

// TestAgentRolloutDoesNotReplaceARemovedAgent keeps a removal: once the agent a
// delivery enrolled is revoked or retired, only an Owner or Admin starts another.
func TestAgentRolloutDoesNotReplaceARemovedAgent(t *testing.T) {
	f := newRolloutFixture(t)
	for name, remove := range map[string]string{"revoked": revokeAgentSQL, "retired": retireAgentSQL} {
		mac := f.seedMac(t, true, true)
		f.installAgent(t, mac)
		f.sweep(t)
		sent := f.only(t, mac, "queued", "")
		if reply, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil {
			t.Fatalf("%s: reply = %+v, %v", name, reply.Command, err)
		}
		agent := f.seedAgent(t, name+" agent", "")
		f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET state='enrolled',endpoint_id=$2,settled_at=clock_timestamp() WHERE id=$1`, sent.id, agent)
		retryable := func() bool {
			t.Helper()
			page, err := f.service.ListDeliveries(f.ctx, f.session, f.rollout.String(), "")
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range page.Items {
				if item.ID == sent.id.String() {
					return item.RetryAvailable
				}
			}
			t.Fatalf("%s: the delivery is not listed", name)
			return false
		}
		if retryable() {
			t.Fatalf("%s: a retry is offered while the agent is active", name)
		}

		f.exec(t, remove, agent)
		f.sweep(t)
		if found := f.deliveries(t, mac); len(found) != 1 {
			t.Fatalf("a Mac whose agent was %s got %d deliveries, want the first only", name, len(found))
		}
		if !retryable() {
			t.Fatalf("%s: no retry is offered to an Owner", name)
		}
		if view, err := f.service.Retry(f.ctx, f.session, mac.enrolment.String()); err != nil || view.Attempt != 2 || !view.OwnerRequested {
			t.Fatalf("%s: Owner retry = %+v, %v", name, view, err)
		}
	}
}

// A reported serial cannot prevent an MDM installation from linking its agent.
func TestAgentRolloutWithUnconfirmedReport(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.exec(t, `UPDATE mdm_devices SET serial_number='SYNTHETIC-1' WHERE device_channel_id=$1`, mac.channel)
	f.installAgent(t, mac)
	agent := f.seedAgent(t, "Existing agent", " synthetic-1 ")
	f.exec(t, `INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),$1,$2,'high','high','{}',sha256('{}'),now())`, mac.channel, agent)
	f.sweep(t)
	f.only(t, mac, "queued", "")
}

func TestAgentRolloutLeavesAConfirmedAgentAlone(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.exec(t, `UPDATE mdm_devices SET serial_number='SYNTHETIC-1' WHERE device_channel_id=$1`, mac.channel)
	f.installAgent(t, mac)
	agent := f.seedAgent(t, "Existing agent", " synthetic-1 ")
	f.seedAgent(t, "Another Mac's agent", "SYNTHETIC-2")
	f.exec(t, `INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}',sha256('{}'),now())`, mac.channel, agent)

	f.sweep(t)
	if found := f.deliveries(t, mac); len(found) != 0 {
		t.Fatalf("a Mac with a confirmed agent got %+v, want nothing", found)
	}
	if _, err := f.service.Retry(f.ctx, f.session, mac.enrolment.String()); !errors.Is(err, agentrollout.ErrNotEligible) {
		t.Fatalf("Owner retry beside a confirmed agent: %v, want not eligible", err)
	}
	f.exec(t, retireAgentSQL, agent)
	f.sweep(t)
	f.only(t, mac, "queued", "")
}

// rolloutSessions answers the fixture's signed-in Owner for any cookie.
type rolloutSessions struct{ session auth.Session }

func (s rolloutSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return s.session, nil
}

// waitingRequests lists the rollout group's deliveries over its HTTP route and
// returns how each, newest first, says a waiting request names its Mac.
func (f rolloutFixture) waitingRequests(t *testing.T) []string {
	t.Helper()
	router := chi.NewRouter()
	if err := httpapi.MountDeviceGroupRoutes(router, httpapi.DeviceGroupRoutesConfig{
		Sessions: rolloutSessions{f.session}, Service: groups.NewService(f.h.ApplicationPool(), groups.Limits{}), AgentRollouts: f.service, ExpectedOrigin: "https://console.example.test",
		IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/device-groups/"+f.rollout.String()+"/agent-rollout/deliveries", nil)
	token := func(fill byte, size uint64) string {
		raw := make([]byte, size)
		for index := range raw {
			raw[index] = fill
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	csrf := token(0x46, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	request.Header.Set("Cookie", "__Host-brewmdm-session="+token(0x35, browserauth.BrowserAuthGeneralSessionTokenBytes)+"; __Host-brewmdm-csrf="+csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || response.Code != http.StatusOK {
		t.Fatalf("list: HTTP %d %s: %v", response.Code, response.Body, err)
	}
	found := []string{}
	for _, item := range page.Items {
		value, present := item["waitingRequest"]
		if !present {
			t.Fatalf("the delivery has no waitingRequest: %s", response.Body)
		}
		text, _ := value.(string)
		found = append(found, text)
	}
	return found
}

// waitingClaim starts an agent's request for approval under name, proved and
// waiting for a person.
func (f rolloutFixture) waitingClaim(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	public := base64.RawURLEncoding.EncodeToString(point)
	body, err := json.Marshal(map[string]any{
		"messageType": "interactive-claim-initiation", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"proposedDeviceName": name, "proposedPlacement": nil, "publicKey": public, "endpointUpdateVariant": "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := endpoint.NewClaimInitiationService(f.h.ApplicationPool(), nil).Initiate(f.ctx, endpoint.ClaimInitiationInput{ProposedName: name, EndpointUpdateVariant: updatevariant.Test, PublicKey: public, UnsignedBody: body})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE device_enrollment_claims SET status='proof_verified',key_possession_verified_at=clock_timestamp() WHERE id=$1`, claim.ClaimID)
	return claim.ClaimID
}

// TestAgentRolloutExplainsAnUnusedToken covers an agent that already waits for
// approval, so never uses the token its Mac is sent: the group's deliveries say
// a request naming the Mac waits, and only while that explains anything.
func TestAgentRolloutExplainsAnUnusedToken(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.exec(t, `UPDATE mdm_devices SET serial_number='SYNTHETIC1' WHERE device_channel_id=$1`, mac.channel)
	f.installAgent(t, mac)
	f.sweep(t)
	queued := f.only(t, mac, "queued", "")
	claim := f.waitingClaim(t, "Lab Mac synthetic1")
	expect := func(when string, want ...string) {
		t.Helper()
		if got := f.waitingRequests(t); !slices.Equal(got, want) {
			t.Fatalf("%s: waiting requests = %q, want %q", when, got, want)
		}
	}
	expect("no token sent yet", "")
	if reply, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil {
		t.Fatalf("reply = %+v, %v", reply.Command, err)
	}
	expect("token sent", agentrollout.WaitingBySerialNumber)

	rename := func(name string) {
		t.Helper()
		f.exec(t, `UPDATE device_enrollment_claims SET proposed_name=$2 WHERE id=$1`, claim, name)
	}
	rename("Lab Mac SYNTHETIC10")
	expect("a request for another Mac", "")
	rename("Lab Mac SYNTHETIC1")
	f.exec(t, `UPDATE device_enrollment_claims SET status='pending' WHERE id=$1`, claim)
	expect("a request not yet proved", "")
	f.exec(t, `UPDATE device_enrollment_claims SET status='proof_verified',created_at=created_at-interval '2 hours',expires_at=expires_at-interval '2 hours' WHERE id=$1`, claim)
	expect("an expired request", "")
	f.waitingClaim(t, "Lab Mac SYNTHETIC1")
	expect("a fresh request", agentrollout.WaitingBySerialNumber)

	f.exec(t, `UPDATE preauthorized_enrollment_authorizations SET state='consumed',use_count=1,reserved_at=clock_timestamp(),consumed_at=clock_timestamp() WHERE managed_delivery_id=$1`, queued.id)
	expect("the token was used", "")
	f.exec(t, `UPDATE preauthorized_enrollment_authorizations SET state='active',use_count=0,reserved_at=NULL,consumed_at=NULL WHERE managed_delivery_id=$1`, queued.id)
	f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason='policy-off',settled_at=clock_timestamp() WHERE id=$1`, queued.id)
	expect("closed for another reason", "")
	f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET close_reason='expired' WHERE id=$1`, queued.id)
	expect("the token expired unused", agentrollout.WaitingBySerialNumber)
	f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET settled_at=settled_at-interval '1 hour',created_at=created_at-interval '1 hour' WHERE id=$1`, queued.id)
	f.sweep(t)
	expect("a newer delivery replaced it", "", "")
}

func TestAgentRolloutRetryNeedsConfirmedAdministrativeAccess(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.installAgent(t, mac)

	session := func(user uuid.UUID, age time.Duration) auth.Session {
		t.Helper()
		id := uuid.New()
		token, csrf := sha256.Sum256(append([]byte("token"), id[:]...)), sha256.Sum256(append([]byte("csrf"), id[:]...))
		f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',$3,$4,clock_timestamp()-make_interval(secs=>$5),clock_timestamp(),'infinity','infinity')`, id, user, token[:], csrf[:], age.Seconds())
		testdb.SignIn(f.ctx, t, f.h.ApplicationPool(), id)
		return auth.Session{ID: id.String(), UserID: user.String(), Scope: authz.GeneralSession}
	}
	adminID := uuid.New()
	f.exec(t, insertFixtureAssignment, adminID, "admin")
	operatorID := uuid.New()
	f.exec(t, insertFixtureAssignment, operatorID, "operator")
	stale := session(f.userID, authz.FreshnessWindow+time.Minute)
	admin := session(adminID, authz.FreshnessWindow+time.Minute)
	for name, caller := range map[string]auth.Session{"Operator": session(operatorID, 0), "Admin with an old confirmation": admin, "Owner with an old confirmation": stale} {
		if _, err := f.service.Retry(f.ctx, caller, mac.enrolment.String()); !errors.Is(err, groups.ErrForbidden) {
			t.Errorf("retry by an %s: %v, want forbidden", name, err)
		}
	}
	if found := f.deliveries(t, mac); len(found) != 0 {
		t.Fatalf("a refused retry started %+v", found)
	}

	// Confirmation is all either administrative session lacked.
	other := f.seedMac(t, true, true)
	f.installAgent(t, other)
	for _, retry := range []struct {
		caller auth.Session
		target enrolledMac
	}{{stale, mac}, {admin, other}} {
		f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, retry.caller.ID)
		if view, err := f.service.Retry(f.ctx, retry.caller, retry.target.enrolment.String()); err != nil || view.Attempt != 1 || view.State != "queued" || !view.OwnerRequested {
			t.Fatalf("retry after confirming = %+v, %v", view, err)
		}
	}
}
