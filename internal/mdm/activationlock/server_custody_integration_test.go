package activationlock_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock/activationlocktest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type custodyOrderedProvider struct {
	t         *testing.T
	committed func() bool
	requests  []ade.ActivationLockRequest
	status    ade.ActivationLockStatus
	err       error
}

func (p *custodyOrderedProvider) ActivationLock(_ context.Context, r ade.ActivationLockRequest) (ade.ActivationLockResult, error) {
	if !p.committed() {
		p.t.Fatal("provider called before the sealed code and its admission were committed")
	}
	p.requests = append(p.requests, r)
	if p.err != nil {
		return ade.ActivationLockResult{}, p.err
	}
	return ade.ActivationLockResult{Status: p.status}, nil
}

// #389 (organisation-linked Activation Lock): the serving role reaches the
// separate server-code custody only through the scoped functions. A device
// with no device-generated code gets a server code sealed under the instance
// DEK and committed before the (fake) provider call; an unknown answer keeps
// that code and admits one reconfirmed retry on the same binding; the reveal
// read opens exactly that code; nothing else of it is stored in clear.
func TestActivationLockServerCustodyScopedAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	var instance string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x53}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = custody.Prepare(ctx); err != nil {
		t.Fatal(err)
	}

	const serial, businessServer, adeServer, orgDevice = "SYNTHETIC-IPHONE-LOCK", "fixture-business-server", "fixture-ade-server", "fixture-iphone-org-device"
	enrolment, generation, credential := uuid.New(), uuid.New(), uuid.New()
	channel := "server-code-" + uuid.NewString()
	admin := h.AdminPool()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation,serial_number) VALUES($1,'ios','iPhone',$2,$3)`, channel, generation, serial)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised) VALUES($1,$2,$2,'device',true)`, enrolment, channel)
	activationlocktest.SeedServerBinding(t, h, enrolment, channel, credential, serial, businessServer, adeServer, orgDevice)
	app := h.ApplicationPool()
	inTx := func(f func(pgx.Tx) error) error {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err = f(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	readBinding := func(server string) (activationlock.ServerBinding, error) {
		var b activationlock.ServerBinding
		err := inTx(func(tx pgx.Tx) error {
			var err error
			b, err = activationlock.ReadServerBinding(ctx, tx, enrolment, server)
			return err
		})
		return b, err
	}
	binding, err := readBinding(businessServer)
	if err != nil {
		t.Fatal(err)
	}
	if binding.Channel != channel || binding.AuthenticationGeneration != generation || binding.ProductFamily != "iPhone" ||
		binding.ADEServerID != adeServer || binding.ADECredentialVersion != credential || binding.Serial != serial ||
		binding.OrgDeviceID != orgDevice || binding.ListingGeneration != 1 || binding.LinkageGeneration != 1 {
		t.Fatal("binding differs from the ADE bridge and Apple Business correlation")
	}
	for name, change := range map[string][2]string{
		"Mac":              {`UPDATE apple_business_org_devices SET product_family='Mac' WHERE org_device_id=$1`, `UPDATE apple_business_org_devices SET product_family='iPhone' WHERE org_device_id=$1`},
		"unlinked":         {`UPDATE apple_business_org_devices SET linked_server_id='fixture-other-server' WHERE org_device_id=$1`, `UPDATE apple_business_org_devices SET linked_server_id='fixture-business-server' WHERE org_device_id=$1`},
		"stale listing":    {`UPDATE apple_business_sync_state SET pass_generation=2,listing_complete_generation=2 WHERE $1<>''`, `UPDATE apple_business_sync_state SET listing_complete_generation=1 WHERE $1<>''`},
		"duplicate serial": {`INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at) SELECT $1||'-copy',serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at FROM apple_business_org_devices WHERE org_device_id=$1`, `DELETE FROM apple_business_org_devices WHERE org_device_id=$1||'-copy'`},
	} {
		exec(change[0], orgDevice)
		if _, err := readBinding(businessServer); !errors.Is(err, activationlock.ErrServerBindingStale) {
			t.Fatalf("%s: ineligible device still bound: %v", name, err)
		}
		exec(change[1], orgDevice)
	}
	exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, enrolment)
	if _, err := readBinding(businessServer); !errors.Is(err, activationlock.ErrServerBindingStale) {
		t.Fatalf("unsupervised enrolment still bound: %v", err)
	}
	exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment)
	if _, err := readBinding("fixture-other-server"); !errors.Is(err, activationlock.ErrServerBindingStale) {
		t.Fatalf("another Apple Business server still bound: %v", err)
	}

	code, err := activationlock.NewServerBypassCode(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer code.Clear()
	codeID, first := uuid.New(), uuid.New()
	sealed, err := activationlock.SealServerCode(ctx, custody, codeID, code)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Ciphertext, code.Code()) {
		t.Fatal("sealed envelope carries the code in clear")
	}
	admission := activationlock.ServerAdmission{CodeID: codeID, ConfirmationID: first, EnrolmentID: enrolment, LinkageServerID: businessServer,
		Binding: binding, OwnerUserID: uuid.New(), OwnerSessionID: uuid.New(), Sealed: sealed}
	stale := admission
	stale.Binding.AuthenticationGeneration = uuid.New()
	if err := inTx(func(tx pgx.Tx) error { _, err := activationlock.AdmitServerCode(ctx, tx, stale); return err }); !errors.Is(err, activationlock.ErrServerBindingStale) {
		t.Fatalf("admission on a stale Authenticate generation: %v", err)
	}
	// The attempt whose admission must be committed before Apple is called.
	attempt := first
	committed := func() bool {
		var n int
		if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_activation_lock_server_code_open($1) WHERE server_code_id=$2 AND latest_confirmation_id=$3 AND latest_outcome IS NULL`, enrolment, codeID, attempt).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if committed() {
		t.Fatal("custody visible before admission")
	}
	if err := inTx(func(tx pgx.Tx) error { _, err := activationlock.AdmitServerCode(ctx, tx, admission); return err }); err != nil {
		t.Fatal(err)
	}
	again := admission
	again.CodeID, again.ConfirmationID = uuid.New(), uuid.New()
	if err := inTx(func(tx pgx.Tx) error { _, err := activationlock.AdmitServerCode(ctx, tx, again); return err }); !errors.Is(err, activationlock.ErrServerCodeExists) {
		t.Fatalf("second server code for one device: %v", err)
	}

	provider := &custodyOrderedProvider{t: t, committed: committed, err: errors.New("synthetic lost answer")}
	request := ade.ActivationLockRequest{Serial: binding.Serial, EscrowKey: code.EscrowKey()}
	outcome := activationlock.OutcomeOf(provider.ActivationLock(ctx, request))
	if outcome != activationlock.ServerOutcomeUnknown {
		t.Fatalf("lost answer settled as %s", outcome)
	}
	settle := func(confirmation uuid.UUID, outcome activationlock.ServerOutcome) bool {
		var settled bool
		if err := inTx(func(tx pgx.Tx) error {
			var err error
			settled, err = activationlock.SettleServerAttempt(ctx, tx, confirmation, outcome)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return settled
	}
	if !settle(first, outcome) || settle(first, activationlock.ServerOutcomeEnabled) {
		t.Fatal("an attempt settled other than exactly once")
	}

	var envelope activationlock.ServerEnvelope
	if err := inTx(func(tx pgx.Tx) error {
		var err error
		envelope, err = activationlock.ReadServerEnvelope(ctx, tx, enrolment)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	opened, err := activationlock.OpenServerEnvelope(ctx, custody, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, code.Code()) || envelope.ID != codeID || envelope.LatestOutcome == nil || *envelope.LatestOutcome != activationlock.ServerOutcomeUnknown {
		t.Fatal("reveal read did not open the admitted code with its unknown outcome")
	}
	held, err := activationlock.ParseServerBypassCode(opened)
	clear(opened)
	if err != nil || held.EscrowKey() != code.EscrowKey() {
		t.Fatalf("held code does not rebuild the escrow key Apple was sent: %v", err)
	}

	second := uuid.New()
	var retry activationlock.ServerRetry
	if err := inTx(func(tx pgx.Tx) error {
		var err error
		retry, err = activationlock.RetryServerAttempt(ctx, tx, second, first, enrolment, businessServer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if retry.ServerCodeID != codeID || retry.Serial != serial || retry.ADECredentialVersion != credential {
		t.Fatal("reconfirmed retry left the original code or binding")
	}
	provider.err, provider.status = nil, ade.ActivationLockSucceeded
	attempt = second // the retry's own admission is the one that must precede the call
	if outcome = activationlock.OutcomeOf(provider.ActivationLock(ctx, ade.ActivationLockRequest{Serial: retry.Serial, EscrowKey: held.EscrowKey()})); outcome != activationlock.ServerOutcomeEnabled || !settle(second, outcome) {
		t.Fatal("Apple's SUCCESS did not settle the retry as enabled")
	}
	if len(provider.requests) != 2 || provider.requests[0].EscrowKey != provider.requests[1].EscrowKey {
		t.Fatal("retry did not resend the same escrow key")
	}
	if err := inTx(func(tx pgx.Tx) error {
		_, err := activationlock.RetryServerAttempt(ctx, tx, uuid.New(), second, enrolment, businessServer)
		return err
	}); !errors.Is(err, activationlock.ErrConflict) {
		t.Fatalf("retry after an enabled outcome: %v", err)
	}

	for _, table := range []string{"mdm_activation_lock_server_codes", "mdm_activation_lock_server_attempts"} {
		_, err := app.Exec(ctx, "SELECT 1 FROM "+table+" LIMIT 1")
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("serving role reads %s directly: %v", table, err)
		}
	}
	var clearCopies int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE position(convert_to($1,'UTF8') IN convert_to(row_to_json(audit_events)::text,'UTF8'))>0`, string(code.Code())).Scan(&clearCopies); err != nil || clearCopies != 0 {
		t.Fatalf("server code in clear in audit rows: %d %v", clearCopies, err)
	}

	// The console needs the server outcome separately from device escrow.
	f := fixture{h: h, manager: custody, enrolment: enrolment, device: channel}
	owner := f.addUser(t, "owner")
	projection, err := f.service().Status(ctx, owner.session, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{raw, []byte(fmt.Sprintf("%+v", provider.requests))} {
		if bytes.Contains(value, code.Code()) || bytes.Contains(value, []byte(code.EscrowKey())) {
			t.Fatal("server secret in status or formatted provider requests")
		}
	}
	for _, query := range []string{
		"SELECT raw_payload FROM mdm_command_results",
		"SELECT raw_payload FROM mdm_command_result_history",
		"SELECT convert_to(data::text,'UTF8') FROM audit_events",
		"SELECT convert_to(payload::text,'UTF8') FROM outbox_events",
		"SELECT convert_to(row_to_json(c)::text,'UTF8') FROM mdm_activation_lock_custody c",
		"SELECT convert_to(row_to_json(c)::text,'UTF8') FROM mdm_activation_lock_server_codes c",
		"SELECT convert_to(row_to_json(a)::text,'UTF8') FROM mdm_activation_lock_server_attempts a",
	} {
		rows, err := admin.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		values, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range values {
			if bytes.Contains(value, code.Code()) || bytes.Contains(value, []byte(code.EscrowKey())) {
				t.Fatalf("server secret in %s", query)
			}
		}
	}
	var view struct {
		ServerCode struct {
			Outcome       string `json:"outcome"`
			EscrowCurrent bool   `json:"escrowCurrent"`
		} `json:"serverCode"`
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	if view.ServerCode.Outcome != "enabled" || !view.ServerCode.EscrowCurrent || projection.EscrowedAt != nil {
		t.Fatal("enabled server escrow missing from status or conflated with device escrow")
	}
}

func TestServerLockActionAndSourceBoundReveal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, "ios")
	const serial = "SYNTHETIC-SERVER-LOCK"
	credential := uuid.New()
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=$1,serial_number=$2 WHERE device_channel_id=$3`, uuid.New(), serial, f.device)
	activationlocktest.SeedServerBinding(t, f.h, f.enrolment, f.device, credential, serial, "fixture-business", "fixture-ade", "fixture-org-device")
	f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.appleBusiness.binding','"fixture-business@fixture"',1,$1,$2,clock_timestamp())`, f.owner.UserID, f.owner.ID)
	fake := &custodyOrderedProvider{t: t, err: errors.New("lost answer"), committed: func() bool {
		return f.count(t, `SELECT count(*) FROM mdm_activation_lock_server_attempts a JOIN audit_events e ON e.data->>'confirmationId'=a.confirmation_id::text AND e.event_type='mdm.activation-lock.server-code-admitted' WHERE e.subject_id=$1 AND a.outcome IS NULL`, f.enrolment) == 1
	}}
	service := f.service().WithServerProvider(func(c context.Context, v uuid.UUID, guard func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		if v != credential {
			t.Fatal("wrong credential generation")
		}
		if err := guard(c); err != nil {
			t.Fatal(err)
		}
		return fake, func() {}, nil
	})
	admin := f.addUser(t, "admin")
	for _, role := range []string{"operator", "auditor"} {
		if _, err := service.EnableServerLock(ctx, f.addUser(t, role).session, f.enrolment, uuid.Nil); !errors.Is(err, activationlock.ErrForbidden) {
			t.Fatalf("%s enable: %v", role, err)
		}
	}
	state, err := service.Status(ctx, f.owner, f.enrolment)
	if err != nil || !state.ServerEligible || state.ServerCode != nil || state.EscrowedAt != nil || len(fake.requests) != 0 {
		t.Fatalf("initial eligibility: %v", err)
	}
	outcome, err := service.EnableServerLock(ctx, f.owner, f.enrolment, uuid.Nil)
	if err != nil || outcome != activationlock.ServerOutcomeUnknown {
		t.Fatalf("first outcome: %s %v", outcome, err)
	}
	state, err = service.Status(ctx, f.owner, f.enrolment)
	if err != nil || state.ServerCode == nil || !state.ServerEligible || state.ServerCode.Outcome != outcome {
		t.Fatalf("missing unknown attempt: %v", err)
	}
	previous := state.ServerCode.ConfirmationID
	fake.err, fake.status = nil, ade.ActivationLockSucceeded
	outcome, err = service.EnableServerLock(ctx, f.owner, f.enrolment, previous)
	if err != nil || outcome != activationlock.ServerOutcomeEnabled || len(fake.requests) != 2 || fake.requests[0].Serial != serial || fake.requests[0].EscrowKey != fake.requests[1].EscrowKey {
		t.Fatalf("retry: %s %v", outcome, err)
	}
	if _, err = service.EnableServerLock(ctx, f.owner, f.enrolment, previous); !errors.Is(err, activationlock.ErrConflict) || len(fake.requests) != 2 {
		t.Fatal("confirmation replay")
	}
	if _, err = service.RevealInWindow(ctx, f.owner, f.enrolment, "other"); !errors.Is(err, activationlock.ErrNotFound) {
		t.Fatalf("device source fell through: %v", err)
	}
	server := service.ForServerReveal()
	revealed, err := server.RevealInWindow(ctx, f.owner, f.enrolment, "other")
	if err != nil || !revealed.EscrowCurrent {
		t.Fatalf("server reveal: %v", err)
	}
	parsed, err := activationlock.ParseServerBypassCode([]byte(revealed.BypassCode))
	if err != nil {
		t.Fatal("invalid server code")
	}
	defer parsed.Clear()
	if parsed.EscrowKey() != fake.requests[0].EscrowKey {
		t.Fatal("revealed code differs from provider commitment")
	}
	again, err := server.RevealInWindow(ctx, admin.session, f.enrolment, "device_recovery")
	if err != nil || again.BypassCode != revealed.BypassCode {
		t.Fatalf("window reveal: %v", err)
	}
	if f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.activation-lock.bypass-code-revealed' AND data->>'escrowSource'='server'`, f.enrolment) != 2 || f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.activation-lock.server-code-settled' AND data->>'outcome' IN ('enabled','unknown')`, f.enrolment) != 2 {
		t.Fatal("missing settlement or reveal audit")
	}
	for _, secret := range []string{revealed.BypassCode, parsed.EscrowKey()} {
		if f.count(t, `SELECT count(*) FROM (SELECT data::text AS v FROM audit_events UNION ALL SELECT payload::text FROM outbox_events) copies WHERE position($1 in v)>0`, secret) != 0 {
			t.Fatal("secret escaped to audit or outbox")
		}
	}
}

// #4330: an Owner is told why organisation-linked Activation Lock is not
// available, and a refused request names the same closed reason as the status
// read. Each case changes one thing about an otherwise eligible iPhone.
func TestServerLockUnavailableReasonsAgreeBetweenStatusAndRefusal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, "ios")
	const serial = "SYNTHETIC-UNAVAILABLE"
	credential := uuid.New()
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=$1,serial_number=$2 WHERE device_channel_id=$3`, uuid.New(), serial, f.device)
	activationlocktest.SeedServerBinding(t, f.h, f.enrolment, f.device, credential, serial, "fixture-business", "fixture-ade", "fixture-org-device")
	fake := &custodyOrderedProvider{t: t, committed: func() bool { return true }, status: ade.ActivationLockSucceeded}
	service := f.service().WithServerProvider(func(context.Context, uuid.UUID, func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		return fake, func() {}, nil
	})
	// The reason is read from the status JSON the console receives, and from
	// the refusal's own text, so this check names no type of the fix.
	expect := func(name, want string) {
		t.Helper()
		state, err := service.Status(ctx, f.owner, f.enrolment)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err = json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		got, _ := fields["serverUnavailable"].(string)
		if state.ServerEligible != (want == "") || got != want {
			t.Fatalf("%s: status eligible=%v serverUnavailable=%q, want %q", name, state.ServerEligible, got, want)
		}
		if want == "" {
			return
		}
		_, err = service.EnableServerLock(ctx, f.owner, f.enrolment, uuid.Nil)
		if !errors.Is(err, activationlock.ErrServerBindingStale) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: refusal %v, want a binding refusal naming %q", name, err, want)
		}
		if len(fake.requests) != 0 {
			t.Fatalf("%s: Apple was called for a refused request", name)
		}
	}

	expect("no Apple Business connection", "apple-business-not-connected")
	f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.appleBusiness.binding','"fixture-business@fixture"',1,$1,$2,clock_timestamp())`, f.owner.UserID, f.owner.ID)
	expect("connected and linked", "")

	f.exec(t, `UPDATE apple_business_org_devices SET linked_server_id='fixture-other-server'`)
	expect("not linked under the connected service", "device-not-linked")
	f.exec(t, `UPDATE apple_business_org_devices SET linked_server_id='fixture-business'`)

	f.exec(t, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, f.enrolment)
	expect("unsupervised", "device-not-eligible")
	f.exec(t, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, f.enrolment)

	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, f.enrolment)
	expect("disabled enrolment", "enrolment-inactive")

	// A Mac is never offered the action, so its status gives no reason.
	mac := newFixture(t, "macos")
	macState, err := mac.service().WithServerProvider(func(context.Context, uuid.UUID, func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		return fake, func() {}, nil
	}).Status(ctx, mac.owner, mac.enrolment)
	macJSON, marshalErr := json.Marshal(macState)
	if err != nil || marshalErr != nil || macState.ServerEligible || strings.Contains(string(macJSON), "serverUnavailable") {
		t.Fatalf("Mac status eligible=%v err=%v %v: %s", macState.ServerEligible, err, marshalErr, macJSON)
	}
}
