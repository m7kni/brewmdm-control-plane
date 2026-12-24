package ade

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestCredentialPreparationConstructorBinding(t *testing.T) {
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x31}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	instance := uuid.NewString()
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	pool := new(pgxpool.Pool)
	for _, bad := range []*brewcrypto.TxCipherFactory{nil, new(brewcrypto.TxCipherFactory)} {
		if _, err = NewCredentialPreparation(pool, bad, instance); err == nil {
			t.Fatal("uninitialized factory admitted")
		}
	}
	for _, bad := range []string{"", uuid.NewString(), " " + instance} {
		if _, err = NewCredentialPreparation(pool, factory, bad); err == nil {
			t.Fatal("mismatched/noncanonical instance admitted")
		}
	}
	if _, err = NewCredentialPreparation(nil, factory, instance); err == nil {
		t.Fatal("missing pool admitted")
	}
	p, err := NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewPreparedTokenCustody(new(pgxpool.Pool), p); err == nil {
		t.Fatal("mismatched prepared pool admitted")
	}
	if _, err = NewOnboardingService(OnboardingConfig{Enabled: true, Pool: pool}); err == nil {
		t.Fatal("missing concrete preparation admitted")
	}
	// This is configuration binding only: no database or uploaded token exists.
	if _, err = NewPreparedTokenCustody(pool, p); err != nil {
		t.Fatal(err)
	}
}
func TestCredentialPreparationPureConfigurationPorts(t *testing.T) {
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x31}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	instance := uuid.NewString()
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately unopened pool: these constructor-style checks must not probe
	// a database, resource scope, uploaded ADE token or key availability.
	pool := new(pgxpool.Pool)
	p, err := NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	if p.InstanceID() != instance || !p.MatchesConfiguration(pool, instance) {
		t.Fatal("configured preparer did not match without an ADE token/database")
	}
	copyPreparation := *p
	for _, invalid := range []*CredentialPreparation{nil, new(CredentialPreparation), &copyPreparation} {
		if invalid.InstanceID() != "" || invalid.MatchesConfiguration(pool, instance) || invalid.OwnsPrepared(nil) {
			t.Fatal("invalid/copied preparer reported configuration or ownership")
		}
	}
	for _, input := range []struct {
		pool     *pgxpool.Pool
		instance string
	}{{nil, instance}, {pool, ""}, {new(pgxpool.Pool), instance}, {pool, uuid.NewString()}, {pool, " " + instance}} {
		if p.MatchesConfiguration(input.pool, input.instance) {
			t.Fatal("nil/foreign/noncanonical configuration matched")
		}
	}
	if p.OwnsPrepared(nil) || p.OwnsPrepared(new(PreparedCredential)) {
		t.Fatal("nil/zero prepared handle matched")
	}
	if _, err = NewPreparedTokenCustody(pool, &copyPreparation); err == nil {
		t.Fatal("copied preparer passed converted constructor")
	}
	if _, err = NewOnboardingService(OnboardingConfig{Enabled: true, Pool: pool, Preparation: &copyPreparation}); err == nil {
		t.Fatal("copied preparer passed onboarding constructor")
	}
}
func TestCredentialPreparationOwnsNormalNotCeremony(t *testing.T) {
	f := newOnboardFixture(t)
	seedPreparedHostToken(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	preparation := f.service.config.Preparation
	p, err := preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !preparation.OwnsPrepared(p) {
		t.Fatal("original normal handle did not match its owner")
	}
	foreign, err := NewCredentialPreparation(f.h.ApplicationPool(), preparation.factory, preparation.instance)
	if err != nil {
		t.Fatal(err)
	}
	copyValue := *p
	copyPreparation := *preparation
	if foreign.OwnsPrepared(p) || preparation.OwnsPrepared(&copyValue) || copyPreparation.OwnsPrepared(p) {
		t.Fatal("foreign/copied ownership admitted")
	}
	ceremony, material, err := preparation.prepare(ctx, credentialMaterialSelection{})
	material.close()
	if err != nil {
		t.Fatal(err)
	}
	defer ceremony.Close()
	if preparation.OwnsPrepared(ceremony) {
		t.Fatal("ceremony purpose became public normal ownership")
	}
	p.Close()
	if preparation.OwnsPrepared(p) {
		t.Fatal("closed handle matched")
	}
	live, cancelOperation := context.WithCancel(ctx)
	q, err := preparation.Prepare(live)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	cancelOperation()
	if !preparation.MatchesConfiguration(f.h.ApplicationPool(), preparation.InstanceID()) || !preparation.OwnsPrepared(q) {
		t.Fatal("pure metadata unexpectedly became a context/clock probe")
	}
	tx, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if q.CompareResources(live, tx) == nil || q.Facts() != (CredentialFacts{}) {
		t.Fatal("metadata match bypassed canceled operation")
	}
}

func seedPreparedHostToken(t *testing.T, f *onboardFixture) CredentialCoordinates {
	t.Helper()
	raw := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(raw)
	if err := f.service.custody.Import(t.Context(), raw, "", custodyAccountFixture(t, f.account.ServerUUID, time.Now, nil)); err != nil {
		t.Fatal(err)
	}
	c, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type nonComparableCredentialContext struct {
	context.Context
	data []byte
}

type credentialMapContext struct {
	context.Context
	value map[string]int
}
type credentialFunctionContext struct {
	context.Context
	value func()
}
type credentialInterfaceContext struct {
	context.Context
	value any
}

// Type comparability is not value comparability when an interface field holds
// a slice/map/function. Exercise the real public preparer before any caller tx.
func TestPreparedCredentialValueContextRefusal(t *testing.T) {
	f := newOnboardFixture(t)
	seedPreparedHostToken(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	positive := credentialInterfaceContext{ctx, 1}
	p, err := f.service.config.Preparation.Prepare(positive)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var typedNil *credentialInterfaceContext
	cases := []struct {
		name string
		ctx  context.Context
	}{
		{"nil", nil}, {"typed-nil", typedNil},
		{"direct-slice", nonComparableCredentialContext{ctx, []byte{1}}},
		{"direct-map", credentialMapContext{ctx, map[string]int{"synthetic": 1}}},
		{"direct-function", credentialFunctionContext{ctx, func() {}}},
		{"interface-slice", credentialInterfaceContext{ctx, []byte{1}}},
		{"interface-map", credentialInterfaceContext{ctx, map[string]int{"synthetic": 1}}},
		{"interface-function", credentialInterfaceContext{ctx, func() {}}},
		{"nested-interface", credentialInterfaceContext{ctx, struct{ inner any }{[]byte{1}}}},
	}
	for _, tc := range cases {
		t.Run("prepare-"+tc.name, func(t *testing.T) {
			// A panic is an explicit failure, never a production recovery policy.
			defer func() {
				if value := recover(); value != nil {
					t.Errorf("public Prepare panicked for %s: %v", tc.name, value)
				}
			}()
			invalid, err := f.service.config.Preparation.Prepare(tc.ctx)
			if invalid != nil {
				invalid.Close()
			}
			if err == nil || invalid != nil {
				t.Fatal("invalid context yielded a preparation")
			}
		})
	}
	tx, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = p.CompareResources(positive, tx); err != nil {
		t.Fatal("comparable genuine value-context refused")
	}
	for _, tc := range cases {
		t.Run("compare-"+tc.name, func(t *testing.T) {
			defer func() {
				if value := recover(); value != nil {
					t.Errorf("CompareResources panicked for %s: %v", tc.name, value)
				}
			}()
			if p.CompareResources(tc.ctx, tx) == nil {
				t.Fatal("invalid supplied context admitted")
			}
			// Defence in depth for the retained value as well: malformed retained
			// state must not reach interface equality or become resource authority.
			original := p.state.ctx
			defer func() { p.state.ctx = original }()
			p.state.ctx = tc.ctx
			if p.CompareResources(positive, tx) == nil {
				t.Fatal("invalid retained context admitted")
			}
			if p.CompareResources(tc.ctx, tx) == nil {
				t.Fatal("invalid context pair admitted")
			}
		})
	}
	if err = p.CompareResources(credentialInterfaceContext{ctx, 2}, tx); err == nil {
		t.Fatal("foreign comparable value-context admitted")
	}
	if err = p.CompareResources(positive, tx); err != nil {
		t.Fatal("context refusal invalidated genuine owner")
	}
}

func TestPreparedCredentialHandleLifetimeAndIsolation(t *testing.T) {
	f := newOnboardFixture(t)
	coordinates := seedPreparedHostToken(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if invalid, err := f.service.config.Preparation.Prepare(nonComparableCredentialContext{ctx, []byte{1}}); err == nil || invalid != nil {
		t.Fatal("noncomparable preparation context admitted")
	}
	p, err := f.service.config.Preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	facts := p.Facts()
	if facts.Reference != coordinates.Reference || facts.Version != coordinates.Version || facts.ServerID != f.account.ServerUUID {
		t.Fatal("authenticated historical facts lost")
	}
	facts.Version = "caller mutation"
	if p.Facts().Version != coordinates.Version {
		t.Fatal("facts alias prepared state")
	}
	tx, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	copied := *p
	var zero PreparedCredential
	wrongContext, stop := context.WithCancel(ctx)
	defer stop()
	for _, invalid := range []*PreparedCredential{nil, &zero, &copied} {
		if invalid.CompareResources(ctx, tx) == nil || invalid.Facts() != (CredentialFacts{}) {
			t.Fatal("invalid/copy handle accepted")
		}
	}
	if p.CompareResources(wrongContext, tx) == nil {
		t.Fatal("different operation context accepted")
	}
	if p.CompareResources(nonComparableCredentialContext{ctx, []byte{1}}, tx) == nil {
		t.Fatal("noncomparable caller context admitted")
	}
	copied.Close()
	if err = p.CompareResources(ctx, tx); err != nil {
		t.Fatal("copy close invalidated owner")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	rr, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	if p.CompareResources(ctx, rr) == nil {
		t.Fatal("unsupported repeatable-read transaction admitted")
	}
	_ = rr.Rollback(ctx)
	p.Close()
	tx, err = f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if p.CompareResources(ctx, tx) == nil || p.Facts() != (CredentialFacts{}) {
		t.Fatal("closed handle accepted")
	}
	canceled, done := context.WithTimeout(t.Context(), time.Second)
	q, err := f.service.config.Preparation.Prepare(canceled)
	if err != nil {
		done()
		t.Fatal(err)
	}
	done()
	defer q.Close()
	if q.CompareResources(canceled, tx) == nil || q.Facts() != (CredentialFacts{}) {
		t.Fatal("canceled lifetime accepted")
	}
}

// Pure selection controls, not a wall-clock benchmark or crypto/PG substitute.
// The full immutable row sets remain separate from this temporary lookup index.
func TestPreparedCredentialOutcomeIndexSemantics(t *testing.T) {
	head, other, terminal, otherTerminal, duplicate := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	b := credentialBundle{headIntent: head, states: map[string]credentialStateRow{
		head: {Kind: "intent", Intent: head},
	}}
	v := credentialView{intents: map[string]authenticatedValue[onboardingIntent]{head: {value: onboardingIntent{RecordID: head}}}, terminals: map[string]authenticatedValue[onboardingTerminal]{}}
	index := indexCredentialOutcomes(b, v)
	if out, err := index.outcome(head); err != nil || out != nil || v.checkHead(b, index) != nil {
		t.Fatal("absent head outcome was not preserved")
	}
	b.states[other] = credentialStateRow{Kind: "intent", Intent: other}
	if v.checkHead(b, index) == nil {
		t.Fatal("formerly absent terminal admitted another pending intent")
	}
	// A historical terminal's existence closes the pending selector, but an
	// undecodable outcome can never qualify historical token provenance.
	b.states[otherTerminal] = credentialStateRow{Kind: "terminal", Intent: other}
	v.terminals[otherTerminal] = authenticatedValue[onboardingTerminal]{err: ErrCustodyUnavailable}
	index = indexCredentialOutcomes(b, v)
	if v.checkHead(b, index) != nil {
		t.Fatal("historical existence incorrectly required recursive terminal authentication")
	}
	if _, err := index.outcome(other); err == nil {
		t.Fatal("undecodable historical outcome granted provenance")
	}
	// Missing decoded terminal data must retain presence and refuse outcome use.
	delete(v.terminals, otherTerminal)
	index = indexCredentialOutcomes(b, v)
	if v.checkHead(b, index) != nil {
		t.Fatal("missing decoded history lost its raw presence witness")
	}
	if _, err := index.outcome(other); err == nil {
		t.Fatal("missing decoded outcome admitted")
	}
	b.states[terminal] = credentialStateRow{Kind: "terminal", Intent: head}
	v.terminals[terminal] = authenticatedValue[onboardingTerminal]{value: onboardingTerminal{RecordID: terminal, IntentID: head}}
	b.headTerminal = &terminal
	index = indexCredentialOutcomes(b, v)
	out, err := index.outcome(head)
	if err != nil || out == nil || out.RecordID != terminal || v.checkHead(b, index) != nil {
		t.Fatal("unique authenticated outcome refused")
	}
	out.RecordID = "caller mutation"
	if fresh, err := index.outcome(head); err != nil || fresh.RecordID != terminal {
		t.Fatal("outcome lookup aliased index storage")
	}
	b.headTerminal = nil
	if v.checkHead(b, index) == nil {
		t.Fatal("head/outcome negative witness mismatch admitted")
	}
	b.headTerminal = &terminal
	b.states[duplicate] = credentialStateRow{Kind: "terminal", Intent: head}
	v.terminals[duplicate] = authenticatedValue[onboardingTerminal]{value: onboardingTerminal{RecordID: duplicate, IntentID: head}}
	index = indexCredentialOutcomes(b, v)
	if _, err := index.outcome(head); err == nil || v.checkHead(b, index) == nil {
		t.Fatal("ambiguous duplicate outcome admitted")
	}
	b.headIntent = ""
	if v.checkHead(b, index) == nil {
		t.Fatal("head rewind over retained rows admitted")
	}
}

func waitForPreparedLock(ctx context.Context, t *testing.T, f *onboardFixture, pid uint32) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("actual PostgreSQL resource wait not observed")
		case <-ticker.C:
		}
	}
}
func TestPreparedCredentialChangedAndNegativeChoicesAfterWait(t *testing.T) {
	mutations := []struct {
		name     string
		envelope bool
		sql      string
	}{
		{"envelope-revision", true, `UPDATE instance_dek_envelopes SET envelope_revision=envelope_revision+1`},
		{"wrapping-generation", true, `UPDATE instance_dek_envelopes SET wrapping_key_version=wrapping_key_version+1`},
		{"current-projection", false, `UPDATE mdm_instance_credentials SET server_name='changed projection' WHERE credential_kind='ade-token'`},
		{"credential-head", false, `UPDATE mdm_instance_credentials SET secret_version_locator=$1 WHERE credential_kind='ade-token'`},
		{"formerly-absent-history", false, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) SELECT $1,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_token_custody LIMIT 1`},
		{"ciphertext-provenance", false, `UPDATE mdm_ade_token_custody SET tag=decode(repeat('00',16),'hex')`},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			f := newOnboardFixture(t)
			seedPreparedHostToken(t, f)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			p, err := f.service.config.Preparation.Prepare(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			blocker, err := f.h.MigrationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			if mutation.envelope {
				if _, err = blocker.Exec(ctx, `SELECT instance_id FROM instance_dek_envelopes FOR UPDATE`); err != nil {
					t.Fatal(err)
				}
			} else {
				if err = lockADEOnboarding(ctx, blocker); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			result := make(chan error, 1)
			go func() { result <- p.CompareResources(ctx, tx) }()
			waitForPreparedLock(ctx, t, f, tx.Conn().PgConn().PID())
			args := []any{}
			if mutation.name == "credential-head" || mutation.name == "formerly-absent-history" {
				args = append(args, uuid.NewString())
			}
			if mutation.name == "credential-head" {
				if _, err = blocker.Exec(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) SELECT $1,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_token_custody LIMIT 1`, args...); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = blocker.Exec(ctx, mutation.sql, args...); err != nil {
				t.Fatal(err)
			}
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if !f.service.config.Preparation.OwnsPrepared(p) {
				t.Fatal("metadata ownership unexpectedly probed changed resources")
			}
			if err = <-result; !errors.Is(err, ErrStaleImport) {
				t.Fatalf("changed/negative choice accepted after real wait: %v", err)
			}
		})
	}
}

func TestPreparedCredentialOwnerExpiryAfterResourceWait(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var cutoff time.Time
	if err := f.h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '1 second' WHERE id=$1 RETURNING idle_expires_at`, f.owner.ID).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	before := custodyCount(t, f)
	err := contendPastDeadline(ctx, f, cutoff, func(ctx context.Context) error { _, err := f.service.Recover(ctx, f.owner); return err })
	if !errors.Is(err, ErrOnboardingForbidden) {
		t.Fatalf("expired owner emitted result after wait: %v", err)
	}
	if custodyCount(t, f) != before {
		t.Fatal("forbidden owner changed custody")
	}
	// Recover returns an empty certificate on every rejected/uncertain owner commit.
	if result, err := f.service.Recover(t.Context(), f.owner); err == nil || result.CertificatePEM != "" || result.SessionID != "" {
		t.Fatalf("expired owner output: err=%v session present=%t", err, result.SessionID != "")
	}
	_ = start
}

func TestPreparedCredentialProjectionAndQuarantineRefusal(t *testing.T) {
	f := newOnboardFixture(t)
	coordinates := seedPreparedHostToken(t, f)
	// A detached raw host import is legitimate normal custody, never an onboarding
	// key grant. The existing encrypted token's exact expiry is enforced at DB time.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, err := f.service.config.Preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	if _, err = f.h.MigrationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET expires_at=expires_at-interval '1 microsecond' WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.config.Preparation.Prepare(ctx); err == nil {
		t.Fatal("projection corruption became a normal credential")
	}
	if _, _, err = f.service.custody.AccountMetadata(ctx, coordinates); err == nil {
		t.Fatal("corrupt projection became diagnostic fact")
	}
	// Manufacture a retained legacy quarantine as an adversarial fixture only;
	// production transition guards remain enabled and unchanged in the schema.
	if _, err = f.h.MigrationPool().Exec(ctx, `BEGIN; ALTER TABLE mdm_instance_credentials DISABLE TRIGGER mdm_ade_credential_transition; UPDATE mdm_instance_credentials SET expires_at=NULL,server_uuid=NULL,server_name=NULL,account_hint=NULL WHERE credential_kind='ade-token'; ALTER TABLE mdm_instance_credentials ENABLE TRIGGER mdm_ade_credential_transition; COMMIT`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.config.Preparation.Prepare(ctx); !errors.Is(err, ErrConversionRequired) {
		t.Fatalf("quarantined raw wrapper did not remain quarantined: %v", err)
	}
	if err = f.service.custody.ImportFile(ctx, "/unavailable/synthetic-token", ImportOptions{}, ClientConfig{}); !errors.Is(err, ErrConversionRequired) {
		t.Fatal("quarantine reached candidate file")
	}
	status, err := f.service.Status(ctx, f.owner)
	if err != nil || status.State != "conversion-required" {
		t.Fatalf("quarantine status lost: %v %s", err, status.State)
	}
}
