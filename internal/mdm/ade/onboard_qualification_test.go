package ade

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Compose the actual ephemeral client, SQL/envelope/session authorizer and
// service guard. Every HTTP request is intercepted at the fixed provider origin;
// no live Apple request is possible. The 401 forces both refresh and retry.
func localGuardedVerifier(t *testing.T, before func(context.Context, func(context.Context) error) error, dispatched *int) CandidateAccountVerifier {
	t.Helper()
	return NewOnboardingAccountVerifier(ClientConfig{
		UserAgent: "BrewMDM local guarded lifecycle evidence",
		Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "mdmenrollment.apple.com" || r.URL.Scheme != "https" || r.Method != "GET" || r.URL.RawQuery != "" {
				t.Fatal("outside fixed provider fixture")
			}
			*dispatched++
			switch *dispatched {
			case 1, 3:
				if r.URL.Path != "/session" || r.Header.Get("Authorization") == "" {
					t.Fatal("missing candidate OAuth session exchange")
				}
				return response(200, `{"auth_session_token":"CONSTRUCTED-SESSION"}`, ""), nil
			case 2:
				if r.URL.Path != "/account" || r.Header.Get("X-ADM-Auth-Session") != "CONSTRUCTED-SESSION" {
					t.Fatal("missing candidate session account exchange")
				}
				return response(401, `{}`, ""), nil
			default:
				if r.URL.Path != "/account" {
					t.Fatal("expected retried account")
				}
				return response(200, `{"server_uuid":"opaque-server","server_name":"synthetic server","admin_id":"synthetic account","org_id":"synthetic-org"}`, ""), nil
			}
		}),
	}, func(c ClientConfig, guard func(context.Context) error) ClientConfig {
		c.BeforeExchange = func(ctx context.Context) error { return before(ctx, guard) }
		return c
	})
}

func TestADEOnboardingRealAuthorityAtEveryExchange(t *testing.T) {
	for denyAt := 1; denyAt <= 4; denyAt++ {
		t.Run(fmt.Sprintf("exchange%d", denyAt), func(t *testing.T) {
			f := newOnboardFixture(t)
			start := startInitial(t, f)
			expiry := time.Now().UTC().Add(time.Hour)
			raw := constructedADEToken(t, expiry)
			defer clear(raw)
			guards, dispatched := 0, 0
			f.service.config.VerifyCandidateAccount = localGuardedVerifier(t, func(ctx context.Context, guard func(context.Context) error) error {
				guards++
				if guards == denyAt {
					if _, err := f.h.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.ID); err != nil {
						return err
					}
				}
				return guard(ctx)
			}, &dispatched)
			count := custodyCount(t, f)
			_, err := f.service.verifyAccount(t.Context(), f.owner, start.SessionID, raw, expiry, nil, nil)
			if !errors.Is(err, ErrOnboardingForbidden) || guards != denyAt || dispatched != denyAt-1 || custodyCount(t, f) != count {
				t.Fatalf("revocation did not stop exact real exchange: err=%v guards=%d dispatch=%d", err, guards, dispatched)
			}
		})
	}
}

func TestADEOnboardingCompletedAndWrongReceiptRewind(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	p, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	idem := uuid.NewString()
	activatePreview(t, f, start, p, idem)
	var originalReceipt string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT terminal_id::text FROM mdm_ade_onboarding_head WHERE singleton`).Scan(&originalReceipt); err != nil {
		t.Fatal(err)
	}
	successor, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.Abandon(t.Context(), f.owner, successor.SessionID, OnboardingAbandonRequest{successor.BaseVersion, true}, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	var wrongReceipt, intent string
	if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT terminal_id::text FROM mdm_ade_onboarding_head WHERE singleton`).Scan(&wrongReceipt); err != nil {
		t.Fatal(err)
	}
	if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT record_id::text FROM mdm_ade_onboarding_records WHERE record_kind='intent' AND record_id IN (SELECT intent_id FROM mdm_ade_onboarding_candidates WHERE candidate_id=$1)`, p.CandidateID).Scan(&intent); err != nil {
		t.Fatal(err)
	}
	for name, terminal := range map[string]*string{"omitted": nil, "contradictory": &wrongReceipt} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_head SET intent_id=$1,terminal_id=$2 WHERE singleton`, intent, terminal); err != nil {
				t.Fatal(err)
			}
			count, calls, effects := custodyCount(t, f), f.calls, abandonEffects(t, f)
			for action, run := range map[string]func() error{
				"recover": func() error { _, e := f.service.Recover(t.Context(), f.owner); return e },
				"start": func() error {
					_, e := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
					return e
				},
				"validate": func() error {
					_, e := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString())
					return e
				},
				"activate-replay": func() error {
					return f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{p.CandidateID, p.ServerUUID, false}, idem)
				},
				"abandon": func() error {
					return f.service.Abandon(t.Context(), f.owner, start.SessionID, OnboardingAbandonRequest{nil, true}, uuid.NewString())
				},
			} {
				if err := run(); !errors.Is(err, ErrCustodyUnavailable) {
					t.Fatalf("%s bypassed completed/wrong-receipt rewind: %v", action, err)
				}
			}
			if custodyCount(t, f) != count || f.calls != calls || abandonEffects(t, f) != effects {
				t.Fatal("head rewind reached decrypt/provider/write/audit effects")
			}
		})
	}
	if _, err = f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_head SET intent_id=$1,terminal_id=$2 WHERE singleton`, intent, originalReceipt); err != nil {
		t.Fatal(err)
	}
	activatePreview(t, f, start, p, idem)
}

func TestADEOnboardingConcurrentTerminalHasOneOutcome(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	p, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	ready := make(chan struct{})
	proceed := make(chan struct{})
	// Activation has finished authentic account work, but has not taken final
	// domain locks. Abandon races that pending operation and wins under the same
	// locks; its unique immutable receipt must prevent late activation effects.
	actualVerifier := f.service.config.VerifyCandidateAccount
	f.service.config.VerifyCandidateAccount = func(ctx context.Context, raw []byte, c CredentialCoordinates, guard func(context.Context) error) (AccountIdentity, error) {
		account, err := actualVerifier(ctx, raw, c, guard)
		if err != nil {
			return AccountIdentity{}, err
		}
		close(ready)
		select {
		case <-ctx.Done():
			return AccountIdentity{}, ctx.Err()
		case <-proceed:
		}
		return account, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- f.service.Activate(ctx, f.owner, start.SessionID, OnboardingActivateRequest{p.CandidateID, p.ServerUUID, false}, uuid.NewString())
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("activation did not reach race seam")
	}
	abandonErr := f.service.Abandon(ctx, f.owner, start.SessionID, OnboardingAbandonRequest{nil, true}, uuid.NewString())
	close(proceed)
	activationErr := <-result
	if abandonErr != nil || !errors.Is(activationErr, ErrOnboardingStale) {
		t.Fatalf("terminal race result abandon=%v activate=%v", abandonErr, activationErr)
	}
	var receipts, tokens int
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_onboarding_records WHERE record_kind='terminal'),(SELECT count(*) FROM mdm_ade_token_custody)`).Scan(&receipts, &tokens); err != nil || receipts != 1 || tokens != 0 {
		t.Fatal("losing activation installed token or multiple outcomes")
	}
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&tokens); err != nil || tokens != 0 {
		t.Fatal("losing activation changed active metadata/cursor")
	}
}

func TestADEOnboardingNonKeyProvenanceCannotRecover(t *testing.T) {
	for _, fault := range []string{"token-ciphertext", "intent-ciphertext", "candidate-missing", "terminal-missing", "candidate-projection", "authenticated-key-contradiction"} {
		t.Run(fault, func(t *testing.T) {
			f := newOnboardFixture(t)
			start := startInitial(t, f)
			p, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
			defer clear(upload)
			activatePreview(t, f, start, p, uuid.NewString())
			coords, err := f.service.custody.Coordinates(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var statement string
			switch fault {
			case "token-ciphertext":
				statement = `UPDATE mdm_ade_token_custody SET ciphertext=decode('01','hex')`
			case "intent-ciphertext":
				statement = `UPDATE mdm_ade_onboarding_records SET ciphertext=decode('01','hex') WHERE record_kind='intent'`
			case "candidate-missing":
				statement = `DELETE FROM mdm_ade_onboarding_candidates`
			case "terminal-missing":
				statement = `UPDATE mdm_ade_onboarding_head SET terminal_id=NULL; DELETE FROM mdm_ade_onboarding_records WHERE record_kind='terminal'`
			case "candidate-projection":
				statement = `UPDATE mdm_ade_onboarding_candidates SET operation_digest=repeat('a',64)`
			case "authenticated-key-contradiction":
				repo, e := newOnboardingRepository(t.Context(), f.h.ApplicationPool(), f.manager)
				if e != nil {
					t.Fatal(e)
				}
				intent, _, e := repo.head(t.Context(), false)
				if e != nil {
					t.Fatal(e)
				}
				// Seal a different internally valid key under the exact referenced identity:
				// authenticated contradiction must not be classified as permissible key loss.
				key, e := generateOnboardingKey(repo.instance, intent.KeyID, time.Now().UTC())
				if e != nil {
					t.Fatal(e)
				}
				defer clear(key.PrivateKey)
				raw, e := marshalOnboarding(key)
				if e != nil {
					t.Fatal(e)
				}
				sealed, e := f.manager.SealADEOnboardingKey(t.Context(), key.KeyID, raw)
				clear(raw)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_key_custody SET dek_generation=$2,aad_version=$3,nonce=$4,ciphertext=$5,tag=$6,created_at=$7 WHERE key_id=$1`, key.KeyID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, adeExpiryDatabaseProjection(key.CreatedAt)); e != nil {
					t.Fatal(e)
				}
			}
			if statement != "" {
				if _, err = f.h.MigrationPool().Exec(t.Context(), statement); err != nil {
					t.Fatal(err)
				}
			}
			count, calls, effects := custodyCount(t, f), f.calls, abandonEffects(t, f)
			token, err := f.service.custody.Load(t.Context(), coords)
			token.Clear()
			if !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatal("normal reader admitted corrupt/missing provenance")
			}
			if _, _, err = f.service.custody.AccountMetadata(t.Context(), coords); !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatal("metadata bypassed provenance")
			}
			if _, err = f.service.custody.ExpiryAlarm(t.Context()); !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatal("alarm bypassed provenance")
			}
			// The approved command preflight has no DEK: an intent with its
			// terminal removed is conservatively pending, before source access.
			// All other faults reach the strict provenance reader and are unavailable.
			importDenial := ErrCustodyUnavailable
			if fault == "terminal-missing" {
				importDenial = ErrOnboardingPending
			}
			if err = f.service.custody.ImportFile(t.Context(), "/does-not-exist", ImportOptions{}, ClientConfig{}); !errors.Is(err, importDenial) {
				t.Fatalf("public import did not preserve its exact pre-source denial: %v", err)
			}
			reason, ack := "key-missing", true
			for _, request := range []OnboardingStartRequest{{Mode: "renew"}, {Mode: "adopt-instance-key"}, {"rotate-key", &reason, &ack}} {
				if _, err = f.service.Start(t.Context(), f.owner, request, uuid.NewString()); !errors.Is(err, ErrCustodyUnavailable) {
					t.Fatalf("%s bypassed non-key/key contradiction: %v", request.Mode, err)
				}
			}
			if count != custodyCount(t, f) || calls != f.calls || effects != abandonEffects(t, f) {
				t.Fatal("corrupt provenance reached provider/custody/audit")
			}
		})
	}
}

func TestADEOnboardingAbandonExplicitRotationOnly(t *testing.T) {
	f := newOnboardFixture(t)
	initial := startInitial(t, f)
	p, upload := validatedCandidate(t, f, initial, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, initial, p, uuid.NewString())
	coords, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	assertRetained := makePriorOnboardingKeyUnusable(t, f, initial.SessionID, p.CandidateID, coords.Version)
	rotation := startUnusableKeyRotation(t, f)
	count, calls := custodyCount(t, f), f.calls
	if err = f.service.Abandon(t.Context(), f.owner, rotation.SessionID, OnboardingAbandonRequest{rotation.BaseVersion, true}, uuid.NewString()); err != nil {
		t.Fatal("strict abandon erased scoped lost-key rotation continuity")
	}
	if custodyCount(t, f) != count+1 || f.calls != calls {
		t.Fatal("rotation abandon lost custody or called provider")
	}
	assertRetained()
}

func TestADEOnboardingConcurrentStartsAndHostImport(t *testing.T) {
	f := newOnboardFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	raw := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(raw)
	ready, proceed := make(chan struct{}), make(chan struct{})
	var accountVisits atomic.Int32
	config := custodyAccountFixture(t, f.account.ServerUUID, time.Now, func() {
		if accountVisits.Add(1) == 1 {
			close(ready)
		}
		select {
		case <-proceed:
		case <-ctx.Done():
		}
	})
	imported := make(chan error, 1)
	go func() { imported <- f.service.custody.Import(ctx, raw, "", config) }()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("public import never reached intercepted account")
	}
	// Independent Owners avoid serializing the contenders on the actor
	// prefix before the loser has prepared its credential transcript.
	other := f.owner
	other.ID, other.UserID = uuid.NewString(), uuid.NewString()
	tokenDigest := sha256.Sum256([]byte(other.ID + "token"))
	csrfDigest := sha256.Sum256([]byte(other.ID + "csrf"))
	if _, err := f.h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, other.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, other.ID, other.UserID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, f.h.ApplicationPool(), other.ID)
	// Pause the winner's real final write while it holds the ADE prefix. The
	// loser prepares the still-empty committed bundle, then waits on that prefix.
	// Releasing the winner makes the loser's authenticated import base stale at
	// Start's authorization boundary, before it can observe the pending head.
	blocker, err := f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(248175)`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(ctx, `CREATE FUNCTION test_ade_start_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.started' THEN PERFORM pg_advisory_xact_lock(248175); END IF; RETURN NEW; END $$; CREATE TRIGGER test_ade_start_commit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_ade_start_commit()`); err != nil {
		t.Fatal(err)
	}
	waitForLock := func(id int) {
		t.Helper()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			var waiting bool
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND objid=$1 AND NOT granted)`, id).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("start never reached lock %d", id)
			case <-ticker.C:
			}
		}
	}
	type result struct {
		start OnboardingStartResult
		err   error
	}
	results := make(chan result, 2)
	for n, owner := range []auth.Session{f.owner, other} {
		go func() {
			s, e := f.service.Start(ctx, owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString())
			results <- result{s, e}
		}()
		if n == 0 {
			waitForLock(248175)
		} else {
			waitForLock(248159)
		}
	}
	if err = blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	winner := OnboardingStartResult{}
	var loser error
	for n := 0; n < 2; n++ {
		select {
		case r := <-results:
			if r.err == nil {
				if winner.SessionID != "" {
					t.Fatal("two concurrent starts committed")
				}
				winner = r.start
			} else {
				loser = r.err
				if !errors.Is(r.err, ErrOnboardingPending) && !errors.Is(r.err, ErrOnboardingRateLimited) && !errors.Is(r.err, ErrOnboardingStale) {
					t.Fatalf("unexpected start race: %v", r.err)
				}
			}
		case <-ctx.Done():
			t.Fatal("start race unbounded")
		}
	}
	close(proceed)
	if winner.SessionID == "" {
		t.Fatal("no winning start")
	}
	if !errors.Is(loser, ErrOnboardingStale) {
		t.Fatalf("changed import base must return onboarding stale: %v", loser)
	}
	if err := <-imported; !errors.Is(err, ErrOnboardingPending) {
		t.Fatalf("in-flight public host import bypassed pending ceremony: %v", err)
	}
	var keys, intents, tokens int
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_onboarding_key_custody),(SELECT count(*) FROM mdm_ade_onboarding_records WHERE record_kind='intent'),(SELECT count(*) FROM mdm_ade_token_custody)`).Scan(&keys, &intents, &tokens); err != nil || keys != 1 || intents != 1 || tokens != 0 {
		t.Fatal("concurrent start/import orphaned custody")
	}
	restarted, err := NewOnboardingService(f.service.config)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.Recover(ctx, f.owner)
	if err != nil || recovered.SessionID != winner.SessionID || recovered.CertificatePEM != winner.CertificatePEM {
		t.Fatal("race winner not durably recoverable")
	}
}

// Each envelope is still well-formed, but authenticated under the wrong record
// or a different closed purpose. SQL-owner fault injection is never app authority.
func TestADEOnboardingSubstitutionNormalAndRecoveryReaders(t *testing.T) {
	for _, target := range []string{"intent", "candidate", "token"} {
		faults := []string{"record", "purpose"}
		if target != "token" {
			faults = append(faults, "instance-payload")
		}
		for _, fault := range faults {
			t.Run(target+"/"+fault, func(t *testing.T) {
				f := newOnboardFixture(t)
				start := startInitial(t, f)
				p, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
				defer clear(upload)
				activatePreview(t, f, start, p, uuid.NewString())
				coords, err := f.service.custody.Coordinates(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				var table, column, id string
				switch target {
				case "intent":
					table, column = "mdm_ade_onboarding_records", "record_id"
					if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT intent_id::text FROM mdm_ade_onboarding_candidates WHERE candidate_id=$1`, p.CandidateID).Scan(&id); err != nil {
						t.Fatal(err)
					}
				case "candidate":
					table, column, id = "mdm_ade_onboarding_candidates", "candidate_id", p.CandidateID
				case "token":
					table, column, id = "mdm_ade_token_custody", "custody_id", coords.Version
				}
				var sealed brewcrypto.SealedADEOnboarding
				if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT dek_generation,aad_version,nonce,ciphertext,tag FROM `+table+` WHERE `+column+`=$1`, id).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
					t.Fatal(err)
				}
				var plain []byte
				switch target {
				case "intent":
					plain, err = f.manager.OpenADEOnboardingState(t.Context(), id, sealed)
				case "candidate":
					plain, err = f.manager.OpenADEOnboardingCandidate(t.Context(), id, sealed)
				case "token":
					plain, err = f.manager.OpenMDMADEToken(t.Context(), id, brewcrypto.SealedMDMADEToken(sealed))
				}
				if err != nil {
					t.Fatal(err)
				}
				defer clear(plain)
				wrongID := uuid.NewString()
				if fault == "instance-payload" {
					fields, e := object(plain)
					if e != nil {
						t.Fatal(e)
					}
					foreign, e := json.Marshal(uuid.NewString())
					if e != nil {
						t.Fatal(e)
					}
					fields["instance_id"] = foreign
					changed, e := json.Marshal(fields)
					if e != nil {
						t.Fatal(e)
					}
					defer clear(changed)
					wrongID = id
					plain = changed
				}
				if fault == "purpose" {
					sealed, err = f.manager.SealADEOnboardingKey(t.Context(), id, plain)
				} else {
					switch target {
					case "intent":
						sealed, err = f.manager.SealADEOnboardingState(t.Context(), wrongID, plain)
					case "candidate":
						sealed, err = f.manager.SealADEOnboardingCandidate(t.Context(), wrongID, plain)
					case "token":
						var token brewcrypto.SealedMDMADEToken
						token, err = f.manager.SealMDMADEToken(t.Context(), wrongID, plain)
						sealed = brewcrypto.SealedADEOnboarding(token)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.h.MigrationPool().Exec(t.Context(), `UPDATE `+table+` SET dek_generation=$2,aad_version=$3,nonce=$4,ciphertext=$5,tag=$6 WHERE `+column+`=$1`, id, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
					t.Fatal(err)
				}
				before, calls := custodyCount(t, f), f.calls
				token, err := f.service.custody.Load(t.Context(), coords)
				token.Clear()
				if !errors.Is(err, ErrCustodyUnavailable) {
					t.Fatal("normal reader admitted substitution")
				}
				reason, ack := "key-missing", true
				if _, err = f.service.Start(t.Context(), f.owner, OnboardingStartRequest{"rotate-key", &reason, &ack}, uuid.NewString()); !errors.Is(err, ErrCustodyUnavailable) {
					t.Fatal("recovery reader admitted non-key substitution")
				}
				if custodyCount(t, f) != before || f.calls != calls {
					t.Fatal("substitution reached mutation/provider")
				}
			})
		}
	}
}

func TestADEOnboardingUnusableOldKeyRotationRetainsProvenance(t *testing.T) {
	f := newOnboardFixture(t)
	initial := startInitial(t, f)
	p, upload := validatedCandidate(t, f, initial, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, initial, p, uuid.NewString())
	coords, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Keep original token/state/candidate/terminal byte-for-byte. Only the exactly
	// referenced old key is unusable; this is the sole rotation-reader exemption.
	var before string
	if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(t) ORDER BY custody_id) FROM mdm_ade_token_custody t),(SELECT jsonb_agg(to_jsonb(r) ORDER BY record_id) FROM mdm_ade_onboarding_records r),(SELECT jsonb_agg(to_jsonb(c) ORDER BY candidate_id) FROM mdm_ade_onboarding_candidates c))::text`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_key_custody SET ciphertext=decode('01','hex')`); err != nil {
		t.Fatal(err)
	}
	token, err := f.service.custody.Load(t.Context(), coords)
	token.Clear()
	if !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("ordinary load admitted unusable old key")
	}
	if _, _, err = f.service.custody.AccountMetadata(t.Context(), coords); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("ordinary metadata used rotation reader")
	}
	if _, err = f.service.custody.ExpiryAlarm(t.Context()); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("ordinary alarm used rotation reader")
	}
	if err = f.service.custody.ImportFile(t.Context(), "/does-not-exist", ImportOptions{}, ClientConfig{}); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("ordinary import used recovery fallback/source")
	}
	reason, ack := "key-unusable", true
	rotation, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{"rotate-key", &reason, &ack}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	status, err := f.service.Status(t.Context(), f.owner)
	if err != nil || status.State != "custody-inconsistent" || status.ActiveVersion != nil || status.ServerUUID != nil || status.Pending != nil {
		t.Fatal("lost-key Status widened ordinary reader")
	}
	recovered, err := f.service.Recover(t.Context(), f.owner)
	if err != nil || recovered.SessionID != rotation.SessionID || recovered.CertificatePEM != rotation.CertificatePEM {
		t.Fatal("explicit rotation Recover lost retained new key")
	}
	calls := f.calls
	if _, err = f.service.Validate(t.Context(), f.owner, rotation.SessionID, upload, uuid.NewString()); !errors.Is(err, ErrOnboardingUploadInvalid) || f.calls != calls {
		t.Fatal("historical key trial-decrypted")
	}
	f.account.ServerUUID = "different-server"
	raw := constructedADEToken(t, time.Now().UTC().Add(2*time.Hour))
	defer clear(raw)
	newUpload := constructedOnboardingCMS(t, publicCert(t, rotation), raw, cmsFixtureOptions{})
	defer clear(newUpload)
	if _, err = f.service.Validate(t.Context(), f.owner, rotation.SessionID, newUpload, uuid.NewString()); !errors.Is(err, ErrServerChanged) {
		t.Fatal("rotation changed authenticated server")
	}
	f.account.ServerUUID = p.ServerUUID
	next, err := f.service.Validate(t.Context(), f.owner, rotation.SessionID, newUpload, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	activatePreview(t, f, rotation, next, uuid.NewString())
	current, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token, err = f.service.custody.Load(t.Context(), current)
	if err != nil {
		t.Fatal("new strict reader opened unusable historical key")
	}
	token.Clear()
	var oldBinding string
	if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(t) ORDER BY custody_id) FROM mdm_ade_token_custody t WHERE custody_id=$1),(SELECT jsonb_agg(to_jsonb(r) ORDER BY record_id) FROM mdm_ade_onboarding_records r WHERE intent_id IN (SELECT intent_id FROM mdm_ade_onboarding_candidates WHERE candidate_id=$2)),(SELECT jsonb_agg(to_jsonb(c) ORDER BY candidate_id) FROM mdm_ade_onboarding_candidates c WHERE candidate_id=$2))::text`, coords.Version, p.CandidateID).Scan(&oldBinding); err != nil || oldBinding != before {
		t.Fatal("rotation altered retained non-key predecessor bytes")
	}
}

func TestADEOnboardingExpiredPriorTokenIsContinuityOnly(t *testing.T) {
	f := newOnboardFixture(t)
	initial := startInitial(t, f)
	preview, upload := validatedCandidate(t, f, initial, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, initial, preview, uuid.NewString())
	coords, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	repo, err := newOnboardingRepository(t.Context(), tx, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	i, terminal, err := repo.head(t.Context(), false)
	if err != nil || terminal == nil {
		t.Fatal("completed fixture unavailable")
	}
	p, err := repo.candidate(t.Context(), preview.CandidateID, *i)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(p.Token)
	fixtureCustody, err := NewPostgresTokenCustody(f.h.ApplicationPool(), f.manager)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fixtureCustody.loadBindingEnvelopeFrom(t.Context(), tx, coords)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(b.Token)
	// Authenticated synthetic history completed while usable, now naturally past
	// expiry. Re-seal the complete linked chain, not SQL projections alone.
	expiry := time.Now().UTC().Add(-2 * time.Second)
	aged := constructedADEToken(t, expiry)
	defer clear(aged)
	p.Token = aged
	p.ExpiresAt = expiry
	p.VerifiedAt = expiry.Add(-10 * time.Second)
	p.Deadline = p.VerifiedAt.Add(time.Duration(f.service.limits.CandidateSeconds) * time.Second)
	i.CreatedAt = p.VerifiedAt.Add(-time.Second)
	terminal.TerminalAt = p.VerifiedAt.Add(time.Second)
	b.Token = aged
	b.ExpiresAt = expiry
	for _, v := range []struct {
		id    string
		value any
	}{{i.RecordID, i}, {terminal.RecordID, terminal}} {
		raw, e := marshalOnboarding(v.value)
		if e != nil {
			t.Fatal(e)
		}
		s, e := f.manager.SealADEOnboardingState(t.Context(), v.id, raw)
		clear(raw)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(t.Context(), `UPDATE mdm_ade_onboarding_records SET nonce=$2,ciphertext=$3,tag=$4 WHERE record_id=$1`, v.id, s.Nonce, s.Ciphertext, s.Tag); e != nil {
			t.Fatal(e)
		}
	}
	raw, err := marshalOnboarding(p)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := f.manager.SealADEOnboardingCandidate(t.Context(), p.CandidateID, raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(t.Context(), `UPDATE mdm_ade_onboarding_candidates SET nonce=$2,ciphertext=$3,tag=$4,created_at=$5 WHERE candidate_id=$1`, p.CandidateID, candidate.Nonce, candidate.Ciphertext, candidate.Tag, adeExpiryDatabaseProjection(p.VerifiedAt)); err != nil {
		t.Fatal(err)
	}
	raw, err = marshalOnboarding(b)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := f.manager.SealMDMADEToken(t.Context(), coords.Version, raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(t.Context(), `UPDATE mdm_ade_token_custody SET nonce=$2,ciphertext=$3,tag=$4 WHERE custody_id=$1`, coords.Version, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=$1 WHERE credential_kind='ade-token'`, adeExpiryDatabaseProjection(expiry)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Control proves this is valid expired history, not a corrupt fixture denied
	// for an unrelated reason. Strict renewal metadata can still authenticate it.
	if _, _, err = f.service.custody.AccountMetadata(t.Context(), coords); err != nil {
		t.Fatal("aged history not authentic")
	}
	calls := f.calls
	token, err := f.service.custody.Load(t.Context(), coords)
	token.Clear()
	if err == nil {
		t.Fatal("expired old token acquired OAuth authority")
	}
	assertRetained := makePriorOnboardingKeyUnusable(t, f, initial.SessionID, preview.CandidateID, coords.Version)
	rotation := startUnusableKeyRotation(t, f)
	if f.calls != calls {
		t.Fatal("rotation used expired old token for provider request")
	}
	next, newUpload := validatedCandidate(t, f, rotation, time.Now().UTC().Add(time.Hour))
	defer clear(newUpload)
	activatePreview(t, f, rotation, next, uuid.NewString())
	current, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token, err = f.service.custody.Load(t.Context(), current)
	if err != nil {
		t.Fatal("replacement recursively required expired old token/key")
	}
	token.Clear()
	assertRetained()
}
