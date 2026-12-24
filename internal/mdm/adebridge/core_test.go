package adebridge

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func configuredCore(t *testing.T) (*BridgeCore, *pgxpool.Pool, *ade.CredentialPreparation, *machineinfo.Verifier) {
	t.Helper()
	config, err := pgxpool.ParseConfig("postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	config.MinConns = 0
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	wrapping := sha256.Sum256([]byte("synthetic core constructor wrapping material"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(uuid.NewString(), keys)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := ade.NewCredentialPreparation(pool, factory, factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := NewBridgeCore(preparation, verifier)
	if err != nil {
		t.Fatal(err)
	}
	return core, pool, preparation, verifier
}

func TestCoreConfigurationIdentityIsNotReadiness(t *testing.T) {
	core, pool, preparation, verifier := configuredCore(t)
	if !core.MatchesPool(pool) || !core.MatchesPreparation(preparation) || !core.MatchesVerifier(verifier) {
		t.Fatal("original exact configuration rejected")
	}
	if pool.Stat().TotalConns() != 0 || pool.Stat().AcquireCount() != 0 {
		t.Fatal("constructor or pure matcher acquired a connection")
	}
	otherVerifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	verifierCopy := *verifier
	preparationCopy := *preparation
	// Configuration copied from another core retains its original self-owner.
	copiedConfiguration := &BridgeCore{owner: core, preparation: preparation, verifier: verifier}
	var nilCore *BridgeCore
	for _, invalid := range []*BridgeCore{nilCore, {}, copiedConfiguration} {
		if invalid.MatchesPool(pool) || invalid.MatchesPreparation(preparation) || invalid.MatchesVerifier(verifier) {
			t.Fatal("invalid self-owner matched")
		}
	}
	if core.MatchesPool(nil) || core.MatchesPreparation(nil) || core.MatchesVerifier(nil) || core.MatchesPreparation(&preparationCopy) || core.MatchesVerifier(&verifierCopy) || core.MatchesVerifier(otherVerifier) {
		t.Fatal("nil, foreign or copied dependency matched")
	}
	foreignPool, err := pgxpool.NewWithConfig(t.Context(), pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer foreignPool.Close()
	if core.MatchesPool(foreignPool) {
		t.Fatal("equal DSN substituted for pointer identity")
	}
	for _, pair := range []struct {
		p *ade.CredentialPreparation
		v *machineinfo.Verifier
	}{{nil, verifier}, {&ade.CredentialPreparation{}, verifier}, {&preparationCopy, verifier}, {preparation, nil}, {preparation, &machineinfo.Verifier{}}} {
		if out, err := NewBridgeCore(pair.p, pair.v); err == nil || out != nil {
			t.Fatal("invalid constructor configuration accepted")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// No uploaded token, prepared resources, claims or executor exist. Matching
	// configuration must not make these missing authorities usable.
	if out, err := core.BeginReservation(ctx, nil, nil, machineinfo.VerifiedClaims{}, "profile"); err == nil || out != nil {
		t.Fatal("configuration substituted for operation authority")
	}
}

func TestCorePendingExactDomainsAndGlobalUDID(t *testing.T) {
	t.Parallel()
	h := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	holder, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	serial := serialTuple{`server<&`, `serial"\\`}
	if err := lockPending(ctx, holder, []serialTuple{serial, serial}, []string{"claimed-UDID", "claimed-UDID"}); err != nil {
		t.Fatal(err)
	}
	contender, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = contender.Rollback(ctx) }()
	// Literal expected keys come from the frozen registry, not serialKey output.
	for _, key := range []string{`brewmdm.mdm-ade-bridge-serial/v1:["server<&","serial\"\\\\"]`, "brewmdm.mdm-ade-bridge-udid/v1:claimed-UDID"} {
		var acquired bool
		if err := contender.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, key).Scan(&acquired); err != nil {
			t.Fatal(err)
		}
		if acquired {
			t.Fatalf("production suffix did not retain frozen key %q", key)
		}
	}
	_ = contender.Rollback(ctx)
	// Another server/serial must still contend on the SAME global claimed UDID.
	waiting, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiting.Rollback(ctx) }()
	waitCtx, waitCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer waitCancel()
	if err := lockPending(waitCtx, waiting, []serialTuple{{"other-server", "other-serial"}}, []string{"claimed-UDID"}); err == nil {
		t.Fatal("global UDID became server-local or locks were not retained")
	}
	if waitCtx.Err() == nil {
		t.Fatal("expected a genuine competing lock wait until cancellation")
	}
}

func TestCorePendingBothSerialOrders(t *testing.T) {
	t.Parallel()
	h := testdb.StartEmpty(t)
	for _, name := range []string{"ascending-input", "descending-input"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			first, second := serialTuple{"server", "A"}, serialTuple{"server", "B"}
			if name == "descending-input" {
				first, second = second, first
			}
			blocker, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			// Hold the SECOND canonical serial key. A correct core must acquire A
			// before blocking on B even when the caller supplies [B,A].
			if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, `brewmdm.mdm-ade-bridge-serial/v1:["server","B"]`); err != nil {
				t.Fatal(err)
			}
			contender, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = contender.Rollback(ctx) }()
			var pid int32
			if contender.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid) != nil {
				t.Fatal("missing contender backend")
			}
			waitCtx, stop := context.WithCancel(ctx)
			completed := make(chan struct{})
			var lockErr error
			go func() {
				defer close(completed)
				lockErr = lockPending(waitCtx, contender, []serialTuple{first, second, first}, []string{"Z", "Y", "Z"})
			}()
			defer func() { stop(); <-completed }()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			waiting := false
			for !waiting {
				select {
				case <-completed:
					t.Fatal("pending suffix completed without the real held-B wait")
				case <-ctx.Done():
					t.Fatal("did not observe the actual PostgreSQL advisory wait")
				case <-ticker.C:
					if h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, pid).Scan(&waiting) != nil {
						t.Fatal("cannot observe contender wait")
					}
				}
			}
			observer, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = observer.Rollback(ctx) }()
			var acquired bool
			if observer.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, `brewmdm.mdm-ade-bridge-serial/v1:["server","A"]`).Scan(&acquired) != nil {
				t.Fatal("cannot probe earlier canonical key")
			}
			if acquired {
				t.Fatal("core waited on B before retaining canonical predecessor A")
			}
			if err := observer.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case <-completed:
				if lockErr != nil {
					t.Fatal(lockErr)
				}
			case <-ctx.Done():
				t.Fatal("suffix failed to complete after B released")
			}
			if err := contender.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
