package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Exercise both signature verification and the transaction's certificate binding.
type exitConnect struct {
	channel string
	client  *protocol.Transport
}

func exitDispatchCustody(t *testing.T, pool *pgxpool.Pool) *brewcrypto.InstanceDEKManager {
	t.Helper()
	var instance uuid.UUID
	if err := pool.QueryRow(t.Context(), `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x61}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	return manager
}

func newExitConnect(t *testing.T, pool *pgxpool.Pool, channel string, custody *brewcrypto.InstanceDEKManager) exitConnect {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	verifier, err := mdm.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMRoutes(router, MDMRoutesConfig{CheckIn: http.NotFoundHandler(), SCEP: http.NotFoundHandler(), Connect: command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(pool).WithProfileDispatchCustody(custody).WithDynamicAppRemovalEvaluator(groups.DynamicAppRemovalCurrent)})}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	client := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(server.URL+mdm.ConnectPath, server.URL+mdm.CheckInPath), protocol.WithClient(server.Client()))
	return exitConnect{channel, client}
}

func (c exitConnect) send(ctx context.Context, result command.Result) (command.Reply, error) {
	raw := result.Raw
	if len(raw) == 0 {
		fields := map[string]any{"UDID": c.channel, "Status": result.Status}
		if result.CommandUUID != "" {
			fields["CommandUUID"] = result.CommandUUID
		}
		var err error
		raw, err = plist.Marshal(fields)
		if err != nil {
			return command.Reply{}, err
		}
	}
	resp, err := c.client.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
	if err != nil {
		return command.Reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return command.Reply{}, fmt.Errorf("signed Connect HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || len(body) == 0 {
		return command.Reply{EndSession: true}, err
	}
	var wire struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if err := plist.Unmarshal(body, &wire); err != nil {
		return command.Reply{}, err
	}
	return command.Reply{Body: body, Command: &command.QueueCommand{UUID: wire.CommandUUID, RequestType: wire.Command.RequestType}}, nil
}

// Hold the same publication lease as a real roster or scope change.
func (c exitConnect) duringPublication(t *testing.T, pool *pgxpool.Pool, result command.Result, change func(pgx.Tx) error, bundle string) {
	t.Helper()
	c.duringWrite(t, pool, result, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupWriter(t.Context(), tx); err != nil {
			return err
		}
		return change(tx)
	}, bundle)
}

// Commit only when Connect has reached the fence. Racing the response against
// the lock observation makes a missing fence fail without a timing assumption.
func (c exitConnect) duringWrite(t *testing.T, pool *pgxpool.Pool, result command.Result, change func(pgx.Tx) error, bundle string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if err := change(tx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		reply, err := c.send(ctx, result)
		if err == nil && reply.Command != nil {
			err = fmt.Errorf("issued %s across pending publication", reply.Command.RequestType)
		}
		done <- err
	}()
	for {
		select {
		case err := <-done:
			t.Fatalf("Connect bypassed pending writer: %v", err)
		default:
		}
		var blocked bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid)))`, int64(tx.Conn().PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
	}
	if bundle != "" {
		// Connect is waiting behind this roster writer. The writer must still
		// be able to take the configuration lock without waiting for Connect.
		var acquired bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('mdm.app-configuration:' || $1::text,0))`, bundle).Scan(&acquired); err != nil {
			t.Fatal(err)
		}
		if !acquired {
			t.Fatal("dynamic removal poll held the configuration bundle while waiting for the group writer")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// Stop after the real queue UPDATE, before its caller can confirm delivery.
// Use a different connection to observe the committed token and database clock.
type exitAttemptTrace struct {
	observer *pgxpool.Pool
	armed    chan uuid.UUID
	result   chan error
}
type exitAttemptKey struct{}

func (g *exitAttemptTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "-- name: MarkMDMCommandSent ") && len(data.Args) == 3 {
		if id, ok := data.Args[2].(pgtype.UUID); ok && id.Valid {
			return context.WithValue(ctx, exitAttemptKey{}, uuid.UUID(id.Bytes))
		}
	}
	return ctx
}
func (g *exitAttemptTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	id, ok := ctx.Value(exitAttemptKey{}).(uuid.UUID)
	if !ok {
		return
	}
	select {
	case want := <-g.armed:
		if want != id || data.Err != nil || data.CommandTag.RowsAffected() != 1 {
			g.result <- fmt.Errorf("wrong or unsuccessful sent transition: %s, %w", id, data.Err)
			return
		}
	default:
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for first := true; ; first = false {
		var expired bool
		err := g.observer.QueryRow(ctx, `SELECT v.valid_until<=clock_timestamp() FROM mdm_managed_app_removal_checks a
 JOIN device_group_enrolment_verdicts v ON v.group_id=a.dynamic_group_id AND v.exit_id=a.dynamic_exit_id WHERE a.removal_queue_id=$1`, id).Scan(&expired)
		if err != nil {
			g.result <- err
			return
		}
		if expired {
			if first {
				g.result <- fmt.Errorf("exit had already expired at send transition")
			} else {
				g.result <- nil
			}
			return
		}
	}
}

func expireIntactExit(t *testing.T, pool *pgxpool.Pool, group string, id uuid.UUID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var token uuid.UUID
	if err := pool.QueryRow(ctx, `UPDATE device_group_enrolment_verdicts SET valid_until=clock_timestamp()+interval '250 milliseconds' WHERE group_id=$1 AND enrolment_id=$2 AND exit_id IS NOT NULL RETURNING exit_id`, group, id).Scan(&token); err != nil || token == uuid.Nil {
		t.Fatalf("exit not retained: %v", err)
	}
	for {
		var expired bool
		if err := pool.QueryRow(ctx, `SELECT v.valid_until<=clock_timestamp() FROM device_group_enrolment_verdicts v JOIN mdm_managed_app_removal_checks c ON c.dynamic_group_id=v.group_id AND c.dynamic_exit_id=v.exit_id WHERE v.group_id=$1 AND v.enrolment_id=$2 AND v.exit_id=$3 AND c.removal_queue_id IS NOT NULL`, group, id, token).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			return
		}
	}
}
