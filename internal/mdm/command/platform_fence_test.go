//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestSignedDeviceInformationEndpointFence(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := h.ApplicationPool()
	const channel = "platform-fence"
	enrolment := seedQueueEnrolment(ctx, t, h, channel)
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	var lost endpointLossTracer
	config := pool.Config()
	config.ConnConfig.Tracer = &lost
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	queue := NewPostgresQueue(traced)
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: queue}))
	defer server.Close()
	transport, certificate := commandSimulatorTransportWithIdentity(t, server)
	seedCertificateAssociation(ctx, t, h, channel, certificate)
	command := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
	result := informationResult(t, command, channel, "Acknowledged", "VirtualMac2,1", "26.6.2")
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	send := func(want int) {
		t.Helper()
		response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(result.Raw))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != want {
			t.Fatalf("DeviceInformation HTTP %d, want %d", response.StatusCode, want)
		}
	}
	state := func(platform string, count int) {
		t.Helper()
		var got string
		var rows int
		if err := pool.QueryRow(ctx, `SELECT COALESCE(platform,''),(SELECT count(*) FROM mdm_command_results WHERE enrolment_id=$2) FROM mdm_devices WHERE device_channel_id=$1`, channel, enrolment).Scan(&got, &rows); err != nil || got != platform || rows != count {
			t.Fatalf("platform/result count %q/%d: %v", got, rows, err)
		}
	}
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	send(503)
	state("", 0)
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Move the link away between discovery and endpoint acquisition. The
	// authenticated command must remain retryable, not become a bad signer.
	lost.remove = func(ctx context.Context) error {
		tx, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none' WHERE agent_device_id=$1`, endpoint); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM managed_endpoints WHERE id=$1`, endpoint); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	lost.armed.Store(true)
	send(503)
	if !lost.removed.Load() {
		t.Fatal("endpoint was not removed between discovery and the lock")
	}
	state("", 0)
	send(200)
	state("macos", 1)
}

type endpointLossTracer struct {
	armed, removed atomic.Bool
	remove         func(context.Context) error
}

func (tr *endpointLossTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM managed_endpoints /* mdm_agent_device_correlations */") && tr.armed.CompareAndSwap(true, false) {
		tr.removed.Store(tr.remove(ctx) == nil)
	}
	return ctx
}
func (*endpointLossTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
