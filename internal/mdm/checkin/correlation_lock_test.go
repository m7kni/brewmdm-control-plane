package checkin

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

func TestAuthenticateFencesCorrelatedEndpoint(t *testing.T) {
	t.Parallel()
	pool := signerHarness(t).ApplicationPool()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	raw, err := os.ReadFile("testdata/ios-authenticate.plist")
	if err != nil {
		t.Fatal(err)
	}
	var message mdm.Authenticate
	if err := plist.Unmarshal(raw, &message); err != nil {
		t.Fatal(err)
	}
	message.Raw = raw
	service := NewPostgresService(pool, nil)
	authenticate := func() error {
		return service.AuthenticateWithCertificate(ctx, &x509.Certificate{Raw: []byte(uuid.NewString())}, &message)
	}
	if err := authenticate(); err != nil {
		t.Fatal(err)
	}
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), message.UDID, endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	generation := func() uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	original := generation()
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	var busy *pgconn.PgError
	if err := authenticate(); !errors.As(err, &busy) || busy.Code != "55P03" {
		t.Fatalf("rotation while endpoint locked: %v", err)
	}
	if generation() != original {
		t.Fatal("refused rotation changed generation")
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := authenticate(); err != nil {
		t.Fatal(err)
	}
	if generation() == original {
		t.Fatal("fresh rotation did not change generation")
	}
}
