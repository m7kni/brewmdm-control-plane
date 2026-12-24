package push

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesAlarmOnceForAnExpiringPushCertificate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startPushOutcomeSchema(t)
	pool := h.ApplicationPool()
	seedPushCertificate(ctx, t, pool, time.Now().UTC().Add(20*time.Minute).Truncate(time.Microsecond))
	recorded := testdb.RaceTwoNodes(ctx, t, h, pool, "mdm_credential_expiry_alarms", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
		recorder, err := NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
		if err != nil {
			return false, err
		}
		return recorder.ReportCertificateExpiring(ctx)
	})
	if recorded[0] == recorded[1] {
		t.Fatalf("nodes that raised the alarm = %v, want one", recorded)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.expiring", uuid.Nil, 1)
}
