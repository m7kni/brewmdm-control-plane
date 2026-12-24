package deviceread_test

import (
	"context"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"strings"
	"testing"
)

type enrolmentReads struct {
	count int64
	err   error
}

func (r *enrolmentReads) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(data.SQL, "commit") {
		r.err = conn.QueryRow(ctx, `SELECT sum(seq_tup_read+idx_tup_fetch)::bigint FROM pg_stat_xact_user_tables
 WHERE relname IN ('mdm_enrolments','mdm_agent_device_correlations')`).Scan(&r.count)
	}
	return ctx
}
func (*enrolmentReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestEnrolmentPageSeeksPastCorrelatedMacs(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	ctx := t.Context()
	c.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 SELECT md5(n::text)::uuid,'Mac '||n,'test','active',now(),$1,'macos','/opt/homebrew' FROM generate_series(1,2000) n`, c.owner.UserID)
	c.exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation)
 SELECT n::text,CASE WHEN n<=2000 THEN 'macOS' ELSE 'iOS' END,'26.1',CASE WHEN n<=2000 THEN 'macos' ELSE 'ios' END,CASE WHEN n<=2000 THEN 'Mac' ELSE 'iPhone' END,gen_random_uuid() FROM generate_series(1,3000) n;
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
 SELECT md5('enrolment-'||device_channel_id)::uuid,device_channel_id,device_channel_id,'device',true,'topic','magic','aa',1 FROM mdm_devices;
 INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),n::text,md5(n::text)::uuid,'verified','verified','{}',sha256(n::text::bytea),now() FROM generate_series(1,2000) n;
 ANALYZE mdm_devices; ANALYZE mdm_enrolments; ANALYZE mdm_agent_device_correlations`)
	reads := &enrolmentReads{}
	config := c.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = reads
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.Enrolments(ctx, c.owner, "", "", c.limits)
	if err != nil {
		t.Fatal(err)
	}
	if reads.err != nil {
		t.Fatal(reads.err)
	}
	if len(page.Enrolments) != 20 || page.NextCursor == nil {
		t.Fatal("expected a full page of uncorrelated devices")
	}
	if reads.count == 0 || reads.count > 600 {
		t.Fatalf("one page visited %d enrolment and correlation rows", reads.count)
	}
}
