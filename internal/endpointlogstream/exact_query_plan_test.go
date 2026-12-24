package endpointlogstream

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestExactEndpointLogQueryUsesBoundedIndexedAccess(t *testing.T) {
	t.Parallel()
	h := startEndpointLogStreamSchema(t)
	ctx := t.Context()
	admin := h.AdminPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	device := uuid.New()
	start := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		VALUES($1,'plan target','test','active',clock_timestamp(),gen_random_uuid(),'macos','/opt/homebrew')`, device)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'plan neighbour ' || n,'test','active',clock_timestamp(),gen_random_uuid(),'macos','/opt/homebrew' FROM generate_series(1,64) AS n`)
	// Dense windows on many devices. The query must stop early, even if all
	// newest rows belong to unrelated events. Payload contents are immaterial
	// to EXPLAIN; signed body validation is covered through mounted HTTP.
	exec(`INSERT INTO endpoint_log_stream_batches(id,instance_id,device_id,batch_id,first_sequence,last_sequence,record_count,
		payload,batch_sha256,payload_sha256,loss_ledger_sha256,signature,retention_class,received_at,receipt_id)
		SELECT gen_random_uuid(),i.instance_id,d.id,gen_random_uuid(),1,32,32,
		decode('00','hex'),decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),
		decode(repeat('00',64),'hex'),'diagnostic',clock_timestamp(),gen_random_uuid()
		FROM brewmdm_instance_identity i CROSS JOIN managed_endpoints d CROSS JOIN generate_series(1,64)`)
	exec(`INSERT INTO endpoint_log_stream_records(batch_id,instance_id,device_id,occurred_at,component,event)
		SELECT b.id,b.instance_id,b.device_id,$1::timestamptz + n * interval '1 second','daemon','daemon-started'
		FROM endpoint_log_stream_batches b CROSS JOIN generate_series(1,32) AS n`, start)
	exec(`ANALYZE endpoint_log_stream_batches`)
	exec(`ANALYZE endpoint_log_stream_records`)
	pool := h.ApplicationPool()
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	var ids []uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT ARRAY(SELECT id FROM endpoint_log_stream_batches WHERE device_id=$1 LIMIT 8)`, device).Scan(&ids); err != nil || len(ids) != 8 {
		t.Fatalf("representative retained batches: %d (%v)", len(ids), err)
	}
	lookahead := 17
	for _, probe := range []struct {
		name, statement, index string
		args                   []any
		rows                   int
	}{
		{"prefix", exactRecordPrefixSQL, "endpoint_log_stream_records_device_time_idx", []any{instance, device, start, start.Add(time.Minute), lookahead}, lookahead},
		{"size preflight", exactBatchSizesSQL, "endpoint_log_stream_batches_pkey", []any{ids, instance, device}, len(ids)},
		{"verified payload lookup", exactBatchBodiesSQL, "endpoint_log_stream_batches_pkey", []any{ids, instance, device}, len(ids)},
	} {
		t.Run(probe.name, func(t *testing.T) {
			var raw []byte
			if err := pool.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+probe.statement, probe.args...).Scan(&raw); err != nil { // #nosec G202 -- package-owned constant statements; parameters are bound.
				t.Fatal(err)
			}
			var doc []struct{ Plan exactLogPlan }
			if err := json.Unmarshal(raw, &doc); err != nil || len(doc) != 1 {
				t.Fatalf("decode access plan: %v", err)
			}
			plan := doc[0].Plan
			work, indexed := plan.scanWork(probe.index)
			want := float64(probe.rows)
			if plan.Rows != want || !indexed || work != want {
				t.Fatalf("access plan did not stop at %d indexed rows: %s", probe.rows, raw)
			}
			t.Logf("%s: %g rows via %s", probe.name, work, probe.index)
		})
	}
}

type exactLogPlan struct {
	Node  string `json:"Node Type"`
	Index string `json:"Index Name"`
	// PostgreSQL 18 reports the average rows per loop as a decimal.
	Rows  float64 `json:"Actual Rows"`
	Loops int     `json:"Actual Loops"`
	Plans []exactLogPlan
}

func (p exactLogPlan) scanWork(index string) (float64, bool) {
	if p.Index == index && strings.Contains(p.Node, "Index Scan") {
		return p.Rows * float64(p.Loops), true
	}
	for _, child := range p.Plans {
		if work, ok := child.scanWork(index); ok {
			return work, true
		}
	}
	return 0, false
}
