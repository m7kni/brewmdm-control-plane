package appinstall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

// Capture the actual driver statement, not a test-local approximation.
type manifestLookupCapture struct {
	sync.Mutex
	sql     string
	args    []any
	queries int
}

func (c *manifestLookupCapture) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	c.Lock()
	defer c.Unlock()
	c.queries++
	// A manifest read now has transaction and authority statements too.
	if strings.HasPrefix(d.SQL, "SELECT enterprise_id, manifest FROM (") {
		c.sql = d.SQL
		c.args = append([]any(nil), d.Args...)
	}
	return ctx
}
func (*manifestLookupCapture) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestManifestLookupAmbiguity(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"enterprise", "agent", "cross"} {
		t.Run(table, func(t *testing.T) {
			f := newAgentFixture(t)
			native, err := f.service.CreateAgent(f.ctx, f.session, f.input)
			if err != nil {
				t.Fatal(err)
			}
			enterprise, err := f.service.Create(f.ctx, f.session, f.input)
			if err != nil {
				t.Fatal(err)
			}
			uri := enterprise.ManifestURL
			if table == "agent" {
				uri = native.ManifestURL
			}
			id := strings.TrimSuffix(strings.TrimPrefix(uri, "https://console.example.test/mdm/v1/applications/"), "/manifest")
			// Distinct retained origins, identical bodies: even this ambiguity must fail closed.
			other := "https://retained.example.test/mdm/v1/applications/" + id + "/manifest"
			var sql string
			switch table {
			case "enterprise":
				sql = `INSERT INTO mdm_enterprise_application_deliveries SELECT (jsonb_populate_record(NULL::mdm_enterprise_application_deliveries,to_jsonb(d)||jsonb_build_object('id',gen_random_uuid(),'command_uuid',gen_random_uuid()::text,'manifest_url',$1::text))).* FROM mdm_enterprise_application_deliveries d WHERE id=$2`
			case "agent":
				sql = `WITH decl AS (INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES(gen_random_uuid(),'configuration','com.apple.configuration.package','duplicate.fixture') RETURNING id) INSERT INTO mdm_agent_package_deliveries SELECT (jsonb_populate_record(NULL::mdm_agent_package_deliveries,to_jsonb(d)||jsonb_build_object('id',gen_random_uuid(),'declaration_id',decl.id,'bundle_identifier','duplicate.fixture','manifest_url',$1::text))).* FROM mdm_agent_package_deliveries d CROSS JOIN decl WHERE d.id=$2`
			case "cross":
				sql = `UPDATE mdm_agent_package_deliveries SET manifest_url=$1 WHERE id=$2`
			}
			source := enterprise.ID
			if table != "enterprise" {
				source = native.ID
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, sql, other, source); err != nil {
				t.Fatal(err)
			}
			body, err := f.service.Manifest(f.ctx, id)
			if !errors.Is(err, appinstall.ErrInvalidDelivery) || len(body) != 0 {
				t.Fatalf("ambiguous %s lookup returned bytes=%d err=%v", table, len(body), err)
			}
		})
	}
}

func TestManifestLookupProductionPlan(t *testing.T) {
	t.Parallel()
	if os.Getenv("BREWMDM_MANIFEST_SCALE") != "1" {
		t.Skip("opt-in owned PostgreSQL 100k/table qualification")
	}
	f := newAgentFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	native, err := f.service.CreateAgent(ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	enterprise, err := f.service.Create(ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	admin := f.h.MigrationPool()
	for _, seed := range []struct {
		sql string
		id  string
	}{
		{`INSERT INTO mdm_enterprise_application_deliveries SELECT (jsonb_populate_record(NULL::mdm_enterprise_application_deliveries,to_jsonb(d)||jsonb_build_object('id',gen_random_uuid(),'command_uuid',gen_random_uuid()::text,'manifest_url','https://retained.example.test/mdm/v1/applications/'||md5('enterprise-'||n::text)||'/manifest'))).* FROM mdm_enterprise_application_deliveries d CROSS JOIN generate_series(1,100000) n WHERE d.id=$1`, enterprise.ID},
		{`WITH declarations AS (INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) SELECT gen_random_uuid(),'configuration','com.apple.configuration.package','scale.retained.'||n::text FROM generate_series(1,100000) n RETURNING id,identifier) INSERT INTO mdm_agent_package_deliveries SELECT (jsonb_populate_record(NULL::mdm_agent_package_deliveries,to_jsonb(d)||jsonb_build_object('id',gen_random_uuid(),'declaration_id',s.id,'bundle_identifier',s.identifier,'manifest_url','https://retained.example.test/mdm/v1/applications/'||md5(s.identifier)||'/manifest'))).* FROM mdm_agent_package_deliveries d CROSS JOIN declarations s WHERE d.id=$1`, native.ID},
	} {
		if _, err := admin.Exec(ctx, seed.sql, seed.id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec(ctx, `ANALYZE mdm_enterprise_application_deliveries; ANALYZE mdm_agent_package_deliveries`); err != nil {
		t.Fatal(err)
	}
	config := f.h.ApplicationPool().Config()
	capture := &manifestLookupCapture{}
	config.ConnConfig.Tracer = capture
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := appinstall.NewService(pool, "https://new.example.test")
	if err != nil {
		t.Fatal(err)
	}
	want, err := f.input.Package.Manifest(f.input.BundleIdentifier, f.input.ExpectedVersion)
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{enterprise.ManifestURL, native.ManifestURL, "https://console.example.test/mdm/v1/applications/00000000000000000000000000000000/manifest"} {
		id := strings.TrimSuffix(strings.TrimPrefix(uri, "https://console.example.test/mdm/v1/applications/"), "/manifest")
		capture.Lock()
		capture.sql, capture.args = "", nil
		capture.Unlock()
		start := time.Now()
		body, lookupErr := service.Manifest(ctx, id)
		if strings.Contains(id, "00000000000000000000000000000000") {
			if !errors.Is(lookupErr, appinstall.ErrInvalidDelivery) || len(body) != 0 {
				t.Fatalf("miss: %v", lookupErr)
			}
		} else if lookupErr != nil || !bytes.Equal(body, want) {
			t.Fatalf("immutable hit: %v", lookupErr)
		}
		capture.Lock()
		sql, args := capture.sql, append([]any(nil), capture.args...)
		capture.Unlock()
		if sql == "" {
			t.Fatal("manifest lookup statement was not captured")
		}
		var raw []byte
		if err := pool.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql, args...).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var plan any
		if err := json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		indexes := map[string]bool{}
		limits := 0
		seq := false
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				if x["Node Type"] == "Seq Scan" {
					seq = true
				}
				if x["Node Type"] == "Limit" {
					limits++
					if rows, ok := x["Actual Rows"].(float64); ok && rows > 2 {
						t.Fatal("unbounded candidates")
					}
				}
				if name, ok := x["Index Name"].(string); ok {
					indexes[name] = true
				}
				for k, e := range x {
					if k == "Index Cond" || k == "Filter" {
						delete(x, k)
					} else {
						walk(e)
					}
				}
			}
		}
		walk(plan)
		sanitized, _ := json.Marshal(plan)
		t.Logf("actual producer elapsed=%s plan=%s", time.Since(start), sanitized)
		if seq || limits < 3 || !indexes["mdm_enterprise_application_manifest_identity_idx"] || !indexes["mdm_agent_package_manifest_identity_idx"] {
			t.Fatal("actual producer must naturally select both identity indexes and bounded branch/outer limits")
		}
	}
	capture.Lock()
	capture.queries = 0
	capture.Unlock()
	if body, err := service.Manifest(ctx, "malformed"); !errors.Is(err, appinstall.ErrNotFound) || len(body) != 0 {
		t.Fatal("malformed identifier accepted")
	}
	capture.Lock()
	defer capture.Unlock()
	if capture.queries != 0 {
		t.Fatal("malformed identifier queried database")
	}
}
