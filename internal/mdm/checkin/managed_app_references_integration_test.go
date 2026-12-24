package checkin

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestSignedManagedAppReferences(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	ctx := f.ctx
	engine := declarative.NewPostgresEngine(f.pool, false)
	graph.service.WithDeclarativeEngine(engine)
	queue := command.NewPostgresQueue(f.pool)
	engine.BindAppConfigurations(queue, f.manager)
	const serial = "fixture-app-target"
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": serial, "ProductName": "iPhone16,2", "OSVersion": "26.0"}, 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, f.channel, "managed-app"), 200)
	var id uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: true, Valid: true}}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, id, "managed app fixture"); err != nil {
		t.Fatal(err)
	}
	read := func(endpoint string, want int) []byte {
		t.Helper()
		msg := map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint}
		if endpoint == "status" {
			msg["Data"] = []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.app.managed"],"assets":["com.apple.asset.credential.certificate"]}}}},"Errors":[]}`)
		}
		reply := runSignedCheckin(ctx, graph.transport, msg)
		if reply.err != nil || reply.status != want {
			t.Fatalf("%s: HTTP %d, want %d: %v", endpoint, reply.status, want, reply.err)
		}
		return reply.body
	}
	read("status", 200)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	fixture := &policyFixture{h: f.h, ctx: ctx}
	owner := reenrolmentOwner(t, fixture)
	group, unit, install := uuid.New(), uuid.New(), uuid.New()
	publishReenrolmentGroup(t, fixture, owner, group, 1, []uuid.UUID{id})
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-references','{}')`, unit)
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,store_kind,verified_at) VALUES('123456','com.example.references','Fixture','iosSoftware',now())`)
	exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number) VALUES($1,$2,'123456','STDQ',$3,$4)`, install, unit, id, serial)
	asset := func(name string) uuid.UUID {
		d, r := uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'asset','com.apple.asset.credential.certificate',$2)`, d, name)
		exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,jsonb_build_object('Reference',jsonb_build_object('DataURL',$3::text,'ContentType','application/pem'),'Authentication',jsonb_build_object('Type','MDM')))`, r, d, "https://example.test/"+r.String())
		exec(`INSERT INTO mdm_declaration_asset_revisions(revision_id,declaration_id,content_type,content,content_length,content_sha256,content_key_version) VALUES($1,$2,'application/pem','x',1,sha256('x'::bytea),1)`, r, d)
		exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, r, d)
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, d, id)
		return d
	}
	first, second := asset("com.example.first"), asset("com.example.second")
	assign := func(g, d uuid.UUID) {
		exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,credential_refs) VALUES(gen_random_uuid(),$1,'123456','STDQ',$2,$3,now(),jsonb_build_object('certificate',jsonb_build_object('anchor',$4::uuid)))`, unit, g, owner.UserID, d)
	}
	assign(group, first)
	const base = `{"AppStoreID":"123456","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
		if err != nil {
			return err
		}
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		app, err := engine.PublishManagedAppTx(ctx, tx, scope, id, install, []byte(base))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_installs SET declaration_id=$2,declared_at=now() WHERE id=$1`, install, app)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	identifier := declarative.ManagedAppPrefix + install.String()
	endpoint := "declaration/configuration/" + identifier
	check := func(ref string, assets int) string {
		t.Helper()
		var manifest declarative.Manifest
		if json.Unmarshal(read("declaration-items", 200), &manifest) != nil || len(manifest.Declarations.Assets) != assets {
			t.Fatal("independent asset coverage changed")
		}
		seen := map[string]bool{}
		for _, a := range manifest.Declarations.Assets {
			seen[a.Identifier] = true
		}
		if !seen["com.example.first"] || seen["com.example.second"] != (assets == 2) {
			t.Fatal("wrong assets in manifest")
		}
		var item struct {
			Identifier, ServerToken string
			Payload                 map[string]any
		}
		if json.Unmarshal(read(endpoint, 200), &item) != nil || item.Identifier != identifier || item.ServerToken == "" {
			t.Fatal("missing managed app item")
		}
		listed := false
		for _, entry := range manifest.Declarations.Configurations {
			if entry.Identifier == identifier && entry.ServerToken == item.ServerToken {
				listed = true
			}
		}
		if !listed {
			t.Fatal("manifest did not match app revision")
		}
		var want map[string]any
		if err := json.Unmarshal([]byte(base), &want); err != nil {
			t.Fatal(err)
		}
		// The first publication carries the assignment's default update choice,
		// and a changed reference keeps it.
		want["UpdateBehavior"] = map[string]any{"AutomaticAppUpdates": "AlwaysOn"}
		if ref != "" {
			want["AppConfig"] = map[string]any{"Certificates": []any{map[string]any{"Identifier": "anchor", "AssetReference": ref}}}
		}
		if !reflect.DeepEqual(item.Payload, want) {
			t.Fatal("managed app did not deliver exactly the effective credential references")
		}
		return item.ServerToken
	}
	sweep := func() {
		t.Helper()
		if _, err := queue.SweepAppConfigurationPage(ctx, uuid.Nil, 32); err != nil {
			t.Fatal(err)
		}
	}
	before := check("com.example.first", 2)
	sweep()
	if check("com.example.first", 2) != before {
		t.Fatal("unchanged references rotated")
	}
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE group_id=$1`, group)
	assign(group, second)
	read(endpoint, 404)
	sweep()
	if check("com.example.second", 2) == before {
		t.Fatal("replacement reused stale token")
	}
	other := uuid.New()
	exec(`WITH inserted AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Overlap fixture',1,$2,now(),now()) RETURNING *) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,name,sha256('x'::bytea),created_by_user_id,now() FROM inserted`, other, owner.UserID)
	publishReenrolmentGroup(t, fixture, owner, other, 2, []uuid.UUID{id})
	assign(other, first)
	read(endpoint, 404)
	sweep()
	check("", 2)
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE group_id=$1`, other)
	sweep()
	check("com.example.second", 2)
	exec(`DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, second, id)
	read(endpoint, 404)
	sweep()
	check("", 1)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, second, id)
	sweep()
	check("com.example.second", 2)
	publishReenrolmentGroup(t, fixture, owner, group, 2, nil)
	read(endpoint, 404)
	sweep()
	check("", 2)
}
