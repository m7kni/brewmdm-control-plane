package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const directProfileCapabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`

// directWithdrawal is one declaration and one profile that Macs hold directly.
type directWithdrawal struct {
	h           *testdb.Harness
	owner       auth.Session
	service     *Service
	withdrawer  *Withdrawer
	engine      *declarative.PostgresEngine
	operator    *declarative.OperatorService
	store       *profiles.PostgresStore
	tally       *statementTally
	declaration Request
	profile     Request
	identifier  string
	raw         []byte
}

func newDirectWithdrawal(t *testing.T) *directWithdrawal {
	t.Helper()
	service, h, owner, request, _ := publicationFixture(t)
	f := &directWithdrawal{h: h, owner: owner, tally: &statementTally{}, declaration: request, identifier: "com.example.withdrawal.direct"}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = f.tally
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	validator := service.profileValidator
	if f.service, err = NewService(pool); err != nil {
		t.Fatal(err)
	}
	f.engine = declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	f.operator = declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false).WithStatusSubscriptionsEnabled(true)
	f.store = profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://profiles.example.test"})
	f.service.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(pool, validator, nil), Declarations: f.engine, ProfileRouting: f.store})
	if f.withdrawer, err = NewWithdrawer(f.service, audit.NewPostgresAppender(), f.operator); err != nil {
		t.Fatal(err)
	}
	f.raw = restrictionsProfile(t, f.identifier, "allowCamera")
	profile, err := validator.ValidateForLayer(f.raw)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	f.exec(t, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, id, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes)
	f.profile = Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: id.String()}}}
	return f
}

func (f *directWithdrawal) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.AdminPool().Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// mac adds a Mac. With declarative it has reported that it takes profiles by
// declaration, so its profile arrives that way.
func (f *directWithdrawal) mac(t *testing.T, declarativeProfiles bool) uuid.UUID {
	t.Helper()
	mac := withdrawalDevice(t, f.h, f.owner, "laptop")
	if declarativeProfiles {
		seedClientCapabilities(t.Context(), t, f.h, mac, directProfileCapabilities)
		if err := f.engine.Enable(t.Context(), mac, "withdraw-direct"); err != nil {
			t.Fatal(err)
		}
	}
	return mac
}

func (f *directWithdrawal) install(t *testing.T, mac uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	target, err := f.store.Target(ctx, f.owner, mac.String())
	if err != nil {
		t.Fatal(err)
	}
	validated, err := f.service.profileValidator.Validate(f.raw, target)
	if err != nil {
		t.Fatal(err)
	}
	command := uuid.NewString()
	payload, err := plist.Marshal(map[string]any{"CommandUUID": command, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": validated.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.StoreAndEnqueue(ctx, f.owner, f.service.profileValidator, validated.Raw, mac.String(), command, payload, "withdraw-direct-install-"+mac.String()); err != nil {
		t.Fatal(err)
	}
}

func (f *directWithdrawal) withdraw(t *testing.T, request Request) (WithdrawalResult, time.Duration) {
	t.Helper()
	ctx := t.Context()
	preview, err := f.service.Preview(ctx, f.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	withdrawal := WithdrawalRequest{PreviewID: preview.ID}
	if request.Workloads[0].Kind == ProfileWorkload {
		withdrawal.PayloadIdentifier = f.identifier
	} else {
		withdrawal.DeclarationID = request.Workloads[0].SourceID
	}
	view, err := f.withdrawer.PreviewWithdrawal(ctx, f.owner, withdrawal)
	if err != nil {
		t.Fatal(err)
	}
	withdrawal.SetToken = view.SetToken
	f.tally.take()
	started := time.Now()
	result, err := f.withdrawer.WithdrawAll(ctx, f.owner, withdrawal, "withdraw-direct-"+uuid.NewString())
	took := time.Since(started)
	if err != nil {
		t.Fatalf("withdrawal from %d Macs after %s: %v", view.Devices, took.Round(time.Millisecond), err)
	}
	return result, took
}

// copies gives count more Macs exactly what mac holds: the enrolment, its
// declaration manifest and assignments, its profile with every command, and the
// layer claims on it.
func (f *directWithdrawal) copies(t *testing.T, mac uuid.UUID, count int) {
	t.Helper()
	tx, err := f.h.AdminPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	for _, statement := range []string{
		`CREATE FUNCTION pg_temp.copied(id uuid,n int) RETURNS uuid LANGUAGE sql IMMUTABLE AS $$SELECT md5(id::text||'/'||n)::uuid$$`,
		`CREATE FUNCTION pg_temp.enrolment(OUT id uuid) LANGUAGE sql STABLE AS $$SELECT current_setting('test.mac')::uuid$$`,
		`CREATE TEMP VIEW held AS SELECT a.* FROM mdm_profile_assignments a WHERE a.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_devices SELECT (jsonb_populate_record(d,jsonb_build_object('device_channel_id',d.device_channel_id||'-'||n))).* FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id),generate_series(1,current_setting('test.count')::int) n WHERE e.id=pg_temp.enrolment()`,
		`INSERT INTO mdm_enrolments SELECT (jsonb_populate_record(e,jsonb_build_object('id',pg_temp.copied(e.id,n),'normalised_id',e.normalised_id||'-'||n,'device_channel_id',e.device_channel_id||'-'||n))).* FROM mdm_enrolments e,generate_series(1,current_setting('test.count')::int) n WHERE e.id=pg_temp.enrolment()`,
		`INSERT INTO mdm_issued_access_rights SELECT (jsonb_populate_record(r,jsonb_build_object('enrolment_id',pg_temp.copied(r.enrolment_id,n)))).* FROM mdm_issued_access_rights r,generate_series(1,current_setting('test.count')::int) n WHERE r.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_enrolment_declaration_manifests SELECT (jsonb_populate_record(m,jsonb_build_object('enrolment_id',pg_temp.copied(m.enrolment_id,n)))).* FROM mdm_enrolment_declaration_manifests m,generate_series(1,current_setting('test.count')::int) n WHERE m.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_declaration_assignments SELECT (jsonb_populate_record(a,jsonb_build_object('id',pg_temp.copied(a.id,n),'enrolment_id',pg_temp.copied(a.enrolment_id,n)))).* FROM mdm_declaration_assignments a,generate_series(1,current_setting('test.count')::int) n WHERE a.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_profile_assignments SELECT (jsonb_populate_record(a,jsonb_build_object('id',pg_temp.copied(a.id,n),'enrolment_id',pg_temp.copied(a.enrolment_id,n),'authority_receipt_id',pg_temp.copied(a.authority_receipt_id,n)))).* FROM mdm_profile_assignments a,generate_series(1,current_setting('test.count')::int) n WHERE a.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_profile_intent_receipts SELECT (jsonb_populate_record(r,jsonb_build_object('id',pg_temp.copied(r.id,n),'assignment_id',pg_temp.copied(r.assignment_id,n),'idempotency_digest',sha256((r.id::text||n)::bytea)))).* FROM mdm_profile_intent_receipts r JOIN held ON held.id=r.assignment_id,generate_series(1,current_setting('test.count')::int) n`,
		`INSERT INTO mdm_profile_route_actions SELECT (jsonb_populate_record(a,jsonb_build_object('id',pg_temp.copied(a.id,n),'assignment_id',pg_temp.copied(a.assignment_id,n)))).* FROM mdm_profile_route_actions a JOIN held ON held.id=a.assignment_id,generate_series(1,current_setting('test.count')::int) n`,
		`INSERT INTO mdm_commands SELECT (jsonb_populate_record(c,jsonb_build_object('id',pg_temp.copied(c.id,n),'command_uuid',pg_temp.copied(c.command_uuid::uuid,n)))).* FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id,generate_series(1,current_setting('test.count')::int) n WHERE q.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_enrolment_queue SELECT (jsonb_populate_record(q,jsonb_build_object('id',pg_temp.copied(q.id,n),'enrolment_id',pg_temp.copied(q.enrolment_id,n),'command_id',pg_temp.copied(q.command_id,n)))).* FROM mdm_enrolment_queue q,generate_series(1,current_setting('test.count')::int) n WHERE q.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_profile_command_ownership SELECT (jsonb_populate_record(o,jsonb_build_object('queue_id',pg_temp.copied(o.queue_id,n),'assignment_id',pg_temp.copied(o.assignment_id,n),'action_id',pg_temp.copied(o.action_id,n),'command_uuid',pg_temp.copied(o.command_uuid::uuid,n)))).* FROM mdm_profile_command_ownership o JOIN held ON held.id=o.assignment_id,generate_series(1,current_setting('test.count')::int) n`,
		`INSERT INTO mdm_layer_assignments SELECT (jsonb_populate_record(a,jsonb_build_object('id',pg_temp.copied(a.id,n),'enrolment_id',pg_temp.copied(a.enrolment_id,n)))).* FROM mdm_layer_assignments a,generate_series(1,current_setting('test.count')::int) n WHERE a.enrolment_id=pg_temp.enrolment()`,
		`INSERT INTO mdm_layer_assignment_revisions SELECT (jsonb_populate_record(r,jsonb_build_object('assignment_id',pg_temp.copied(r.assignment_id,n),'idempotency_digest',sha256((r.assignment_id::text||r.revision||'/'||n)::bytea)))).* FROM mdm_layer_assignment_revisions r JOIN mdm_layer_assignments a ON a.id=r.assignment_id,generate_series(1,current_setting('test.count')::int) n WHERE a.enrolment_id=pg_temp.enrolment()`,
		`DROP VIEW held`,
	} {
		if strings.HasPrefix(statement, "CREATE TEMP VIEW") {
			if _, err := tx.Exec(t.Context(), `SELECT set_config('test.mac',$1,true),set_config('test.count',$2::int::text,true)`, mac.String(), count); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.Exec(t.Context(), statement); err != nil {
			t.Fatalf("%v\n%s", err, statement)
		}
	}
	for _, function := range []string{`copied(uuid,int)`, `enrolment()`} {
		if _, err := tx.Exec(t.Context(), `DROP FUNCTION pg_temp.`+function); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The states a Mac's direct profile can be in when it is withdrawn.
var directProfileStates = []struct {
	name        string
	declarative bool
	prepare     string
}{
	{"install queued", false, ""},
	{"installed", false, `WITH sent AS (UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1 RETURNING 1) UPDATE mdm_profile_assignments SET effective_profile_id=desired_profile_id,effective_route=desired_route,transition_state='effective' WHERE enrolment_id=$1`},
	{"install on its way", false, `UPDATE mdm_enrolment_queue SET state='in_flight',attempts=1,sent_at=clock_timestamp() WHERE enrolment_id=$1`},
	{"installed by declaration", true, ""},
	{"unreachable", false, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`},
	{"checked out", false, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`},
}

// A withdrawal holds every target's locks until it commits, so what it asks the
// database must not grow with the Macs that hold the configuration directly.
func TestWithdrawAllStatementsDoNotGrowWithDirectTargets(t *testing.T) {
	t.Parallel()
	const few, many = 2, 5
	measure := func(t *testing.T, each int) []map[string]int {
		f := newDirectWithdrawal(t)
		declaration := uuid.MustParse(f.declaration.Workloads[0].SourceID)
		for _, state := range directProfileStates {
			// A profile declaration belongs to one Mac, so none is a copy.
			for range each {
				mac := f.mac(t, state.declarative)
				if err := f.engine.Assign(t.Context(), declaration, mac); err != nil {
					t.Fatal(err)
				}
				f.install(t, mac)
				if state.prepare != "" {
					f.exec(t, state.prepare, mac)
				}
			}
		}
		rounds := []map[string]int{}
		for _, request := range []Request{f.declaration, f.profile} {
			result, _ := f.withdraw(t, request)
			if want := (WithdrawalCounts{Direct: each * len(directProfileStates)}); result.Withdrawn != want {
				t.Fatalf("withdrawn %+v, want %+v", result.Withdrawn, want)
			}
			rounds = append(rounds, f.tally.take())
		}
		return rounds
	}
	var small, large []map[string]int
	t.Run("few", func(t *testing.T) { small = measure(t, few) })
	t.Run("many", func(t *testing.T) { large = measure(t, many) })
	if len(small) != 2 || len(large) != 2 {
		t.Fatal("the withdrawals did not finish")
	}
	for i, name := range []string{"declaration", "profile"} {
		t.Logf("%s: %d statements for %d Macs in each state, %d for %d", name, tallyTotal(small[i]), few, tallyTotal(large[i]), many)
		grown := 0
		for sql, count := range large[i] {
			if more := count - small[i][sql]; more > 0 {
				grown += more
				t.Logf("  +%d %.140s", more, sql)
			}
		}
		if grown > 0 {
			t.Errorf("%s withdrawal: %d more statements for %d Macs in each state than for %d", name, grown, many, few)
		}
	}
}

// left is everything a removal leaves for one Mac, without the ids and times
// that differ between two Macs.
func (f *directWithdrawal) left(t *testing.T, mac uuid.UUID) map[string]any {
	t.Helper()
	var raw []byte
	if err := f.h.AdminPool().QueryRow(t.Context(), `WITH held AS (SELECT * FROM mdm_profile_assignments WHERE enrolment_id=$1),
events AS (SELECT e.* FROM audit_events e WHERE e.subject_id=$1 OR e.subject_id IN (SELECT id FROM held))
SELECT jsonb_build_object(
 'assignment',(SELECT jsonb_agg(to_jsonb(held)-'{id,enrolment_id,authority_receipt_id,blocking_predecessor_queue_id,profile_declaration_id,created_at,updated_at}'::text[]||jsonb_build_object('waits',(SELECT q.queue_position FROM mdm_enrolment_queue q WHERE q.id=held.blocking_predecessor_queue_id),'declared',profile_declaration_id IS NOT NULL)) FROM held),
 'receipts',(SELECT jsonb_agg(to_jsonb(r)-'{id,assignment_id,idempotency_digest,request_fingerprint,created_at}'::text[]||jsonb_build_object('response',r.response-'{id,enrolmentId,commandUuid,requestedAt,assignmentId,declarationId,profileId}'::text[],'names',(SELECT q.queue_position FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id WHERE o.command_uuid=r.response->>'commandUuid'),'current',r.id=held.authority_receipt_id) ORDER BY r.created_at,r.generation) FROM mdm_profile_intent_receipts r JOIN held ON held.id=r.assignment_id),
 'actions',(SELECT jsonb_agg(to_jsonb(a)-'{id,assignment_id,declaration_id,declaration_server_token,pre_observation_queue_id,created_at,updated_at}'::text[]||jsonb_build_object('observed_by',(SELECT q.queue_position FROM mdm_enrolment_queue q WHERE q.id=a.pre_observation_queue_id),'declared',a.declaration_id IS NOT NULL) ORDER BY a.generation,a.action) FROM mdm_profile_route_actions a JOIN held ON held.id=a.assignment_id),
 'commands',(SELECT jsonb_agg(jsonb_build_object('position',q.queue_position,'state',q.state,'reason',q.park_reason,'type',c.request_type,'lives',c.expires_at>clock_timestamp()+interval '6 days','payload',CASE WHEN c.request_type<>'DeclarativeManagement' THEN replace(convert_from(c.raw_payload,'UTF8'),c.command_uuid,'') END,'generation',o.generation,'action',a.action,'profile',o.profile_id,'declared',o.declaration_id IS NOT NULL) ORDER BY q.queue_position) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id LEFT JOIN mdm_profile_command_ownership o ON o.queue_id=q.id LEFT JOIN mdm_profile_route_actions a ON a.id=o.action_id WHERE q.enrolment_id=$1),
 'audit',(SELECT jsonb_agg(jsonb_build_object('type',event_type,'actor',actor_user_id,'on_mac',subject_id=$1,'data',data-'commandUuid','told',(SELECT count(*) FROM outbox_events o WHERE o.payload->>'auditEventId'=events.id::text)) ORDER BY event_type,data::text) FROM events),
 'routes',(SELECT jsonb_agg(to_jsonb(r)-'{id,assignment_id,occurred_at}'::text[] ORDER BY r.event_type,r.generation) FROM mdm_profile_route_audit r JOIN held ON held.id=r.assignment_id),
 'manifest generation',(SELECT manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1),
 'manifest',(SELECT to_jsonb(m)-'{enrolment_id,computed_at}'::text[] FROM mdm_enrolment_declaration_manifests m WHERE m.enrolment_id=$1),
 'declarations',(SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1),
 'declaration receipts',(SELECT jsonb_agg(jsonb_build_object('actor',actor_user_id,'status',response_status,'response',convert_from(response_json,'UTF8')::jsonb-'enrolmentId')) FROM mdm_declaration_operator_receipts WHERE operation='unassign' AND convert_from(response_json,'UTF8')::jsonb->>'enrolmentId'=$1::text))`, mac).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var found map[string]any
	if err := json.Unmarshal(raw, &found); err != nil {
		t.Fatal(err)
	}
	return found
}

// Each Mac has subscriptions and profile declarations of its own, so only the
// manifest's generation is compared here.
func requireSameLeft(t *testing.T, name string, got, want map[string]any) {
	t.Helper()
	delete(want, "manifest")
	for part := range want {
		if !reflect.DeepEqual(got[part], want[part]) {
			g, _ := json.MarshalIndent(got[part], "", " ")
			w, _ := json.MarshalIndent(want[part], "", " ")
			t.Errorf("%s: %s after the withdrawal:\n%s\nafter an ordinary removal:\n%s", name, part, g, w)
		}
	}
}

// Withdrawing a profile leaves for each Mac exactly what removing it from that
// Mac alone leaves: the desired state, the receipt, the commands and the audit.
func TestWithdrawAllLeavesWhatAnOrdinaryProfileRemovalLeaves(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	ctx := t.Context()
	alone, together := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for _, state := range directProfileStates {
		for _, macs := range []map[string]uuid.UUID{alone, together} {
			mac := f.mac(t, state.declarative)
			f.install(t, mac)
			if state.prepare != "" {
				f.exec(t, state.prepare, mac)
			}
			macs[state.name] = mac
		}
	}
	for _, state := range directProfileStates[:4] {
		command := uuid.NewString()
		payload, err := plist.Marshal(map[string]any{"CommandUUID": command, "Command": map[string]any{"RequestType": "RemoveProfile", "Identifier": f.identifier}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.RemoveAndEnqueue(ctx, f.owner, alone[state.name].String(), f.identifier, command, payload, "withdraw-direct-alone-"+command); err != nil {
			t.Fatalf("%s: %v", state.name, err)
		}
	}
	if result, _ := f.withdraw(t, f.profile); result.Withdrawn.Direct != len(directProfileStates)+2 {
		t.Fatalf("withdrawn %+v", result.Withdrawn)
	}
	// Both individual and bulk withdrawals of a saved assignment are standing changes.
	var total, personal int
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE c.requested_by_user_id IS NOT NULL OR c.agent_use_id IS NOT NULL OR c.request_authority IS NOT NULL)
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_profile_command_ownership o ON o.queue_id=q.id
 JOIN mdm_profile_assignments a ON a.id=o.assignment_id AND a.generation=o.generation
 WHERE NOT a.desired_present AND q.state='queued'`).Scan(&total, &personal); err != nil || total == 0 || personal != 0 {
		t.Errorf("withdrawals %d, personal %d: %v", total, personal, err)
	}
	for _, state := range directProfileStates[:4] {
		requireSameLeft(t, state.name, f.left(t, together[state.name]), f.left(t, alone[state.name]))
	}
	// A Mac that takes no commands gets none, and nothing says it did.
	for _, name := range []string{"unreachable", "checked out"} {
		left := f.left(t, together[name])
		events := []string{}
		for _, event := range left["audit"].([]any) {
			events = append(events, event.(map[string]any)["type"].(string))
		}
		for _, event := range []string{"mdm.profile.generation-retired", "mdm.profile.intent-saved"} {
			if !slices.Contains(events, event) {
				t.Errorf("%s: audit %v lacks %s", name, events, event)
			}
		}
		if slices.Contains(events, "mdm.profile-removal.requested") {
			t.Errorf("%s: audit names a removal request that was not queued: %v", name, events)
		}
		commands := left["commands"].([]any)
		if first := commands[0].(map[string]any); len(commands) != 1 || first["state"] != "parked" || first["reason"] != "profile_generation_superseded" {
			t.Errorf("%s: commands = %v, want the parked install alone", name, commands)
		}
		receipts := left["receipts"].([]any)
		if last := receipts[len(receipts)-1].(map[string]any); len(receipts) != 2 || last["desired_present"] != false || last["current"] != true || last["names"] != nil {
			t.Errorf("%s: receipts = %v", name, receipts)
		}
	}
}

// Withdrawing a declaration leaves for each Mac exactly what unassigning it from
// that Mac alone leaves, and a manifest that the next sweep has nothing to add to.
// Only a sync that a Mac was owed from before waits for that sweep.
func TestWithdrawAllLeavesWhatAnOrdinaryUnassignLeaves(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	ctx := t.Context()
	declaration, other, revision := uuid.MustParse(f.declaration.Workloads[0].SourceID), uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'activation','com.apple.activation.simple','com.example.withdrawal.kept')`, other)
	f.exec(t, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,'{"StandardConfigurations":[]}')`, revision, other)
	f.exec(t, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, other, revision)
	names := []string{"reported", "enrolled again without a report", "owed a sync", "unreachable"}
	alone, together := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for _, macs := range []map[string]uuid.UUID{alone, together} {
		for _, name := range names {
			mac := f.mac(t, true)
			for _, id := range []uuid.UUID{declaration, other} {
				if err := f.engine.Assign(ctx, id, mac); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "enrolled again without a report":
				f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, mac)
			case "owed a sync":
				f.exec(t, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,manifest_recompute_failed_at,authentication_generation) SELECT enrolment_id,id,received_at,received_at,authentication_generation FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, mac)
			case "unreachable":
				f.exec(t, directProfileStates[4].prepare, mac)
			}
			macs[name] = mac
		}
	}
	for _, name := range names[:3] {
		if _, err := f.operator.Unassign(ctx, f.owner, declaration.String(), alone[name].String(), "withdraw-direct-alone-"+uuid.NewString()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if result, _ := f.withdraw(t, f.declaration); result.Withdrawn.Direct != 5 {
		t.Fatalf("withdrawn %+v", result.Withdrawn)
	}
	identifier := ""
	if err := f.h.AdminPool().QueryRow(ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, declaration).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		left := f.left(t, together[name])
		if name != "unreachable" && name != "owed a sync" {
			requireSameLeft(t, name, left, f.left(t, alone[name]))
		}
		listed, _ := json.Marshal(left["manifest"])
		if strings.Contains(string(listed), identifier) || !strings.Contains(string(listed), "com.example.withdrawal.kept") {
			t.Errorf("%s: manifest after the withdrawal = %s", name, listed)
		}
	}
	before := map[string]any{}
	for _, name := range names {
		before[name] = f.left(t, together[name])["manifest"]
	}
	if _, err := f.engine.ReconcileStatusSubscriptionsCount(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		after := f.left(t, together[name])
		if !reflect.DeepEqual(after["manifest"], before[name]) {
			t.Errorf("%s: the sweep made the manifest %v, was %v", name, after["manifest"], before[name])
		}
		if name != "unreachable" {
			requireSameLeft(t, name, after, f.left(t, alone[name]))
		}
		if commands, _ := after["commands"].([]any); name == "owed a sync" && len(commands) != 1 {
			t.Errorf("%s: %d commands after the sweep, want its sync", name, len(commands))
		}
	}
}

// An agent credential may withdraw a profile, and each Mac's receipt and audit
// name that use of it. A FileVault profile needs a live Owner or Admin behind the
// credential, as it needs a confirmed administrator in a browser.
func TestAgentWithdrawAllFromDirectTargets(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	macs := []uuid.UUID{f.mac(t, false), f.mac(t, false), f.mac(t, false)}
	for _, mac := range macs {
		f.install(t, mac)
	}
	f.exec(t, directProfileStates[4].prepare, macs[2])
	agent := seedIssuedGrant(t, f.h, f.owner.UserID)
	ctx := audit.WithAgentUse(auth.WithAdmittedAgent(t.Context(), agent), agent.AgentGrant.UseID)
	attempt := func(key string) (WithdrawalResult, error) {
		preview, err := f.service.Preview(t.Context(), f.owner, f.profile)
		if err != nil {
			t.Fatal(err)
		}
		request := WithdrawalRequest{PayloadIdentifier: f.identifier, PreviewID: preview.ID}
		view, err := f.withdrawer.PreviewWithdrawal(t.Context(), f.owner, request)
		if err != nil {
			t.Fatal(err)
		}
		request.SetToken = view.SetToken
		return f.withdrawer.WithdrawAll(ctx, agent, request, key)
	}
	before := f.left(t, macs[0])
	f.exec(t, `UPDATE mdm_profiles SET source='editor_filevault' WHERE profile_identifier=$1`, f.identifier)
	f.exec(t, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.owner.UserID)
	if _, err := attempt("withdraw-agent-filevault"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("withdrawal of a FileVault profile without an Owner or Admin: %v, want forbidden", err)
	}
	f.exec(t, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, f.owner.UserID)
	if after := f.left(t, macs[0]); !reflect.DeepEqual(after, before) {
		t.Fatalf("the refused withdrawal left %v, was %v", after, before)
	}
	if result, err := attempt("withdraw-agent-profile"); err != nil || result.Withdrawn != (WithdrawalCounts{Direct: len(macs)}) {
		t.Fatalf("agent withdrawal: %+v (%v)", result, err)
	}
	use := agent.AgentGrant.UseID
	named := func(event string) int {
		return withdrawalCount(t.Context(), t, f.h, `SELECT count(*) FROM api_agent_domain_events d JOIN audit_events e ON e.id=d.event_id WHERE d.use_event_id=$1 AND e.event_type=$2`, use, event)
	}
	if n := withdrawalCount(t.Context(), t, f.h, `SELECT count(*) FROM mdm_profile_intent_receipts r JOIN mdm_profile_assignments a ON a.authority_receipt_id=r.id WHERE r.agent_use_id=$1 AND r.actor_session_id IS NULL AND NOT r.desired_present`, use); n != len(macs) {
		t.Errorf("receipts that name the agent's use = %d, want %d", n, len(macs))
	}
	for event, want := range map[string]int{"mdm.profile.generation-retired": len(macs), "mdm.profile.intent-saved": len(macs), "mdm.profile-removal.requested": len(macs) - 1} {
		if n := named(event); n != want {
			t.Errorf("%s events that name the agent's use = %d, want %d", event, n, want)
		}
	}
	// The Mac that was away gets its removal when it returns, and the audit
	// names the same use for it.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.synthetic',push_magic='magic',token_hex='aa' WHERE id=$1`, macs[2])
	for range len(macs) + 1 {
		if err := f.store.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := named("mdm.profile-removal.requested"); n != len(macs) {
		t.Errorf("removal events that name the agent's use after the Mac returned = %d, want %d", n, len(macs))
	}
}

// A fleet of this size could not be withdrawn from while each Mac took its own
// statements: 499 passed the operation's 30 second limit.
func TestWithdrawAllReachesTwoThousandDirectTargets(t *testing.T) {
	// Run both withdrawals before parallel tests start cloning and dropping
	// databases on the same PostgreSQL server. Each has a real 30 second deadline.
	const fleet = 2000
	f := newDirectWithdrawal(t)
	mac := f.mac(t, false)
	if err := f.engine.Assign(t.Context(), uuid.MustParse(f.declaration.Workloads[0].SourceID), mac); err != nil {
		t.Fatal(err)
	}
	f.install(t, mac)
	f.copies(t, mac, fleet-1)
	for _, request := range []Request{f.declaration, f.profile} {
		kind := request.Workloads[0].Kind
		t.Run(string(kind), func(t *testing.T) {
			result, took := f.withdraw(t, request)
			t.Logf("%s: withdrawn from %d Macs in %s, %d statements", kind, result.Withdrawn.Direct, took.Round(time.Millisecond), tallyTotal(f.tally.take()))
			if result.Withdrawn != (WithdrawalCounts{Direct: fleet}) || result.PreviewedDevices != fleet {
				t.Fatalf("withdrawn %+v from %d, want all %d", result.Withdrawn, result.PreviewedDevices, fleet)
			}
			want := map[string]int{
				`SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=(SELECT id FROM mdm_declarations WHERE origin='operator')`: 0,
				`SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='unassign'`:                                               fleet,
				`SELECT count(DISTINCT subject_id) FROM audit_events WHERE event_type='mdm.declaration.unassigned'`:                               fleet,
				`SELECT count(*) FROM mdm_enrolment_declaration_manifests WHERE manifest->'Declarations'->'Activations'='[]'`:                     fleet,
			}
			if kind == ProfileWorkload {
				want = map[string]int{
					`SELECT count(*) FROM mdm_profile_assignments WHERE desired_present`:                                                                                                  0,
					`SELECT count(*) FROM mdm_profile_intent_receipts r JOIN mdm_profile_assignments a ON a.authority_receipt_id=r.id WHERE NOT r.desired_present`:                        fleet,
					`SELECT count(DISTINCT q.enrolment_id) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='RemoveProfile' AND q.state='queued'`: fleet,
					`SELECT count(DISTINCT subject_id) FROM audit_events WHERE event_type='mdm.profile-removal.requested'`:                                                                fleet,
				}
			}
			for sql, count := range want {
				var got int
				if err := f.h.AdminPool().QueryRow(t.Context(), sql).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != count {
					t.Errorf("%d, want %d: %s", got, count, sql)
				}
			}
		})
	}
}

func TestWithdrawSavedProfilesRechecksDeviceScope(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	ctx := t.Context()
	device := f.mac(t, false)
	f.install(t, device)
	author := cohortSession(t, f.h, "operator")
	preview, err := f.service.Preview(ctx, author, f.profile)
	if err != nil {
		t.Fatal(err)
	}
	request := WithdrawalRequest{PreviewID: preview.ID, PayloadIdentifier: f.identifier}
	targets, err := f.withdrawer.PreviewWithdrawal(ctx, author, request)
	if err != nil || targets.Targets.Direct != 1 {
		t.Fatalf("preview: %+v, %v", targets, err)
	}
	request.SetToken = targets.SetToken
	f.exec(t, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, author.UserID, f.owner.UserID)
	if _, err := f.withdrawer.WithdrawAll(ctx, author, request, "withdraw-after-scope-change"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("withdrawal after scope change: %v", err)
	}
	if got := withdrawalCount(ctx, t, f.h, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND desired_present`, device); got != 1 {
		t.Fatalf("remaining assignments %d", got)
	}
}
