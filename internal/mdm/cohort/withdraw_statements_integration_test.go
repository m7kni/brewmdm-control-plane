package cohort

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A withdrawal holds the locks of every target until it commits, so what it
// asks the database must not grow with the Macs that a cohort, a group or the
// all-devices claim brought the configuration to.
func TestWithdrawAllStatementsDoNotGrowWithTheFleet(t *testing.T) {
	t.Parallel()
	type round struct {
		name       string
		statements map[string]int
		withdrawn  WithdrawalCounts
	}
	measure := func(t *testing.T, each int) []round {
		t.Helper()
		service, h, owner, request, first := publicationFixture(t)
		ctx := t.Context()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		servers, macs := []uuid.UUID{first}, []uuid.UUID{}
		for i := range each {
			if i > 0 {
				servers = append(servers, additionalRoleTarget(t, h, owner, "server"))
			}
			macs = append(macs, additionalRoleTarget(t, h, owner, "laptop"))
		}
		macs = append(macs, servers...)

		tally := &statementTally{}
		config := h.ApplicationPool().Config()
		config.ConnConfig.Tracer = tally
		pool, err := pgxpool.NewWithConfig(ctx, config)
		must(err)
		t.Cleanup(pool.Close)
		validator := service.profileValidator
		service, err = NewService(pool)
		must(err)
		engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
		author := layercompose.NewAuthoring(pool, validator, nil)
		service.WithMaterializer(Materializer{Profiles: author, Declarations: engine})
		withdrawer, err := newTestWithdrawer(service)
		must(err)
		publish := func(request Request) {
			t.Helper()
			preview, err := service.Preview(ctx, owner, request)
			must(err)
			_, err = service.Publish(ctx, owner, preview.ID, "")
			must(err)
		}
		rounds := []round{}
		withdraw := func(name string, request Request, withdrawal WithdrawalRequest) {
			t.Helper()
			preview, err := service.Preview(ctx, owner, request)
			must(err)
			withdrawal.PreviewID = preview.ID
			view, err := withdrawer.PreviewWithdrawal(ctx, owner, withdrawal)
			must(err)
			withdrawal.SetToken = view.SetToken
			kind, reference, err := withdrawal.configuration()
			must(err)
			for _, extension := range view.UpdateDeadlines {
				withdrawal.DeadlineAcknowledgements = append(withdrawal.DeadlineAcknowledgements, updateenforcement.Acknowledgement{Extension: extension, Reason: withdrawalAckReason, MutationFingerprint: WithdrawalDeadlineFingerprint(kind, reference, preview.ID, view.SetToken)})
			}
			tally.take()
			result, err := withdrawer.WithdrawAll(ctx, owner, withdrawal, "withdraw-statements-"+uuid.NewString())
			if err != nil {
				t.Fatalf("%s withdrawal for %d Macs of each sort: %v", name, each, err)
			}
			rounds = append(rounds, round{name: name, statements: tally.take(), withdrawn: result.Withdrawn})
		}

		// Two workloads and the all-devices claim bring one declaration to every Mac.
		laptops := request.Workloads[0]
		laptops.ID, laptops.Roles = uuid.NewString(), []string{"laptop"}
		request.Workloads = append(request.Workloads, laptops)
		declaration := uuid.MustParse(laptops.SourceID)
		for _, mac := range macs {
			seedDeclarativeWithdrawalCapabilities(ctx, t, h, mac)
			must(engine.Enable(ctx, mac, "withdraw-statements"))
		}
		publish(request)
		claim, err := author.CreateStandingDeclaration(ctx, owner, layercompose.StandingDeclarationInput{DisplayName: "Every Mac", DeclarationID: declaration}, "withdraw-statements-standing")
		must(err)
		_, err = engine.ReconcileStatusSubscriptionsCount(ctx)
		must(err)
		if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE standing_assignment_id=$1`, claim.AssignmentID); got != len(macs) {
			t.Fatalf("the all-devices claim reached %d Macs, want %d", got, len(macs))
		}
		withdraw("declaration", request, WithdrawalRequest{DeclarationID: declaration.String()})

		// Every server falls back to a later deadline, which needs an approval.
		earlier, later := updatePolicyDeclaration(t, h, "2027-02-01T18:00:00"), updatePolicyDeclaration(t, h, "2027-03-01T18:00:00")
		update := Request{Workloads: []Proposal{updateProposal(earlier, "server")}}
		publish(update)
		for _, server := range servers {
			_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id)VALUES($1,$2,$3)`, uuid.New(), later, server)
			must(err)
		}
		withdraw("update policy", update, WithdrawalRequest{DeclarationID: earlier.String()})
		if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_update_deadline_acknowledgements`); got != each {
			t.Errorf("%d approvals stored, want %d", got, each)
		}

		const identifier = "com.example.withdrawal.statements"
		profile, err := validator.ValidateForLayer(restrictionsProfile(t, identifier, "allowCamera"))
		must(err)
		profileID := uuid.New()
		_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes)
		must(err)
		restrictions := Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"laptop", "server"}}, SourceID: profileID.String()}}}
		publish(restrictions)
		withdraw("profile", restrictions, WithdrawalRequest{PayloadIdentifier: identifier})
		return rounds
	}

	const few, many = 2, 6
	var small, large []round
	t.Run("few", func(t *testing.T) { small = measure(t, few) })
	t.Run("many", func(t *testing.T) { large = measure(t, many) })
	want := func(each int) []WithdrawalCounts {
		return []WithdrawalCounts{{Layer: 1, Cohort: 2 * each}, {Cohort: each}, {Cohort: 2 * each}}
	}
	for each, rounds := range map[int][]round{few: small, many: large} {
		got := []WithdrawalCounts{}
		for _, round := range rounds {
			got = append(got, round.withdrawn)
		}
		if !slices.Equal(got, want(each)) {
			t.Fatalf("%d Macs of each sort: withdrawn %+v, want %+v", each, got, want(each))
		}
	}
	for i := range large {
		grown := map[string]int{}
		for sql, count := range large[i].statements {
			if more := count - small[i].statements[sql]; more > 0 {
				grown[sql] = more
			}
		}
		t.Logf("%s: %d statements for %d Macs of each sort, %d for %d", large[i].name, tallyTotal(small[i].statements), few, tallyTotal(large[i].statements), many)
		if len(grown) == 0 {
			continue
		}
		t.Errorf("%s withdrawal: %d more statements for %d Macs of each sort than for %d", large[i].name, tallyTotal(grown), many, few)
		for _, sql := range slices.SortedFunc(maps.Keys(grown), func(a, b string) int {
			return cmp.Or(cmp.Compare(grown[b], grown[a]), cmp.Compare(a, b))
		}) {
			t.Logf("  +%d %.160s", grown[sql], sql)
		}
	}
}

// grantedDeclaration publishes one declaration to two servers and two laptops,
// as two workloads. With finished it completes the first server's grant, so that
// target has a native receipt.
func grantedDeclaration(t *testing.T, finished bool) (*Withdrawer, *testdb.Harness, auth.Session, WithdrawalRequest) {
	t.Helper()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	additionalRoleTarget(t, h, owner, "server")
	additionalRoleTarget(t, h, owner, "laptop")
	additionalRoleTarget(t, h, owner, "laptop")
	service.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	laptops := request.Workloads[0]
	laptops.ID, laptops.Roles = uuid.NewString(), []string{"laptop"}
	request.Workloads = append(request.Workloads, laptops)
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	if finished {
		var item string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM mdm_cohort_outbox WHERE workload_id=$1 AND desired_present ORDER BY enrolment_id LIMIT 1`, request.Workloads[0].ID).Scan(&item); err != nil {
			t.Fatal(err)
		}
		if err := service.MaterialiseOne(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	if preview, err = service.Preview(ctx, owner, request); err != nil {
		t.Fatal(err)
	}
	return withdrawer, h, owner, WithdrawalRequest{DeclarationID: laptops.SourceID, PreviewID: preview.ID}
}

// Each target gets exactly one new withdrawal grant and one decision, its
// unfinished grant ends, and the operation as a whole is audited once.
func TestWithdrawAllWritesOneGrantAndDecisionForEachTarget(t *testing.T) {
	t.Parallel()
	withdrawer, h, owner, request := grantedDeclaration(t, true)
	ctx := t.Context()
	type grant struct {
		Head  targetHead     `json:"head"`
		Grant map[string]any `json:"grant"`
		Name  string         `json:"name"`
	}
	read := func(present bool) map[headKey]grant {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT jsonb_build_object('head',h,'grant',o,'name',r.revision) FROM mdm_cohort_target_heads h JOIN mdm_cohort_outbox o ON o.id=h.authority_outbox_id JOIN mdm_cohort_desired_revisions r ON r.id=h.effective_revision_id WHERE h.desired_present=$1`, present)
		if err != nil {
			t.Fatal(err)
		}
		grants, err := pgx.CollectRows(rows, pgx.RowTo[grant])
		if err != nil {
			t.Fatal(err)
		}
		found := map[headKey]grant{}
		for _, item := range grants {
			found[headKey{item.Head.Workload, item.Head.Enrolment}] = item
		}
		return found
	}
	// tables counts the rows of every table.
	tables := func() map[string]int {
		t.Helper()
		rows, err := h.AdminPool().Query(ctx, `SELECT c.relname,(xpath('/row/n/text()',query_to_xml(format('SELECT count(*) AS n FROM %s',c.oid::regclass),false,true,'')))[1]::text::int FROM pg_class c WHERE c.relkind='r' AND c.relnamespace='public'::regnamespace`)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		var name string
		var count int
		if _, err := pgx.ForEachRow(rows, []any{&name, &count}, func() error {
			counts[name] = count
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return counts
	}
	before, others, stored := read(true), read(false), tables()
	result, err := withdrawCurrent(ctx, withdrawer, owner, request, "withdraw-one-grant-each-key")
	if err != nil {
		t.Fatal(err)
	}
	added := map[string]int{}
	for name, count := range tables() {
		if count != stored[name] {
			added[name] = count - stored[name]
		}
	}
	if want := map[string]int{"mdm_configuration_withdrawal_receipts": 1, "mdm_cohort_publications": 1, "mdm_cohort_desired_revisions": 2, "mdm_cohort_outbox": 4, "mdm_cohort_publication_decisions": 4, "mdm_cohort_source_movements": 15, "audit_events": 1, "outbox_events": 1}; !reflect.DeepEqual(added, want) {
		t.Errorf("rows added = %v, want %v", added, want)
	}
	after := read(false)
	if len(before) != 4 || len(read(true)) != 0 || result.PublicationID == nil {
		t.Fatalf("targets before=%d after=%d result=%+v", len(before), len(after), result)
	}
	receipts := 0
	// Each workload also has a head for the two Macs without its role.
	for key, other := range others {
		if !reflect.DeepEqual(after[key], other) {
			t.Errorf("a target without the declaration became %v, was %v", after[key], other)
		}
	}
	for key, old := range before {
		enrolment, next := key[1], after[key]
		if old.Head.Receipt != nil {
			receipts++
		}
		if want := (targetHead{Workload: old.Head.Workload, Enrolment: enrolment, Revision: next.Head.Revision, Authority: next.Head.Authority, Generation: old.Head.Generation, Receipt: old.Head.Receipt}); !reflect.DeepEqual(next.Head, want) || next.Head.Revision == old.Head.Revision || next.Head.Authority == old.Head.Authority {
			t.Errorf("head = %+v after %+v", next.Head, old.Head)
		}
		at, err := time.Parse(time.RFC3339Nano, next.Grant["updated_at"].(string))
		if err != nil || !at.Equal(result.WithdrawnAt) {
			t.Errorf("grant time = %v, %v; want %v", next.Grant["updated_at"], err, result.WithdrawnAt)
		}
		if want := map[string]any{"id": next.Head.Authority, "revision_id": next.Head.Revision, "workload_id": old.Head.Workload, "enrolment_id": enrolment, "authentication_generation": old.Head.Generation, "desired_present": false, "state": "pending", "native_id": nil, "reason": nil, "updated_at": next.Grant["updated_at"], "observation_state": "unknown", "observation_report_id": nil, "observation_at": nil, "observation_reason": nil, "observation_checked_at": nil, "delivery_state": "unknown", "observation_projection_id": nil}; !reflect.DeepEqual(next.Grant, want) {
			t.Errorf("grant = %v, want %v", next.Grant, want)
		}
		// A finished grant stays as it was.
		if old.Grant["state"] == "pending" {
			old.Grant["state"], old.Grant["reason"] = "superseded", "A newer exact target grant superseded this unfinished work."
		}
		var retired, decided map[string]any
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(o),to_jsonb(d) FROM mdm_cohort_outbox o,mdm_cohort_publication_decisions d WHERE o.id=$1 AND d.publication_id=$2 AND d.workload_id=$3 AND d.enrolment_id=$4`, old.Head.Authority, *result.PublicationID, key[0], enrolment).Scan(&retired, &decided); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(retired, old.Grant) {
			t.Errorf("earlier grant = %v, want %v", retired, old.Grant)
		}
		var explanation map[string]any
		if err := json.Unmarshal(mustJSON(Decision{DeviceID: enrolment, EnrolmentID: enrolment, AuthenticationGeneration: old.Head.Generation, WorkloadID: old.Head.Workload, Kind: DeclarationWorkload, Class: Excluded, Delta: Withdraw, PreviousRevision: old.Name, EffectiveRevisionID: next.Head.Revision, AuthorityID: next.Head.Authority, AuthorityGeneration: old.Head.Generation, PreviousEffectiveRevisionID: old.Head.Revision, PreviousAuthorityID: old.Head.Authority, Reasons: []Reason{{"configuration-withdrawn", *result.PublicationID, old.Name, "The owner withdrew this configuration from every target."}}, Sources: []Source{}, Observation: "unknown", WithdrawalMeaning: withdrawalMeaning(DeclarationWorkload)}), &explanation); err != nil {
			t.Fatal(err)
		}
		if want := map[string]any{"publication_id": *result.PublicationID, "workload_id": old.Head.Workload, "device_id": enrolment, "enrolment_id": enrolment, "authentication_generation": old.Head.Generation, "workload_kind": "declaration", "target_class": "excluded", "delta": "withdraw", "previous_revision": old.Name, "desired_revision": nil, "explanation": explanation, "effective_revision_id": next.Head.Revision, "authority_outbox_id": next.Head.Authority, "authority_generation": old.Head.Generation}; !reflect.DeepEqual(decided, want) {
			t.Errorf("decision = %v, want %v", decided, want)
		}
	}
	if receipts != 1 {
		t.Errorf("%d targets had a native receipt, want 1", receipts)
	}
}

// The withdrawal takes the target heads by workload and then enrolment. Then,
// one workload after the other, it takes the workload's head and its targets'
// earlier grants. Another order could deadlock with a second writer.
func TestWithdrawAllLocksTargetsInAFixedOrder(t *testing.T) {
	t.Parallel()
	const (
		head     = `SELECT 1 FROM mdm_cohort_target_heads WHERE authority_outbox_id=$1 FOR UPDATE`
		grant    = `SELECT 1 FROM mdm_cohort_outbox WHERE id=$1 FOR UPDATE`
		workload = `SELECT 1 FROM mdm_cohort_desired_heads WHERE workload_id=(SELECT workload_id FROM mdm_cohort_outbox WHERE id=$1) FOR UPDATE`
	)
	for _, test := range []struct {
		name, held string
		// at is the target whose row another writer holds. taken says, for each
		// target in order, whether its rows of each table are locked meanwhile.
		at    int
		taken map[string][]bool
	}{
		{"waiting for a head", head, 2, map[string][]bool{head: {true, true, true, false}, workload: {false, false, false, false}}},
		{"waiting for an earlier grant", grant, 2, map[string][]bool{head: {true, true, true, true}, workload: {true, true, true, true}, grant: {true, true, true, false}}},
		{"waiting for a grant of the first workload", grant, 1, map[string][]bool{workload: {true, true, false, false}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			withdrawer, h, owner, request := grantedDeclaration(t, false)
			ctx := t.Context()
			rows, err := h.AdminPool().Query(ctx, `SELECT h.authority_outbox_id FROM mdm_cohort_target_heads h WHERE h.desired_present ORDER BY h.workload_id,h.enrolment_id`)
			if err != nil {
				t.Fatal(err)
			}
			targets, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			if err != nil || len(targets) != 4 {
				t.Fatalf("targets = %v, %v", targets, err)
			}
			holder, err := h.AdminPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := holder.Exec(ctx, test.held, targets[test.at]); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := withdrawCurrent(ctx, withdrawer, owner, request, "withdraw-lock-order-key-1")
				done <- err
			}()
			for blocked := false; !blocked; time.Sleep(5 * time.Millisecond) {
				select {
				case err := <-done:
					t.Fatalf("the withdrawal did not wait: %v", err)
				default:
				}
				if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder.Conn().PgConn().PID()).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
			}
			for lock, want := range test.taken {
				got := make([]bool, len(targets))
				for i, target := range targets {
					err := h.AdminPool().QueryRow(ctx, lock+` SKIP LOCKED`, target).Scan(new(int))
					if err != nil && !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal(err)
					}
					got[i] = err != nil
				}
				if !slices.Equal(got, want) {
					t.Errorf("locked = %v, want %v: %s", got, want, lock)
				}
			}
			if err := holder.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
