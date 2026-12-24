package cohort

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A publish holds the locks of every target until it commits, so what it asks
// the database must not grow with the targets, whatever is decided for them.
func TestPublishStatementsDoNotGrowWithTheCohort(t *testing.T) {
	t.Parallel()
	type round struct {
		name       string
		statements map[string]int
		decisions  map[string]int
	}
	measure := func(t *testing.T, each int) []round {
		t.Helper()
		service, h, owner, request, _ := publicationFixture(t)
		ctx := t.Context()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		exec := func(query string, args ...any) {
			t.Helper()
			_, err := h.MigrationPool().Exec(ctx, query, args...)
			must(err)
		}
		tally := &statementTally{}
		config := h.ApplicationPool().Config()
		config.ConnConfig.Tracer = tally
		pool, err := pgxpool.NewWithConfig(ctx, config)
		must(err)
		t.Cleanup(pool.Close)
		validator := service.profileValidator
		service, err = NewService(pool)
		must(err)
		author := layercompose.NewAuthoring(pool, validator, nil)
		service.WithMaterializer(Materializer{Profiles: author, Declarations: declarative.NewPostgresEngine(pool, false)})

		// This many Macs of each sort: a server, a laptop, a server whose facts
		// are too old to judge, and a server that refuses the profile.
		const identifier = "com.example.cohort.baseline"
		stale := []uuid.UUID{}
		for i := range each {
			if i > 0 {
				additionalRoleTarget(t, h, owner, "server")
			}
			additionalRoleTarget(t, h, owner, "laptop")
			stale = append(stale, enrolmentEndpoint(t, h, additionalRoleTarget(t, h, owner, "server")))
			_, err := author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: additionalRoleTarget(t, h, owner, "server"), DisplayName: "Opposing claim", AbsentKeys: []string{"opaque/profile/" + identifier}}, "cohort-opposing-claim-"+uuid.NewString())
			must(err)
		}
		age := func(interval string) {
			t.Helper()
			for _, table := range []string{"device_fact_heads", "device_fact_observations"} {
				exec(`UPDATE `+table+` SET collected_at=collected_at+$2::interval,accepted_at=accepted_at+$2::interval WHERE device_id=ANY($1::uuid[])`, stale, interval)
			}
		}
		age("-8 days")

		// The first profile revision always counts as reinstalled. The second is for
		// newly assigned Macs only.
		revision := func(number int, setting string) string {
			t.Helper()
			profile, err := validator.ValidateForLayer(restrictionsProfile(t, identifier, setting))
			must(err)
			id := uuid.New()
			exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload',$8)`, id, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes, owner.UserID)
			exec(`INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)VALUES($1,$2,$3,$4,$5)`, id, identifier, number, number == 1, owner.UserID)
			return id.String()
		}
		held, next := revision(1, "allowCamera"), revision(2, "allowAirDrop")
		update := updateDeclaration(t, h.ApplicationPool(), softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2027-03-01T18:00:00"))
		declaration := request.Workloads[0]
		enforcement := updateProposal(update, "server")
		profile := Proposal{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: held}

		rounds := []round{}
		publish := func(name, override string, acknowledge bool, workloads ...Proposal) {
			t.Helper()
			preview, err := service.Preview(ctx, owner, Request{Workloads: workloads})
			must(err)
			tally.take()
			var publication Publication
			if acknowledge {
				publication, err = service.PublishAcknowledged(ctx, owner, preview.ID, override, previewAcknowledgements(t, preview))
			} else {
				publication, err = service.Publish(ctx, owner, preview.ID, override)
			}
			if err != nil {
				t.Fatalf("%s publish for %d Macs of each sort: %v", name, each, err)
			}
			result := round{name: name, statements: tally.take(), decisions: map[string]int{}}
			rows, err := h.ApplicationPool().Query(ctx, `SELECT target_class||' '||delta||CASE WHEN explanation->'reasons' @> '[{"code":"library-revision-retained"}]' THEN ' retained' ELSE '' END,count(*) FROM mdm_cohort_publication_decisions WHERE publication_id=$1 GROUP BY 1`, publication.ID)
			must(err)
			var kind string
			var count int
			_, err = pgx.ForEachRow(rows, []any{&kind, &count}, func() error {
				result.decisions[kind] = count
				return nil
			})
			must(err)
			// Each target follows its newest grant, which is the only one left to
			// do, and the receipt names that grant.
			var strays int
			must(h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_cohort_outbox o WHERE (o.state='pending')<>EXISTS(SELECT 1 FROM mdm_cohort_target_heads h WHERE h.authority_outbox_id=o.id AND h.workload_id=o.workload_id AND h.enrolment_id=o.enrolment_id AND h.effective_revision_id=o.revision_id AND h.desired_present=o.desired_present))
 +(SELECT count(*) FROM mdm_cohort_publication_decisions d LEFT JOIN mdm_cohort_target_heads h ON h.workload_id=d.workload_id AND h.enrolment_id=d.enrolment_id WHERE d.publication_id=$1 AND (d.authority_outbox_id IS DISTINCT FROM h.authority_outbox_id OR d.explanation->>'authorityId' IS DISTINCT FROM h.authority_outbox_id::text))`, publication.ID).Scan(&strays))
			if strays != 0 {
				t.Errorf("%s publish for %d Macs of each sort left %d grants or receipts that do not match their target", name, each, strays)
			}
			rounds = append(rounds, result)
		}
		const reason = "Known targets accepted for the measurement."
		publish("first", reason, false, declaration, enforcement, profile)

		// An earlier update deadline needs no approval. The servers keep the
		// profile revision that they hold.
		reviseUpdateDeclaration(t, h.ApplicationPool(), update, enforcementPayload("27.1", "2027-02-01T18:00:00"))
		profile.SourceID = next
		publish("changed", reason, false, declaration, enforcement, profile)

		// The declaration and the profile move from the servers to the laptops.
		declaration.Roles, profile.Roles = []string{"laptop"}, []string{"laptop"}
		publish("moved", reason, false, declaration, enforcement, profile)

		// Every Mac that already has the update needs an approval for a later one.
		age("8 days")
		reviseUpdateDeclaration(t, h.ApplicationPool(), update, enforcementPayload("27.1", "2027-04-01T18:00:00"))
		publish("approved", "", true, enforcement)
		var floors, approvals int
		must(h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_update_deadline_floors WHERE os_version='27.1' AND local_deadline='2027-04-01T18:00:00'),(SELECT count(*) FROM mdm_update_deadline_acknowledgements WHERE before_deadline='2027-02-01T18:00:00' AND after_deadline='2027-04-01T18:00:00' AND actor_user_id=$1)`, owner.UserID).Scan(&floors, &approvals))
		if floors != 3*each || approvals != 2*each {
			t.Errorf("%d Macs of each sort: %d deadline floors and %d approvals, want %d and %d", each, floors, approvals, 3*each, 2*each)
		}
		return rounds
	}

	const few, many = 2, 6
	var small, large []round
	t.Run("few", func(t *testing.T) { small = measure(t, few) })
	t.Run("many", func(t *testing.T) { large = measure(t, many) })
	if len(small) == 0 || len(small) != len(large) {
		t.Fatal("the cohorts were not measured")
	}
	decided := map[string]bool{}
	for i := range large {
		for kind, count := range large[i].decisions {
			decided[kind] = true
			if count*few != small[i].decisions[kind]*many {
				t.Errorf("%s: %d decisions %q for %d Macs of each sort and %d for %d", large[i].name, count, kind, many, small[i].decisions[kind], few)
			}
		}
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
		t.Errorf("%s publish: %d more statements for %d Macs of each sort than for %d", large[i].name, tallyTotal(grown), many, few)
		for _, sql := range slices.SortedFunc(maps.Keys(grown), func(a, b string) int {
			return cmp.Or(cmp.Compare(grown[b], grown[a]), cmp.Compare(a, b))
		}) {
			t.Logf("  +%d %.160s", grown[sql], sql)
		}
	}
	for _, kind := range []string{"included add", "included change", "included unchanged", "included unchanged retained", "excluded unchanged", "excluded withdraw", "unknown unchanged", "conflicting unchanged"} {
		if !decided[kind] {
			t.Errorf("no publish decided %q, only %v", kind, slices.Sorted(maps.Keys(decided)))
		}
	}
}

// While a publish holds everything it locks, a device outside the cohort can
// still check in. One of its targets waits until the publish has committed.
func TestPublishDoesNotBlockTheCheckInOfADeviceOutsideTheCohort(t *testing.T) {
	t.Parallel()
	service, h, owner, request, target := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// No workload here is for an iPhone.
	phone, channel := uuid.New(), "outside-cohort-"+uuid.NewString()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'ios','iPhone','iOS','27.0',$2)`, channel, uuid.New())
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, phone, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)VALUES($1,8191)`, phone)
	_, certificate := seedIssuance(t, h, owner, channel)
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, certificate)

	engine := declarative.NewPostgresEngine(pool, true).WithStatusSubscriptionsEnabled(true)
	service.WithMaterializer(Materializer{Declarations: engine})
	checkins := checkin.NewPostgresService(pool, nil)
	checkins.RequireIssuedIdentity()
	checkins.WithDeclarativeEngine(engine)
	verifier, err := mdm.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	handler := checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkins})
	devices := map[uuid.UUID]func(string, string) *httptest.ResponseRecorder{}
	for _, id := range []uuid.UUID{target, phone} {
		if err := engine.Enable(ctx, id, owner.UserID); err != nil {
			t.Fatal(err)
		}
		devices[id] = publishedUpdateCheckIn(t, pool, id, handler)
		if out := devices[id]("status", `{"StatusItems":{"management.client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version"]}}},"Errors":[]}`); out.Code != http.StatusOK {
			t.Fatalf("capability report: HTTP %d, want 200", out.Code)
		}
	}
	// A check-in here is the device asking for its declarations.
	start := func(id uuid.UUID) <-chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- devices[id]("declaration-items", "") }()
		return done
	}
	answered := func(who string, done <-chan *httptest.ResponseRecorder) {
		t.Helper()
		select {
		case out := <-done:
			var manifest declarative.Manifest
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &manifest) != nil || manifest.DeclarationsToken == "" {
				t.Errorf("%s: HTTP %d, want its declarations", who, out.Code)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s was not answered", who)
		}
	}
	answered("the target before the publish", start(target))
	answered("the iPhone before the publish", start(phone))

	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Total != 1 || preview.Counts.Included != 1 {
		t.Fatalf("preview = %+v, want the one Mac", preview)
	}
	var once sync.Once
	var waiting <-chan *httptest.ResponseRecorder
	service.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
		once.Do(func() {
			answered("the iPhone during the publish", start(phone))
			waiting = start(target)
			for until := time.Now().Add(5 * time.Second); ; {
				var blocked bool
				if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&blocked); err != nil {
					t.Error(err)
					return
				}
				if blocked {
					return
				}
				if time.Now().After(until) {
					t.Error("the target's check-in did not wait for the publish")
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
		return nil
	}
	if _, err := service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	if waiting == nil {
		t.Fatal("the publish did not reach its fence")
	}
	answered("the target after the publish", waiting)
}

func TestRefreshObservationsReadsSmallGroupsTogether(t *testing.T) {
	t.Parallel()
	s, h, owner, request, _ := publicationFixture(t)
	for range 7 {
		additionalRoleTarget(t, h, owner, "server")
	}
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	pub, _ := acceptRegression(t, s, owner, request, "")
	if err := s.MaterialisePending(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool, trace := testdb.TraceQueries(t, h.ApplicationPool(), func(string) bool { return true })
	s.pool = pool
	if err := s.RefreshObservations(t.Context(), pub.ID); err != nil {
		t.Fatal(err)
	}
	calls, _ := trace.Take()
	var count int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_cohort_outbox WHERE observation_checked_at IS NOT NULL`).Scan(&count); err != nil || count != 8 {
		t.Fatalf("checked %d: %v", count, err)
	}
	t.Logf("checked %d with %d statements", count, calls)
	if calls >= count*6 {
		t.Fatal("observation reads still repeated per item")
	}
	// A failure on the last item must not erase progress on its neighbours.
	_, err := h.MigrationPool().Exec(t.Context(), `
 CREATE FUNCTION refuse_last_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF NEW.id=(SELECT id FROM mdm_cohort_outbox ORDER BY id DESC LIMIT 1) THEN
 RAISE EXCEPTION 'unavailable observation';
 END IF;
 RETURN NEW;
 END $$;
 UPDATE mdm_cohort_outbox SET observation_checked_at=NULL;
 CREATE TRIGGER refuse_refresh BEFORE UPDATE OF observation_checked_at ON mdm_cohort_outbox FOR EACH ROW EXECUTE FUNCTION refuse_last_refresh()`)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RefreshObservations(t.Context(), pub.ID); err == nil {
		t.Fatal("expected failed observation")
	}
	if err = pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_cohort_outbox WHERE observation_checked_at IS NOT NULL`).Scan(&count); err != nil || count != 7 {
		t.Fatalf("kept %d observations after refusal: %v", count, err)
	}
	if _, err = h.MigrationPool().Exec(t.Context(), `DROP TRIGGER refuse_refresh ON mdm_cohort_outbox`); err != nil {
		t.Fatal(err)
	}
	if err = s.RefreshObservations(t.Context(), pub.ID); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_cohort_outbox WHERE observation_checked_at IS NOT NULL`).Scan(&count); err != nil || count != 8 {
		t.Fatalf("checked %d after retry: %v", count, err)
	}

}
