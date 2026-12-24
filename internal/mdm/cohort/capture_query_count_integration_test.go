package cohort

import (
	"cmp"
	"context"
	"crypto/sha256"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// statementTally counts the statements a pool sends, by their text. A batched
// statement counts as one, so moving a waterfall into a batch does not hide it.
type statementTally struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *statementTally) add(sql string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[strings.Join(strings.Fields(sql), " ")]++
}

func (l *statementTally) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.add(data.SQL)
	return ctx
}
func (*statementTally) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (*statementTally) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (l *statementTally) TraceBatchQuery(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	l.add(data.SQL)
}
func (*statementTally) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// take returns the counts since the last take.
func (l *statementTally) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := l.counts
	l.counts = nil
	return counts
}

func tallyTotal(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

func restrictionsProfile(t *testing.T, identifier, setting string) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": identifier, "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(), setting: false}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// agentlessStatusTarget adds a Mac known to MDM alone that has reported its OS
// version through declarative status.
func agentlessStatusTarget(t *testing.T, h *testdb.Harness, owner auth.Session) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	enrolment := additionalRoleTarget(t, h, owner, "server")
	endpoint := enrolmentEndpoint(t, h, enrolment)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_agent_device_correlations WHERE agent_device_id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "cohort-capture-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: seedStatusSigner(t, h, channel), Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}
	return enrolment
}

// captureFleet builds a fleet with one workload of every kind aimed at every
// Mac, a device layer claim on every Mac and every native validator wired. The
// service it returns sends its statements through tally.
func captureFleet(t *testing.T, tally *statementTally, correlated, agentless int) (*Service, *testdb.Harness, auth.Session, Request, []uuid.UUID) {
	t.Helper()
	service, h, owner, request, first := publicationFixture(t)
	ctx := t.Context()
	enrolments := []uuid.UUID{first}
	for range correlated - 1 {
		enrolments = append(enrolments, additionalRoleTarget(t, h, owner, "server"))
	}
	for range agentless {
		enrolments = append(enrolments, agentlessStatusTarget(t, h, owner))
	}

	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	validator := service.profileValidator
	service, err = NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(pool, validator, nil)
	claim := restrictionsProfile(t, "com.example.cohort.standing", "allowAirDrop")
	for _, enrolment := range enrolments {
		if _, err := author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Standing claim", ProfileRaw: claim}, "cohort-standing-claim-"+enrolment.String()); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := validator.ValidateForLayer(restrictionsProfile(t, "com.example.cohort.baseline", "allowCamera"))
	if err != nil {
		t.Fatal(err)
	}
	profileID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes); err != nil {
		t.Fatal(err)
	}
	apps, err := appinstall.NewService(pool, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	application, err := apps.Create(ctx, owner, appinstall.Input{EnrolmentID: first.String(), Package: appinstall.Package{URL: "https://packages.example.test/cohort.pkg", SHA256: sha256.Sum256([]byte("synthetic package")), Size: 17}, BundleIdentifier: "com.example.cohort.app", ExpectedVersion: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	update := updateDeclaration(t, pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2027-03-01T18:00:00"))
	request.Workloads = append(request.Workloads,
		Proposal{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: profileID.String()},
		Proposal{Workload: Workload{ID: uuid.NewString(), Kind: AppWorkload, Roles: []string{"server"}}, SourceID: application.ID},
		updateProposal(update, "server"))
	service.WithMaterializer(Materializer{
		Profiles:       author,
		ProfileRouting: profiles.NewPostgresStore(pool, audit.NewPostgresAppender()),
		Declarations:   declarative.NewPostgresEngine(pool, false),
		Applications:   apps,
	})
	return service, h, owner, request, enrolments
}

// Preview and publish read, lock and write the fleet in sets, so their
// statements do not grow with the number of targets.
func TestCohortCaptureStatementsDoNotGrowWithTheFleet(t *testing.T) {
	t.Parallel()
	type phase struct {
		name   string
		counts map[string]int
	}
	measure := func(t *testing.T, correlated, agentless int) []phase {
		t.Helper()
		tally := &statementTally{}
		service, _, owner, request, enrolments := captureFleet(t, tally, correlated, agentless)
		phases := []phase{}
		run := func(name string, operation func() error) {
			t.Helper()
			tally.take()
			start := time.Now()
			if err := operation(); err != nil {
				t.Fatalf("%s of %d targets: %v", name, len(enrolments), err)
			}
			elapsed := time.Since(start)
			counts := tally.take()
			t.Logf("%s: %d targets, %d workloads, %d statements, %s", name, len(enrolments), len(request.Workloads), tallyTotal(counts), elapsed.Round(time.Millisecond))
			phases = append(phases, phase{name, counts})
		}
		// The second round reads targets that already have desired state.
		for _, round := range []string{"first", "second"} {
			var preview Preview
			run(round+" preview", func() (err error) {
				preview, err = service.Preview(t.Context(), owner, request)
				return err
			})
			// Every target must reach the native validators, or their reads are not
			// measured. Only the application's own Mac may be held.
			if want := len(enrolments) * len(request.Workloads); preview.Total != want || preview.Counts.Included < want-1 {
				t.Errorf("%s preview of %d targets did not include the fleet: %+v", round, len(enrolments), preview)
				page, err := service.PreviewPage(t.Context(), owner, preview.ID, "")
				if err != nil {
					t.Fatal(err)
				}
				for _, decision := range page.Items {
					if decision.Class != Included {
						t.Logf("held %s: %+v", decision.Kind, decision.Reasons)
					}
				}
			}
			run(round+" publish", func() error {
				_, err := service.Publish(t.Context(), owner, preview.ID, "Known targets accepted for the measurement.")
				return err
			})
		}
		return phases
	}

	const smallCorrelated, smallAgentless, largeCorrelated, largeAgentless = 2, 1, 6, 3
	var small, large []phase
	t.Run("small", func(t *testing.T) { small = measure(t, smallCorrelated, smallAgentless) })
	t.Run("large", func(t *testing.T) { large = measure(t, largeCorrelated, largeAgentless) })
	if len(small) == 0 || len(small) != len(large) {
		t.Fatal("the fleets were not measured")
	}
	const smallFleet, largeFleet = smallCorrelated + smallAgentless, largeCorrelated + largeAgentless
	for i := range large {
		grown := map[string]int{}
		for sql, count := range large[i].counts {
			if more := count - small[i].counts[sql]; more > 0 {
				grown[sql] = more
			}
		}
		if len(grown) == 0 {
			continue
		}
		t.Errorf("%s: statements grow with the fleet: %d more for %d targets than for %d", large[i].name, tallyTotal(grown), largeFleet, smallFleet)
		for _, sql := range slices.SortedFunc(maps.Keys(grown), func(a, b string) int {
			return cmp.Or(cmp.Compare(grown[b], grown[a]), cmp.Compare(a, b))
		}) {
			t.Logf("  +%d %.160s", grown[sql], sql)
		}
	}
}
