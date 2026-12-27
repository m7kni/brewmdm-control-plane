package pkgcatalogue_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
)

var definitionFixturePaths = []string{"Installomator.sh", "fragments/functions.sh", "fragments/labels/example.sh"}

// definitionFixtureReading is what a reader finds when the inert files that
// seedDefinitionDelivery packaged are all in place.
func definitionFixtureReading() []thirdpartypatcher.DefinitionFile {
	files := make([]thirdpartypatcher.DefinitionFile, 0, len(definitionFixturePaths))
	for _, path := range definitionFixturePaths {
		body := []byte("# inert fixture for " + path + "\n")
		digest := sha256.Sum256(body)
		files = append(files, thirdpartypatcher.DefinitionFile{Path: path, Size: len(body), SHA256: hex.EncodeToString(digest[:])})
	}
	return files
}

// definitionEvidenceFixture is one paired Mac whose reviewed definitions
// command is queued and whose ignore-all profile is already applied. There is
// no agent reader here: the reports are the decoded input a reader would send.
type definitionEvidenceFixture struct {
	deliveryFixture
	enrolment, device, attempt, assignment uuid.UUID
	token                                  endpoint.SessionTokenDigest
}

func newDefinitionEvidenceFixture(t *testing.T) definitionEvidenceFixture {
	t.Helper()
	hosted, _ := newHostedFixture(t)
	hosted.service.SetPatcherReviewForTest((&patcherReview{}).check)
	f := definitionEvidenceFixture{deliveryFixture: hosted}
	f.enrolment = f.mac(t, 8191)
	f.token, f.device = f.silentMac(t, f.enrolment)
	f.attempt, f.assignment, _ = seedDefinitionDelivery(t, f.deliveryFixture, f.enrolment, false)
	return f
}

// send polls as the Mac and returns the definitions command it is sent.
func (f definitionEvidenceFixture) send(t *testing.T) string {
	t.Helper()
	commandUUID, requestType := f.next(t, f.enrolment)
	if requestType != "InstallEnterpriseApplication" {
		t.Fatalf("the Mac was sent %s, want the definitions command", requestType)
	}
	return commandUUID
}

// resend queues and sends a second command for the same logical delivery.
func (f definitionEvidenceFixture) resend(t *testing.T) uuid.UUID {
	t.Helper()
	exec := definitionFixtureExec(t, f.deliveryFixture)
	attempt, commandID, queue := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES($1,$2,'InstallEnterpriseApplication',$3,now()+interval '1 hour')`, commandID, commandID.String(), appinstall.HostedCommandBody())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,coalesce(max(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queue, f.enrolment, commandID)
	exec(`INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,
 patcher_publication,patcher_generation,patcher_assignment_id,definition_delivery_id,requested_at)
 SELECT $2,enrolment_id,$3,manifest_url,manifest,package_url,package_sha256,package_size,
 patcher_publication,patcher_generation,patcher_assignment_id,definition_delivery_id,clock_timestamp()
 FROM mdm_enterprise_application_deliveries WHERE id=$1`, f.attempt, attempt, commandID.String())
	exec(`INSERT INTO mdm_hosted_package_deliveries(delivery_id) VALUES($1)`, attempt)
	if sent := f.send(t); sent != commandID.String() {
		t.Fatalf("the Mac was sent %s, want the second definitions command", sent)
	}
	return attempt
}

func (f definitionEvidenceFixture) scopes(t *testing.T, want int) []pkgcatalogue.DefinitionFileScope {
	t.Helper()
	page, err := f.service.ListDefinitionFileScopes(f.ctx, f.token, uuid.Nil, false)
	if err != nil || len(page.Scopes) != want || page.NextAfter != nil {
		t.Fatalf("definition file scopes = %+v, %v; want %d and no continuation", page, err, want)
	}
	return page.Scopes
}

const servedDefinitionFiles, servedDefinitionScope = "/agent/v1/app-reporting/definition-files", "/agent/v1/app-reporting/definition-files/scope"

// servedPage reads one page as the Mac does, with the published strict decoder.
func (f definitionEvidenceFixture) servedPage(t *testing.T, router http.Handler, query string) definitionfiles.DefinitionFileScopePageV1 {
	t.Helper()
	response := sendAppReporting(t, router, f.device, servedDefinitionScope+query, nil, http.StatusOK)
	page, err := definitionfiles.DecodeDefinitionFileScopePageV1(response.Body.Bytes())
	if err != nil || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the served page is not a valid record: %v: %s", err, response.Body)
	}
	return page
}

func (f definitionEvidenceFixture) databaseNow(t *testing.T) time.Time {
	t.Helper()
	var now time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// report reads the fixed locations now, under scope, and submits what it found.
func (f definitionEvidenceFixture) report(t *testing.T, scope pkgcatalogue.DefinitionFileScope, files []thirdpartypatcher.DefinitionFile) error {
	t.Helper()
	return f.service.AcceptDefinitionFileReport(f.ctx, f.token, pkgcatalogue.DefinitionFileReport{
		ScopeID: scope.ScopeID, AttemptID: scope.AttemptID, ObservedAt: f.databaseNow(t), Files: files,
	})
}

func (f definitionEvidenceFixture) evidence(t *testing.T, attempt uuid.UUID) pkgcatalogue.DefinitionFileEvidence {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	got, err := f.service.ReadDefinitionFileEvidence(f.ctx, tx, f.enrolment, attempt)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f definitionEvidenceFixture) shows(t *testing.T, step string, attempt uuid.UUID, state, kind string) {
	t.Helper()
	got := f.evidence(t, attempt)
	if got.State != state || got.Kind != kind || (got.ObservedAt == nil) != (state == pkgcatalogue.DefinitionFilesUnreported) {
		t.Fatalf("%s: the definition files show %+v, want %s from %q evidence", step, got, state, kind)
	}
}

func (f definitionEvidenceFixture) stored(t *testing.T) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM third_party_patcher_file_observations WHERE endpoint_id=$1`, f.device)
}

func scopeRefused(t *testing.T, why string, err error) {
	t.Helper()
	if !errors.Is(err, pkgcatalogue.ErrReportingScope) {
		t.Fatalf("%s: got %v, want the reporting scope refused", why, err)
	}
}

// AC1 and AC2: a digest-and-size reading is stored as its own evidence kind,
// with no owner, group or mode, and only under the scope that names the exact
// sent attempt and the Mac's current pairing epoch. Rows that do carry owner,
// group and mode keep the existing storage guard.
func TestDefinitionFileReadingNeedsTheSentAttemptAndCurrentPairing(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	reading := definitionFixtureReading()
	const unreported, installed = pkgcatalogue.DefinitionFilesUnreported, pkgcatalogue.DefinitionFilesInstalled

	// A queued command is not a sent one: there is nothing to read yet.
	f.scopes(t, 0)
	commandUUID := f.send(t)
	scope := f.scopes(t, 1)[0]
	if again := f.scopes(t, 1)[0]; again.ScopeID != scope.ScopeID || scope.ScopeID == uuid.Nil || scope.AttemptID != f.attempt ||
		scope.Kind != pkgcatalogue.ReportDefinitionFiles || !slices.Equal(scope.Paths, definitionFixturePaths) || scope.IssuedAt <= 0 {
		t.Fatalf("unstable or misbound scope: %+v then %+v", scope, again)
	}

	whole := pkgcatalogue.DefinitionFileReport{ScopeID: scope.ScopeID, AttemptID: scope.AttemptID, ObservedAt: f.databaseNow(t), Files: reading}
	accept := func(change func(*pkgcatalogue.DefinitionFileReport)) error {
		report := whole
		report.Files = slices.Clone(whole.Files)
		change(&report)
		return f.service.AcceptDefinitionFileReport(f.ctx, f.token, report)
	}
	for why, change := range map[string]func(*pkgcatalogue.DefinitionFileReport){
		"no scope":             func(r *pkgcatalogue.DefinitionFileReport) { r.ScopeID = uuid.Nil },
		"no attempt":           func(r *pkgcatalogue.DefinitionFileReport) { r.AttemptID = uuid.Nil },
		"no time":              func(r *pkgcatalogue.DefinitionFileReport) { r.ObservedAt = time.Time{} },
		"a time far ahead":     func(r *pkgcatalogue.DefinitionFileReport) { r.ObservedAt = r.ObservedAt.Add(48 * time.Hour) },
		"a repeated path":      func(r *pkgcatalogue.DefinitionFileReport) { r.Files = append(r.Files, r.Files[0]) },
		"an upper-case digest": func(r *pkgcatalogue.DefinitionFileReport) { r.Files[0].SHA256 = strings.ToUpper(r.Files[0].SHA256) },
		"a negative size":      func(r *pkgcatalogue.DefinitionFileReport) { r.Files[0].Size = -1 },
	} {
		if err := accept(change); !errors.Is(err, pkgcatalogue.ErrInvalid) {
			t.Fatalf("%s: got %v, want an invalid reading", why, err)
		}
	}
	otherMac, _ := f.silentMac(t, f.mac(t, 8191))
	for why, change := range map[string]func(*pkgcatalogue.DefinitionFileReport){
		"an unknown scope":                func(r *pkgcatalogue.DefinitionFileReport) { r.ScopeID = uuid.New() },
		"another attempt":                 func(r *pkgcatalogue.DefinitionFileReport) { r.AttemptID = uuid.New() },
		"a reading older than the send":   func(r *pkgcatalogue.DefinitionFileReport) { r.ObservedAt = r.ObservedAt.Add(-time.Hour) },
		"a location outside the reviewed": func(r *pkgcatalogue.DefinitionFileReport) { r.Files[0].Path = "fragments/labels/other.sh" },
	} {
		scopeRefused(t, why, accept(change))
	}
	scopeRefused(t, "another Mac", f.service.AcceptDefinitionFileReport(f.ctx, otherMac, whole))
	if n := f.stored(t); n != 0 {
		t.Fatalf("refused readings were stored: %d rows", n)
	}
	f.shows(t, "refused readings", f.attempt, unreported, "")

	// The reading is stored once, as digest-and-size evidence and nothing more.
	for _, try := range []string{"first report", "exact retry"} {
		if err := f.service.AcceptDefinitionFileReport(f.ctx, f.token, whole); err != nil {
			t.Fatalf("%s for the sent attempt: %v", try, err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM third_party_patcher_file_observations
 WHERE attempt_id=$1 AND endpoint_id=$2 AND evidence_kind='digest-size' AND complete AND jsonb_array_length(files)=3
 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(files) entry WHERE entry.value-'path'-'size'-'sha256'<>'{}'::jsonb)`, f.attempt, f.device); n != 1 || f.stored(t) != 1 {
		t.Fatalf("want one stored digest-and-size reading without owner, group or mode: matching=%d stored=%d", n, f.stored(t))
	}
	f.shows(t, "a complete matching reading", f.attempt, installed, pkgcatalogue.EvidenceDigestSize)
	if got := f.evidence(t, f.attempt); !got.ObservedAt.Equal(whole.ObservedAt) {
		t.Fatalf("the reading is dated %s, want %s", got.ObservedAt, whole.ObservedAt)
	}

	// The latest reading decides, and a missing or changed file is a fact.
	if err := f.report(t, scope, reading[:2]); err != nil {
		t.Fatal(err)
	}
	f.shows(t, "a reading with one file missing", f.attempt, pkgcatalogue.DefinitionFilesIncomplete, pkgcatalogue.EvidenceDigestSize)
	changed := slices.Clone(reading)
	changed[1].SHA256 = reading[0].SHA256
	if err := f.report(t, scope, changed); err != nil {
		t.Fatal(err)
	}
	f.shows(t, "a reading with other bytes", f.attempt, pkgcatalogue.DefinitionFilesDifferent, pkgcatalogue.EvidenceDigestSize)

	// The storage guard keeps the two kinds apart: measured rows must carry
	// owner, group and mode, and digest-and-size rows must not.
	var bare, measured []map[string]any
	for _, file := range reading {
		bare = append(bare, map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256})
		measured = append(measured, map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256, "uid": 0, "gid": 0, "mode": 0o755})
	}
	const storeDirectly = `INSERT INTO third_party_patcher_file_observations
 (id,definition_delivery_id,attempt_id,authentication_generation,endpoint_id,correlation_id,correlation_epoch,
  report_sha256,observed_at,received_at,complete,files,evidence_kind)
 SELECT gen_random_uuid(),definition_delivery_id,attempt_id,authentication_generation,endpoint_id,correlation_id,correlation_epoch,
  sha256($2::bytea),statement_timestamp(),statement_timestamp(),true,$3::jsonb,$4::text
 FROM third_party_patcher_file_observations WHERE attempt_id=$1 LIMIT 1`
	for why, row := range map[string]struct {
		kind  string
		files []map[string]any
	}{
		"measured evidence without owner, group and mode":     {pkgcatalogue.EvidenceFileMetadata, bare},
		"digest-and-size evidence with owner, group and mode": {pkgcatalogue.EvidenceDigestSize, measured},
		"an unknown evidence kind":                            {"inferred", bare},
	} {
		_, err := f.h.ApplicationPool().Exec(f.ctx, storeDirectly, f.attempt, []byte(why), row.files, row.kind)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "23514" {
			t.Fatalf("%s: got %v, want the storage guard to refuse it", why, err)
		}
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, storeDirectly, f.attempt, []byte("measured"), measured, pkgcatalogue.EvidenceFileMetadata); err != nil {
		t.Fatalf("a row carrying owner, group and mode no longer passes its guard: %v", err)
	}
	f.shows(t, "measured root-owned files", f.attempt, installed, pkgcatalogue.EvidenceFileMetadata)

	// Replaced: a new pairing epoch ends the scope and hides what it collected.
	f.exec(t, `UPDATE mdm_agent_device_correlations SET status='high',confidence='high' WHERE agent_device_id=$1`, f.device)
	f.scopes(t, 0)
	scopeRefused(t, "a pairing that is no longer verified", f.report(t, scope, reading))
	f.exec(t, `UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE agent_device_id=$1`, f.device)
	scopeRefused(t, "the scope of an earlier pairing epoch", f.report(t, scope, reading))
	f.shows(t, "a new pairing epoch", f.attempt, unreported, "")
	paired := f.scopes(t, 1)[0]
	if paired.ScopeID == scope.ScopeID || paired.AttemptID != f.attempt {
		t.Fatalf("a new pairing epoch reused the scope: %+v", paired)
	}
	scopeRefused(t, "a replaced scope", f.report(t, scope, reading))
	if err := f.report(t, paired, reading); err != nil {
		t.Fatalf("the scope of the current pairing epoch was refused: %v", err)
	}
	f.shows(t, "a reading under the current pairing epoch", f.attempt, installed, pkgcatalogue.EvidenceDigestSize)

	// Stale: a superseded publication suspends the scope without replacing it.
	exec := definitionFixtureExec(t, f.deliveryFixture)
	exec(`UPDATE third_party_patcher_enrolment_states SET desired_publication=2 WHERE enrolment_id=$1`, f.enrolment)
	f.scopes(t, 0)
	scopeRefused(t, "a superseded publication", f.report(t, paired, reading))
	f.shows(t, "a superseded publication", f.attempt, unreported, "")
	exec(`UPDATE third_party_patcher_enrolment_states SET desired_publication=1 WHERE enrolment_id=$1`, f.enrolment)
	if restored := f.scopes(t, 1)[0]; restored.ScopeID != paired.ScopeID {
		t.Fatalf("an unchanged binding was given a new scope: %+v", restored)
	}
	f.shows(t, "the restored publication", f.attempt, installed, pkgcatalogue.EvidenceDigestSize)

	// Replaced: a later send of the same definitions takes the scope with it.
	f.answered(t, f.enrolment, commandUUID, "Acknowledged")
	f.shows(t, "an acknowledged first attempt", f.attempt, installed, pkgcatalogue.EvidenceDigestSize)
	second := f.resend(t)
	latest := f.scopes(t, 1)[0]
	if latest.AttemptID != second || latest.ScopeID == paired.ScopeID {
		t.Fatalf("a later send kept the earlier scope: %+v", latest)
	}
	scopeRefused(t, "an attempt replaced by a later send", f.report(t, paired, reading))
	f.shows(t, "a replaced attempt", f.attempt, unreported, "")
	f.shows(t, "a later send without its own reading", second, unreported, "")
	if err := f.report(t, latest, reading); err != nil {
		t.Fatalf("the latest sent attempt was refused: %v", err)
	}
	f.shows(t, "a reading for the latest send", second, installed, pkgcatalogue.EvidenceDigestSize)

	// Withdrawn: consent ends the scope. What was stored stays and shows nothing.
	before := f.stored(t)
	exec(`UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$2,withdrawn_by_session_id=$3 WHERE id=$1`,
		f.assignment, f.owner.UserID, f.owner.ID)
	f.scopes(t, 0)
	scopeRefused(t, "withdrawn consent", f.report(t, latest, reading))
	f.shows(t, "withdrawn consent", second, unreported, "")
	if after := f.stored(t); after != before {
		t.Fatalf("withdrawal changed the stored readings: %d then %d", before, after)
	}
}

// AC3: an applied profile, a sent or acknowledged command and a granted scope
// never show the files as installed, and neither served report route can say
// so. Only a reading under the scope does.
func TestDefinitionFilesAreNotInstalledWithoutAReading(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	router := f.appReportingRouter(t, reportingOrigin)
	unreported := func(step string) {
		t.Helper()
		f.shows(t, step, f.attempt, pkgcatalogue.DefinitionFilesUnreported, "")
		if n := f.stored(t); n != 0 {
			t.Fatalf("%s stored %d file observations", step, n)
		}
	}
	unreported("an applied profile")
	commandUUID := f.send(t)
	unreported("a sent command")
	f.answered(t, f.enrolment, commandUUID, "Acknowledged")
	unreported("an acknowledgement")
	scope := f.scopes(t, 1)[0]
	unreported("a granted scope")

	// The served scope page offers no definitions scope, and a receipt on
	// either served route cannot stand in for a file reading.
	getAppScopes(t, router, f.device, 0)
	sampled := f.reportingSecond(t, scope.ScopeID)
	for path, receipt := range map[string]reportingClientScope{
		reportingPending: {ScopeID: scope.ScopeID, Kind: pkgcatalogue.ReportPendingApp, BundleIdentifier: "com.example.definitions"},
		reportingPatcher: {ScopeID: scope.ScopeID, Kind: pkgcatalogue.ReportPatcher, BundleIdentifier: "com.example.definitions", ExpectedPatcherRelease: "4.1.0-160"},
	} {
		fact := "not-running"
		if receipt.Kind == pkgcatalogue.ReportPatcher {
			fact = "staged"
		}
		sendAppReporting(t, router, f.device, path, reportingClientReceipt(t, receipt, sampled, fact), http.StatusConflict)
	}
	unreported("a receipt on a served report route")
	if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries d JOIN mdm_app_reporting r ON r.enrolment_id=d.enrolment_id
 WHERE d.id=$1 AND d.verification_state='acknowledged' AND d.verified_at IS NULL
 AND r.scope_id=$2 AND r.sampled_at IS NULL AND r.fact IS NULL`, f.attempt, scope.ScopeID); n != 1 {
		t.Fatal("the acknowledgement or a refused receipt changed the delivery or the scope")
	}

	// The same read does say installed once the scope carries a matching reading.
	if err := f.report(t, scope, definitionFixtureReading()); err != nil {
		t.Fatalf("a reading under the granted scope was refused: %v", err)
	}
	f.shows(t, "a complete matching reading", f.attempt, pkgcatalogue.DefinitionFilesInstalled, pkgcatalogue.EvidenceDigestSize)
}

// A command answered NotNow is sent again under the same delivery, so a reading
// taken before the later send says nothing about the files after it.
func TestDefinitionFileReadingFromAnEarlierSendDoesNotCount(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	commandUUID := f.send(t)
	if err := f.report(t, f.scopes(t, 1)[0], definitionFixtureReading()); err != nil {
		t.Fatal(err)
	}
	f.shows(t, "a reading of the first send", f.attempt, pkgcatalogue.DefinitionFilesInstalled, pkgcatalogue.EvidenceDigestSize)
	definitionFixtureExec(t, f.deliveryFixture)(`UPDATE mdm_enrolment_queue q SET sent_at=clock_timestamp()
 FROM mdm_commands c WHERE c.id=q.command_id AND c.command_uuid=$1`, commandUUID)
	f.shows(t, "the same command sent again", f.attempt, pkgcatalogue.DefinitionFilesUnreported, "")
	if err := f.report(t, f.scopes(t, 1)[0], definitionFixtureReading()); err != nil {
		t.Fatal(err)
	}
	f.shows(t, "a reading of the later send", f.attempt, pkgcatalogue.DefinitionFilesInstalled, pkgcatalogue.EvidenceDigestSize)
}

// A Mac clock a little ahead is accepted and dated as of arrival, and an
// unchanged reading soon after a stored one adds no row.
func TestDefinitionFileReadingAllowsClockSkewAndKeepsChangesOnly(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	f.send(t)
	scope := f.scopes(t, 1)[0]
	reading := definitionFixtureReading()
	ahead := pkgcatalogue.DefinitionFileReport{ScopeID: scope.ScopeID, AttemptID: scope.AttemptID,
		ObservedAt: f.databaseNow(t).Add(2 * time.Second), Files: reading}
	if err := f.service.AcceptDefinitionFileReport(f.ctx, f.token, ahead); err != nil {
		t.Fatalf("a reading two seconds ahead of the server: %v", err)
	}
	if got := f.evidence(t, f.attempt); got.ObservedAt == nil || got.ObservedAt.After(f.databaseNow(t)) {
		t.Fatalf("the reading is dated after its arrival: %+v", got)
	}
	if err := f.report(t, scope, reading); err != nil {
		t.Fatal(err)
	}
	if n := f.stored(t); n != 1 {
		t.Fatalf("an unchanged reading was stored again: %d rows", n)
	}
	for _, changed := range [][]thirdpartypatcher.DefinitionFile{reading[:2], reading} {
		if err := f.report(t, scope, changed); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.stored(t); n != 3 {
		t.Fatalf("changed readings stored %d rows, want 3", n)
	}
	f.shows(t, "the files restored", f.attempt, pkgcatalogue.DefinitionFilesInstalled, pkgcatalogue.EvidenceDigestSize)
}

func TestDefinitionScopeWithholdsAnUnknownLabel(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	router := f.appReportingRouter(t, reportingOrigin)
	f.send(t)
	if page := f.servedPage(t, router, ""); len(page.Scopes) != 1 || !slices.Equal(page.Scopes[0].Paths, definitionFixturePaths) {
		t.Fatalf("missing known paths: %+v", page)
	}
	// Changing the package open for admission does not change the reader.
	other := thirdpartypatcher.DefinitionPayload{Root: definitionRoot, CanonicalLabel: "other", Files: definitionFixtureReading()}
	other.Files[2].Path = "fragments/labels/other.sh"
	f.service.SetDefinitionSourceForTest(other)
	scope := f.scopes(t, 1)[0]
	if err := f.report(t, scope, definitionFixtureReading()[:2]); err != nil {
		t.Fatal(err)
	}
	// Keep the sent publication intact. A reader that knows a different
	// fragment must not get even the common subset of this scope.
	f.service.SetDefinitionReaderForTest(other)
	if page := f.servedPage(t, router, ""); len(page.Scopes) != 0 {
		t.Fatal("served a scope with an unknown label")
	}
	if err := f.report(t, scope, definitionFixtureReading()); !errors.Is(err, pkgcatalogue.ErrReportingScope) {
		t.Fatalf("report under the withdrawn reader scope: %v", err)
	}
	f.shows(t, "the earlier mismatch remains evidence", f.attempt, pkgcatalogue.DefinitionFilesIncomplete, pkgcatalogue.EvidenceDigestSize)
}

// The mounted routes carry the published records in both directions, for the
// authenticated Mac's own current scope only.
func TestDefinitionFileRoutesServeTheScopeAndStoreAReading(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	router := f.appReportingRouter(t, reportingOrigin)
	if page := f.servedPage(t, router, ""); len(page.Scopes) != 0 || page.NextAfter != nil {
		t.Fatalf("a queued command already has a scope: %+v", page)
	}
	f.send(t)
	page := f.servedPage(t, router, "")
	if len(page.Scopes) != 1 || page.NextAfter != nil || page.Scopes[0].AttemptID != f.attempt.String() || !slices.Equal(page.Scopes[0].Paths, definitionFixturePaths) {
		t.Fatalf("served scopes = %+v, want the sent attempt's locations", page)
	}
	scope := page.Scopes[0]
	// The wire carries whole seconds: read in the first second after the send.
	observed, sent := f.databaseNow(t).Truncate(time.Second), f.databaseNow(t)
	for ; observed.Before(sent); observed = f.databaseNow(t).Truncate(time.Second) {
		time.Sleep(50 * time.Millisecond)
	}
	receipt := definitionfiles.DefinitionFileReceiptV1{SchemaID: definitionfiles.DefinitionFileReceiptSchemaIDV1, ProtocolVersion: definitionfiles.DefinitionFilesV1FormatVersion,
		ScopeID: scope.ScopeID, AttemptID: scope.AttemptID, ObservedAt: uint64(observed.Unix()), Files: []definitionfiles.DefinitionFileV1{}} // #nosec G115 -- the present.
	for _, file := range definitionFixtureReading() {
		receipt.Files = append(receipt.Files, definitionfiles.DefinitionFileV1{Path: file.Path, Size: uint64(file.Size), SHA256: file.SHA256}) // #nosec G115 -- a fixture file's length.
	}
	raw := appReportJSON(t, receipt)

	sendAppReporting(t, router, uuid.Nil, servedDefinitionScope, nil, http.StatusUnauthorized)
	sendAppReporting(t, router, uuid.Nil, servedDefinitionFiles, raw, http.StatusUnauthorized)
	sendAppReporting(t, router, f.device, servedDefinitionScope+"?after=bad", nil, http.StatusBadRequest)
	sendAppReporting(t, router, f.device, servedDefinitionFiles, []byte(`{}`), http.StatusBadRequest)
	_, other := f.silentMac(t, f.mac(t, 8191))
	sendAppReporting(t, router, other, servedDefinitionFiles, raw, http.StatusConflict)
	outside := receipt
	outside.Files = []definitionfiles.DefinitionFileV1{{Path: "fragments/labels/other.sh", SHA256: strings.Repeat("a", 64)}}
	sendAppReporting(t, router, f.device, servedDefinitionFiles, appReportJSON(t, outside), http.StatusConflict)
	if n := f.stored(t); n != 0 {
		t.Fatalf("refused receipts stored %d readings", n)
	}
	for range 2 { // An exact retry changes nothing.
		sendAppReporting(t, router, f.device, servedDefinitionFiles, raw, http.StatusNoContent)
	}
	if n := f.stored(t); n != 1 {
		t.Fatalf("stored readings = %d, want one", n)
	}
	f.shows(t, "a served receipt", f.attempt, pkgcatalogue.DefinitionFilesInstalled, pkgcatalogue.EvidenceDigestSize)
}

// Sixteen sent items that no longer have a scope still fill a page. The Mac
// must follow the cursor to reach the one that has.
func TestDefinitionFileScopePagesFollowSentItems(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	router := f.appReportingRouter(t, reportingOrigin)
	f.send(t)
	// Superseded sends, copied from the real one without their own consent.
	if err := store.WithTx(f.ctx, f.h.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		for n := range definitionfiles.DefinitionFilesV1ScopesPerPage {
			item := uuid.UUID{6: 0x40, 8: 0x80, 15: byte(n + 1)} // #nosec G115 -- at most one page.
			revision, binding, commandID, assignment := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			for _, statement := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO mdm_package_catalogue_revisions SELECT (jsonb_populate_record(r,jsonb_build_object('id',$2::uuid,'item_id',$3::uuid))).*
 FROM mdm_package_catalogue_revisions r JOIN third_party_patcher_definition_deliveries b ON b.definition_revision_id=r.id
 JOIN mdm_enterprise_application_deliveries d ON d.definition_delivery_id=b.id WHERE d.id=$1`, []any{f.attempt, revision, item}},
				{`INSERT INTO third_party_patcher_definition_deliveries SELECT (jsonb_populate_record(b,jsonb_build_object('id',$2::uuid,'definition_revision_id',$3::uuid,'patcher_assignment_id',$4::uuid))).*
 FROM third_party_patcher_definition_deliveries b JOIN mdm_enterprise_application_deliveries d ON d.definition_delivery_id=b.id WHERE d.id=$1`, []any{f.attempt, binding, revision, assignment}},
				{`INSERT INTO mdm_commands SELECT (jsonb_populate_record(c,jsonb_build_object('id',$2::uuid,'command_uuid',$2::uuid::text))).*
 FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid WHERE d.id=$1`, []any{f.attempt, commandID}},
				{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts)
 SELECT gen_random_uuid(),q.enrolment_id,$2::uuid,q.queue_position+$3::int,'acknowledged',q.sent_at,1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid WHERE d.id=$1`, []any{f.attempt, commandID, 1000 + n}},
				{`INSERT INTO mdm_enterprise_application_deliveries SELECT (jsonb_populate_record(d,jsonb_build_object('id',gen_random_uuid(),'command_uuid',$2::uuid::text,'definition_delivery_id',$3::uuid,'patcher_assignment_id',$4::uuid))).*
 FROM mdm_enterprise_application_deliveries d WHERE d.id=$1`, []any{f.attempt, commandID, binding, assignment}},
			} {
				if tag, err := tx.Exec(f.ctx, statement.sql, statement.args...); err != nil {
					return err
				} else if tag.RowsAffected() != 1 {
					return errors.New("the sent delivery was not copied")
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	first := f.servedPage(t, router, "")
	if len(first.Scopes) != 0 || first.NextAfter == nil {
		t.Fatalf("first page = %+v, want no scopes and a continuation", first)
	}
	second := f.servedPage(t, router, "?after="+*first.NextAfter)
	if len(second.Scopes) != 1 || second.Scopes[0].AttemptID != f.attempt.String() || second.NextAfter != nil {
		t.Fatalf("second page = %+v, want the current attempt and no continuation", second)
	}
}

// The two families keep one row for each item. Even a rollout grant that names
// the definitions item must not replace its scope with an app scope.
func TestAppAndDefinitionScopesCannotReplaceEachOther(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	router := f.appReportingRouter(t, reportingOrigin)
	f.send(t)
	scope := f.scopes(t, 1)[0]
	f.service.SetPatcherReportingAuthority(func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) ([]pkgcatalogue.PatcherReportingGrant, error) {
		return []pkgcatalogue.PatcherReportingGrant{{ItemID: scope.ItemID, Epoch: uuid.New(), BundleIdentifier: "com.example.definitions", Release: "4.1.0-160", Label: "example", TargetVersion: "1.2.3"}}, nil
	})
	getAppScopes(t, router, f.device, 0)
	if again := f.scopes(t, 1)[0]; again.ScopeID != scope.ScopeID {
		t.Fatal("reading the app scopes replaced the definition file scope")
	}
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, scope.ItemID, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: f.enrolment.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved}); err == nil {
		t.Fatal("a definitions item took a standing assignment")
	}
}
