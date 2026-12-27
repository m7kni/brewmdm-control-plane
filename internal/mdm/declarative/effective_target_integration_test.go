package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// The stored manifest is an evaluation of the target as it was. A target that
// moved without a declaration write or a status report (here the rows a command
// reply or a supervision change leaves behind) is re-evaluated before either
// manifest read answers, and by the per-declaration read on its own.
func TestServedManifestIsReevaluatedWhenTheTargetMoves(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	exec := func(query string, arguments ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, query, arguments...); err != nil {
			t.Fatal(err)
		}
	}
	setOS := func(version any) {
		t.Helper()
		exec(`UPDATE mdm_devices SET os_version=$1 WHERE device_channel_id='declarative-engine'`, version)
	}
	setOS("27.2")
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed","com.apple.configuration.package"]}}}'::jsonb WHERE id=$1`, enrolmentID)
	seedCapabilityReport(ctx, t, harness, enrolmentID)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	const identifier = "com.example.managed"
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: managedAppType, Identifier: identifier,
		// AppConfig starts at macOS 27.0 inside a type that starts at 26.0.
		Payload: []byte(`{"BundleID":"com.example.app","InstallBehavior":{"License":{"Assignment":"Device"}},"AppConfig":{"DataAssetReference":"com.example.data"}}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err != nil {
		t.Fatal(err)
	}
	token := func() string {
		t.Helper()
		response, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointTokens, nil))
		var body struct {
			SyncTokens struct{ DeclarationsToken string }
		}
		if err != nil || json.Unmarshal(response.Body, &body) != nil {
			t.Fatalf("tokens = %s, %v", response.Body, err)
		}
		return body.SyncTokens.DeclarationsToken
	}
	listed := func() bool {
		t.Helper()
		response, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointDeclarationItems, nil))
		var manifest Manifest
		if err != nil || json.Unmarshal(response.Body, &manifest) != nil {
			t.Fatalf("declaration-items = %s, %v", response.Body, err)
		}
		return len(manifest.Declarations.Configurations) == 1
	}
	fetch := func() error {
		t.Helper()
		_, err := engine.Serve(ctx, declarativeRequest(enrolmentID, "declaration/configuration/"+identifier, nil))
		return err
	}
	served := token()
	if !listed() || fetch() != nil {
		t.Fatal("an eligible declaration was not served")
	}

	// Each read decides on its own, in any order, after each change.
	for _, change := range []struct {
		name           string
		move, moveBack func()
	}{
		{"operating system", func() { setOS("26.4") }, func() { setOS("27.2") }},
		{"supervision", func() { exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, enrolmentID) }, func() { exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolmentID) }},
	} {
		change.move()
		if err := fetch(); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("%s: withheld fetch error = %v, want ErrDeclarationNotFound", change.name, err)
		}
		if token() == served {
			t.Fatalf("%s: the token did not change with the effective contents", change.name)
		}
		if listed() {
			t.Fatalf("%s: declaration-items lists a withheld declaration", change.name)
		}
		change.moveBack()
		if !listed() {
			t.Fatalf("%s: declaration-items omits an eligible declaration", change.name)
		}
		if token() != served {
			t.Fatalf("%s: the same contents produced another token", change.name)
		}
		if err := fetch(); err != nil {
			t.Fatalf("%s: eligible fetch error = %v", change.name, err)
		}
	}

	// With no OS version there is nothing to judge against: the last evaluated
	// manifest stands, for exactly the revisions it lists.
	setOS(nil)
	if token() != served || !listed() || fetch() != nil {
		t.Fatal("a missing observation changed what the device is served")
	}
	unlisted := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", managedAppType, "com.example.unlisted", []byte(`{"BundleID":"com.example.other"}`))
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), unlisted, enrolmentID)
	if _, err := engine.Serve(ctx, declarativeRequest(enrolmentID, "declaration/configuration/com.example.unlisted", nil)); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("unlisted fetch error = %v, want ErrDeclarationNotFound", err)
	}
}

const withheldIdentifier = "com.example.managed"

// movedTarget is an enrolment whose stored manifest lists a declaration its
// target no longer supports: the next read has to withhold it.
type movedTarget struct {
	harness *testdb.Harness
	engine  *PostgresEngine
	id      uuid.UUID
	// stored is the manifest the last evaluation left behind.
	stored storedManifest
}

func newMovedTarget(ctx context.Context, t *testing.T) movedTarget {
	t.Helper()
	harness := startDeclarativeEngineHarness(t)
	moved := movedTarget{harness: harness, engine: NewPostgresEngine(harness.ApplicationPool(), false), id: seedDeclarativeEngineEnrolment(ctx, t, harness)}
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id='declarative-engine'`)
	moved.exec(ctx, t, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"]}}}'::jsonb WHERE id=$1`, moved.id)
	seedCapabilityReport(ctx, t, harness, moved.id)
	if _, err := moved.engine.Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: managedAppType, Identifier: withheldIdentifier,
		// AppConfig starts at macOS 27.0 inside a type that starts at 26.0.
		Payload: []byte(`{"BundleID":"com.example.app","InstallBehavior":{"License":{"Assignment":"Device"}},"AppConfig":{"DataAssetReference":"com.example.data"}}`), EnrolmentIDs: []uuid.UUID{moved.id},
	}); err != nil {
		t.Fatal(err)
	}
	if err := moved.engine.Enable(ctx, moved.id, "test"); err != nil {
		t.Fatal(err)
	}
	moved.stored = moved.read(ctx, t)
	if !moved.lists(t, moved.stored) {
		t.Fatalf("fixture manifest omits %s: %s", withheldIdentifier, moved.stored.manifest)
	}
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id='declarative-engine'`)
	return moved
}

func (moved movedTarget) exec(ctx context.Context, t *testing.T, query string, arguments ...any) {
	t.Helper()
	if _, err := moved.harness.MigrationPool().Exec(ctx, query, arguments...); err != nil {
		t.Fatal(err)
	}
}

// read returns the stored row itself, with no evaluation.
func (moved movedTarget) read(ctx context.Context, t *testing.T) storedManifest {
	t.Helper()
	var stored storedManifest
	if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest,manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, moved.id).Scan(&stored.declarationsToken, &stored.manifest, &stored.generation); err != nil {
		t.Fatal(err)
	}
	return stored
}

func (movedTarget) lists(t *testing.T, stored storedManifest) bool {
	t.Helper()
	var manifest Manifest
	if err := json.Unmarshal(stored.manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, item := range manifest.Declarations.Configurations {
		if item.Identifier == withheldIdentifier {
			return true
		}
	}
	return false
}

// hold takes the enrolment's target mutation scope in another transaction.
func (moved movedTarget) hold(ctx context.Context, t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := moved.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{moved.id}}); err != nil {
		t.Fatal(err)
	}
	return tx
}

// The tokens read refreshes the stored manifest, so it can meet the same
// serialization failure as an items read, and is retried whole like one.
func TestTokensReadRetriesASerializationFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := newMovedTarget(ctx, t)
	// Sequence increments survive rollback, so each attempt is counted.
	moved.exec(ctx, t, `
CREATE SEQUENCE test_refresh_attempts;
CREATE FUNCTION test_fail_refresh() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  IF nextval('test_refresh_attempts') = 1 THEN
    RAISE EXCEPTION 'injected refresh conflict' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER test_refresh BEFORE UPDATE ON mdm_enrolment_declaration_manifests
FOR EACH ROW EXECUTE FUNCTION test_fail_refresh();`)
	manifest, err := moved.engine.manifest(ctx, moved.id, false)
	if err != nil {
		t.Fatalf("tokens read error = %v, want the retried attempt", err)
	}
	if moved.lists(t, manifest) || manifest.declarationsToken == moved.stored.declarationsToken {
		t.Fatalf("tokens read returned the manifest of the aborted attempt: %s", manifest.manifest)
	}
	var attempts int
	if err := moved.harness.MigrationPool().QueryRow(ctx, `SELECT last_value FROM test_refresh_attempts`).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatalf("attempts = %d, %v; want 2", attempts, err)
	}
}

// A tokens read writes the manifest only as the target's mutator.
func TestTokensReadRefreshesUnderTheTargetScope(t *testing.T) {
	t.Parallel()
	// The deadline bounds the reads under the held scope, not the fixture, which
	// in a package's first test also starts the database.
	moved := newMovedTarget(context.Background(), t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	holder := moved.hold(ctx, t)
	done := make(chan error, 1)
	var manifest storedManifest
	go func() {
		var err error
		manifest, err = moved.engine.manifest(ctx, moved.id, false)
		done <- err
	}()
	waitMutationLock(ctx, t, moved.harness, done, "%pg_advisory_xact_lock%")
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if moved.lists(t, manifest) {
		t.Fatalf("tokens read after the scope was released returned %s", manifest.manifest)
	}
}

// A mutator that keeps the scope cannot hold a tokens read open: past the same
// bound as status ingest it answers from the stored manifest without rewriting it.
func TestTokensReadFallsBackToTheStoredManifest(t *testing.T) {
	t.Parallel()
	// The deadline bounds the reads under the held scope, not the fixture, which
	// in a package's first test also starts the database.
	moved := newMovedTarget(context.Background(), t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	moved.seedCapabilityCursor(ctx, t)
	holder := moved.hold(ctx, t)
	manifest, err := moved.engine.manifest(ctx, moved.id, false)
	if err != nil {
		t.Fatalf("tokens read under a held scope = %v, want the stored manifest", err)
	}
	if manifest.declarationsToken != moved.stored.declarationsToken || manifest.generation != moved.stored.generation {
		t.Fatalf("tokens read returned %s generation %d, want stored %s generation %d", manifest.declarationsToken, manifest.generation, moved.stored.declarationsToken, moved.stored.generation)
	}
	if stored := moved.read(ctx, t); stored.declarationsToken != moved.stored.declarationsToken || stored.generation != moved.stored.generation {
		t.Fatal("a read that could not take the scope rewrote the manifest")
	}
	if !moved.missed(ctx, t) {
		t.Fatal("fallback answered without recording the stale answer")
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if manifest, err = moved.engine.manifest(ctx, moved.id, false); err != nil || moved.lists(t, manifest) {
		t.Fatalf("tokens read after the scope was released = %s, %v", manifest.manifest, err)
	}
}

// An unknown type beside the last eligible row does not keep that row served
// once its target stops supporting it.
func TestUnknownTypeDoesNotKeepAWithheldDeclarationServed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := newMovedTarget(ctx, t)
	unknown := insertUnvalidatedDeclaration(ctx, t, moved.harness, "configuration", "com.apple.configuration.example.unknown", "com.example.unknown", []byte(`{}`))
	moved.exec(ctx, t, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), unknown, moved.id)
	if _, err := moved.engine.Serve(ctx, declarativeRequest(moved.id, "declaration/configuration/"+withheldIdentifier, nil)); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("withheld fetch error = %v, want ErrDeclarationNotFound", err)
	}
	manifest, err := moved.engine.manifest(ctx, moved.id, true)
	if err != nil || moved.lists(t, manifest) {
		t.Fatalf("declaration-items = %s, %v; want the withheld declaration gone", manifest.manifest, err)
	}
}

// Without a capability report of the current authentication generation nothing
// is known about the client: the last evaluated manifest stands, for exactly
// the revisions it lists.
func TestReadsKeepTheManifestWhileCapabilitiesAreUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := newMovedTarget(ctx, t)
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='27.2', authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`)
	for _, served := range []bool{false, true} {
		manifest, err := moved.engine.manifest(ctx, moved.id, served)
		if err != nil || manifest.declarationsToken != moved.stored.declarationsToken || manifest.generation != moved.stored.generation {
			t.Fatalf("served=%v manifest = %s generation %d, %v; want it unchanged", served, manifest.declarationsToken, manifest.generation, err)
		}
	}
	fetch := func(identifier string) error {
		_, err := moved.engine.Serve(ctx, declarativeRequest(moved.id, "declaration/configuration/"+identifier, nil))
		return err
	}
	if err := fetch(withheldIdentifier); err != nil {
		t.Fatalf("listed fetch error = %v", err)
	}
	// Apple's support rules need no report: below the floor of a key the listed
	// revision is withheld, and the manifest and the other listings stay.
	for _, version := range []string{"26.4", "25.0"} {
		moved.exec(ctx, t, `UPDATE mdm_devices SET os_version=$1 WHERE device_channel_id='declarative-engine'`, version)
		if err := fetch(withheldIdentifier); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("fetch on %s error = %v, want ErrDeclarationNotFound", version, err)
		}
		if stored := moved.read(ctx, t); stored.generation != moved.stored.generation {
			t.Fatalf("a fetch on %s rewrote the manifest", version)
		}
	}
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id='declarative-engine'`)
	if err := fetch(withheldIdentifier); err != nil {
		t.Fatalf("listed fetch on a supported version error = %v", err)
	}
	unlisted := insertUnvalidatedDeclaration(ctx, t, moved.harness, "configuration", managedAppType, "com.example.unlisted", []byte(`{"BundleID":"com.example.other"}`))
	moved.exec(ctx, t, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), unlisted, moved.id)
	if err := fetch("com.example.unlisted"); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("unlisted fetch error = %v, want ErrDeclarationNotFound", err)
	}
	// A revision the manifest does not list is not the one the device was told
	// about, and the old one is gone.
	moved.exec(ctx, t, `WITH revision AS (
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token)
SELECT gen_random_uuid(),id,'{"BundleID":"com.example.app"}'::jsonb,decode(repeat('00',32),'hex'),'' FROM mdm_declarations WHERE identifier=$1 RETURNING id,declaration_id)
UPDATE mdm_declarations declaration SET current_revision_id=revision.id FROM revision WHERE declaration.id=revision.declaration_id`, withheldIdentifier)
	if err := fetch(withheldIdentifier); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("unlisted revision fetch error = %v, want ErrDeclarationNotFound", err)
	}
}

// The other half of a route chain is judged by the same rules while capabilities
// are unknown, and the listing still bounds what is served.
func TestDeclarationFetchJudgesTheChainWhileCapabilitiesAreUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := newMovedTarget(ctx, t)
	identifier := statusSubscriptionPrefix + moved.id.String()
	activation := identifier + ".activation"
	assign := func(class, kind, identifier, payload string) {
		moved.exec(ctx, t, `WITH declaration AS (
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES(gen_random_uuid(),$1,$2,$3,'status_subscription') RETURNING id), assigned AS (
INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) SELECT gen_random_uuid(),id,$4 FROM declaration)
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) SELECT gen_random_uuid(),id,$5::jsonb,decode(repeat('00',32),'hex'),'' FROM declaration`, class, kind, identifier, moved.id, payload)
		moved.exec(ctx, t, `UPDATE mdm_declarations declaration SET current_revision_id=revision.id FROM mdm_declaration_revisions revision WHERE revision.declaration_id=declaration.id AND declaration.identifier=$1`, identifier)
	}
	assign("configuration", statusSubscriptionType, identifier, `{"StatusItems":[{"Name":"device.operating-system.version"}]}`)
	assign("activation", "com.apple.activation.simple", activation, `{"StandardConfigurations":["`+identifier+`"]}`)
	moved.exec(ctx, t, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, moved.id, subscriptionCapabilities)
	seedCapabilityReport(ctx, t, moved.harness, moved.id)
	if _, err := moved.engine.manifest(ctx, moved.id, true); err != nil {
		t.Fatal(err)
	}
	moved.exec(ctx, t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`)
	fetch := func(class, identifier string) error {
		_, err := moved.engine.Serve(ctx, declarativeRequest(moved.id, "declaration/"+class+"/"+identifier, nil))
		return err
	}
	if err := errors.Join(fetch("configuration", identifier), fetch("activation", activation)); err != nil {
		t.Fatalf("listed chain fetch error = %v", err)
	}
	moved.exec(ctx, t, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=(SELECT id FROM mdm_declarations WHERE identifier=$1)`, activation)
	if err := fetch("configuration", identifier); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("half a chain: fetch error = %v, want ErrDeclarationNotFound", err)
	}
}

// The sweep has nothing to act on before the first capability report of the
// authentication generation: it leaves the manifest, the subscription pair and
// so every read as they were, and evaluates again after the report.
func TestSweepKeepsTheManifestWhileCapabilitiesAreUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := newMovedTarget(ctx, t)
	engine := moved.engine.WithStatusSubscriptionsEnabled(true)
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id='declarative-engine'`)
	moved.exec(ctx, t, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed","com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}'::jsonb WHERE id=$1`, moved.id)
	seedCapabilityReport(ctx, t, moved.harness, moved.id)
	sweep := func() {
		t.Helper()
		if err := engine.ReconcileStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
	}
	sweep()
	before := moved.read(ctx, t)
	if !moved.lists(t, before) || !strings.Contains(string(before.manifest), statusSubscriptionPrefix+moved.id.String()+".activation") {
		t.Fatalf("fixture manifest = %s", before.manifest)
	}
	moved.exec(ctx, t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`)
	for range 2 {
		sweep()
		if after := moved.read(ctx, t); after.declarationsToken != before.declarationsToken || after.generation != before.generation {
			t.Fatalf("sweep before the first report stored %s, want %s", after.manifest, before.manifest)
		}
		for _, endpoint := range []string{"declaration/configuration/" + withheldIdentifier, "declaration/configuration/" + statusSubscriptionPrefix + moved.id.String()} {
			if _, err := engine.Serve(ctx, declarativeRequest(moved.id, endpoint, nil)); err != nil {
				t.Fatalf("%s after the sweep error = %v", endpoint, err)
			}
		}
	}
	// An enrolment with nothing evaluated has nothing to keep.
	moved.exec(ctx, t, `DELETE FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, moved.id)
	sweep()
	if empty := moved.read(ctx, t); moved.lists(t, empty) {
		t.Fatalf("a first evaluation without capabilities admitted %s", empty.manifest)
	}
	seedCapabilityReport(ctx, t, moved.harness, moved.id)
	sweep()
	if reported := moved.read(ctx, t); reported.declarationsToken != before.declarationsToken {
		t.Fatalf("sweep after the report stored %s, want %s", reported.manifest, before.manifest)
	}
}

// seedCapabilityCursor supplies the ingest cursor for the existing capability
// report and fact. It does not open any sync debt.
func (moved movedTarget) seedCapabilityCursor(ctx context.Context, t *testing.T) {
	t.Helper()
	tag, err := moved.harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,model_target_error_paths,authentication_generation) SELECT fact.enrolment_id,fact.report_id,fact.observed_at,ARRAY[]::text[],report.authentication_generation FROM mdm_declaration_status_facts fact JOIN mdm_declaration_status_reports report ON report.id=fact.report_id WHERE fact.enrolment_id=$1 AND fact.path='management.client-capabilities'`, moved.id)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("seed the existing capability report cursor: %v", err)
	}
}

// staleTokens is a moved target whose device was answered from the stored
// manifest, because a mutator kept the scope.
func staleTokens(ctx context.Context, t *testing.T) movedTarget {
	t.Helper()
	moved := newMovedTarget(ctx, t)
	moved.engine.WithStatusSubscriptionsEnabled(true)
	moved.seedCapabilityCursor(ctx, t)
	holder := moved.hold(ctx, t)
	// A holder that has evaluated the manifest itself does not stop the record.
	if err := recomputeManifest(ctx, mdmdb.New(holder), pgconv.ZeroToNullUUID(moved.id), true); err != nil {
		t.Fatal(err)
	}
	manifest, err := moved.engine.manifest(ctx, moved.id, false)
	if err != nil || manifest.declarationsToken != moved.stored.declarationsToken {
		t.Fatalf("tokens read under a held scope = %s, %v; want the stored token", manifest.declarationsToken, err)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !moved.missed(ctx, t) {
		t.Fatal("a stale answer was not recorded")
	}
	return moved
}

func (moved movedTarget) missed(ctx context.Context, t *testing.T) bool {
	t.Helper()
	var missed bool
	if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at IS NOT NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, moved.id).Scan(&missed); err != nil {
		t.Fatal(err)
	}
	return missed
}

// requireSyncs checks the queued synchronisations: each carries the stored
// token and the device has a wake for them.
func (moved movedTarget) requireSyncs(ctx context.Context, t *testing.T, want int) {
	t.Helper()
	rows, err := moved.harness.ApplicationPool().Query(ctx, `SELECT command.raw_payload FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1 AND queue.state='queued' AND command.request_type='DeclarativeManagement'`, moved.id)
	if err != nil {
		t.Fatal(err)
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil || len(payloads) != want {
		t.Fatalf("queued synchronisations = %d, %v; want %d", len(payloads), err, want)
	}
	token := moved.read(ctx, t).declarationsToken
	for _, payload := range payloads {
		var command struct {
			Command struct{ Data []byte }
		}
		var data struct {
			SyncTokens struct{ DeclarationsToken string }
		}
		if err := plist.Unmarshal(payload, &command); err != nil || json.Unmarshal(command.Command.Data, &data) != nil || data.SyncTokens.DeclarationsToken != token {
			t.Fatalf("synchronisation carries %s, want the stored token %s: %v", command.Command.Data, token, err)
		}
	}
	var woken bool
	if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=$1)`, moved.id).Scan(&woken); err != nil || woken != (want > 0) {
		t.Fatalf("device woken = %v, %v", woken, err)
	}
}

// A device told the old token has no reason to ask again, so the sweep that
// evaluates the manifest for it also asks it to synchronise, once.
func TestStaleTokensReadIsFollowedByARefresh(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := staleTokens(ctx, t)
	var kind string
	if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT diagnostic.kind FROM mdm_declarative_manifest_diagnostics diagnostic JOIN mdm_declaration_status_ingest ingest USING (enrolment_id, authentication_generation) WHERE diagnostic.enrolment_id=$1 AND diagnostic.marked_at=ingest.manifest_recompute_failed_at`, moved.id).Scan(&kind); err != nil || kind != "stale-answer" {
		t.Fatalf("stale answer diagnostic=%q err=%v", kind, err)
	}
	moved.requireSyncs(ctx, t, 0)
	for range 2 {
		if err := moved.engine.ReconcileStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		if stored := moved.read(ctx, t); moved.lists(t, stored) || moved.missed(ctx, t) {
			t.Fatalf("sweep after a stale answer stored %s, still recorded = %v", stored.manifest, moved.missed(ctx, t))
		}
		moved.requireSyncs(ctx, t, 1)
	}
	if manifest, err := moved.engine.manifest(ctx, moved.id, false); err != nil || manifest.declarationsToken == moved.stored.declarationsToken {
		t.Fatalf("tokens read of the synchronisation = %s, %v; want a new token", manifest.declarationsToken, err)
	}
}

func TestAutomaticSyncAcknowledgementCoversOnlyItsManifestToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := staleTokens(ctx, t)
	sweep := func() string {
		t.Helper()
		if err := moved.engine.ReconcileStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		return moved.read(ctx, t).declarationsToken
	}
	a := sweep()
	queue := mdmcommand.NewPostgresQueue(moved.harness.ApplicationPool())
	first, err := queue.ReportAndNext(ctx, moved.id, mdmcommand.Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.RequestType != "DeclarativeManagement" {
		t.Fatalf("poll did not offer the first automatic sync: %+v %v", first, err)
	}
	if _, err := queue.ReportAndNext(ctx, moved.id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	assertAcknowledged := func() {
		t.Helper()
		var acknowledged bool
		if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT queue.state='acknowledged' AND result.status='Acknowledged'
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
JOIN mdm_command_results result ON result.queue_id=queue.id WHERE queue.enrolment_id=$1 AND command.command_uuid=$2`, moved.id, first.Command.UUID).Scan(&acknowledged); err != nil || !acknowledged {
			t.Fatalf("the first command did not retain its acknowledged result: %t %v", acknowledged, err)
		}
	}
	assertAcknowledged()
	// A was acknowledged, but the sweep has not yet tested whether it covers
	// the current manifest. Evaluate a different target before that happens.
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id='declarative-engine'`)
	b := sweep()
	if b == a {
		t.Fatal("target change did not produce a different committed token")
	}
	moved.requireSyncs(ctx, t, 1)
	assertAcknowledged()
	second, err := queue.ReportAndNext(ctx, moved.id, mdmcommand.Result{Status: "Idle"})
	if err != nil || second.Command == nil || second.Command.RequestType != "DeclarativeManagement" || second.Command.UUID == first.Command.UUID {
		t.Fatalf("poll did not offer the replacement sync: %+v %v", second, err)
	}
	if _, err := queue.ReportAndNext(ctx, moved.id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: second.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	requireNoPendingCommand := func() {
		t.Helper()
		var queued int
		if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state IN ('queued','in_flight')`, moved.id).Scan(&queued); err != nil || queued != 0 {
			t.Fatalf("settled duty queued %d more commands: %v", queued, err)
		}
	}
	if got := sweep(); got != b {
		t.Fatal("unchanged target changed the acknowledged token")
	}
	requireNoPendingCommand()
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id='declarative-engine'`)
	if got := sweep(); got != a {
		t.Fatal("fixture did not return to A after the duty settled")
	}
	requireNoPendingCommand()
}

func TestAutomaticSyncReusesNotNowAfterManifestReturnsToPriorToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := staleTokens(ctx, t)
	sweep := func() string {
		t.Helper()
		if err := moved.engine.ReconcileStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		return moved.read(ctx, t).declarationsToken
	}
	a := sweep()
	queue := mdmcommand.NewPostgresQueue(moved.harness.ApplicationPool(), nil)
	first, err := queue.ReportAndNext(ctx, moved.id, mdmcommand.Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.RequestType != "DeclarativeManagement" {
		t.Fatalf("poll did not offer A: %+v %v", first, err)
	}
	if _, err := queue.ReportAndNext(ctx, moved.id, mdmcommand.Result{Status: "NotNow", CommandUUID: first.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	var requeued bool
	if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT queue.state='queued' AND queue.attempts>0 AND result.status='NotNow'
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
JOIN mdm_command_results result ON result.queue_id=queue.id WHERE queue.enrolment_id=$1 AND command.command_uuid=$2`, moved.id, first.Command.UUID).Scan(&requeued); err != nil || !requeued {
		t.Fatalf("fixture did not retain a retryable NotNow: %t %v", requeued, err)
	}
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id='declarative-engine'`)
	if b := sweep(); b == a {
		t.Fatal("fixture did not produce a different token")
	}
	moved.exec(ctx, t, `UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id='declarative-engine'`)
	if got := sweep(); got != a {
		t.Fatal("fixture did not return to A")
	}
	moved.requireSyncs(ctx, t, 1)
	var commandUUID string
	if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT command.command_uuid FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1 AND queue.state='queued' AND command.request_type='DeclarativeManagement'`, moved.id).Scan(&commandUUID); err != nil || commandUUID != first.Command.UUID {
		t.Fatalf("A did not reuse its NotNow command: %s %v", commandUUID, err)
	}
}

// A device that reads the refreshed manifest itself needs no command.
func TestDeviceReadSettlesAStaleTokensRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	moved := staleTokens(ctx, t)
	if manifest, err := moved.engine.manifest(ctx, moved.id, false); err != nil || moved.lists(t, manifest) {
		t.Fatalf("tokens read = %s, %v", manifest.manifest, err)
	}
	if moved.missed(ctx, t) {
		t.Fatal("a refreshed read left the record")
	}
	if err := moved.engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	moved.requireSyncs(ctx, t, 0)
}

// A write that evaluates the manifest first does not lose the refresh, and an
// evaluation in status ingestion, which queues no command, leaves it to the sweep.
func TestOtherEvaluationsKeepAStaleTokensReadOwed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("write", func(t *testing.T) {
		moved := staleTokens(ctx, t)
		var declaration uuid.UUID
		if err := moved.harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1`, withheldIdentifier).Scan(&declaration); err != nil {
			t.Fatal(err)
		}
		if err := moved.engine.Unassign(ctx, declaration, moved.id); err != nil {
			t.Fatal(err)
		}
		moved.requireSyncs(ctx, t, 1)
	})
	t.Run("status report", func(t *testing.T) {
		moved := staleTokens(ctx, t)
		if err := serveStatus(ctx, t, moved.engine, moved.id, `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		if moved.lists(t, moved.read(ctx, t)) || !moved.missed(ctx, t) {
			t.Fatal("status report did not evaluate the manifest, or settled the record")
		}
		moved.requireSyncs(ctx, t, 0)
		if err := moved.engine.ReconcileStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		moved.requireSyncs(ctx, t, 1)
	})
	t.Run("later authentication generation", func(t *testing.T) {
		moved := staleTokens(ctx, t)
		moved.exec(ctx, t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`)
		seedCapabilityReport(ctx, t, moved.harness, moved.id)
		if err := moved.engine.ReconcileStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		// The answer was given to the enrolment before this one.
		moved.requireSyncs(ctx, t, 0)
	})
	t.Run("channel that takes no command", func(t *testing.T) {
		moved := staleTokens(ctx, t)
		moved.exec(ctx, t, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, moved.id)
		tx := moved.hold(ctx, t)
		if err := recomputeManifest(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(moved.id), true); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		moved.requireSyncs(ctx, t, 0)
	})
}

// A stale answer that cannot be recorded is not given: the device retries a
// failed read, and would never repeat a successful one.
func TestUnrecordedStaleTokensReadFails(t *testing.T) {
	t.Parallel()
	// The deadline bounds the reads under the held scope, not the fixture, which
	// in a package's first test also starts the database.
	moved := staleTokens(context.Background(), t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	holder := moved.hold(ctx, t)
	if _, err := holder.Exec(ctx, `SELECT 1 FROM mdm_declaration_status_ingest WHERE enrolment_id=$1 FOR UPDATE`, moved.id); err != nil {
		t.Fatal(err)
	}
	var postgresErr *pgconn.PgError
	if _, err := moved.engine.manifest(ctx, moved.id, false); !errors.As(err, &postgresErr) || postgresErr.Code != lockNotAvailable {
		t.Fatalf("tokens read error = %v, want the lock timeout", err)
	}
}

// wholeSetReads counts the reads of every assigned declaration.
type wholeSetReads struct{ atomic.Int64 }

func (count *wholeSetReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "-- name: GetMDMDeclarativeManifest :many") {
		count.Add(1)
	}
	return ctx
}

func (*wholeSetReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A single declaration is judged with the other half of its route chain, not
// with the rest of the assignments.
func TestDeclarationFetchJudgesTheWholeChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeclarativeEngineHarness(t)
	id := seedDeclarativeEngineEnrolment(ctx, t, harness)
	exec := func(query string, arguments ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, query, arguments...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy","com.apple.configuration.package","com.apple.configuration.management.status-subscriptions"]}}}'::jsonb WHERE id=$1`, id)
	seedCapabilityReport(ctx, t, harness, id)
	var evaluations wholeSetReads
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = &evaluations
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engine := NewPostgresEngine(pool, false)
	if err := engine.Enable(ctx, id, "test"); err != nil {
		t.Fatal(err)
	}
	evaluations.Store(0)
	fetch := func(class, identifier string) error {
		_, err := engine.Serve(ctx, declarativeRequest(id, "declaration/"+class+"/"+identifier, nil))
		return err
	}
	// A route's declarations are admitted only under that route's origin.
	insert := func(origin, class, kind, identifier, payload string) uuid.UUID {
		t.Helper()
		declaration := uuid.New()
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,$2,$3,$4,$5)`, declaration, class, kind, identifier, origin)
		exec(`WITH revision AS (
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) VALUES(gen_random_uuid(),$1,$2::jsonb,decode(repeat('00',32),'hex'),'') RETURNING id)
UPDATE mdm_declarations SET current_revision_id=revision.id FROM revision WHERE mdm_declarations.id=$1`, declaration, payload)
		return declaration
	}
	assign := func(declaration uuid.UUID) {
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declaration, id)
	}
	for _, chain := range []struct{ origin, kind, identifier string }{
		{"profile_route", "com.apple.configuration.legacy", "com.brewmdm.profile.chain"},
		{"agent_package", "com.apple.configuration.package", agentPackagePrefix + "chain"},
		{"status_subscription", statusSubscriptionType, statusSubscriptionPrefix + uuid.NewString()},
	} {
		configuration := insert(chain.origin, "configuration", chain.kind, chain.identifier, `{}`)
		activation := insert(chain.origin, "activation", "com.apple.activation.simple", chain.identifier+".activation", `{"StandardConfigurations":["`+chain.identifier+`"]}`)
		assign(configuration)
		if err := fetch("configuration", chain.identifier); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("%s without its activation: fetch error = %v, want ErrDeclarationNotFound", chain.kind, err)
		}
		assign(activation)
		if err := fetch("configuration", chain.identifier); err != nil {
			t.Fatalf("%s: fetch error = %v", chain.kind, err)
		}
		if err := fetch("activation", chain.identifier+".activation"); err != nil {
			t.Fatalf("%s activation: fetch error = %v", chain.kind, err)
		}
		if count := evaluations.Swap(0); count != 1 {
			t.Fatalf("%s: the whole set was evaluated %d times, want once for the withheld fetch and never for a served one", chain.kind, count)
		}
		exec(`DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1`, configuration)
		if err := fetch("activation", chain.identifier+".activation"); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("%s activation without its configuration: fetch error = %v, want ErrDeclarationNotFound", chain.kind, err)
		}
		evaluations.Store(0)
	}
}
