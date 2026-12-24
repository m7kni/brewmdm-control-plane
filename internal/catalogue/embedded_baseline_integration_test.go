package catalogue

import (
	"context"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex/embedded"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func embeddedTestRegistry(t *testing.T, sourceAsOf time.Time, extra ...availabilityindex.Entry) *availabilityindex.Registry {
	t.Helper()
	limits, err := adminapi.AvailabilityIndexLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	entries := []availabilityindex.Entry{
		{Kind: availabilityindex.KindFormula, Identity: "homebrew/core/jq", KnownMask: 0b0011, BottleMask: 0b0001},
		{Kind: availabilityindex.KindFormula, Identity: "wget", KnownMask: 0b0001, BottleMask: 0b0001},
		{Kind: availabilityindex.KindCask, Identity: "firefox", KnownMask: 0b1111, BottleMask: 0, HardRefusedMask: 0b1100},
		{Kind: availabilityindex.KindFormula, Identity: "two/parts", KnownMask: 0b0001},
	}
	payload, err := availabilityindex.Encode(availabilityindex.Source{
		BuiltAt: sourceAsOf, SourceAsOf: sourceAsOf, GeneratorVersion: "test-1", Entries: append(entries, extra...),
	}, limits)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := availabilityindex.Parse(payload, limits)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func embeddedSnapshotCount(ctx context.Context, t *testing.T, harness *testdb.Harness) int {
	t.Helper()
	var count int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_baseline_snapshots`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestEmbeddedRegistryPublishesBaseline(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	registry := embeddedTestRegistry(t, now.Add(-24*time.Hour))
	published, err := service.PublishEmbeddedRegistry(ctx, registry, now)
	if err != nil || published.Outcome != EmbeddedBaselinePublished || published.State != availabilityindex.StateCurrent || published.Skipped != 1 {
		t.Fatalf("publish = %+v, %v", published, err)
	}

	// AC1: the active baseline row is the one carrying the registry digest, read from the tables
	// rather than from the service's own return value.
	var storedDigest []byte
	var storedFormat, storedState string
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT snapshot.payload_digest, snapshot.generator_format, snapshot.freshness_state
		FROM catalogue_availability_baseline_state AS state
		JOIN catalogue_availability_baseline_snapshots AS snapshot ON snapshot.id = state.current_snapshot_id`).Scan(&storedDigest, &storedFormat, &storedState); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(storedDigest) != registry.Digest() || storedFormat != EmbeddedBaselineGeneratorFormat || storedState != "fresh" {
		t.Fatalf("active baseline digest=%x format=%s state=%s, want registry %s", storedDigest, storedFormat, storedState, registry.Digest())
	}

	// Authoring reads the published cells; an unknown cell and an absent identity read unknown.
	bottle, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64")
	if err != nil || bottle.Status != AvailabilityBottle || bottle.BottleTag != nil {
		t.Fatalf("jq macos/arm64 = %+v, %v", bottle, err)
	}
	if got, _ := service.Authoring(ctx, "formula", "homebrew/core/jq", "linux", "arm64"); got.Status != AvailabilityUnknown {
		t.Fatalf("jq linux/arm64 = %+v, want unknown", got)
	}
	if got, _ := service.Authoring(ctx, "formula", "homebrew/core/wget", "macos", "arm64"); got.Status != AvailabilityBottle {
		t.Fatalf("bare formula wget = %+v, want homebrew/core/wget bottle", got)
	}
	if got, _ := service.Authoring(ctx, "cask", "homebrew/cask/firefox", "linux", "x86_64"); got.Status != AvailabilityHardRefused {
		t.Fatalf("firefox linux = %+v, want hard-refused", got)
	}
	if got, _ := service.Authoring(ctx, "cask", "homebrew/cask/firefox", "macos", "arm64"); got.Status != AvailabilityNoBottle {
		t.Fatalf("firefox macos = %+v, want no-bottle", got)
	}

	// Same registry, same state: nothing is published again.
	again, err := service.PublishEmbeddedRegistry(ctx, registry, now.Add(time.Hour))
	if err != nil || again.Outcome != EmbeddedBaselineUnchanged || embeddedSnapshotCount(ctx, t, harness) != 1 {
		t.Fatalf("repeat = %+v, %v, snapshots=%d", again, err, embeddedSnapshotCount(ctx, t, harness))
	}
	// A stale registry maps to the stale baseline state and replaces the current one.
	staleRegistry := embeddedTestRegistry(t, now.Add(-45*24*time.Hour), availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "homebrew/core/zzz", KnownMask: 1})
	stale, err := service.PublishEmbeddedRegistry(ctx, staleRegistry, now)
	if err != nil || stale.Outcome != EmbeddedBaselinePublished || stale.Snapshot.FreshnessState != "stale" {
		t.Fatalf("stale publish = %+v, %v", stale, err)
	}
	owner := authSessionForAvailability(ctx, t, harness, "owner")
	status, err := service.CurrentBaseline(ctx, owner)
	if err != nil || status.PayloadDigest != staleRegistry.Digest() || status.FreshnessState != "stale" || !status.Embedded || status.GeneratedAt.IsZero() || status.SourceAsOf.IsZero() {
		t.Fatalf("status = %+v, %v", status, err)
	}

	// The status read recomputes the state, so a long-running process reports expiry.
	service.clock = func() time.Time { return now.Add(60 * 24 * time.Hour) }
	status, err = service.CurrentBaseline(ctx, owner)
	if err != nil || status.FreshnessState != "expired" || status.AgeSeconds != int64((105*24*time.Hour)/time.Second) {
		t.Fatalf("aged status = %+v, %v", status, err)
	}
}

func TestEmbeddedRegistryExpiredIsNotActivated(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	result, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-120*24*time.Hour)), now)
	if err != nil || result.Outcome != EmbeddedBaselineExpired || result.State != availabilityindex.StateExpired {
		t.Fatalf("expired publish = %+v, %v", result, err)
	}
	assertNoEmbeddedBaseline(ctx, t, harness, service)
}

func TestEmbeddedRegistryInvalidIsNotActivated(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	// A sourceAsOf in the future is invalid, never age zero.
	result, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(24*time.Hour)), now)
	if err != nil || result.Outcome != EmbeddedBaselineInvalid {
		t.Fatalf("invalid publish = %+v, %v", result, err)
	}
	assertNoEmbeddedBaseline(ctx, t, harness, service)
}

// The shipped list is active while it is fresh, and never activated once it has expired.
func TestShippedEmbeddedRegistryIsActivatedUntilItExpires(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	registry, err := embedded.Registry()
	if err != nil {
		t.Fatal(err)
	}
	sourceAsOf := registry.Manifest().SourceAsOf
	result, err := service.PublishEmbeddedRegistry(ctx, registry, sourceAsOf.Add(91*24*time.Hour))
	if err != nil || result.Outcome != EmbeddedBaselineExpired {
		t.Fatalf("shipped registry publish after 91 days = %+v, %v; want expired", result, err)
	}
	assertNoEmbeddedBaseline(ctx, t, harness, service)
	service.clock = func() time.Time { return sourceAsOf.Add(24 * time.Hour) }
	result, err = service.PublishEmbeddedRegistry(ctx, registry, service.clock())
	if err != nil || result.Outcome != EmbeddedBaselinePublished || result.Skipped != 0 {
		t.Fatalf("shipped registry publish after a day = %+v, %v; want published with nothing skipped", result, err)
	}
	if value, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); err != nil || value.Status != AvailabilityBottle || value.FreshnessState != "fresh" {
		t.Fatalf("jq = %+v, %v, want a fresh bottle", value, err)
	}
}

func assertNoEmbeddedBaseline(ctx context.Context, t *testing.T, harness *testdb.Harness, service *AvailabilityService) {
	t.Helper()
	if count := embeddedSnapshotCount(ctx, t, harness); count != 0 {
		t.Fatalf("snapshots = %d, want none activated or retained", count)
	}
	got, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64")
	if err != nil || got.Status != AvailabilityUnknown {
		t.Fatalf("authoring = %+v, %v, want unknown", got, err)
	}
	owner := authSessionForAvailability(ctx, t, harness, "owner")
	if _, err := service.CurrentBaseline(ctx, owner); !errors.Is(err, ErrAvailabilityMissing) {
		t.Fatalf("baseline read error = %v, want missing", err)
	}
}

type refusingTransport struct{ attempts atomic.Int64 }

func (transport *refusingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.attempts.Add(1)
	return nil, errors.New("outbound connection refused by test")
}

// AC4: publication and every answer read the embedded registry and the database only. The refusing
// transport counts any HTTP attempt from the default client or transport, and the import check
// proves the publisher cannot reach the network package at all.
func TestEmbeddedRegistryAnswersWithZeroOutboundAttempts(t *testing.T) {
	refusing := &refusingTransport{}
	previousTransport, previousClient := http.DefaultTransport, http.DefaultClient.Transport
	http.DefaultTransport, http.DefaultClient.Transport = refusing, refusing
	t.Cleanup(func() { http.DefaultTransport, http.DefaultClient.Transport = previousTransport, previousClient })

	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	registry := embeddedTestRegistry(t, now.Add(-24*time.Hour))
	if result, err := service.PublishEmbeddedRegistry(ctx, registry, now); err != nil || result.Outcome != EmbeddedBaselinePublished {
		t.Fatalf("publish = %+v, %v", result, err)
	}
	for _, entry := range registry.Entries() {
		identity, ok := embeddedCatalogueIdentity(entry.Kind, entry.Identity)
		if !ok {
			continue
		}
		for _, cell := range embeddedCells {
			if entry.KnownMask&(1<<cell.cell) == 0 {
				continue
			}
			answer, err := service.Authoring(ctx, string(entry.Kind), identity, cell.platform, cell.architecture)
			if err != nil || answer.Status == AvailabilityUnknown || answer.SnapshotID == nil {
				t.Fatalf("%s %s %s/%s = %+v, %v; every known embedded cell must answer", entry.Kind, identity, cell.platform, cell.architecture, answer, err)
			}
		}
	}
	if _, err := service.CurrentBaseline(ctx, authSessionForAvailability(ctx, t, harness, "owner")); err != nil {
		t.Fatal(err)
	}
	if attempts := refusing.attempts.Load(); attempts != 0 {
		t.Fatalf("outbound attempts = %d, want 0", attempts)
	}

	for _, name := range []string{"embedded_baseline.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if path == "net" || strings.HasPrefix(path, "net/") || path == "os/exec" {
				t.Fatalf("%s imports %s; the embedded publisher must have no network or process path", name, path)
			}
		}
	}
}

func TestEmbeddedAuthoringAppliesFreshnessOnEveryRead(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	registry := embeddedTestRegistry(t, now.Add(-24*time.Hour))
	if _, err := service.PublishEmbeddedRegistry(ctx, registry, now); err != nil {
		t.Fatal(err)
	}
	read := func() AvailabilityValue {
		value, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64")
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	if value := read(); value.Status != AvailabilityBottle || value.FreshnessState != "fresh" {
		t.Fatalf("current authoring = %+v", value)
	}
	// 36 days after sourceAsOf the stored state is still fresh but the answer must read stale.
	service.clock = func() time.Time { return now.Add(35 * 24 * time.Hour) }
	if value := read(); value.Status != AvailabilityBottle || value.FreshnessState != "stale" {
		t.Fatalf("aged authoring = %+v, want bottle labelled stale", value)
	}
	// Past expiry, with the stale snapshot still active in the database, authoring reads unknown.
	service.clock = func() time.Time { return now.Add(100 * 24 * time.Hour) }
	if value := read(); value.Status != AvailabilityUnknown || value.SnapshotID != nil {
		t.Fatalf("expired authoring = %+v, want unknown", value)
	}
}

func TestEmbeddedBottleCellsDoNotDisagreeWithRealEndpointTags(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	deviceID := seedAvailabilityEndpoint(ctx, t, harness, "Embedded tag endpoint")
	observationID := uuid.New()
	collectedAt, acceptedAt := now.Add(-10*time.Minute), now.Add(-9*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, observationID, collectedAt, acceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, deviceID, observationID, collectedAt, acceptedAt, true, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityBottle, stringPointer("arm64_tahoe"))); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $2, $3, 'embedded-tag-head', '[]'::jsonb, $4)`, deviceID, observationID, collectedAt, acceptedAt); err != nil {
		t.Fatal(err)
	}
	// The endpoint and the embedded registry agree: both say bottle for jq on macos/arm64.
	registry := embeddedTestRegistry(t, now.Add(-24*time.Hour), availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "source-only", KnownMask: 1})
	if _, err := service.PublishEmbeddedRegistry(ctx, registry, now); err != nil {
		t.Fatal(err)
	}
	var disagreements int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_disagreement_events`).Scan(&disagreements); err != nil || disagreements != 0 {
		t.Fatalf("disagreement events after publication = %d, %v; a placeholder tag must not create one", disagreements, err)
	}
	compliance, err := service.EndpointCompliance(ctx, deviceID, "formula", "homebrew/core/jq")
	if err != nil || compliance.Disagreement || compliance.Baseline == nil || compliance.Baseline.BottleTag != nil {
		t.Fatalf("compliance = %+v, %v", compliance, err)
	}
	if value, _ := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); value.Status != AvailabilityBottle || value.BottleTag != nil {
		t.Fatalf("authoring = %+v, want bottle with no reported tag", value)
	}
	// A real status disagreement is still detected.
	disagreeing := seedAvailabilityEndpoint(ctx, t, harness, "Embedded status endpoint")
	other := uuid.New()
	seedAvailabilityObservation(ctx, t, harness, disagreeing, other, collectedAt, acceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, disagreeing, other, collectedAt, acceptedAt, true, availabilityMetadata("formula", "homebrew/core/source-only", "macos", "arm64", AvailabilityBottle, stringPointer("arm64_tahoe"))); err != nil {
		t.Fatal(err)
	}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_disagreement_events`).Scan(&disagreements); err != nil || disagreements != 1 {
		t.Fatalf("status disagreement events = %d, %v, want 1", disagreements, err)
	}
}

func recordCurrentEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, name string, acceptedAt time.Time, identity, status string, tag *string) uuid.UUID {
	t.Helper()
	deviceID := seedAvailabilityEndpoint(ctx, t, harness, name)
	observationID := uuid.New()
	collectedAt := acceptedAt.Add(-time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, observationID, collectedAt, acceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, deviceID, observationID, collectedAt, acceptedAt, true, availabilityMetadata("formula", identity, "macos", "arm64", status, tag)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $2, $3, $4, '[]'::jsonb, $5)`, deviceID, observationID, collectedAt, name, acceptedAt); err != nil {
		t.Fatal(err)
	}
	return deviceID
}

// Agents recognise one bottle tag for each platform. On another macOS release, or for a formula
// whose bottle fits every system, they report no bottle where the package manager would pour one.
func TestAnEndpointWithoutABottleDoesNotDisputeTheEmbeddedList(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	sourceOnly := availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "source-only", KnownMask: 1}
	expect := func(when string, want ...string) {
		t.Helper()
		var got []string
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT array_agg(package_identity ORDER BY package_identity) FROM catalogue_availability_current_disagreements`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("disagreements %s = %q, want %q", when, got, want)
		}
	}
	// One report was in before the list, and one comes after it.
	recordCurrentEndpoint(ctx, t, harness, "before", now.Add(-time.Hour), "homebrew/core/jq", AvailabilityNoBottle, nil)
	if _, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-24*time.Hour).Truncate(time.Second), sourceOnly), now); err != nil {
		t.Fatal(err)
	}
	expect("when the list is published")
	recordCurrentEndpoint(ctx, t, harness, "after", now.Add(-time.Minute), "homebrew/core/jq", AvailabilityNoBottle, nil)
	expect("when a device reports")
	// A bottle that the list does not know is still a disagreement.
	recordCurrentEndpoint(ctx, t, harness, "newer", now.Add(-time.Minute), "homebrew/core/source-only", AvailabilityBottle, stringPointer("arm64_tahoe"))
	expect("when a device has a bottle that the list lacks", "homebrew/core/source-only")
}

func TestExpiredEmbeddedSnapshotIsNoBaselineForReconciliation(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	// Published while stale (45 days old); an observation accepted 60 days later finds it expired.
	sourceOnly := availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "source-only", KnownMask: 1}
	if _, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-45*24*time.Hour), sourceOnly), now); err != nil {
		t.Fatal(err)
	}
	// While usable, an endpoint with a bottle disagrees with the no-bottle baseline.
	live := recordCurrentEndpoint(ctx, t, harness, "usable", now.Add(-time.Hour), "homebrew/core/source-only", AvailabilityBottle, stringPointer("arm64_tahoe"))
	var disagreements int
	count := func() int {
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_disagreement_events`).Scan(&disagreements); err != nil {
			t.Fatal(err)
		}
		return disagreements
	}
	if count() != 1 {
		t.Fatalf("disagreements while usable = %d, want 1", count())
	}
	later := now.Add(60 * 24 * time.Hour)
	service.clock = func() time.Time { return later }
	expiredDevice := recordCurrentEndpoint(ctx, t, harness, "expired", later, "homebrew/core/source-only", AvailabilityBottle, stringPointer("arm64_tahoe"))
	if count() != 1 {
		t.Fatalf("an observation against an expired embedded snapshot wrote a disagreement: events = %d", count())
	}
	for _, device := range []uuid.UUID{live, expiredDevice} {
		compliance, err := service.EndpointCompliance(ctx, device, "formula", "homebrew/core/source-only")
		if err != nil || compliance.Disagreement {
			t.Fatalf("compliance = %+v, %v; want no disagreement beside an unknown baseline", compliance, err)
		}
		if compliance.Baseline == nil || compliance.Baseline.Status != AvailabilityUnknown {
			t.Fatalf("baseline = %+v, want unknown", compliance.Baseline)
		}
	}
	items, err := service.ListDisagreements(ctx, authSessionForAvailability(ctx, t, harness, "owner"), 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("disagreement list = %d items, %v; want none", len(items), err)
	}
}

func TestFutureEmbeddedSourceReadsInvalid(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	// The clock moves behind sourceAsOf: the same snapshot is now a future one.
	service.clock = func() time.Time { return now.Add(-48 * time.Hour) }
	status, err := service.CurrentBaseline(ctx, authSessionForAvailability(ctx, t, harness, "owner"))
	if err != nil || status.FreshnessState != "invalid" {
		t.Fatalf("status = %+v, %v; want invalid, not fresh", status, err)
	}
	if value, _ := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); value.Status != AvailabilityUnknown {
		t.Fatalf("authoring = %+v, want unknown", value)
	}
}

func TestFutureEmbeddedRegistryPublishesWhenItBecomesStale(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.AvailabilityIndexLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	service.clock = func() time.Time { return now }
	if _, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-time.Hour)), now); err != nil {
		t.Fatal(err)
	}

	// A future registry replaces the previous baseline with an empty stand-in.
	sourceAsOf := now.Add(time.Hour)
	registry := embeddedTestRegistry(t, sourceAsOf)
	result, err := service.PublishEmbeddedRegistry(ctx, registry, now)
	if err != nil || result.Outcome != EmbeddedBaselineInvalid {
		t.Fatalf("future publish = %+v, %v; want invalid", result, err)
	}
	if value, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); err != nil || value.Status != AvailabilityUnknown {
		t.Fatalf("authoring with a future registry = %+v, %v; want unknown", value, err)
	}

	// On a later startup the registry is valid but stale, matching the stand-in's
	// stored state. Its real rows must be published rather than leaving the stand-in active.
	now = sourceAsOf.Add(limits.StaleAfter + time.Second)
	result, err = service.PublishEmbeddedRegistry(ctx, registry, now)
	if err != nil || result.Outcome != EmbeddedBaselinePublished || result.State != availabilityindex.StateStale {
		t.Fatalf("stale publish = %+v, %v; want published stale registry", result, err)
	}
	if value, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); err != nil || value.Status != AvailabilityBottle || value.FreshnessState != "stale" {
		t.Fatalf("authoring with a stale registry = %+v, %v; want stale bottle", value, err)
	}
	if repeat, err := service.PublishEmbeddedRegistry(ctx, registry, now); err != nil || repeat.Outcome != EmbeddedBaselineUnchanged || repeat.Snapshot.ID != result.Snapshot.ID {
		t.Fatalf("repeat stale publish = %+v, %v; want unchanged snapshot %s", repeat, err, result.Snapshot.ID)
	}
}

func TestUnusableEmbeddedRegistryRetiresThePreviousEmbeddedSnapshot(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-24*time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	if value, _ := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); value.Status != AvailabilityBottle {
		t.Fatalf("before = %+v", value)
	}
	// A new release ships an expired registry with a new digest: the old snapshot must not keep answering.
	expired := embeddedTestRegistry(t, now.Add(-200*24*time.Hour), availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "homebrew/core/other", KnownMask: 1})
	result, err := service.PublishEmbeddedRegistry(ctx, expired, now)
	if err != nil || result.Outcome != EmbeddedBaselineExpired {
		t.Fatalf("expired publish = %+v, %v", result, err)
	}
	if value, _ := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); value.Status != AvailabilityUnknown {
		t.Fatalf("after expired registry = %+v, want unknown", value)
	}
	// Repeating the start does not stack another stand-in.
	var before, after int
	_ = harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_baseline_snapshots`).Scan(&before)
	if _, err := service.PublishEmbeddedRegistry(ctx, expired, now); err != nil {
		t.Fatal(err)
	}
	_ = harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_baseline_snapshots`).Scan(&after)
	if before != after {
		t.Fatalf("snapshots %d to %d on a repeat start", before, after)
	}
	// An unloadable registry retires an active embedded snapshot too.
	fresh := embeddedTestRegistry(t, now.Add(-time.Hour), availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "homebrew/core/more", KnownMask: 1})
	if _, err := service.PublishEmbeddedRegistry(ctx, fresh, now); err != nil {
		t.Fatal(err)
	}
	if err := service.PublishEmbeddedUnavailable(ctx); err != nil {
		t.Fatal(err)
	}
	if value, _ := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64"); value.Status != AvailabilityUnknown {
		t.Fatalf("after unloadable registry = %+v, want unknown", value)
	}
}

type statementTracer struct{ count atomic.Int64 }

func (tracer *statementTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	tracer.count.Add(1)
	return ctx
}

func (*statementTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The server publishes its list before it serves, so the work may not grow with the fleet.
func TestPublishingAListTakesTheSameStatementsForAnyFleet(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	tracer := &statementTracer{}
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := NewAvailabilityService(pool)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	report := func(name string) {
		t.Helper()
		device, observation := seedAvailabilityEndpoint(ctx, t, harness, name), uuid.New()
		collected, accepted := now.Add(-10*time.Minute), now.Add(-9*time.Minute)
		seedAvailabilityObservation(ctx, t, harness, device, observation, collected, accepted, "baseline")
		// jq agrees with the test list and source-only does not.
		metadata := append(availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityBottle, stringPointer("arm64_tahoe")),
			availabilityMetadata("formula", "homebrew/core/source-only", "macos", "arm64", AvailabilityBottle, stringPointer("arm64_tahoe"))...)
		if err := recordAvailabilityObservation(ctx, harness, device, observation, collected, accepted, true, metadata); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
			VALUES ($1, $2, $2, $3, 'fleet-head', '[]'::jsonb, $4)`, device, observation, collected, accepted); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(age time.Duration, wantDisagreements int) int64 {
		t.Helper()
		before := tracer.count.Load()
		if result, err := service.PublishEmbeddedRegistry(ctx, embeddedTestRegistry(t, now.Add(-age).Truncate(time.Second), availabilityindex.Entry{Kind: availabilityindex.KindFormula, Identity: "source-only", KnownMask: 1}), now); err != nil || result.Outcome != EmbeddedBaselinePublished {
			t.Fatalf("publish = %+v, %v", result, err)
		}
		statements := tracer.count.Load() - before
		var current, open int
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM catalogue_availability_current_disagreements WHERE package_identity='homebrew/core/source-only'),
			(SELECT count(*) FROM catalogue_availability_disagreement_events WHERE num_nonnulls(superseded_by_disagreement_event_id,superseded_by_inventory_observation_id,superseded_by_baseline_snapshot_id)=0)`).Scan(&current, &open); err != nil {
			t.Fatal(err)
		}
		if current != wantDisagreements || open != wantDisagreements {
			t.Fatalf("disagreements = %d current, %d open events, want %d of each", current, open, wantDisagreements)
		}
		return statements
	}
	report("first")
	one := publish(3*time.Hour, 1)
	for index := range 11 {
		report("more " + strconv.Itoa(index))
	}
	if many := publish(2*time.Hour, 12); many != one {
		t.Fatalf("publishing took %d statements for 12 devices, %d for one", many, one)
	}
	// The same devices again, now that each has an open disagreement to replace.
	if again := publish(time.Hour, 12); again != one {
		t.Fatalf("publishing again took %d statements, want %d", again, one)
	}
}
