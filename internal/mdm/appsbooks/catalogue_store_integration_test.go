package appsbooks

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type catalogueStoreFixture struct {
	ledgerFixture
	service *CatalogueService
	session auth.Session
}

func newCatalogueStoreFixture(t *testing.T) catalogueStoreFixture {
	t.Helper()
	f := catalogueStoreFixture{ledgerFixture: newLedgerFixture(t)}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if f.service, err = NewCatalogueService(f.h.ApplicationPool(), limits); err != nil {
		t.Fatal(err)
	}
	user, sid := uuid.New(), uuid.New()
	tokenDigest, csrfDigest := sha256.Sum256(sid[:]), sha256.Sum256(user[:])
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{sid, user, tokenDigest[:], csrfDigest[:]}},
	} {
		if _, err = f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(f.ctx, t, f.h.MigrationPool(), sid)
	f.session = auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
	return f
}

// observe obtains a typed page only through the existing recorded HTTP fixture
// and Client.GetAssets parser; no hand-built page reaches the happy path.
func (f catalogueStoreFixture) observe(t *testing.T, unlimited bool, at time.Time) *AssetsPage {
	t.Helper()
	body := catalogueBody
	if unlimited {
		body = strings.Replace(body, `"assets":`, `"unlimitedAssets":`, 1)
		body = strings.ReplaceAll(body, `"availableCount":0,`, "")
		body = strings.ReplaceAll(body, `,"totalCount":10,"retiredCount":0`, "")
	}
	c, _ := catalogueFixture(t, catalogueURL, body, 200, fmt.Sprintf("pageIndex=2&unlimited=%t", unlimited))
	c.now = func() time.Time { return at }
	if err := c.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	page, err := c.GetAssets(t.Context(), fixtureUnit(), AssetsPageRequest{2, unlimited})
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func (f catalogueStoreFixture) record(page *AssetsPage) (uuid.UUID, error) {
	var id uuid.UUID
	err := f.tx(func(tx pgx.Tx) error { var err error; id, err = RecordAssetsPageTx(f.ctx, tx, page); return err })
	return id, err
}

func (f catalogueStoreFixture) unavailable(at time.Time) error {
	return f.tx(func(tx pgx.Tx) error { return RecordAssetsUnavailableTx(f.ctx, tx, f.uid, at) })
}

func (f catalogueStoreFixture) read(t *testing.T) (CatalogueRead, map[string]any) {
	t.Helper()
	out, err := f.service.Read(f.ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err = json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	return out, wire
}

func catalogueWireLibrary(t *testing.T, wire map[string]any) map[string]any {
	t.Helper()
	libraries, ok := wire["libraries"].([]any)
	if !ok || len(libraries) != 1 {
		t.Fatalf("libraries=%v", wire["libraries"])
	}
	return libraries[0].(map[string]any)
}

func TestCatalogueNoObservationReadsMissingNotEmpty(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	out, wire := f.read(t)
	if out.Status != "registered" || out.AsOf.IsZero() || len(out.Libraries) != 1 || out.Libraries[0].UnitID != f.unit.ID {
		t.Fatalf("read=%+v", out)
	}
	library := catalogueWireLibrary(t, wire)
	for _, key := range []string{"asset", "metadata"} {
		observation := library[key].(map[string]any)
		if observation["coverage"] != "missing" || observation["latestAttempt"] != nil || observation["snapshot"] != nil {
			t.Fatalf("%s observation without a recorded page must be missing with null snapshot: %v", key, observation)
		}
		if _, present := observation["snapshot"]; !present {
			t.Fatalf("%s snapshot key omitted instead of null", key)
		}
	}
}

func TestCatalogueNoRegisteredLibraryIsExplicit(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_apps_books_units WHERE id=$1`, f.uid); err != nil {
		t.Fatal(err)
	}
	out, wire := f.read(t)
	if out.Status != "no-library" || wire["status"] != "no-library" {
		t.Fatalf("no registered library must be explicit, got %v", wire["status"])
	}
}

func TestCatalogueRecordsFinitePagePartialWithUnknownDistinctFromZero(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	at := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	page := f.observe(t, false, at)
	id, err := f.record(page)
	if err != nil {
		t.Fatal(err)
	}
	out, wire := f.read(t)
	asset := out.Libraries[0].Asset
	if asset.Coverage != CatalogueCoveragePartial || asset.LatestAttempt == nil || asset.LatestAttempt.Outcome != CatalogueAttemptRecorded || !asset.LatestAttempt.At.Equal(at) || asset.Snapshot == nil {
		t.Fatalf("one recorded page must read partial and recorded: %+v", asset)
	}
	snapshot := asset.Snapshot
	next := int32(3)
	if snapshot.ObservationID != id.String() || !snapshot.RecordedAt.Equal(at) || snapshot.Source != (CatalogueAssetSource{LibraryUID: "fixture-library", Selection: "finite", PageIndex: 2, NextPageIndex: snapshot.Source.NextPageIndex, TotalPages: 4, Size: 2, VersionID: "fixture-version"}) || snapshot.Source.NextPageIndex == nil || *snapshot.Source.NextPageIndex != next {
		t.Fatalf("exact page source lost: %+v", snapshot.Source)
	}
	if out.Libraries[0].Metadata.Coverage != CatalogueCoverageMissing || out.Libraries[0].Metadata.Snapshot != nil {
		t.Fatal("asset page leaked into the metadata observation")
	}
	rows := catalogueWireLibrary(t, wire)["asset"].(map[string]any)["snapshot"].(map[string]any)["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("rows=%v", rows)
	}
	first, second := rows[0].(map[string]any), rows[1].(map[string]any)
	firstLicences, secondLicences := first["licences"].(map[string]any), second["licences"].(map[string]any)
	if firstLicences["kind"] != "finite" || firstLicences["availableCount"] != float64(0) || firstLicences["retiredCount"] != float64(0) || firstLicences["totalCount"] != float64(10) {
		t.Fatalf("explicit finite zero lost: %v", firstLicences)
	}
	for _, key := range []string{"availableCount", "totalCount", "retiredCount"} {
		value, present := secondLicences[key]
		if !present || value != nil {
			t.Fatalf("missing finite %s must be null, never zero or omitted: %v", key, secondLicences)
		}
	}
	if first["assignedCount"] != float64(2147483647) || second["assignedCount"] != nil || first["deviceAssignable"] != true || second["deviceAssignable"] != nil || first["revocable"] != nil {
		t.Fatalf("reported counts/flags changed: %v %v", first, second)
	}
	if first["iosQualified"] != true || second["iosQualified"] != false || second["productType"] != "Book" || fmt.Sprint(first["supportedPlatforms"]) != "[iOS macOS]" {
		t.Fatalf("platform qualification changed: %v %v", first, second)
	}
	for _, private := range []string{"constructed-fixture-bearer", "private-expiry", "fixture-instance", "fixture-service", catalogueURL} {
		raw, _ := json.Marshal(out)
		if strings.Contains(string(raw), private) {
			t.Fatal("private input escaped the owner read")
		}
	}
}

func TestCatalogueRecordsUnlimitedPageWithoutCounts(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	if _, err := f.record(f.observe(t, true, time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	_, wire := f.read(t)
	snapshot := catalogueWireLibrary(t, wire)["asset"].(map[string]any)["snapshot"].(map[string]any)
	if snapshot["source"].(map[string]any)["selection"] != "unlimited" {
		t.Fatal("selection lost")
	}
	for _, row := range snapshot["rows"].([]any) {
		licences := row.(map[string]any)["licences"].(map[string]any)
		if len(licences) != 1 || licences["kind"] != "unlimited" {
			t.Fatalf("unlimited must carry no finite count, zero or inferred size: %v", licences)
		}
	}
	var counted int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_catalogue_rows WHERE available_count IS NOT NULL OR total_count IS NOT NULL OR retired_count IS NOT NULL`).Scan(&counted); err != nil || counted != 0 {
		t.Fatalf("unlimited rows stored counts=%d err=%v", counted, err)
	}
	snapshotID := uuid.MustParse(snapshot["observationId"].(string))
	_, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_catalogue_rows(snapshot_id,unlimited,row_position,adam_id,pricing_param,available_count) VALUES($1,true,9,'other','STDQ',0)`, snapshotID)
	if err == nil {
		t.Fatal("schema accepted a finite count on an unlimited row")
	}
	_, err = f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_catalogue_rows(snapshot_id,unlimited,row_position,adam_id,pricing_param) VALUES($1,false,9,'other','STDQ')`, snapshotID)
	if err == nil {
		t.Fatal("schema accepted a finite row under an unlimited snapshot")
	}
}

func TestCatalogueFailedRefreshKeepsRecordedAtAndMarksLatestUnavailable(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	first := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	id, err := f.record(f.observe(t, false, first))
	if err != nil {
		t.Fatal(err)
	}
	failed := first.Add(time.Hour)
	if err = f.unavailable(failed); err != nil {
		t.Fatal(err)
	}
	out, _ := f.read(t)
	asset := out.Libraries[0].Asset
	if asset.Snapshot == nil || asset.Snapshot.ObservationID != id.String() || !asset.Snapshot.RecordedAt.Equal(first) || len(asset.Snapshot.Rows) != 2 {
		t.Fatalf("failed refresh must retain the old snapshot and its recordedAt: %+v", asset.Snapshot)
	}
	if asset.Coverage != CatalogueCoveragePartial || asset.LatestAttempt == nil || asset.LatestAttempt.Outcome != CatalogueAttemptUnavailable || !asset.LatestAttempt.At.Equal(failed) {
		t.Fatalf("latest attempt must be unavailable at the failure time: %+v", asset.LatestAttempt)
	}
	if err = f.unavailable(failed); !errors.Is(err, ErrConflict) {
		t.Fatalf("repeated/older attempt accepted: %v", err)
	}
	if _, err = f.record(f.observe(t, false, failed)); !errors.Is(err, ErrConflict) {
		t.Fatalf("page not newer than the latest attempt accepted: %v", err)
	}
	later := failed.Add(time.Hour)
	replacement, err := f.record(f.observe(t, true, later))
	if err != nil {
		t.Fatal(err)
	}
	out, _ = f.read(t)
	asset = out.Libraries[0].Asset
	if asset.Snapshot == nil || asset.Snapshot.ObservationID != replacement.String() || !asset.Snapshot.RecordedAt.Equal(later) || asset.LatestAttempt.Outcome != CatalogueAttemptRecorded {
		t.Fatalf("newer page did not replace the retained snapshot: %+v", asset)
	}
	var snapshots, rows int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_catalogue_snapshots),(SELECT count(*) FROM mdm_apps_books_catalogue_rows)`).Scan(&snapshots, &rows); err != nil || snapshots != 1 || rows != 2 {
		t.Fatalf("superseded snapshot retained: snapshots=%d rows=%d err=%v", snapshots, rows, err)
	}
}

func TestCatalogueFailedFirstRefreshStaysMissing(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	at := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	if err := f.unavailable(at); err != nil {
		t.Fatal(err)
	}
	out, wire := f.read(t)
	asset := out.Libraries[0].Asset
	if asset.Coverage != CatalogueCoverageMissing || asset.Snapshot != nil || asset.LatestAttempt == nil || asset.LatestAttempt.Outcome != CatalogueAttemptUnavailable {
		t.Fatalf("failed first refresh must stay missing with an unavailable attempt: %+v", asset)
	}
	if catalogueWireLibrary(t, wire)["asset"].(map[string]any)["snapshot"] != nil {
		t.Fatal("snapshot must be null")
	}
}

func TestCatalogueRecordRefusesUnownedAndInconsistentPages(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	at := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	good := f.observe(t, false, at)
	clone := func(edit func(*AssetsPage)) *AssetsPage {
		page := *good
		page.Assets = append([]FiniteAsset(nil), good.Assets...)
		edit(&page)
		return &page
	}
	negative := int32(-1)
	backward := int32(1)
	cases := map[string]struct {
		page *AssetsPage
		want error
	}{
		"nil":                {nil, ErrInvalid},
		"other-library":      {clone(func(p *AssetsPage) { p.LibraryUID = "other" }), ErrOwnership},
		"unregistered-unit":  {clone(func(p *AssetsPage) { p.UnitID = uuid.NewString() }), ErrOwnership},
		"non-canonical-unit": {clone(func(p *AssetsPage) { p.UnitID = strings.ToUpper(p.UnitID) }), ErrInvalid},
		"zero-time":          {clone(func(p *AssetsPage) { p.RecordedAt = time.Time{} }), ErrInvalid},
		"size-mismatch":      {clone(func(p *AssetsPage) { p.Size = 3 }), ErrInvalid},
		"wrong-page":         {clone(func(p *AssetsPage) { p.CurrentPageIndex = 1 }), ErrInvalid},
		"backward-next":      {clone(func(p *AssetsPage) { p.NextPageIndex = &backward }), ErrInvalid},
		"wrong-selection":    {clone(func(p *AssetsPage) { p.Request.Unlimited = true }), ErrInvalid},
		"duplicate-identity": {clone(func(p *AssetsPage) { p.Assets[1].PricingParam = p.Assets[0].PricingParam }), ErrInvalid},
		"negative-count":     {clone(func(p *AssetsPage) { p.Assets[0].AvailableCount = &negative }), ErrInvalid},
		"empty-platform":     {clone(func(p *AssetsPage) { p.Assets[0].SupportedPlatforms = []string{"iOS", ""} }), ErrInvalid},
		"missing-version":    {clone(func(p *AssetsPage) { p.VersionID = "" }), ErrInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := f.record(c.page); !errors.Is(err, c.want) {
				t.Fatalf("err=%v want %v", err, c.want)
			}
		})
	}
	out, _ := f.read(t)
	if out.Libraries[0].Asset.Coverage != CatalogueCoverageMissing || out.Libraries[0].Asset.LatestAttempt != nil {
		t.Fatal("a refused page left an observation")
	}
	if err := f.tx(func(tx pgx.Tx) error { return RecordAssetsUnavailableTx(f.ctx, tx, uuid.New(), at) }); !errors.Is(err, ErrOwnership) {
		t.Fatalf("unavailable attempt for an unregistered unit: %v", err)
	}
}

func TestCatalogueReadRequiresLiveFleetReadSession(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, uuid.MustParse(f.session.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Read(f.ctx, f.session); !errors.Is(err, ErrCatalogueForbidden) {
		t.Fatalf("revoked session read the catalogue: %v", err)
	}
	if _, err := f.service.Read(context.Background(), auth.Session{ID: f.session.ID, UserID: f.session.UserID}); !errors.Is(err, ErrCatalogueForbidden) {
		t.Fatalf("non-general session read the catalogue: %v", err)
	}
}

// Rows leave only with their superseded snapshot (ON DELETE CASCADE, which runs
// with the referencing table owner's rights); the application role has no
// DELETE privilege on individual rows.
func TestCatalogueApplicationRoleCannotDeleteIndividualRows(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	id, err := f.record(f.observe(t, false, time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.h.ApplicationPool().Exec(f.ctx, `DELETE FROM mdm_apps_books_catalogue_rows WHERE snapshot_id=$1 AND pricing_param='PLUS'`, id)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("application role deleted an individual catalogue row: %v", err)
	}
	var rows int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_catalogue_rows WHERE snapshot_id=$1`, id).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("rows=%d err=%v", rows, err)
	}
}

// Verified bundle identifiers from Apple's content metadata appear on matching
// catalogue rows, while unverified assets report null explicitly.
func TestCatalogueReadExposesVerifiedBundleIdentifier(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	at := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	page := f.observe(t, false, at)
	page.Assets[0].AdamID = "123456"
	page.Assets[1].AdamID = "789012"
	if _, err := f.record(page); err != nil {
		t.Fatal(err)
	}
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: "123456", BundleID: "app.example.verified", Name: "Verified", Kind: "iosSoftware"}); err != nil {
		t.Fatal(err)
	}
	_, wire := f.read(t)
	rows := catalogueWireLibrary(t, wire)["asset"].(map[string]any)["snapshot"].(map[string]any)["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("rows=%v", rows)
	}
	first, second := rows[0].(map[string]any), rows[1].(map[string]any)
	if first["bundleIdentifier"] != "app.example.verified" {
		t.Fatalf("verified row bundleIdentifier = %v, want app.example.verified", first["bundleIdentifier"])
	}
	value, present := second["bundleIdentifier"]
	if !present || value != nil {
		t.Fatalf("unverified row bundleIdentifier must be explicit null, got present=%v value=%v", present, value)
	}
}
