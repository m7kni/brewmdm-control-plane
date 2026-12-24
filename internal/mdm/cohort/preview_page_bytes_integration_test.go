package cohort

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// countedConn adds up what PostgreSQL sends on one connection.
type countedConn struct {
	net.Conn
	read *atomic.Int64
}

func (c countedConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	c.read.Add(int64(n))
	return n, err
}

// countedService reads through one connection of its own, already open.
func countedService(t *testing.T, h *testdb.Harness) (*Service, *atomic.Int64) {
	t.Helper()
	received := &atomic.Int64{}
	config := h.ApplicationPool().Config()
	config.MaxConns = 1
	dial := config.ConnConfig.DialFunc
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return countedConn{Conn: conn, read: received}, nil
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	return service, received
}

// syntheticTranscript stands for a preview of a large fleet: the decisions a
// page shows, and the per-target evidence that only a publication compares.
func syntheticTranscript(targets int) captured {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	workload := uuid.NewString()
	out := captured{Bodies: []Body{}, Reservations: []reservation{}, Decisions: []Decision{}, Devices: []Device{}}
	for i := range targets {
		source := Source{Kind: "facts", ID: uuid.NewString(), Revision: "27.0", CollectedAt: at, AcceptedAt: at, Freshness: "current"}
		device := Device{ID: uuid.NewString(), EnrolmentID: uuid.NewString(), AuthenticationGeneration: uuid.NewString(), Facts: []Source{source, source}}
		out.Devices = append(out.Devices, device)
		out.Decisions = append(out.Decisions, Decision{
			DeviceID: device.ID, EnrolmentID: device.EnrolmentID, AuthenticationGeneration: device.AuthenticationGeneration,
			WorkloadID: workload, Kind: ProfileWorkload, Class: Included, Delta: Add, DesiredRevision: strings.Repeat("a", 64),
			Reasons: []Reason{{Code: "included", SourceID: workload, Revision: "1", Detail: fmt.Sprintf("Target %d is in scope.", i)}},
			Sources: []Source{source},
		})
	}
	return out
}

// storePreview copies a real preview's receipt with another transcript.
func storePreview(t *testing.T, h *testdb.Harness, template string, transcript captured) string {
	t.Helper()
	id, encoded := uuid.NewString(), mustJSON(transcript)
	digest := sha256.Sum256(encoded)
	if _, err := h.MigrationPool().Exec(t.Context(), `INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot)
 SELECT $2,actor_user_id,session_id,request,$3,$4,created_at,expires_at,source_snapshot FROM mdm_cohort_previews WHERE id=$1`, template, id, digest[:], encoded); err != nil {
		t.Fatal(err)
	}
	return id
}

// A page costs what it shows. The preview's other pages and its publication
// evidence stay in PostgreSQL, however large the fleet is.
func TestPreviewPageReadsOnlyTheDecisionsItReturns(t *testing.T) {
	t.Parallel()
	_, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	service, received := countedService(t, h)
	template, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	pageItems := nativeBound(service.limits.PageItems)
	transcript := syntheticTranscript(4*pageItems + 1)
	id := storePreview(t, h, template.ID, transcript)
	// The database spells the same JSON with more spaces, and each page also
	// carries the authority reads and the protocol's own messages.
	const perPage = 16 << 10
	budget := func(items []Decision, pages int) int64 {
		return 2*int64(len(mustJSON(items))) + int64(pages)*perPage
	}

	var walked []Decision
	cursor, pages := "", 0
	received.Store(0)
	for {
		before := received.Load()
		page, err := service.PreviewPage(ctx, owner, id, cursor)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		got := received.Load() - before
		t.Logf("page %d: %d decisions, %d bytes from PostgreSQL", pages, len(page.Items), got)
		if want := budget(page.Items, 1); got > want {
			t.Errorf("page %d read %d bytes from PostgreSQL for %d decisions, want at most %d", pages, got, len(page.Items), want)
		}
		if page.Total != len(transcript.Decisions) || !page.AsOf.Equal(template.AsOf) || page.Complete != (page.NextCursor == "") {
			t.Fatalf("page %d: total=%d as of=%s complete=%t cursor=%q", pages, page.Total, page.AsOf, page.Complete, page.NextCursor)
		}
		walked = append(walked, page.Items...)
		if page.Complete {
			break
		}
		if len(page.Items) != pageItems || pages > 5 {
			t.Fatalf("page %d held %d decisions", pages, len(page.Items))
		}
		cursor = page.NextCursor
	}
	total := received.Load()
	t.Logf("walk: %d pages, %d bytes from PostgreSQL; the stored preview is %d bytes", pages, total, len(mustJSON(transcript)))
	if want := budget(transcript.Decisions, pages); total > want {
		t.Errorf("the walk read %d bytes from PostgreSQL, want at most %d", total, want)
	}
	if pages != 5 || string(mustJSON(walked)) != string(mustJSON(transcript.Decisions)) {
		t.Fatalf("the walk returned %d decisions on %d pages, not the stored decisions in their order", len(walked), pages)
	}
}

// The refusals a caller can see do not depend on how a page is read.
func TestPreviewPageKeepsItsCursorAndEmptyAnswers(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	template, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	pageItems := nativeBound(service.limits.PageItems)
	full := storePreview(t, h, template.ID, syntheticTranscript(pageItems))
	empty := storePreview(t, h, template.ID, captured{Decisions: []Decision{}})
	absent := storePreview(t, h, template.ID, captured{})
	at := func(id, position string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(id + "/" + position))
	}
	page, err := service.PreviewPage(ctx, owner, full, "")
	if err != nil || len(page.Items) != pageItems || !page.Complete || page.NextCursor != "" {
		t.Fatalf("a preview of exactly one page: items=%d complete=%t cursor=%q err=%v", len(page.Items), page.Complete, page.NextCursor, err)
	}
	page, err = service.PreviewPage(ctx, owner, full, at(full, strconv.Itoa(pageItems-1)))
	if err != nil || len(page.Items) != 1 || !page.Complete {
		t.Fatalf("the last decision: items=%d complete=%t err=%v", len(page.Items), page.Complete, err)
	}
	for _, id := range []string{empty, absent} {
		page, err := service.PreviewPage(ctx, owner, id, "")
		if err != nil || page.Items == nil || len(page.Items) != 0 || page.Total != 0 || !page.Complete {
			t.Fatalf("a preview without decisions: %+v err=%v", page, err)
		}
	}
	for name, test := range map[string]struct {
		id, cursor string
		want       error
	}{
		"past the end":           {full, at(full, strconv.Itoa(pageItems)), ErrInvalid},
		"start of an empty list": {empty, at(empty, "0"), ErrInvalid},
		"negative":               {full, at(full, "-1"), ErrInvalid},
		"beyond a subscript":     {full, at(full, strconv.Itoa(math.MaxInt32)), ErrInvalid},
		"largest integer":        {full, at(full, strconv.Itoa(math.MaxInt)), ErrInvalid},
		"not a number":           {full, at(full, "one"), ErrInvalid},
		"another preview":        {full, at(empty, "0"), ErrInvalid},
		"not base64":             {full, "*", ErrInvalid},
		"unknown preview":        {uuid.NewString(), "*", pgx.ErrNoRows},
	} {
		if _, err := service.PreviewPage(ctx, owner, test.id, test.cursor); !errors.Is(err, test.want) {
			t.Errorf("%s: err=%v, want %v", name, err, test.want)
		}
	}
}
