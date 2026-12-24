package applebusiness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pagedFixture serves the organisation listing and the server linkage as
// cursor-paged lists that the test can change between passes.
type pagedFixture struct {
	mu          sync.Mutex
	org         [][]string // pages of device IDs
	linked      [][]string
	cutListing  context.CancelFunc // cancel the pass when it reads a continuation
	cutLinkage  context.CancelFunc
	badDetail   map[string]int // device ID -> status for its single-device read (0: malformed body)
	lockStatus  map[string]int
	tokenStatus int
	tokenBody   string // a 200 token answer to serve instead of the valid one
	// Nonzero statuses override continuation responses for the respective walk.
	listingStatus int
	linkageStatus int

	// pageAllowance, when set, lets cutListing pass that many listing pages
	// in one pass (counted in served) before it cuts, instead of cutting at
	// the first continuation.
	pageAllowance int
	served        int
	// stall holds device IDs whose next single-device read never answers:
	// the handler calls onStall and waits until the client gives up.
	stall    map[string]bool
	onStall  func()
	requests map[string]int // "token", "listing", "linkage", "detail"
}

func (p *pagedFixture) count(kind string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests[kind]
}

func (p *pagedFixture) page(pages [][]string, cursor, prefix string) ([]string, string) {
	index := 0
	if cursor != "" {
		_, after, _ := strings.Cut(cursor, prefix)
		for i := range pages {
			if after == string(rune('0'+i)) {
				index = i
			}
		}
	}
	next := ""
	if index+1 < len(pages) {
		next = prefix + string(rune('0'+index+1))
	}
	return pages[index], next
}

func newPagedFixture(t *testing.T, p *pagedFixture) *Client {
	t.Helper()
	material, _ := fixtureMaterial(t, "paged")
	material.ExpiresAt = time.Now().UTC().Add(45 * 24 * time.Hour)
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		cursor := r.URL.Query().Get("cursor")
		page := func(ids []string, next string, attributes bool) string {
			entries := make([]string, 0, len(ids))
			for _, id := range ids {
				if attributes {
					entries = append(entries, `{"type":"orgDevices","id":"`+id+`","attributes":{"serialNumber":"SER-`+id+`"}}`)
				} else {
					entries = append(entries, `{"type":"orgDevices","id":"`+id+`"}`)
				}
			}
			body := `{"data":[` + strings.Join(entries, ",") + `]`
			if next != "" {
				body += `,"links":{"next":"https://api-business.apple.com/ignored"},"meta":{"paging":{"nextCursor":"` + next + `"}}`
			}
			return body + "}"
		}
		if p.requests == nil {
			p.requests = map[string]int{}
		}
		switch path := r.URL.Path; {
		case path == "/auth/oauth2/token":
			p.requests["token"]++
		case path == "/v1/orgDevices":
			p.requests["listing"]++
		case strings.HasPrefix(path, "/v1/mdmServers/"):
			p.requests["linkage"]++
		case strings.HasPrefix(path, "/v1/orgDevices/"):
			p.requests["detail"]++
		}
		// abandon closes the connection without any response, so the
		// client can only see the cancellation that came before it: a
		// handler that just returns would send an empty 200 that can reach
		// the client first and read as a malformed page.
		abandon := func() {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("fixture could not take over the connection: %v", err)
				return
			}
			_ = conn.Close()
		}
		// cut ends the pass, then abandons the request.
		cut := func(cancel context.CancelFunc) {
			p.mu.Unlock()
			cancel()
			p.mu.Lock()
			abandon()
		}
		switch path := r.URL.Path; {
		case path == "/auth/oauth2/token":
			if p.tokenStatus != 0 {
				w.WriteHeader(p.tokenStatus)
				return
			}
			if p.tokenBody != "" {
				replyJSON(w, p.tokenBody)
				return
			}
			replyJSON(w, validTokenJSON)
		case path == "/v1/orgDevices":
			if p.cutListing != nil && ((p.pageAllowance == 0 && cursor != "") || (p.pageAllowance != 0 && p.served >= p.pageAllowance)) {
				cut(p.cutListing)
				return
			}
			if cursor != "" && p.listingStatus != 0 {
				w.WriteHeader(p.listingStatus)
				return
			}
			p.served++
			ids, next := p.page(p.org, cursor, "org-")
			replyJSON(w, page(ids, next, true))
		case path == "/v1/mdmServers/"+fixtureServerID+"/relationships/devices":
			if p.cutLinkage != nil {
				cut(p.cutLinkage)
				return
			}
			if cursor != "" && p.linkageStatus != 0 {
				w.WriteHeader(p.linkageStatus)
				return
			}
			ids, next := p.page(p.linked, cursor, "link-")
			replyJSON(w, page(ids, next, false))
		case strings.HasSuffix(path, "/activationLockStatus"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/orgDevices/"), "/activationLockStatus")
			if status := p.lockStatus[id]; status != 0 {
				w.WriteHeader(status)
				return
			}
			replyJSON(w, `{"data":{"type":"activationLockStatus","id":"`+id+`","attributes":{"isLocked":false,"lockType":"NONE"}}}`)
		case strings.HasPrefix(path, "/v1/orgDevices/"):
			id := strings.TrimPrefix(path, "/v1/orgDevices/")
			if p.stall[id] {
				delete(p.stall, id)
				onStall := p.onStall
				p.mu.Unlock()
				if onStall == nil {
					t.Error("a detail read stalled with nothing to end it")
				} else {
					onStall()
				}
				p.mu.Lock()
				abandon()
				return
			}
			if status, bad := p.badDetail[id]; bad {
				if status != 0 {
					w.WriteHeader(status)
					return
				}
				replyJSON(w, `{"data":{"type":"orgDevices","id":"someone-else","attributes":{}}}`)
				return
			}
			replyJSON(w, `{"data":{"type":"orgDevices","id":"`+id+`","attributes":{"serialNumber":"SER-`+id+`","isMdmMigrationCapable":true}}}`)
		default:
			t.Errorf("unexpected fixture request %s", path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fixtureClient(t, server, "instance-a", "custody/paged", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return material, nil
	})
	c.now = time.Now
	return c
}

func withLimits(t *testing.T, pages, details int) {
	t.Helper()
	saved := *limits
	limits.SyncMaxPages, limits.DetailReadsPerPass = pages, details
	t.Cleanup(func() { *limits = saved })
}

func (d *orgDatabase) listed(t *testing.T) []string {
	t.Helper()
	rows, err := d.h.MigrationPool().Query(t.Context(), `SELECT d.org_device_id FROM apple_business_org_devices d JOIN apple_business_sync_state s ON s.singleton
WHERE s.listing_complete_generation IS NOT NULL AND d.listed_generation>=s.listing_complete_generation ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

func (d *orgDatabase) linkedNow(t *testing.T) []string {
	t.Helper()
	rows, err := d.h.MigrationPool().Query(t.Context(), `SELECT d.org_device_id FROM apple_business_org_devices d JOIN apple_business_sync_state s ON s.singleton
WHERE s.linkage_server_id=d.linked_server_id AND d.linked_generation>=s.linkage_complete_generation ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

// An organisation larger than one pass's page budget is still traversed: a
// capped pass resumes from where it stopped instead of re-reading the same
// first pages, the complete generation is the traversal's first pass, and a
// device missing from a later complete traversal is absent again. An
// unfinished traversal never marks anything absent.
func TestSyncResumesCappedListingAndLinkageAcrossPasses(t *testing.T) {
	withLimits(t, 1, 50)
	ctx := t.Context()
	d := startOrgDatabase(t)
	p := &pagedFixture{
		org:    [][]string{{"dev-1", "dev-2"}, {"dev-3", "dev-4"}, {"dev-5"}},
		linked: [][]string{{"dev-1"}, {"dev-3"}},
	}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	run := func(wantListing, wantLinkage bool) {
		t.Helper()
		result, err := s.Run(ctx)
		if err != nil || result.ListingComplete != wantListing || result.LinkageComplete != wantLinkage {
			t.Fatalf("pass %+v %v, want listing complete %v linkage complete %v", result, err, wantListing, wantLinkage)
		}
	}
	run(false, false)
	if got := d.listed(t); len(got) != 0 {
		t.Fatalf("an unfinished traversal listed %v", got)
	}
	run(false, true)
	if got := strings.Join(d.linkedNow(t), ","); got != "dev-1,dev-3" {
		t.Fatalf("linked %q after the linkage traversal, want dev-1,dev-3", got)
	}
	run(true, false)
	if got := strings.Join(d.listed(t), ","); got != "dev-1,dev-2,dev-3,dev-4,dev-5" {
		t.Fatalf("listed %q after the whole traversal, want all five", got)
	}
	// dev-4 leaves the organisation. Until the next traversal completes it is
	// still listed; afterwards it is absent.
	p.mu.Lock()
	p.org = [][]string{{"dev-1", "dev-2"}, {"dev-3"}, {"dev-5"}}
	p.mu.Unlock()
	run(false, true)
	run(false, false)
	if got := strings.Join(d.listed(t), ","); got != "dev-1,dev-2,dev-3,dev-4,dev-5" {
		t.Fatalf("an unfinished traversal changed the listing to %q", got)
	}
	run(true, true)
	if got := strings.Join(d.listed(t), ","); got != "dev-1,dev-2,dev-3,dev-5" {
		t.Fatalf("listed %q after dev-4 left, want it absent", got)
	}
}

func TestSyncRestartsWalkAfterBadRequestOnContinuation(t *testing.T) {
	for _, walk := range []string{"organisation", "linkage"} {
		t.Run(walk, func(t *testing.T) {
			withLimits(t, 1, 50)
			ctx := t.Context()
			d := startOrgDatabase(t)
			p := &pagedFixture{org: [][]string{{"old"}}, linked: [][]string{{"old"}}}
			s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
			if err != nil {
				t.Fatal(err)
			}
			listed := d.listed
			if walk == "linkage" {
				listed = d.linkedNow
			}
			if result, err := s.Run(ctx); err != nil || !result.ListingComplete || !result.LinkageComplete {
				t.Fatalf("initial snapshot: %+v, %v", result, err)
			}

			p.mu.Lock()
			if walk == "organisation" {
				p.org = [][]string{{"prefix"}, {"tail"}}
				p.listingStatus = http.StatusBadRequest
			} else {
				p.linked = [][]string{{"prefix"}, {"tail"}}
				p.linkageStatus = http.StatusBadRequest
			}
			p.mu.Unlock()
			if _, err := s.Run(ctx); err != nil {
				t.Fatalf("first page: %v", err)
			}
			if _, err := s.Run(ctx); !errors.Is(err, ErrUpstream) {
				t.Fatalf("rejected continuation: %v, want upstream failure", err)
			}
			if got := listed(t); !slices.Contains(got, "old") {
				t.Fatalf("a refused continuation removed the last complete record: %v", got)
			}

			// Apple still refuses the old cursor. Only a fresh walk can see
			// the changed first page and finish with the new snapshot.
			p.mu.Lock()
			if walk == "organisation" {
				p.org = [][]string{{"replacement"}}
			} else {
				p.linked = [][]string{{"replacement"}}
			}
			p.mu.Unlock()
			if result, err := s.Run(ctx); err != nil || !result.ListingComplete || !result.LinkageComplete {
				t.Fatalf("fresh walk after rejected continuation: %+v, %v", result, err)
			}
			if got := strings.Join(listed(t), ","); got != "replacement" {
				t.Fatalf("completed walk recorded %q, want replacement", got)
			}
		})
	}
}

// Every continuation runs the walks' share out, so the first page is not
// seen again. Detail must still make progress in the rest of each pass.
func TestSyncPendingDetailSurvivesInterruptedListing(t *testing.T) {
	for _, tc := range []struct {
		name       string
		badStatus  int
		wantDetail string
	}{
		{"all devices", 0, "dev-1,dev-2,dev-3"},
		{"permanent device error", http.StatusNotFound, "dev-2,dev-3"},
		{"permanent upstream error", http.StatusInternalServerError, "dev-2,dev-3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withLimits(t, 2, 1)
			d := startOrgDatabase(t)
			p := &pagedFixture{
				org:    [][]string{{"dev-1", "dev-2", "dev-3"}, {"not-read"}},
				linked: [][]string{{}},
			}
			if tc.badStatus != 0 {
				p.badDetail = map[string]int{"dev-1": tc.badStatus}
			}
			s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
			if err != nil {
				t.Fatal(err)
			}
			clock := &shareClock{}
			s.afterFunc = clock.afterFunc
			run := func() (SyncResult, error) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				p.mu.Lock()
				p.cutListing = func() {
					if !clock.expire() {
						t.Error("the walks ran without a share")
						cancel()
					}
				}
				p.mu.Unlock()
				return s.Run(ctx)
			}
			// The walks' share ran out; the upstream case also reports the
			// detail failure that ended its stage.
			stopped := func(err error) bool {
				return errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
			}
			if got, err := run(); got.Listed != 3 || got.ListingComplete || got.DetailRead+got.DetailFailed != 1 || !stopped(err) {
				t.Fatalf("initial interrupted listing: %+v, %v", got, err)
			}
			for range 2 {
				got, err := run()
				if got.Listed != 0 || got.ListingComplete || got.DetailRead+got.DetailFailed != 1 || !stopped(err) {
					t.Fatalf("follow-up while listing is still blocked: %+v, %v", got, err)
				}
			}
			var observed, attempted string
			if err := d.pool.QueryRow(t.Context(), `SELECT
coalesce(string_agg(org_device_id, ',' ORDER BY org_device_id) FILTER (WHERE detail_observed_at IS NOT NULL), ''),
coalesce(string_agg(org_device_id, ',' ORDER BY org_device_id) FILTER (WHERE detail_attempted_at IS NOT NULL), '')
FROM apple_business_org_devices`).Scan(&observed, &attempted); err != nil {
				t.Fatal(err)
			}
			if observed != tc.wantDetail || attempted != "dev-1,dev-2,dev-3" {
				t.Fatalf("after three truncated passes: detail=%q, attempted=%q; want detail=%q, attempted for all three", observed, attempted, tc.wantDetail)
			}
		})
	}
}

// New pages with lexically earlier IDs must not jump the pending prefix, and
// pending detail never pauses or slows the listing: once the prefix is
// served, later devices take their turn in arrival order.
func TestSyncPendingDetailBoundsListingWithoutDroppingPages(t *testing.T) {
	withLimits(t, 2, 1)
	limits.PageItems = 2
	d := startOrgDatabase(t)
	p := &pagedFixture{
		org:    [][]string{{"dev-z1", "dev-z2"}, {"dev-a1", "dev-a2"}, {"dev-b1", "dev-b2"}, {"dev-c1", "dev-c2"}},
		linked: [][]string{{}},
	}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.cutListing = cancel
	if got, err := s.Run(ctx); got.Listed != 2 || !onlyCancelled(err) {
		t.Fatalf("seed interrupted listing: %+v, %v", got, err)
	}
	p.mu.Lock()
	p.cutListing = nil
	p.mu.Unlock()
	for pass, want := range []struct {
		listed   int
		complete bool
		observed string
	}{
		{4, false, "dev-z1"},
		{2, true, "dev-z1,dev-z2"},
		{4, false, "dev-a1,dev-z1,dev-z2"},
		{4, true, "dev-a1,dev-a2,dev-z1,dev-z2"},
	} {
		got, err := s.Run(t.Context())
		if err != nil || got.Listed != want.listed || got.ListingComplete != want.complete || !got.LinkageComplete ||
			got.DetailRead != 1 || got.DetailFailed != 0 {
			t.Fatalf("pass %d: %+v, %v; want %d listed, complete=%v, one successful detail and complete linkage", pass+1, got, err, want.listed, want.complete)
		}
		var observed string
		if err := d.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(org_device_id, ',' ORDER BY org_device_id), '')
FROM apple_business_org_devices WHERE detail_observed_at IS NOT NULL`).Scan(&observed); err != nil {
			t.Fatal(err)
		}
		if observed != want.observed {
			t.Fatalf("pass %d: detail observed for %q, want %q", pass+1, observed, want.observed)
		}
	}
	if got := strings.Join(d.listed(t), ","); got != "dev-a1,dev-a2,dev-b1,dev-b2,dev-c1,dev-c2,dev-z1,dev-z2" {
		t.Fatalf("complete listing after backpressure: %q", got)
	}
}

// At capacity, a denied detail must free its slot without publishing the
// successful half of the read or blocking either independently readable walk.
func TestSyncPendingDetailForbiddenDoesNotBlockWalks(t *testing.T) {
	for _, lockDenied := range []bool{false, true} {
		name := "device"
		if lockDenied {
			name = "activation-lock"
		}
		t.Run(name, func(t *testing.T) {
			withLimits(t, 2, 1)
			limits.PageItems = 1
			d := startOrgDatabase(t)
			p := &pagedFixture{
				org:    [][]string{{"dev-1"}, {"dev-2"}, {"dev-3"}},
				linked: [][]string{{"dev-1", "dev-2", "dev-3"}},
			}
			if lockDenied {
				p.lockStatus = map[string]int{"dev-1": http.StatusForbidden}
			} else {
				p.badDetail = map[string]int{"dev-1": http.StatusForbidden}
			}
			c := newPagedFixture(t, p)
			s, err := NewSync(c, d.pool, fixtureServerID)
			if err != nil {
				t.Fatal(err)
			}
			// Cancel at linkage after listing fills the two-page budget.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p.cutLinkage = cancel
			got, err := s.Run(ctx)
			if !onlyCancelled(err) || got.Listed != 2 || got.ListingComplete || got.DetailRead != 0 {
				t.Fatalf("interrupted seed: %+v, %v", got, err)
			}
			p.mu.Lock()
			p.cutLinkage = nil
			p.mu.Unlock()
			got, err = s.Run(t.Context())
			if err != nil || got.DetailFailed != 1 || got.DetailRead != 0 || got.Listed != 1 || !got.ListingComplete || !got.LinkageComplete {
				t.Fatalf("denial blocked walks or changed the detail budget: %+v, %v", got, err)
			}
			for range 2 {
				got, err := s.Run(t.Context())
				if err != nil || got.DetailRead != 1 || got.DetailFailed != 0 || !got.LinkageComplete {
					t.Fatalf("healthy detail did not rotate through: %+v, %v", got, err)
				}
			}
			got, err = s.Run(t.Context())
			// The new walk lists its two-page budget in full; the denied
			// device is the oldest attempt and takes the one slot.
			if err != nil || got.DetailFailed != 1 || got.DetailRead != 0 || got.Listed != 2 || !got.LinkageComplete {
				t.Fatalf("repeat denial blocked walks or consumed more than one slot: %+v, %v", got, err)
			}
			var observed string
			var failedOnly bool
			if err := d.pool.QueryRow(t.Context(), `SELECT
coalesce(string_agg(org_device_id, ',' ORDER BY org_device_id) FILTER (WHERE detail_observed_at IS NOT NULL), ''),
coalesce(bool_and(detail_attempted_at IS NOT NULL AND detail_observed_at IS NULL AND activation_lock_locked IS NULL AND migration_capable IS NULL) FILTER (WHERE org_device_id='dev-1'), false)
FROM apple_business_org_devices`).Scan(&observed, &failedOnly); err != nil {
				t.Fatal(err)
			}
			if observed != "dev-2,dev-3" || !failedOnly {
				t.Fatalf("observed detail for %q, denial was attempt-only: %v", observed, failedOnly)
			}
			if got := strings.Join(d.linkedNow(t), ","); got != "dev-1,dev-2,dev-3" {
				t.Fatalf("linkage recorded %q after permanent detail denial", got)
			}

			// The same status from a new token exchange is not a detail
			// attempt: the client never reached a resource endpoint.
			afterTokenExpiry := time.Now().Add(2 * time.Hour)
			c.now = func() time.Time { return afterTokenExpiry }
			p.mu.Lock()
			p.tokenStatus = http.StatusForbidden
			p.mu.Unlock()
			got, err = s.Run(t.Context())
			if !errors.Is(err, ErrForbidden) || got != (SyncResult{}) {
				t.Fatalf("token exchange refusal did not stop the pass: %+v, %v", got, err)
			}
		})
	}
}

// A device whose detail read keeps failing is tried, set aside and retried
// later, never at the front of every pass: the other devices still get their
// detail within the per-pass budget. A rate limit stops the pass and marks
// nothing, because it says nothing about the device.
func TestSyncDetailFailureDoesNotStarveOtherDevices(t *testing.T) {
	withLimits(t, 200, 2)
	ctx := t.Context()
	d := startOrgDatabase(t)
	p := &pagedFixture{
		org:       [][]string{{"dev-1", "dev-2", "dev-3", "dev-4", "dev-5"}},
		linked:    [][]string{{}},
		badDetail: map[string]int{"dev-1": 0, "dev-2": http.StatusNotFound},
	}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	observed := func() string {
		t.Helper()
		var got string
		if err := d.h.MigrationPool().QueryRow(ctx, `SELECT coalesce(string_agg(org_device_id,',' ORDER BY org_device_id),'') FROM apple_business_org_devices WHERE detail_observed_at IS NOT NULL`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for range 3 {
		if _, err := s.Run(ctx); err != nil {
			t.Fatalf("a device-specific failure failed the pass: %v", err)
		}
	}
	if got := observed(); got != "dev-3,dev-4,dev-5" {
		t.Fatalf("detail observed for %q after three passes, want the three healthy devices", got)
	}

	// A rate limit stops the pass without moving any device in the queue.
	attempts := func() string {
		t.Helper()
		var got string
		if err := d.h.MigrationPool().QueryRow(ctx, `SELECT string_agg(org_device_id||'='||coalesce(detail_attempted_at::text,'never'),',' ORDER BY org_device_id) FROM apple_business_org_devices`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := attempts()
	p.mu.Lock()
	p.badDetail = map[string]int{}
	p.lockStatus = map[string]int{"dev-1": http.StatusTooManyRequests, "dev-2": http.StatusTooManyRequests,
		"dev-3": http.StatusTooManyRequests, "dev-4": http.StatusTooManyRequests, "dev-5": http.StatusTooManyRequests}
	p.mu.Unlock()
	if _, err := s.Run(ctx); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate limit: %v", err)
	}
	if after := attempts(); after != before {
		t.Fatalf("a rate-limited pass moved devices in the queue:\n%s\n%s", before, after)
	}
}

// onlyCancelled reports whether every failure joined into err is a
// cancellation. Run adds the caller's cancellation to any error of a pass
// whose context ended, so errors.Is(err, context.Canceled) alone could hide
// another failure beside it.
func onlyCancelled(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, part := range joined.Unwrap() {
			if !onlyCancelled(part) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, context.Canceled)
}

func (d *orgDatabase) detailState(t *testing.T) (observed, attempted string) {
	t.Helper()
	if err := d.h.MigrationPool().QueryRow(t.Context(), `SELECT
coalesce(string_agg(org_device_id, ',' ORDER BY org_device_id) FILTER (WHERE detail_observed_at IS NOT NULL), ''),
coalesce(string_agg(org_device_id, ',' ORDER BY org_device_id) FILTER (WHERE detail_attempted_at IS NOT NULL), '')
FROM apple_business_org_devices`).Scan(&observed, &attempted); err != nil {
		t.Fatal(err)
	}
	return observed, attempted
}

// seedPending runs one pass that lists the first page and is cut at the
// continuation, leaving that page's devices pending.
func seedPending(t *testing.T, s *Sync, p *pagedFixture, listed int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.mu.Lock()
	p.cutListing = cancel
	p.mu.Unlock()
	if got, err := s.Run(ctx); got.Listed != listed || got.DetailRead != 0 || !onlyCancelled(err) {
		t.Fatalf("seed interrupted listing: %+v, %v", got, err)
	}
	p.mu.Lock()
	p.cutListing = nil
	p.mu.Unlock()
}

// A token exchange failure says nothing about a device, whatever its status:
// the pending reads never reached a detail endpoint, so nothing is marked or
// dropped and the same devices are served once the exchange recovers.
func TestSyncTokenFailureLeavesPendingDetailUntouched(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"not found", http.StatusNotFound, "", ErrNotFound},
		{"malformed", 0, `{"access_token":`, ErrInvalidResponse},
		{"upstream", http.StatusInternalServerError, "", ErrUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withLimits(t, 2, 4)
			d := startOrgDatabase(t)
			p := &pagedFixture{org: [][]string{{"dev-1", "dev-2"}, {"dev-3"}}, linked: [][]string{{}}}
			c := newPagedFixture(t, p)
			s, err := NewSync(c, d.pool, fixtureServerID)
			if err != nil {
				t.Fatal(err)
			}
			seedPending(t, s, p, 2)

			// Outlive the cached token so the next read must exchange.
			afterTokenExpiry := time.Now().Add(2 * time.Hour)
			c.now = func() time.Time { return afterTokenExpiry }
			p.mu.Lock()
			p.tokenStatus, p.tokenBody = tc.status, tc.body
			p.requests = nil
			p.mu.Unlock()
			got, err := s.Run(t.Context())
			if !errors.Is(err, tc.want) || got != (SyncResult{}) {
				t.Fatalf("token failure: %+v, %v; want the pass stopped with %v before any detail or listing", got, err, tc.want)
			}
			if n := p.count("token"); n != 1 {
				t.Fatalf("token exchanges = %d, want the one failed exchange that stopped the pass", n)
			}
			if n := p.count("detail") + p.count("listing"); n != 0 {
				t.Fatalf("%d detail or listing requests after a failed token exchange", n)
			}
			if observed, attempted := d.detailState(t); observed != "" || attempted != "" {
				t.Fatalf("token failure wrote detail=%q attempted=%q, want neither", observed, attempted)
			}

			p.mu.Lock()
			p.tokenStatus, p.tokenBody = 0, ""
			p.mu.Unlock()
			if got, err := s.Run(t.Context()); err != nil || got.DetailRead != 3 || got.DetailFailed != 0 || !got.ListingComplete {
				t.Fatalf("recovered pass: %+v, %v; want both pending devices and the rest of the listing read", got, err)
			}
			if observed, _ := d.detailState(t); observed != "dev-1,dev-2,dev-3" {
				t.Fatalf("detail observed for %q after recovery, want every listed device", observed)
			}
		})
	}
}

// Only walks that ran out of their own reserved share, with the pass still
// live, let the pass go on to detail. A rate limit that returns at the
// moment the share runs out still stops the pass, and neither outcome marks
// or drops a pending device.
func TestSyncWalkShareStopsOnlyForItsOwnDeadline(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rateLimit bool
	}{
		{"rate limit as the share runs out", true},
		{"stalled listing spends the share", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withLimits(t, 2, 4)
			d := startOrgDatabase(t)
			p := &pagedFixture{org: [][]string{{"dev-1", "dev-2"}, {"dev-3"}}, linked: [][]string{{}}}
			s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
			if err != nil {
				t.Fatal(err)
			}
			clock := &shareClock{}
			s.afterFunc = clock.afterFunc
			seedPending(t, s, p, 2)

			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			p.mu.Lock()
			p.requests = nil
			if tc.rateLimit {
				p.listingStatus = http.StatusTooManyRequests
				clock.expireOnStop = true
			} else {
				p.cutListing = func() {
					if !clock.expire() {
						t.Error("the walks ran without a reserved share")
						cancel()
					}
				}
			}
			p.mu.Unlock()
			got, err := s.Run(ctx)
			if share := clock.lastArmed(); share <= 25*time.Second || share > 30*time.Second {
				t.Fatalf("walk share armed for %v, want half of the pass's remaining minute", share)
			}
			if tc.rateLimit {
				if !errors.Is(err, ErrRateLimited) || got.DetailRead != 0 || got.ListingComplete || p.count("detail") != 0 {
					t.Fatalf("rate limit at the share boundary: %+v, %v, %d detail reads; want the pass stopped before detail",
						got, err, p.count("detail"))
				}
				if observed, attempted := d.detailState(t); observed != "" || attempted != "" {
					t.Fatalf("a rate-limited pass wrote detail=%q attempted=%q, want neither", observed, attempted)
				}
			} else if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || got.Listed != 0 || got.ListingComplete ||
				got.DetailRead != 2 {
				t.Fatalf("spent share: %+v, %v; want both pending devices read after the share ran out", got, err)
			}

			p.mu.Lock()
			p.listingStatus, p.cutListing = 0, nil
			p.mu.Unlock()
			clock.expireOnStop = false
			if got, err := s.Run(t.Context()); err != nil || !got.ListingComplete {
				t.Fatalf("follow-up pass: %+v, %v", got, err)
			}
			if observed, _ := d.detailState(t); observed != "dev-1,dev-2,dev-3" {
				t.Fatalf("detail observed for %q after the follow-up, want every listed device", observed)
			}
		})
	}
}

// A pass whose reads all succeeded but whose caller cancelled while it was
// committing them still reports the cancellation: the committed prefix keeps
// its detail pending for the next pass instead of reading as a clean pass.
// The commit is held on a table lock so the cancellation lands inside it.
func TestSyncReturnsCancellationAfterCommittedPrefix(t *testing.T) {
	withLimits(t, 2, 4)
	d := startOrgDatabase(t)
	p := &pagedFixture{org: [][]string{{"dev-1", "dev-2"}}, linked: [][]string{{}}}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := d.h.AdminPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(t.Context(), `LOCK TABLE apple_business_sync_state IN EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type outcome struct {
		result SyncResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := s.Run(ctx)
		done <- outcome{result, err}
	}()
	waitFor := time.NewTimer(30 * time.Second)
	defer waitFor.Stop()
	for {
		var waiting int
		if err := d.h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM pg_locks
WHERE relation='apple_business_sync_state'::regclass AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case got := <-done:
			t.Fatalf("pass finished before its commit was held: %+v, %v", got.result, got.err)
		case <-waitFor.C:
			t.Fatal("the pass never reached its commit")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err := blocker.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if !onlyCancelled(got.err) || got.result.Listed != 2 || !got.result.ListingComplete || got.result.DetailRead != 0 {
		t.Fatalf("cancelled during commit: %+v, %v; want the committed listing and the cancellation", got.result, got.err)
	}
	if listed := strings.Join(d.listed(t), ","); listed != "dev-1,dev-2" {
		t.Fatalf("committed listing %q, want dev-1,dev-2", listed)
	}
	if observed, _ := d.detailState(t); observed != "" {
		t.Fatalf("detail observed for %q in a cancelled pass", observed)
	}
	if got, err := s.Run(t.Context()); err != nil || got.DetailRead != 2 {
		t.Fatalf("next pass did not serve the deferred detail: %+v, %v", got, err)
	}
	if observed, _ := d.detailState(t); observed != "dev-1,dev-2" {
		t.Fatalf("detail observed for %q, want both committed devices", observed)
	}
}

// AC1 of #1411: an organisation listing longer than one pass, with every
// pass's listing stalled after one page until the walks' share runs out,
// still gets detail for every listed device, in the reserved rest of the
// pass that lists it. Without the share the stall would take the whole pass
// and no detail would ever be read.
func TestSyncServesEveryListedDeviceFromReservedShare(t *testing.T) {
	withLimits(t, 2, 3)
	limits.PageItems = 2
	d := startOrgDatabase(t)
	p := &pagedFixture{
		org:           [][]string{{"dev-0a", "dev-0b"}, {"dev-1a", "dev-1b"}, {"dev-2a", "dev-2b"}, {"dev-3a", "dev-3b"}},
		linked:        [][]string{{}},
		pageAllowance: 1,
	}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	clock := &shareClock{}
	s.afterFunc = clock.afterFunc
	for i, complete := range []bool{false, false, false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		p.mu.Lock()
		p.served = 0
		p.cutListing = func() {
			if !clock.expire() {
				// No share: the stall takes the rest of the pass.
				cancel()
			}
		}
		p.mu.Unlock()
		got, err := s.Run(ctx)
		cancel()
		cut := errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
		if got.Listed != 2 || got.DetailRead != 2 || got.DetailFailed != 0 || got.ListingComplete != complete || cut == complete || (complete && err != nil) {
			t.Fatalf("pass %d: %+v, %v; want a page listed and its two devices read", i+1, got, err)
		}
		if share := clock.lastArmed(); share <= 25*time.Second || share > 30*time.Second {
			t.Fatalf("pass %d: walk share armed for %v, want half of the pass's remaining minute", i+1, share)
		}
	}
	observed, attempted := d.detailState(t)
	all := "dev-0a,dev-0b,dev-1a,dev-1b,dev-2a,dev-2b,dev-3a,dev-3b"
	if observed != all || attempted != all {
		t.Fatalf("after four passes detail=%q attempted=%q, want every listed device", observed, attempted)
	}
	if listed := strings.Join(d.listed(t), ","); listed != all {
		t.Fatalf("listed %q, want the whole organisation", listed)
	}
}

// One cut pass must not slow later listings, however far detail falls
// behind (here one detail read against twenty listed devices a pass, as 50
// against 20,000 are). A later pass that is not cut lists at its full page
// cap, the queue holds at most one entry per device, and a pending device
// listed again keeps its place instead of being dropped or moved back.
func TestSyncCutPassDoesNotSlowLaterListings(t *testing.T) {
	withLimits(t, 10, 1)
	limits.PageItems = 2
	d := startOrgDatabase(t)
	var org [][]string
	for page := range 29 {
		org = append(org, []string{fmt.Sprintf("dev-%02d-a", page), fmt.Sprintf("dev-%02d-b", page)})
	}
	p := &pagedFixture{org: org, linked: [][]string{{}}, pageAllowance: 9}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	// The cut pass lists nine pages and is cut at the tenth.
	seedPending(t, s, p, 18)
	if s.detail.len() != 18 {
		t.Fatalf("cut pass left %d devices pending, want the 18 it listed", s.detail.len())
	}
	// The pages-per-pass cap alone sets the pace, as before pending detail
	// existed: the rest of the walk takes two passes and a whole walk three.
	for i, want := range []struct {
		listed   int
		complete bool
		pending  int
	}{
		{20, false, 37}, {20, true, 56}, // finish the cut walk: every listed device is owed
		// The new walk re-owes only the two devices read since they were
		// listed; the rest are already pending and keep their place.
		{20, false, 57}, {20, false, 56}, {18, true, 55},
	} {
		got, err := s.Run(t.Context())
		if err != nil || got.Listed != want.listed || got.ListingComplete != want.complete || got.DetailRead != 1 || s.detail.len() != want.pending {
			t.Fatalf("pass %d after the cut: %+v, %v, %d pending; want %d listed, complete=%v, one detail read, %d pending",
				i+1, got, err, s.detail.len(), want.listed, want.complete, want.pending)
		}
	}
}

// A listing stopped by Apple part way (a rate limit or an upstream failure)
// skipped the detail stage for the devices it did list, so their detail is
// owed to the next pass rather than dropped until a later walk.
func TestSyncListingFailureDefersListedDetail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		want   error
	}{
		{"rate limit", http.StatusTooManyRequests, ErrRateLimited},
		{"upstream", http.StatusInternalServerError, ErrUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withLimits(t, 2, 4)
			d := startOrgDatabase(t)
			p := &pagedFixture{org: [][]string{{"dev-1", "dev-2"}, {"dev-3"}}, linked: [][]string{{}}, listingStatus: tc.status}
			s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := s.Run(t.Context()); !errors.Is(err, tc.want) || got.Listed != 2 || got.DetailRead != 0 {
				t.Fatalf("listing stopped part way: %+v, %v", got, err)
			}
			p.mu.Lock()
			p.listingStatus = 0
			p.mu.Unlock()
			if got, err := s.Run(t.Context()); err != nil || got.DetailRead != 3 || !got.ListingComplete {
				t.Fatalf("recovered pass: %+v, %v; want the deferred and the newly listed detail", got, err)
			}
			if observed, _ := d.detailState(t); observed != "dev-1,dev-2,dev-3" {
				t.Fatalf("detail observed for %q, want every listed device", observed)
			}
		})
	}
}
