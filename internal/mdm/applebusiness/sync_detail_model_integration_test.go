package applebusiness

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var detailModelSeeds = flag.Uint64("detail-model-seeds", 12, "seeds TestSyncDetailQueueModel runs")

// modelOrg is a synthetic tenant for the detail queue model. It records,
// independently of the sync, which devices each pass's listing returned and
// which devices had a detail attempt Apple answered: both halves read, or a
// device or upstream failure. It injects one cut and at most one fault a pass
// at request counts the test chooses, so every run is a pure function of
// its seed.
type modelOrg struct {
	mu        sync.Mutex
	server    *httptest.Server
	devices   []string // listing order
	pageItems int
	broken    map[string]bool // every detail read answers 404
	empty     bool            // the organisation lists nothing
	material  CredentialMaterial

	// Per pass.
	cancel    context.CancelFunc
	allowance int // pages served before the listing is cut; -1 never
	served    int
	cut       bool
	walkEnded bool // a served page had no continuation
	listings  int  // listing requests, served or cut
	// parentCut makes this pass's cut end the whole pass, as a shutdown or
	// the pass deadline would, instead of the walks' share.
	parentCut bool
	// budget, when set, answers 429 to every resource request after that
	// many in one pass, as Apple's per-client request budget does.
	budget, used int
	fault        modelFault
	requests     int // detail requests this pass
	fired        bool
	clock        *shareClock
	listed       []string
	attempted    []string

	// Across passes, so a model run can show what it exercised.
	cuts, parentCuts, stalls, brokenReads, restarts int
	faults                                          map[modelFaultKind]int
}

type modelFaultKind int

const (
	faultNone modelFaultKind = iota
	// faultStall never answers and takes the rest of the pass.
	faultStall
	faultRateLimit
	faultUpstream
)

type modelFault struct {
	kind modelFaultKind
	at   int // the detail request it answers, counted from 1 in each pass
}

func newModelOrg(t *testing.T, o *modelOrg) {
	t.Helper()
	o.material, _ = fixtureMaterial(t, "model")
	o.material.ExpiresAt = time.Now().UTC().Add(45 * 24 * time.Hour)
	o.faults = map[modelFaultKind]int{}
	o.server = newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		abandon := func() {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("model could not take over the connection: %v", err)
				return
			}
			_ = conn.Close()
		}
		path := r.URL.Path
		switch {
		case path == "/auth/oauth2/token":
			replyJSON(w, validTokenJSON)
		case strings.HasPrefix(path, "/v1/") && o.budget > 0 && o.used >= o.budget:
			w.WriteHeader(http.StatusTooManyRequests)
		case path == "/v1/orgDevices":
			o.listings++
			o.used++
			if o.allowance >= 0 && o.served >= o.allowance {
				o.cut = true
				clock, cancel, parent := o.clock, o.cancel, o.parentCut
				if parent {
					o.parentCuts++
				} else {
					o.cuts++
				}
				o.mu.Unlock()
				if parent || !clock.expire() {
					cancel()
				}
				o.mu.Lock()
				abandon()
				return
			}
			o.served++
			index := 0
			if cursor := r.URL.Query().Get("cursor"); cursor != "" {
				index, _ = strconv.Atoi(strings.TrimPrefix(cursor, "m-"))
			}
			var ids []string
			next := ""
			if !o.empty {
				start := min(index*o.pageItems, len(o.devices))
				end := min(start+o.pageItems, len(o.devices))
				ids = o.devices[start:end]
				if end < len(o.devices) {
					next = "m-" + strconv.Itoa(index+1)
				}
			}
			if next == "" {
				o.walkEnded = true
			}
			entries := make([]string, 0, len(ids))
			for _, id := range ids {
				entries = append(entries, `{"type":"orgDevices","id":"`+id+`","attributes":{"serialNumber":"SER-`+id+`"}}`)
			}
			o.listed = append(o.listed, ids...)
			body := `{"data":[` + strings.Join(entries, ",") + `]`
			if next != "" {
				body += `,"links":{"next":"https://api-business.apple.com/ignored"},"meta":{"paging":{"nextCursor":"` + next + `"}}`
			}
			replyJSON(w, body+"}")
		case path == "/v1/mdmServers/"+fixtureServerID+"/relationships/devices":
			o.used++
			replyJSON(w, `{"data":[]}`)
		case strings.HasPrefix(path, "/v1/orgDevices/"):
			rest := strings.TrimPrefix(path, "/v1/orgDevices/")
			id, lockRead := strings.CutSuffix(rest, "/activationLockStatus")
			o.requests++
			o.used++
			if o.fault.kind != faultNone && !o.fired && o.requests == o.fault.at {
				o.fired = true
				o.faults[o.fault.kind]++
				switch o.fault.kind {
				case faultStall:
					// Detail has no share of its own: the stall takes the
					// rest of the pass.
					o.stalls++
					cancel := o.cancel
					o.mu.Unlock()
					cancel()
					o.mu.Lock()
					abandon()
				case faultRateLimit:
					w.WriteHeader(http.StatusTooManyRequests)
				case faultUpstream:
					o.attempted = append(o.attempted, id)
					w.WriteHeader(http.StatusInternalServerError)
				}
				return
			}
			switch {
			case lockRead:
				o.attempted = append(o.attempted, id)
				replyJSON(w, `{"data":{"type":"activationLockStatus","id":"`+id+`","attributes":{"isLocked":false,"lockType":"NONE"}}}`)
			case o.broken[id]:
				o.brokenReads++
				o.attempted = append(o.attempted, id)
				w.WriteHeader(http.StatusNotFound)
			default:
				replyJSON(w, `{"data":{"type":"orgDevices","id":"`+id+`","attributes":{"serialNumber":"SER-`+id+`","isMdmMigrationCapable":false}}}`)
			}
		default:
			t.Errorf("unexpected model request %s", path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// client is a new process's client: no cached token, and references and
// cursors from any earlier client are not its own.
func (o *modelOrg) client(t *testing.T) *Client {
	t.Helper()
	c := fixtureClient(t, o.server, "instance-a", "custody/model", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		o.mu.Lock()
		defer o.mu.Unlock()
		return o.material, nil
	})
	c.now = time.Now
	return c
}

// sync starts a Sync as a new process would, on the same database.
func (o *modelOrg) sync(t *testing.T, d *orgDatabase) *Sync {
	t.Helper()
	s, err := NewSync(o.client(t), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	useShareClock(s, o.clock)
	return s
}

// detailModel drives a Sync against a modelOrg and checks, after every pass,
// the contract of #1411 from the tenant's own record:
//
//   - owed: a device is owed detail from the first pass that listed it
//     without a detail attempt after that listing. Relisting an owed
//     device does not change when it became owed.
//   - restart: a new process holds no queue, so an owed device is detached
//     until its walk lists it again, and is owed from that pass.
//   - bound: an attached owed device gets an attempt before ceil(N/R)
//     passes have run, after the one it was owed from, whose detail stage
//     was not stopped by an injected fault or a cut that ended the whole
//     pass. A listing cut by the walks' share does not count against the
//     bound: the whole point is that cuts cannot starve detail.
//   - invariant: the sync's pending set is exactly the attached owed set,
//     never larger than N, in durable order: never-attempted devices first
//     by the pass that first listed them, then by their last attempt, then
//     by ID.
//   - listing progress: every pass lists, and lists its whole page cap
//     unless it was cut or reached the end of the walk.
type detailModel struct {
	t        *testing.T
	d        *orgDatabase
	s        *Sync
	o        *modelOrg
	n        int
	maxPages int
	bound    int
	pass     int
	owed     map[string]int  // device -> pass it is owed from
	detached map[string]bool // owed, but not held by the current process
	// Durable order, from the tenant's record.
	firstSeen   map[string]int // pass that first listed the device
	lastAttempt map[string]int // global attempt sequence; 0 never
	attempts    int
	clean       []bool // clean[p]: pass p's detail stage was not stopped
	history     []string
}

func newDetailModel(t *testing.T, d *orgDatabase, devices []string, broken map[string]bool, pageItems, maxPages, reads int) *detailModel {
	t.Helper()
	saved := *limits
	limits.SyncMaxPages, limits.DetailReadsPerPass, limits.PageItems = maxPages, reads, pageItems
	t.Cleanup(func() { *limits = saved })
	d.exec(t, `DELETE FROM apple_business_org_devices`)
	d.exec(t, `DELETE FROM apple_business_sync_state`)
	o := &modelOrg{devices: devices, pageItems: pageItems, broken: broken, allowance: -1, clock: &shareClock{}}
	newModelOrg(t, o)
	return &detailModel{t: t, d: d, s: o.sync(t, d), o: o, n: len(devices), maxPages: maxPages, bound: (len(devices) + reads - 1) / reads,
		owed: map[string]int{}, detached: map[string]bool{}, firstSeen: map[string]int{}, lastAttempt: map[string]int{}, clean: []bool{false}}
}

// restart replaces the Sync as a process restart would.
func (m *detailModel) restart() {
	m.t.Helper()
	m.s = m.o.sync(m.t, m.d)
	m.o.mu.Lock()
	m.o.restarts++
	m.o.mu.Unlock()
	for id := range m.owed {
		m.detached[id] = true
	}
	m.history = append(m.history, fmt.Sprintf("restart before pass %d", m.pass+1))
}

// step runs one pass with the listing cut after allowance pages (-1: never)
// and the given fault.
func (m *detailModel) step(allowance int, fault modelFault) { m.stepCut(allowance, false, fault) }

// stepCut is step, with parent choosing whether the cut ends the whole pass.
func (m *detailModel) stepCut(allowance int, parent bool, fault modelFault) {
	m.t.Helper()
	m.pass++
	ctx, cancel := context.WithTimeout(m.t.Context(), time.Hour)
	defer cancel()
	m.o.mu.Lock()
	m.o.cancel, m.o.allowance, m.o.served, m.o.cut, m.o.walkEnded, m.o.listings, m.o.parentCut, m.o.used = cancel, allowance, 0, false, false, 0, parent, 0
	m.o.fault, m.o.requests, m.o.fired = fault, 0, false
	m.o.listed, m.o.attempted = nil, nil
	m.o.mu.Unlock()
	result, err := m.s.Run(ctx)
	m.o.mu.Lock()
	listed, attempted, cut, fired := m.o.listed, m.o.attempted, m.o.cut, m.o.fired
	served, walkEnded, listings := m.o.served, m.o.walkEnded, m.o.listings
	m.o.mu.Unlock()
	m.history = append(m.history, fmt.Sprintf("pass %d: cut after %d pages=%v fault=%v fired=%v listed=%v attempted=%v result=%+v err=%v",
		m.pass, allowance, cut, fault, fired, listed, attempted, result, err))
	if !cut && !fired && err != nil {
		m.fail("a pass with no cut and no fault failed: %v", err)
	}
	if listings == 0 || (!cut && !walkEnded && served != m.maxPages) {
		m.fail("the pass made %d listing requests and listed %d pages (cap %d, cut %v, walk ended %v); want the listing at its full cap",
			listings, served, m.maxPages, cut, walkEnded)
	}
	m.clean = append(m.clean, !fired && (!cut || !parent))
	// The walks run before detail, so this pass's listing comes first.
	for _, id := range listed {
		if _, seen := m.firstSeen[id]; !seen {
			m.firstSeen[id] = m.pass
		}
		if _, owed := m.owed[id]; !owed || m.detached[id] {
			m.owed[id] = m.pass
			delete(m.detached, id)
		}
	}
	for _, id := range attempted {
		delete(m.owed, id)
		delete(m.detached, id)
		m.attempts++
		m.lastAttempt[id] = m.attempts
	}
	for id, since := range m.owed {
		if m.detached[id] {
			continue
		}
		clean := 0
		for p := since + 1; p <= m.pass; p++ {
			if m.clean[p] {
				clean++
			}
		}
		if clean >= m.bound {
			m.fail("%s, owed since pass %d, has no detail attempt after %d passes whose detail stage ran (bound ceil(%d/%d)=%d)",
				id, since, clean, m.n, limits.DetailReadsPerPass, m.bound)
		}
	}
	if pending, ok := pendingDetail(m.s); ok {
		if len(pending) > m.n {
			m.fail("%d pending entries for %d devices", len(pending), m.n)
		}
		got := make([]string, 0, len(pending))
		for _, id := range pending {
			got = append(got, string(id))
		}
		want := make([]string, 0, len(m.owed))
		for id := range m.owed {
			if !m.detached[id] {
				want = append(want, id)
			}
		}
		slices.SortFunc(want, m.durableOrder)
		if !slices.Equal(got, want) {
			m.fail("pending %v, want exactly the owed devices in durable order %v", got, want)
		}
	}
}

// durableOrder is the serving order the database can recover after a
// restart: never attempted first, by the pass that first listed them; then
// least recently attempted; then ID.
func (m *detailModel) durableOrder(a, b string) int {
	la, lb := m.lastAttempt[a], m.lastAttempt[b]
	switch {
	case (la == 0) != (lb == 0):
		if la == 0 {
			return -1
		}
		return 1
	case la != lb:
		return la - lb
	case m.firstSeen[a] != m.firstSeen[b]:
		return m.firstSeen[a] - m.firstSeen[b]
	}
	return strings.Compare(a, b)
}

func (m *detailModel) fail(format string, args ...any) {
	m.t.Helper()
	m.t.Fatalf(format+"\n%s", append(args, strings.Join(m.history, "\n"))...)
}

// drain lets every page be listed again without cuts or faults, then stops
// the organisation listing anything and checks that nothing is still owed.
func (m *detailModel) drain(walk int) {
	m.t.Helper()
	for range 2*walk + 1 {
		m.step(-1, modelFault{})
	}
	m.o.mu.Lock()
	m.o.empty = true
	m.o.mu.Unlock()
	for range m.bound {
		m.step(-1, modelFault{})
	}
	if len(m.owed) != 0 {
		m.fail("pending detail did not drain: still owed %v", m.owed)
	}
}

// The reviewer's starvation case for #1411: four pages of two, one detail
// read a pass, and passes that alternate between a listing cut after its
// first page and one that finishes the walk. Every device is read within
// ceil(8/1) passes of being listed, and once the organisation stops listing
// new work the pending set drains.
func TestSyncDetailReachesTailPagesWhenCutAndFinishingPassesAlternate(t *testing.T) {
	d := startOrgDatabase(t)
	devices := []string{"dev-1", "dev-2", "dev-3", "dev-4", "dev-5", "dev-6", "dev-7", "dev-8"}
	m := newDetailModel(t, d, devices, nil, 2, 3, 1)
	for pass := range 16 {
		allowance := -1
		if pass%2 == 0 {
			allowance = 1
		}
		m.step(allowance, modelFault{})
	}
	m.drain(2)
}

// The reviewer's restart case: a process that restarts every ten passes
// holds no queue across the restart, and a walk takes four passes. Every
// device must still get its detail: the order the restarted queue serves
// is the durable attempt order, so devices read just before a restart do
// not go ahead of the tail that has never been read. Only the outcome is
// checked here; the model below checks the bound and the order.
func TestSyncDetailReadsEveryDeviceAcrossProcessRestarts(t *testing.T) {
	saved := *limits
	limits.SyncMaxPages, limits.DetailReadsPerPass, limits.PageItems = 3, 1, 2
	t.Cleanup(func() { *limits = saved })
	d := startOrgDatabase(t)
	var devices []string
	for i := range 24 {
		devices = append(devices, fmt.Sprintf("dev-%02d", i))
	}
	o := &modelOrg{devices: devices, pageItems: 2, allowance: -1, clock: &shareClock{}}
	newModelOrg(t, o)
	var s *Sync
	for pass := range 120 {
		if pass%10 == 0 {
			s = o.sync(t, d)
		}
		if _, err := s.Run(t.Context()); err != nil {
			t.Fatalf("pass %d: %v", pass+1, err)
		}
	}
	var read int
	if err := d.h.MigrationPool().QueryRow(t.Context(), `SELECT count(*) FROM apple_business_org_devices WHERE detail_observed_at IS NOT NULL`).Scan(&read); err != nil {
		t.Fatal(err)
	}
	if read != len(devices) {
		observed, _ := d.detailState(t)
		t.Fatalf("%d of %d devices ever read across restarts (%s)", read, len(devices), observed)
	}
}

// The reviewer's rate-budget case: Apple answers twenty resource requests a
// pass and refuses the rest with 429, as its per-client budget does. The
// walks go first, so the listing finishes in every pass and detail reads
// what the budget leaves (two requests a device), as before #1411: nine
// devices a pass with one listing page and one linkage page, eight with
// three listing pages. Every device is still read.
func TestSyncListsEveryPassUnderAppleRequestBudget(t *testing.T) {
	for _, tc := range []struct {
		devices, perPass int
	}{{100, 9}, {300, 8}} {
		t.Run(fmt.Sprintf("%d devices", tc.devices), func(t *testing.T) {
			saved := *limits
			limits.SyncMaxPages, limits.DetailReadsPerPass, limits.PageItems = 200, 50, 100
			t.Cleanup(func() { *limits = saved })
			d := startOrgDatabase(t)
			var devices []string
			for i := range tc.devices {
				devices = append(devices, fmt.Sprintf("dev-%03d", i))
			}
			o := &modelOrg{devices: devices, pageItems: 100, allowance: -1, clock: &shareClock{}, budget: 20}
			newModelOrg(t, o)
			s := o.sync(t, d)
			for pass := range 48 {
				o.mu.Lock()
				o.used, o.served, o.walkEnded = 0, 0, false
				o.mu.Unlock()
				got, err := s.Run(t.Context())
				o.mu.Lock()
				served, walkEnded := o.served, o.walkEnded
				o.mu.Unlock()
				if !got.ListingComplete || !walkEnded || served != (tc.devices+99)/100 || !got.LinkageComplete {
					t.Fatalf("pass %d: %+v, %v, %d pages served; want the whole listing and linkage in every pass", pass+1, got, err, served)
				}
				if got.DetailRead != tc.perPass || !errors.Is(err, ErrRateLimited) {
					t.Fatalf("pass %d: %+v, %v; want %d detail reads, then the rate limit", pass+1, got, err, tc.perPass)
				}
			}
			var read int
			if err := d.h.MigrationPool().QueryRow(t.Context(), `SELECT count(*) FROM apple_business_org_devices WHERE detail_observed_at IS NOT NULL`).Scan(&read); err != nil {
				t.Fatal(err)
			}
			if read != tc.devices {
				t.Fatalf("%d of %d devices read in 48 passes", read, tc.devices)
			}
		})
	}
}

// A credential rotation makes the walk's continuation and every queued
// reference unusable. The next pass never sends a request with one: it drops
// the queue together with both walks and starts the walk again at the first
// page under the new credential, in the same pass, and the device that was
// pending is still read first.
func TestSyncDetailQueueRestartsWithTheWalksAfterCredentialRotation(t *testing.T) {
	d := startOrgDatabase(t)
	m := newDetailModel(t, d, []string{"dev-a", "dev-b", "dev-c", "dev-d"}, nil, 2, 1, 1)
	m.step(-1, modelFault{}) // lists dev-a, dev-b and reads dev-a
	if pending, _ := pendingDetail(m.s); len(pending) != 1 || pending[0] != "dev-b" {
		t.Fatalf("pending %v after the first pass, want dev-b", pending)
	}
	rotated, _ := fixtureMaterial(t, "model-rotated")
	m.o.mu.Lock()
	rotated.ExpiresAt = m.o.material.ExpiresAt
	m.o.material = rotated
	m.o.mu.Unlock()
	m.step(-1, modelFault{})
	m.o.mu.Lock()
	listed, attempted := m.o.listed, m.o.attempted
	m.o.mu.Unlock()
	if !slices.Equal(listed, []string{"dev-a", "dev-b"}) || !slices.Equal(attempted, []string{"dev-b"}) {
		t.Fatalf("rotation pass listed %v and attempted %v; want the walk restarted at the first page and the device that was pending read first", listed, attempted)
	}
	for range 2 * m.bound {
		m.step(-1, modelFault{})
	}
	if observed, _ := d.detailState(t); observed != "dev-a,dev-b,dev-c,dev-d" {
		t.Fatalf("detail observed for %q, want every device", observed)
	}
}

// AC1 and AC2 of #1411 as a model: random organisation sizes, page sizes,
// page caps and per-pass read counts; random listing cuts, by the walks'
// share or ending the whole pass; stalls, rate limits and upstream failures
// at random detail requests; devices whose
// every detail read fails; and, in half the seeds, a process restart every
// few passes. Run more seeds with -detail-model-seeds=N.
func TestSyncDetailQueueModel(t *testing.T) {
	d := startOrgDatabase(t)
	var cuts, parentCuts, stalls, brokenReads, restarts int
	faults := map[modelFaultKind]int{}
	for seed := range *detailModelSeeds {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 1411)) // #nosec G404 -- a seeded, reproducible test schedule, not a secret.
			n := 1 + rng.IntN(12)
			pageItems, maxPages, reads := 1+rng.IntN(3), 1+rng.IntN(3), 1+rng.IntN(3)
			restartEvery := 0
			if rng.IntN(2) == 0 {
				restartEvery = 2 + rng.IntN(5)
			}
			devices := make([]string, n)
			broken := map[string]bool{}
			for i, label := range rng.Perm(n) {
				// Listing order differs from ID order.
				devices[i] = fmt.Sprintf("dev-%02d", label)
				if rng.IntN(6) == 0 {
					broken[devices[i]] = true
				}
			}
			m := newDetailModel(t, d, devices, broken, pageItems, maxPages, reads)
			pages := (n + pageItems - 1) / pageItems
			walk := (pages + maxPages - 1) / maxPages
			for pass := range 3*m.bound + 3*walk + 4 {
				if restartEvery != 0 && pass != 0 && pass%restartEvery == 0 {
					m.restart()
				}
				allowance := -1
				if rng.IntN(2) == 0 {
					allowance = rng.IntN(maxPages)
				}
				parent := rng.IntN(5) == 0
				var fault modelFault
				if rng.IntN(3) == 0 {
					fault = modelFault{kind: modelFaultKind(1 + rng.IntN(3)), at: 1 + rng.IntN(2*reads)}
				}
				m.stepCut(allowance, parent, fault)
			}
			m.drain(walk)
			m.o.mu.Lock()
			cuts, parentCuts, stalls = cuts+m.o.cuts, parentCuts+m.o.parentCuts, stalls+m.o.stalls
			brokenReads, restarts = brokenReads+m.o.brokenReads, restarts+m.o.restarts
			for kind, count := range m.o.faults {
				faults[kind] += count
			}
			m.o.mu.Unlock()
		})
	}
	// The model must have exercised what it claims to, or it proves nothing.
	if *detailModelSeeds >= 8 && (cuts == 0 || parentCuts == 0 || stalls == 0 || brokenReads == 0 || restarts == 0 || faults[faultStall] == 0 || faults[faultRateLimit] == 0 || faults[faultUpstream] == 0) {
		t.Fatalf("model run exercised %d share cuts, %d whole-pass cuts, %d stalls, %d failing-device reads, %d restarts and faults %v; want each at least once",
			cuts, parentCuts, stalls, brokenReads, restarts, faults)
	}
	t.Logf("%d seeds: %d listing cuts by the walks' share, %d whole-pass cuts, %d detail stalls, %d failing-device reads, %d restarts, faults fired %v",
		*detailModelSeeds, cuts, parentCuts, stalls, brokenReads, restarts, faults)
}

// shareClock stands in for the timer that ends pending detail's reserved
// share of a pass, so a test chooses the exact interleaving at which the
// share runs out instead of waiting on the wall clock.
type shareClock struct {
	mu    sync.Mutex
	armed []time.Duration
	timer *shareTimer
	// expireOnStop makes the share run out exactly as the pending reads
	// return, before the pass looks at why they stopped.
	expireOnStop bool
}

type shareTimer struct {
	f             func()
	fired, halted bool
}

func (c *shareClock) afterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	timer := &shareTimer{f: f}
	c.armed, c.timer = append(c.armed, d), timer
	return func() bool {
		c.mu.Lock()
		if timer.fired || timer.halted {
			c.mu.Unlock()
			return false
		}
		if c.expireOnStop {
			timer.fired = true
			c.mu.Unlock()
			timer.f()
			return false
		}
		timer.halted = true
		c.mu.Unlock()
		return true
	}
}

// expire runs the armed share out now. It reports false when the pass armed
// no share for its pending detail.
func (c *shareClock) expire() bool {
	c.mu.Lock()
	timer := c.timer
	if timer == nil || timer.fired || timer.halted {
		c.mu.Unlock()
		return false
	}
	timer.fired = true
	c.mu.Unlock()
	timer.f()
	return true
}

func (c *shareClock) lastArmed() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.armed) == 0 {
		return 0
	}
	return c.armed[len(c.armed)-1]
}
