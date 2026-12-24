package applebusiness

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Sync is the read-only organisation device sync for one instance. It reads
// the organisation listing and the configured server's own device linkage in
// one pass, then refreshes a bounded number of devices' migration and
// Activation Lock detail. It never writes to Apple.
type Sync struct {
	client *Client
	pool   *pgxpool.Pool
	server MDMServerID

	// mu serialises passes: the two traversals and the detail queue carry
	// over between them.
	mu      sync.Mutex
	listing traversal
	linkage traversal
	detail  detailQueue

	// afterFunc arms the timer that ends the walks' reserved share of a pass
	// and returns its Stop. Tests replace it to choose the exact
	// interleaving at which the share runs out.
	afterFunc func(time.Duration, func()) (stop func() bool)
}

// detailQueue is the one place detail work lives. Each device's detail goes
// through three states:
//
//   - not owed: never listed by this process, or its detail was attempted
//     after the pass that last listed it;
//   - pending: listed and not attempted since, held here;
//   - attempted: read (both halves recorded) or answered with a failure that
//     belongs to the device or to Apple's side of the request, and recorded
//     as an attempt. It is not owed again until a later pass lists it.
//
// The invariant every pass keeps: a device a recorded listing returned
// either has a detail attempt after that listing, or is pending.
//
// The queue is ordered by durable times the listing read in the same
// transaction: never-attempted devices first, longest known first, then the
// least recently attempted, then by ID. Only a recorded detail attempt
// removes an entry,
// and an attempt moves the device's durable time past every device still
// pending; a listing inserts a device that is not pending and only refreshes
// the reference of one that is. So a device can have each other device ahead
// of it at most once before it is served, and with N distinct devices and
// DetailReadsPerPass reads a pass it waits at most
// ceil(N/DetailReadsPerPass) passes whose detail stage is not stopped early.
//
// Devices in an open migration wave are served ahead of the others, because an
// administrator is waiting to see them move. They take the queue's order among
// themselves, and never the whole pass: detailOtherShare keeps one read in
// five for the rest, whose wait is then at most the bound above for that share.
//
// Entries hold client-issued references, which the client binds to itself
// and its credential version and never makes durable. A restart or a
// credential change therefore empties the queue together with the walks.
// The restarted walk owes every device again, but because the order is the
// durable attempt time, a device that waited before the restart goes ahead
// of every device read since, as soon as the walk lists it again.
type detailQueue struct {
	order []detailKey
	refs  map[OrgDeviceID]DeviceRef
}

// detailKey is a pending device and its durable order: its last attempt
// (zero: never attempted) and when it was first observed, which orders the
// never-attempted devices oldest first.
type detailKey struct {
	id        OrgDeviceID
	attempted time.Time
	observed  time.Time
}

func (a detailKey) compare(b detailKey) int {
	switch {
	case a.attempted.IsZero() != b.attempted.IsZero():
		if a.attempted.IsZero() {
			return -1
		}
		return 1
	case !a.attempted.Equal(b.attempted):
		return a.attempted.Compare(b.attempted)
	case !a.observed.Equal(b.observed):
		return a.observed.Compare(b.observed)
	}
	return strings.Compare(string(a.id), string(b.id))
}

func (q *detailQueue) len() int { return len(q.order) }

// add makes each listed device pending unless it already is, in which case
// only its reference is refreshed and it keeps its place.
func (q *detailQueue) add(keys []detailKey, refs map[OrgDeviceID]DeviceRef) {
	added := false
	for _, key := range keys {
		ref, listed := refs[key.id]
		if !listed {
			continue
		}
		if q.refs == nil {
			q.refs = make(map[OrgDeviceID]DeviceRef)
		}
		if _, pending := q.refs[key.id]; !pending {
			q.order = append(q.order, key)
			added = true
		}
		q.refs[key.id] = ref
	}
	if added {
		slices.SortFunc(q.order, detailKey.compare)
	}
}

// detailOtherShare is how many reads of a pass there are for each one kept for
// devices outside every open migration wave.
const detailOtherShare = 5

// head returns up to n pending devices in serving order: those named in first,
// then the others. While others wait, a pass of two reads or more keeps at
// least one for them.
func (q *detailQueue) head(n int, first map[OrgDeviceID]bool) []OrgDeviceID {
	var ahead, rest []OrgDeviceID
	for _, key := range q.order {
		if first[key.id] {
			ahead = append(ahead, key.id)
		} else {
			rest = append(rest, key.id)
		}
	}
	n = min(n, len(q.order))
	kept := 0
	if n > 1 {
		kept = min(len(rest), max(1, n/detailOtherShare))
	}
	taken := min(len(ahead), n-kept)
	return slices.Concat(ahead[:taken], rest[:n-taken])
}

// attempted removes an entry after its attempt was recorded.
func (q *detailQueue) attempted(id OrgDeviceID) {
	if _, pending := q.refs[id]; !pending {
		return
	}
	delete(q.refs, id)
	q.order = slices.DeleteFunc(q.order, func(key detailKey) bool { return key.id == id })
}

// reset drops every pending entry. It is called only together with a reset
// of both walks, which owe every device again.
func (q *detailQueue) reset() { *q = detailQueue{} }

// traversal is one walk of a paged Apple list that may span several passes
// when the list is larger than a pass's page budget. Its continuation is an
// in-memory PageCursor: the client binds cursors to itself and the
// credential version and never makes them durable, so a restart or a key
// rotation starts the walk again. start is the pass generation that read the
// first page; zero means the next pass starts a new walk.
type traversal struct {
	cursor PageCursor
	start  int64
}

// advance records the outcome of one capped read. A finished walk resets; an
// error that may mean the cursor is no longer valid (a rotated key, a refused
// or malformed continuation) restarts the walk, and any other error keeps the
// cursor so the next pass retries the same page.
func (t *traversal) advance(next PageCursor, done bool, err error) {
	switch {
	case done:
		*t = traversal{}
	case next.HasNext() && errors.Is(err, errReadBadRequest):
		// A rejected continuation cannot make progress. Restart the walk
		// next pass, without marking the incomplete snapshot as complete.
		*t = traversal{}
	case err != nil && (errors.Is(err, ErrUntrustedReference) || errors.Is(err, ErrInvalidResponse) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrCredentialChanged)):
		*t = traversal{}
	default:
		t.cursor = next
	}
}

// SyncResult summarises one pass for the caller's metrics. It carries counts
// only.
type SyncResult struct {
	Listed          int
	ListingComplete bool
	Linked          int
	LinkageComplete bool
	DetailRead      int
	DetailFailed    int
}

// NewSync binds the client to the instance's own device management service.
func NewSync(client *Client, pool *pgxpool.Pool, server MDMServerID) (*Sync, error) {
	if client == nil || pool == nil || !safeSegment(string(server)) {
		return nil, ErrInvalidInput
	}
	return &Sync{client: client, pool: pool, server: server, afterFunc: func(d time.Duration, f func()) func() bool {
		return time.AfterFunc(d, f).Stop
	}}, nil
}

// Run performs one pass in two stages:
//
//  1. Both walks at their full page cap, inside a reserved share of the
//     pass's time (the first half of what is left), recorded even when the
//     share or the pass's deadline cut them short. The recorded listing makes
//     its devices pending. The walks go first so they also have the first
//     claim on Apple's request budget: a rate limit that detail reads would
//     run into cannot stop the listing from moving.
//  2. The detail queue, open migration waves first and then oldest first, up
//     to DetailReadsPerPass, in the rest of the pass. A listing cut by its share still leaves this time to
//     detail, so a listing longer than a pass cannot starve detail.
//
// A failure part way records what was read and leaves the unread part
// unknown: an incomplete listing or linkage never marks a device absent or
// unlinked. The error returned is the first read failure.
func (s *Sync) Run(ctx context.Context) (SyncResult, error) {
	if s == nil || ctx == nil {
		return SyncResult{}, ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var result SyncResult

	// Stage 1.
	walkCtx, endShare := s.walkShareContext(ctx)
	listingStart, linkageStart := s.listing.start, s.linkage.start
	listed, listingNext, listingComplete, listErr := s.listOrganisation(walkCtx, s.listing.cursor)
	if credentialLost(listErr) && len(listed) == 0 && s.listing.cursor.HasNext() {
		// The walk's continuation, and every queued reference, belong to a
		// credential that is no longer current. Never rebuild them from
		// stored IDs: start both walks again now under the current credential.
		s.detail.reset()
		s.listing, s.linkage = traversal{}, traversal{}
		listingStart, linkageStart = 0, 0
		listed, listingNext, listingComplete, listErr = s.listOrganisation(walkCtx, PageCursor{})
	}
	result.Listed, result.ListingComplete = len(listed), listingComplete
	var linked []DeviceRef
	linkageComplete := false
	var linkageNext PageCursor
	var linkErr error
	if listErr == nil {
		linked, linkageNext, linkageComplete, linkErr = s.listLinkage(walkCtx, s.linkage.cursor)
	}
	result.Linked, result.LinkageComplete = len(linked), linkageComplete
	spent := endShare(errors.Join(listErr, linkErr))
	// What was read is recorded even when the share or the pass's deadline
	// ended the reads, so a cut-short pass still advances and still owes
	// detail to its prefix.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	generation, keys, err := s.record(recordCtx, listed, listingComplete, listingStart, linked, linkageComplete, linkageStart)
	cancel()
	if err != nil {
		// Nothing was recorded: keep both walks where they were, so the same
		// pages are listed (and owed) again.
		return result, passError(ctx, errors.Join(listErr, linkErr, err))
	}
	refs := make(map[OrgDeviceID]DeviceRef, len(listed))
	for _, device := range listed {
		refs[device.Ref.ID()] = device.Ref
	}
	s.detail.add(keys, refs)
	s.listing.advance(listingNext, listingComplete, listErr)
	if s.listing.cursor.HasNext() && s.listing.start == 0 {
		s.listing.start = generation
	}
	if listErr == nil {
		s.linkage.advance(linkageNext, linkageComplete, linkErr)
		if s.linkage.cursor.HasNext() && s.linkage.start == 0 {
			s.linkage.start = generation
		}
	}
	if credentialLost(listErr) || credentialLost(linkErr) {
		s.detail.reset()
		s.listing, s.linkage = traversal{}, traversal{}
	}
	var walkErr error
	switch {
	case spent:
		// The share ran out while the pass is live: detail still runs.
		walkErr = errWalkShareSpent
	case listErr != nil || linkErr != nil || ctx.Err() != nil:
		// The caller's deadline or cancellation, or Apple refused a walk (a
		// rate limit, an upstream failure, the credential): detail would
		// meet the same refusal, so the pass stops with the queue untouched.
		return result, passError(ctx, errors.Join(listErr, linkErr))
	}

	// Stage 2.
	result.DetailRead, result.DetailFailed, err = s.refreshDetail(ctx, limits.DetailReadsPerPass)
	if credentialLost(err) {
		// The queued references belong to a credential that is no longer
		// current. Never rebuild them from stored IDs: restart both walks,
		// which list every device again under the current credential.
		s.detail.reset()
		s.listing, s.linkage = traversal{}, traversal{}
	}
	return result, passError(ctx, errors.Join(walkErr, err))
}

// credentialLost reports a failure after which the queued references and
// cursors cannot be used again.
func credentialLost(err error) bool {
	return errors.Is(err, ErrUntrustedReference) || errors.Is(err, ErrCredentialChanged)
}

// passError keeps the caller's cancellation or deadline in the result even
// when every read the pass made succeeded and was committed under a detached
// context, so a cut-short pass never reads as a clean one.
func passError(ctx context.Context, err error) error {
	if ended := ctx.Err(); ended != nil && !errors.Is(err, ended) {
		return errors.Join(err, ended)
	}
	return err
}

// errWalkShareSpent is the cause that ends the walks' share of a pass when
// it runs out. It reads as a deadline to FailureClass.
var errWalkShareSpent error = walkShareSpent{}

type walkShareSpent struct{}

func (walkShareSpent) Error() string        { return "apple business: walk share spent" }
func (walkShareSpent) Is(target error) bool { return target == context.DeadlineExceeded }

// walkShareContext gives the walks the first half of the time still
// available, reserving the rest for detail even when a listing is longer
// than the pass or a listing request stalls. The request timeout and the
// page cap still apply, including for callers without deadlines.
//
// The returned end releases the share and reports whether the walks stopped
// only because the share ran out while the pass itself was still live. That
// is the one interruption after which the pass goes on to detail. The
// failure's own class decides, not the clock: a rate limit or an upstream
// failure that returns as the share runs out keeps its own meaning.
func (s *Sync) walkShareContext(ctx context.Context) (context.Context, func(error) bool) {
	shareCtx, cancel := context.WithCancelCause(ctx)
	stop := func() bool { return true }
	if deadline, ok := ctx.Deadline(); ok {
		stop = s.afterFunc(time.Until(deadline)/2, func() { cancel(errWalkShareSpent) })
	}
	return shareCtx, func(err error) bool {
		stop()
		spent := err != nil && ctx.Err() == nil && errors.Is(context.Cause(shareCtx), errWalkShareSpent) &&
			errors.Is(err, context.Canceled) && !errors.Is(err, ErrUpstream)
		cancel(nil)
		return spent
	}
}

// listOrganisation reads at most SyncMaxPages pages from the cursor. It
// returns the continuation when the cap stops it before the last page.
func (s *Sync) listOrganisation(ctx context.Context, cursor PageCursor) ([]OrgDevice, PageCursor, bool, error) {
	var devices []OrgDevice
	for range limits.SyncMaxPages {
		page, err := s.client.ListOrgDevices(ctx, cursor)
		if err != nil {
			return devices, cursor, false, err
		}
		devices = append(devices, page.Devices...)
		if !page.Next.HasNext() {
			return devices, PageCursor{}, true, nil
		}
		cursor = page.Next
	}
	return devices, cursor, false, nil
}

func (s *Sync) listLinkage(ctx context.Context, cursor PageCursor) ([]DeviceRef, PageCursor, bool, error) {
	var devices []DeviceRef
	for range limits.SyncMaxPages {
		page, err := s.client.ListServerDevices(ctx, s.server, cursor)
		if err != nil {
			return devices, cursor, false, err
		}
		devices = append(devices, page.Devices...)
		if !page.Next.HasNext() {
			return devices, PageCursor{}, true, nil
		}
		cursor = page.Next
	}
	return devices, cursor, false, nil
}

// record writes one pass. A finished walk's complete generation is the
// generation of the pass that read its first page (start, or this pass when
// start is zero): every device the walk saw has a generation at least that,
// and a device it did not see has an older one, so it reads as absent.
//
// It also returns each listed device's durable last detail attempt, read
// in the same transaction, which orders the detail queue.
func (s *Sync) record(ctx context.Context, listed []OrgDevice, listingComplete bool, listingStart int64, linked []DeviceRef, linkageComplete bool, linkageStart int64) (int64, []detailKey, error) {
	var generation int64
	var keys []detailKey
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		now = now.UTC()
		if err := tx.QueryRow(ctx, `INSERT INTO apple_business_sync_state(singleton,pass_generation) VALUES(true,1)
ON CONFLICT (singleton) DO UPDATE SET pass_generation=apple_business_sync_state.pass_generation+1
RETURNING pass_generation`).Scan(&generation); err != nil {
			return err
		}
		for _, device := range listed {
			var serial, family *string
			if device.SerialNumber != "" && len(device.SerialNumber) <= 127 {
				serial = &device.SerialNumber
			}
			if device.ProductFamily != "" && len(device.ProductFamily) <= 64 {
				family = &device.ProductFamily
			}
			if _, err := tx.Exec(ctx, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at)
VALUES($1,$2,$3,$4,$5,$4)
ON CONFLICT (org_device_id) DO UPDATE SET serial_number=EXCLUDED.serial_number,product_family=EXCLUDED.product_family,
listed_generation=EXCLUDED.listed_generation,listed_at=EXCLUDED.listed_at`, string(device.Ref.ID()), serial, family, now, generation); err != nil {
				return err
			}
		}
		for _, device := range linked {
			if _, err := tx.Exec(ctx, `INSERT INTO apple_business_org_devices(org_device_id,first_observed_at,linked_server_id,linked_generation,linked_at)
VALUES($1,$2,$3,$4,$2)
ON CONFLICT (org_device_id) DO UPDATE SET linked_server_id=EXCLUDED.linked_server_id,linked_generation=EXCLUDED.linked_generation,linked_at=EXCLUDED.linked_at`,
				string(device.ID()), now, string(s.server), generation); err != nil {
				return err
			}
		}
		walkStart := func(start int64) int64 {
			if start == 0 {
				return generation
			}
			return start
		}
		if listingComplete {
			if _, err := tx.Exec(ctx, `UPDATE apple_business_sync_state SET listing_complete_generation=$1,listing_completed_at=$2 WHERE singleton`, walkStart(listingStart), now); err != nil {
				return err
			}
		}
		if linkageComplete {
			if _, err := tx.Exec(ctx, `UPDATE apple_business_sync_state SET linkage_server_id=$1,linkage_complete_generation=$2,linkage_completed_at=$3 WHERE singleton`, string(s.server), walkStart(linkageStart), now); err != nil {
				return err
			}
		}
		if len(listed) > 0 {
			ids := make([]string, 0, len(listed))
			for _, device := range listed {
				ids = append(ids, string(device.Ref.ID()))
			}
			rows, err := tx.Query(ctx, `SELECT org_device_id,detail_attempted_at,first_observed_at FROM apple_business_org_devices WHERE org_device_id = ANY($1::text[])`, ids)
			if err != nil {
				return err
			}
			keys = keys[:0]
			for rows.Next() {
				var id string
				var attempted *time.Time
				var observed time.Time
				if err := rows.Scan(&id, &attempted, &observed); err != nil {
					rows.Close()
					return err
				}
				key := detailKey{id: OrgDeviceID(id), observed: observed.UTC()}
				if attempted != nil {
					key.attempted = attempted.UTC()
				}
				keys = append(keys, key)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return generation, keys, nil
}

// inOpenWaves returns the devices an open migration wave lists by serial
// number (internal/mdm/migrationwave).
func (s *Sync) inOpenWaves(ctx context.Context) (map[OrgDeviceID]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.org_device_id FROM mdm_migration_wave_devices w
JOIN apple_business_org_devices d ON d.serial_number=w.serial_number WHERE w.in_open_wave`)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	waved := make(map[OrgDeviceID]bool, len(ids))
	for _, id := range ids {
		waved[OrgDeviceID(id)] = true
	}
	return waved, nil
}

// refreshDetail reads migration and Activation Lock detail for up to budget
// devices from the head of the queue. Both responses must be valid before
// the pair is recorded, but a valid lock response may omit the lock state.
//
// A failure that belongs to the device (missing, malformed or refused
// answer) is recorded as an attempt and the stage goes on; an upstream
// failure is recorded as an attempt and ends the stage. Either way the
// device leaves the queue and is owed again only when a later pass lists it,
// so one device whose read keeps failing cannot hold the head. A failure
// that says nothing about the device (custody, any token stage failure,
// refusal of the credential, rate limit, cancellation, the database) ends
// the stage and leaves the device at the head.
func (s *Sync) refreshDetail(ctx context.Context, budget int) (int, int, error) {
	if budget < 1 || s.detail.len() == 0 {
		return 0, 0, nil
	}
	waved, err := s.inOpenWaves(ctx)
	if err != nil {
		return 0, 0, err
	}
	read, failed := 0, 0
	for _, id := range s.detail.head(budget, waved) {
		ref := s.detail.refs[id]
		device, err := s.client.ReadOrgDevice(ctx, ref)
		var lock ActivationLockObservation
		if err == nil {
			lock, err = s.client.ReadActivationLock(ctx, ref)
		}
		if err != nil {
			switch detailFailure(err) {
			case detailFailureDevice:
				if markErr := s.markDetailAttempt(ctx, id); markErr != nil {
					return read, failed, markErr
				}
				s.detail.attempted(id)
				failed++
				continue
			case detailFailureUpstream:
				if markErr := s.markDetailAttempt(ctx, id); markErr != nil {
					return read, failed, errors.Join(err, markErr)
				}
				s.detail.attempted(id)
				return read, failed + 1, err
			default:
				return read, failed, err
			}
		}
		var lockType *string
		if lock.LockType != "" {
			value := string(lock.LockType)
			lockType = &value
		}
		var status *string
		if device.MigrationStatus != "" {
			value := string(device.MigrationStatus)
			status = &value
		}
		var deadline *time.Time
		if device.MigrationDeadline != nil {
			value := device.MigrationDeadline.UTC()
			deadline = &value
		}
		observed := lock.ObservedAt
		if device.ObservedAt.Before(observed) {
			observed = device.ObservedAt
		}
		if _, err := s.pool.Exec(ctx, `UPDATE apple_business_org_devices SET migration_capable=$2,migration_status=$3,migration_deadline=$4,
activation_lock_locked=$5,activation_lock_type=$6,detail_observed_at=$7,detail_attempted_at=GREATEST($7,clock_timestamp()) WHERE org_device_id=$1`,
			string(id), device.MigrationCapable, status, deadline, lock.Locked, lockType, observed.UTC()); err != nil {
			return read, failed, err
		}
		s.detail.attempted(id)
		read++
	}
	return read, failed, nil
}

type detailFailureKind int

const (
	detailFailurePass detailFailureKind = iota
	detailFailureDevice
	detailFailureUpstream
)

// detailFailure classifies a detail read's failure before anything is
// written. Only a failure the detail endpoint itself answered can count as
// an attempt on the device; the same status from the token exchange, custody
// or the credential check never reached the device and stops the stage.
func detailFailure(err error) detailFailureKind {
	var answered resourceError
	if !errors.As(err, &answered) {
		return detailFailurePass
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return detailFailurePass
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrInvalidResponse), errors.Is(err, ErrForbidden):
		return detailFailureDevice
	case errors.Is(err, ErrUpstream):
		return detailFailureUpstream
	}
	return detailFailurePass
}

// markDetailAttempt moves a device to the back of the detail rotation
// without touching its last successful detail.
func (s *Sync) markDetailAttempt(ctx context.Context, id OrgDeviceID) error {
	_, err := s.pool.Exec(ctx, `UPDATE apple_business_org_devices SET detail_attempted_at=GREATEST(clock_timestamp(),detail_observed_at) WHERE org_device_id=$1`, string(id))
	return err
}
