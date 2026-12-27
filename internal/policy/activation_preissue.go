package policy

import (
	"context"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/baseline"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The signed policies held in memory at once are bounded by number and, for a
// large policy, by the size of its terms.
const (
	preissueBatch      = 250
	preissueBatchBytes = 16 << 20
)

// preissuedPolicy is the next policy of one device, unsigned until sign runs.
type preissuedPolicy struct {
	device     uuid.UUID
	linux      bool
	revision   int64
	epoch      int64
	assignment *protocol.VersionLockAssignmentV1
	signed     signedEffectiveTransport
}

// preissueFleetPolicies signs and stores the new fleet baseline for every active
// device that follows it. The caller holds policy_state, which every writer of
// a device head takes first, and nothing is visible until the caller commits.
//
// The number of statements depends on the number of batches, not of devices.
// No device session authenticates an activation, so each policy is the
// conservative projection of a reader that reported no capability.
func (service *Service) preissueFleetPolicies(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, instanceID uuid.UUID, fleet policydb.PolicyBaseline, active policySigner, now time.Time) error {
	reader, err := newReaderProjectionV1(nil)
	if err != nil {
		return err
	}
	payload, canonical, err := projectEffectivePayloadV2(fleet, reader)
	if err != nil {
		return err
	}
	linux := linuxPayload(payload)
	linuxCanonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(linux)
	if err != nil {
		return ErrPolicyUnavailable
	}
	signers := map[int64]*policySigner{fleet.SigningEpoch: &active}
	policies, err := service.nextFleetPolicies(ctx, tx, queries, instanceID, fleet, signers)
	if err != nil {
		return err
	}
	sign := func(next *preissuedPolicy) error {
		terms, encoded := payload, canonical
		if next.linux {
			terms, encoded = linux, linuxCanonical
		}
		followed := fleet
		followed.SigningEpoch = next.epoch
		signer := signers[next.epoch]
		var err error
		next.signed, err = buildEffectiveTransport(instanceID, next.device, followed, uint64(next.revision), signer.root, signer.key, now, terms, encoded, next.assignment, nil) // #nosec G115 -- a head is not negative.
		return err
	}
	for batch := range slices.Chunk(policies, max(1, min(preissueBatch, preissueBatchBytes/len(canonical)))) {
		if err := inParallel(ctx, batch, sign); err != nil {
			return err
		}
		if err := storePreissuedPolicies(ctx, tx, fleet.Revision, reader.digest[:], now, batch); err != nil {
			return err
		}
		clear(batch) // release the signed bytes
	}
	return nil
}

// nextFleetPolicies locks the head of each active device that follows the fleet
// baseline, and adds the key each one accepts to signers. A Mac whose key no
// longer signs keeps the policy it has. It must not stop the publication for
// every other Mac.
func (service *Service) nextFleetPolicies(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, instanceID uuid.UUID, fleet policydb.PolicyBaseline, signers map[int64]*policySigner) ([]preissuedPolicy, error) {
	active, err := queries.ListActivePolicyDeviceIDs(ctx)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	devices := make([]uuid.UUID, len(active))
	for i, id := range active {
		if !id.Valid {
			return nil, ErrPolicyUnavailable
		}
		devices[i] = id.Bytes
	}
	selections, err := baseline.SelectMany(ctx, tx, fleet.Revision, devices)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	devices = slices.DeleteFunc(devices, func(id uuid.UUID) bool { return selections[id].Revision != fleet.Revision })
	epochs, err := deviceSigningEpochs(ctx, tx, devices, fleet.SigningEpoch)
	if err != nil {
		return nil, err
	}
	unsigned := map[int64]int64{}
	devices = slices.DeleteFunc(devices, func(id uuid.UUID) bool {
		epoch := epochs[id]
		if _, opened := signers[epoch]; !opened {
			signers[epoch] = nil
			if signer, err := service.openSigner(ctx, queries, instanceID, epoch); err == nil {
				signers[epoch] = &signer
			}
		}
		if signers[epoch] == nil {
			unsigned[epoch]++
			return true
		}
		return false
	})
	// A cancelled request must not pass for a lost key.
	if ctx.Err() != nil {
		return nil, ErrPolicyUnavailable
	}
	for epoch, macs := range unsigned {
		obs.RecordPolicyKeyUnavailable(ctx, epoch, macs)
	}
	if len(devices) == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO policy_device_heads(device_id) SELECT unnest($1::uuid[]) ON CONFLICT (device_id) DO NOTHING`, devices); err != nil {
		return nil, ErrPolicyUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT head.device_id, head.highest_effective_revision, COALESCE(device.platform='linux',false)
		FROM policy_device_heads AS head JOIN managed_endpoints AS device ON device.id=head.device_id
		WHERE head.device_id=ANY($1::uuid[]) ORDER BY head.device_id FOR UPDATE OF head`, devices)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	policies := make([]preissuedPolicy, 0, len(devices))
	revisions := make([]int64, 0, len(devices))
	var next preissuedPolicy
	var highest int64
	if _, err := pgx.ForEachRow(rows, []any{&next.device, &highest, &next.linux}, func() error {
		// The largest revision has no successor, so its addition wraps.
		if next.revision = highest + 1; highest < 0 || next.revision <= 0 {
			return ErrPolicyUnavailable
		}
		next.epoch = epochs[next.device]
		policies, revisions = append(policies, next), append(revisions, next.revision)
		return nil
	}); err != nil || len(policies) != len(devices) {
		return nil, ErrPolicyUnavailable
	}
	for i := range policies {
		devices[i] = policies[i].device
	}
	assignments, err := selectedVersionLockAssignments(ctx, tx, devices, revisions)
	if err != nil {
		return nil, err
	}
	for i := range policies {
		policies[i].assignment = assignments[policies[i].device]
	}
	return policies, nil
}

func storePreissuedPolicies(ctx context.Context, tx pgx.Tx, baselineRevision int64, readerDigest []byte, now time.Time, batch []preissuedPolicy) error {
	devices, revisions, epochs := make([]uuid.UUID, len(batch)), make([]int64, len(batch)), make([]int64, len(batch))
	payloads, envelopes, transports, digests := make([][]byte, len(batch)), make([][]byte, len(batch)), make([][]byte, len(batch)), make([][]byte, len(batch))
	for i, next := range batch {
		devices[i], revisions[i], epochs[i] = next.device, next.revision, next.epoch
		payloads[i], envelopes[i] = next.signed.canonicalPayloadDigest, next.signed.authenticatedEnvelopeDigest
		transports[i], digests[i] = next.signed.transport, next.signed.transportDigest
	}
	stored, err := tx.Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,
			canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest,reader_capability_set_digest,setup_delivery_preissued)
		SELECT next.device_id,next.revision,$8,next.epoch,$9,next.payload,next.envelope,next.transport,next.transport_digest,$10,true
		FROM unnest($1::uuid[],$2::bigint[],$3::bigint[],$4::bytea[],$5::bytea[],$6::bytea[],$7::bytea[])
			AS next(device_id,revision,epoch,payload,envelope,transport,transport_digest)`,
		devices, revisions, epochs, payloads, envelopes, transports, digests, baselineRevision, pgconv.Timestamptz(now.UTC()), readerDigest)
	if err != nil || stored.RowsAffected() != int64(len(batch)) {
		return ErrPolicyUnavailable
	}
	advanced, err := tx.Exec(ctx, `UPDATE policy_device_heads AS head SET highest_effective_revision=next.revision
		FROM unnest($1::uuid[],$2::bigint[]) AS next(device_id,revision)
		WHERE head.device_id=next.device_id AND head.highest_effective_revision=next.revision-1`, devices, revisions)
	if err != nil || advanced.RowsAffected() != int64(len(batch)) {
		return ErrPolicyUnavailable
	}
	return nil
}

// inParallel runs work once for each item, on as many goroutines as the process
// has processors. It returns after all of them stop, with one of their errors.
func inParallel[T any](ctx context.Context, items []T, work func(*T) error) error {
	var next atomic.Int64
	workers := min(runtime.GOMAXPROCS(0), len(items))
	failures := make([]error, workers)
	var group sync.WaitGroup
	for worker := range workers {
		group.Go(func() {
			for failures[worker] == nil {
				i := int(next.Add(1)) - 1
				if i >= len(items) {
					return
				}
				if failures[worker] = ctx.Err(); failures[worker] == nil {
					failures[worker] = work(&items[i])
				}
			}
		})
	}
	group.Wait()
	for _, err := range failures {
		if err != nil {
			return err
		}
	}
	return nil
}
