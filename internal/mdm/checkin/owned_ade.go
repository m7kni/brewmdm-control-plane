package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

type checkinADE struct {
	challenge  [32]byte
	server     string
	state      string
	transcript []byte
	lineages   [][]byte
	prepared   *ade.PreparedCredential
	// checkout marks a signed CheckOut, which waits for a busy linked
	// endpoint when that is its transaction's first lock.
	checkout bool
}

// Discovery selects resources only. No actor, claims, usable-custody or output
// permission is supplied by this private record. ABSENT is compared under the
// channel prefix; a provenance error is never reclassified as manual.
func discoverCheckinADE(ctx context.Context, tx escrowReader, signer [32]byte) (*checkinADE, error) {
	op, err := readCheckinADE(ctx, tx, signer)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	return op, nil
}

// Initial CheckOut discovery must distinguish a failed read from a proved
// refusal. Other check-in operations retain their existing refusal policy.
func readCheckinADE(ctx context.Context, tx escrowReader, signer [32]byte) (*checkinADE, error) {
	op := &checkinADE{}
	var state *string
	var challenge []byte
	err := tx.QueryRow(ctx, `SELECT p.challenge_sha256,p.server_id,b.state FROM mdm_issued_profile_identities i JOIN mdm_ade_profile_provenance p USING(challenge_sha256) LEFT JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) WHERE i.certificate_sha256=$1`, signer[:]).Scan(&challenge, &op.server, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return op, nil
	}
	if err != nil {
		return nil, errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	if state == nil || len(challenge) != sha256.Size {
		return nil, ErrUnauthenticated
	}
	op.state = *state
	copy(op.challenge[:], challenge)
	// Include every retained candidate, not only current associations. The sorted
	// union is acquired before targets or E; changed discovery refuses, never
	// obtains an earlier lock after the ADE suffix.
	err = tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('origin',to_jsonb(p),'bridge',to_jsonb(b)) ORDER BY b.challenge_sha256),array_agg(b.challenge_sha256 ORDER BY b.challenge_sha256)
 FROM mdm_ade_profile_provenance p JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256)
 WHERE EXISTS(SELECT 1 FROM mdm_ade_profile_provenance current WHERE current.challenge_sha256=$1 AND ((b.server_id=current.server_id AND b.serial_number=current.serial_number) OR b.claimed_udid=current.claimed_udid))`, challenge).Scan(&op.transcript, &op.lineages)
	if err != nil {
		return nil, errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	if len(op.lineages) == 0 {
		return nil, ErrUnauthenticated
	}
	return op, nil
}
func sameCheckinADE(a, b *checkinADE) bool {
	return a != nil && b != nil && a.challenge == b.challenge && a.server == b.server && a.state == b.state && bytes.Equal(a.transcript, b.transcript)
}
func (service *PostgresService) prepareCheckinADE(ctx context.Context, signer [32]byte) (*checkinADE, error) {
	op, err := discoverCheckinADE(ctx, service.pool, signer)
	if err != nil {
		return nil, err
	}
	if err := service.prepareCheckinADECredential(ctx, op); err != nil {
		return nil, err
	}
	return op, nil
}

func (service *PostgresService) prepareCheckinADECredential(ctx context.Context, op *checkinADE) error {
	if op.challenge == [32]byte{} || op.state == "active" {
		return nil
	}
	var err error
	op.prepared, err = service.credentials.Prepare(ctx)
	return err
}

func (op *checkinADE) close() {
	if op != nil && op.prepared != nil {
		op.prepared.Close()
	}
}

// reinstatable is true only for an Authenticate that may bring a retired
// channel back (reinstatement.go); every other check-in passes false.
func (service *PostgresService) lockCheckinADE(ctx context.Context, tx pgx.Tx, op *checkinADE, signer [32]byte, channel string, reinstatable bool) (*mdmboundary.TargetMutationScope, error) {
	// A bridge check-in that may read assignment takes the sync-state fence
	// before its channel, lineage and enrolment prefix: a sync or assignment
	// writer holding that row clears enrolment rows at commit (BMC-0338).
	// Only a live pending bridge (reserved or authenticated) reads assignment
	// or reaches the ADE credential locks. The core refuses a dead bridge
	// (expired, superseded, checked-out, retired; all terminal) before either,
	// so it takes no fence and never waits on a running sync (BMC-0340). The
	// state is rechecked under the channel lock below.
	fenced := op.prepared != nil && (op.state == "reserved" || op.state == "authenticated")
	if fenced {
		if err := adesync.HoldBridgeAssignmentFence(ctx, tx, op.server); err != nil {
			return nil, err
		}
	}
	if err := lockAuthenticateDeviceChannel(ctx, tx, channel, signer[:], reinstatable, op.checkout && !fenced); err != nil {
		return nil, err
	}
	current, err := discoverCheckinADE(ctx, tx, signer)
	if err != nil {
		return nil, err
	}
	if !sameCheckinADE(current, op) {
		return nil, ErrUnauthenticated
	}
	// Merge old manual/current and all ADE candidate lineages into ONE sorted
	// prefix. Acquiring the two sets separately would invert byte order.
	lineages := make(map[string][]byte)
	for _, lineage := range op.lineages {
		lineages[string(lineage)] = lineage
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT i.challenge_sha256 FROM mdm_issued_profile_identities i LEFT JOIN mdm_certificate_auth_associations a USING(certificate_sha256) WHERE a.device_channel_id=$1 OR i.certificate_sha256=$2`, channel, signer[:])
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var lineage []byte
		if err = rows.Scan(&lineage); err != nil {
			rows.Close()
			return nil, err
		}
		lineages[string(lineage)] = lineage
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	ordered := make([][]byte, 0, len(lineages))
	for _, lineage := range lineages {
		ordered = append(ordered, lineage)
	}
	sort.Slice(ordered, func(i, j int) bool { return bytes.Compare(ordered[i], ordered[j]) < 0 })
	for _, lineage := range ordered {
		if err = mdmboundary.LockProfileLineage(ctx, tx, lineage); err != nil {
			return nil, err
		}
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel}, CertificateSHA256: [][]byte{signer[:]}, RequireIssuedIdentity: true})
	if err != nil {
		return nil, err
	}
	current, err = discoverCheckinADE(ctx, tx, signer)
	if err != nil || !sameCheckinADE(current, op) {
		return nil, ErrUnauthenticated
	}
	return scope, nil
}

// Terminal maintenance uses retained signer authority, not current assignment
// or token custody. In particular, do not prepare a credential for an
// authenticated bridge: CheckOut takes only the native prefix and pending
// suffix, never a sync-state fence or an ADE credential lock after targets.
func (service *PostgresService) checkOutADE(ctx context.Context, op *checkinADE, signer [32]byte, der []byte, channel string) error {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		// No transition was attempted: retry, never acknowledge CheckOut.
		return errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	op.checkout = true
	scope, err := service.lockCheckinADE(ctx, tx, op, signer, channel, false)
	if err != nil {
		return err
	}
	maintenance, err := service.adeCore.CheckOut(ctx, tx, der, channel)
	if err != nil {
		return err
	}
	var enrolment uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1 AND device_channel_id=$1 AND user_channel_id IS NULL AND enrolment_type='device' AND checked_out AND NOT enabled`, channel).Scan(&enrolment)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		if err = invalidateCheckedOutLayerEffects(ctx, tx, scope, enrolment); err != nil {
			return err
		}
	}
	// Flush deferred validation and recheck retained DER, generation, issued
	// rights, terminal postimage and its event before the owned outer Commit.
	if err = service.adeCore.RecheckMaintenance(ctx, tx, maintenance); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (service *PostgresService) authenticateADELocked(ctx context.Context, tx pgx.Tx, op *checkinADE, signer [32]byte, channel string, raw []byte) (adebridge.AuthDisposition, error) {
	return service.adeCore.Authenticate(ctx, tx, op.prepared, signer, channel, raw)
}
func (service *PostgresService) recheckCheckinADE(ctx context.Context, tx pgx.Tx, op *checkinADE, signer [32]byte, channel string) error {
	if op.challenge == [32]byte{} {
		current, err := discoverCheckinADE(ctx, tx, signer)
		if err != nil || !sameCheckinADE(current, op) {
			return ErrUnauthenticated
		}
		return nil
	}
	if op.state == "active" {
		return service.adeCore.RecheckActive(ctx, tx, signer, channel)
	}
	return service.adeCore.RecheckInitial(ctx, tx, op.prepared, op.challenge)
}
