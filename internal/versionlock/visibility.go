package versionlock

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrForbidden = errors.New("version lock visibility is forbidden")

type ManifestVisibility struct {
	ManifestID string    `json:"manifestId"`
	Digest     string    `json:"manifestDigest"`
	SnapshotID string    `json:"snapshotId"`
	CreatedAt  time.Time `json:"createdAt"`
}

type AssignmentVisibility struct {
	EndpointID        string     `json:"endpointId"`
	EffectiveRevision uint64     `json:"effectiveRevision"`
	ManifestDigest    string     `json:"manifestDigest"`
	SnapshotID        string     `json:"snapshotId"`
	AppliedReceiptAt  *time.Time `json:"appliedReceiptAt"`
}

type DriftVisibility struct {
	EndpointID     string `json:"endpointId"`
	ManifestDigest string `json:"manifestDigest"` // Manifest compared in this drift snapshot.
	// Exactly one of these names where the compared manifest came from: the
	// signed assignment at the endpoint's policy head, or the group lock the
	// endpoint's current group membership resolves to (not yet delivered).
	EffectiveRevision *uint64     `json:"effectiveRevision"` // Assignment revision in the same snapshot, not a receipt.
	GroupID           *string     `json:"groupId"`
	Identity          string      `json:"identity"`
	Status            DriftStatus `json:"status"`
	ObservationID     *string     `json:"observationId"`
	CollectedAt       *time.Time  `json:"collectedAt"`
	ObservedAt        *time.Time  `json:"observedAt"` // Alias for CollectedAt on the existing read surface.
}

// GroupLockVisibility is a device group's current version lock. A withdrawn
// lock keeps its row, with no manifest, so its revision stays readable for the
// next change. Members counts the group's active endpoints in its current
// committed membership; Conflicts counts those whose groups lock to more than
// one manifest, which therefore have no group lock.
type GroupLockVisibility struct {
	GroupID        string    `json:"groupId"`
	GroupName      string    `json:"groupName"`
	Revision       uint64    `json:"revision"`
	ManifestDigest *string   `json:"manifestDigest"`
	SnapshotID     *string   `json:"snapshotId"`
	SourceStale    bool      `json:"sourceStale"`
	ChangedAt      time.Time `json:"changedAt"`
	Members        uint64    `json:"memberCount"`
	Conflicts      uint64    `json:"conflictCount"`
}

// VisibilityService is the Owner read surface for advisory desired state.
// Drift compares the same endpoint's current inventory with its desired state.
// The comparison is not evidence that the endpoint applied the assignment.
type VisibilityService struct {
	pool      *pgxpool.Pool
	pageItems uint64
}

func NewVisibilityService(pool *pgxpool.Pool, pageItems uint64) *VisibilityService {
	return &VisibilityService{pool: pool, pageItems: pageItems}
}

func (service *VisibilityService) Manifests(ctx context.Context, session auth.Session) ([]ManifestVisibility, error) {
	items := []ManifestVisibility{}
	err := service.read(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT manifest_id,manifest_digest,snapshot_id,created_at
			FROM version_lock_manifests ORDER BY created_at DESC,manifest_id DESC LIMIT $1`, int64(service.pageItems)) // #nosec G115 -- read validates pageItems below MaxInt64.
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var rawDigest []byte
			var item ManifestVisibility
			if rows.Scan(&id, &rawDigest, &item.SnapshotID, &item.CreatedAt) != nil || len(rawDigest) != 32 || item.SnapshotID == "" {
				return ErrUnavailable
			}
			item.ManifestID, item.Digest, item.CreatedAt = id.String(), hex.EncodeToString(rawDigest), item.CreatedAt.UTC()
			items = append(items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	return items, err
}

func (service *VisibilityService) Assignments(ctx context.Context, session auth.Session) ([]AssignmentVisibility, error) {
	items := []AssignmentVisibility{}
	err := service.read(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT assignment.endpoint_id,assignment.effective_revision,assignment.manifest_digest,assignment.snapshot_id,
			(SELECT max(receipt.occurred_at) FROM version_lock_signed_application_receipts AS receipt
			 WHERE receipt.endpoint_id=assignment.endpoint_id AND receipt.effective_revision=assignment.effective_revision
			 AND receipt.manifest_digest=assignment.manifest_digest AND receipt.outcome='applied')
			FROM version_lock_assignments AS assignment
			JOIN policy_device_heads AS policy_head ON policy_head.device_id=assignment.endpoint_id
				AND policy_head.highest_effective_revision=assignment.effective_revision
			ORDER BY assignment.endpoint_id LIMIT $1`, int64(service.pageItems)) // #nosec G115 -- read validates pageItems below MaxInt64.
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var endpointID uuid.UUID
			var revision int64
			var rawDigest []byte
			var item AssignmentVisibility
			if rows.Scan(&endpointID, &revision, &rawDigest, &item.SnapshotID, &item.AppliedReceiptAt) != nil || revision <= 0 || len(rawDigest) != 32 || item.SnapshotID == "" {
				return ErrUnavailable
			}
			item.EndpointID = endpointID.String()
			item.EffectiveRevision = uint64(revision)
			item.ManifestDigest = hex.EncodeToString(rawDigest)
			if item.AppliedReceiptAt != nil {
				observed := item.AppliedReceiptAt.UTC()
				item.AppliedReceiptAt = &observed
			}
			items = append(items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	return items, err
}

func (service *VisibilityService) GroupLocks(ctx context.Context, session auth.Session) ([]GroupLockVisibility, error) {
	items := []GroupLockVisibility{}
	err := service.read(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH heads AS (
			SELECT DISTINCT ON (lock.group_id) lock.group_id,lock.revision,lock.manifest_digest,lock.created_at
			FROM version_lock_group_locks AS lock ORDER BY lock.group_id,lock.revision DESC
		), members AS (
			SELECT membership.group_id,membership.endpoint_id
			FROM device_groups AS member_group
			JOIN device_group_memberships AS membership ON membership.group_id=member_group.id AND membership.revision=member_group.current_revision
			JOIN managed_endpoints AS endpoint ON endpoint.id=membership.endpoint_id AND endpoint.status='active'
		), locked AS (
			SELECT members.endpoint_id,count(DISTINCT heads.manifest_digest) AS manifests
			FROM members JOIN heads ON heads.group_id=members.group_id AND heads.manifest_digest IS NOT NULL
			GROUP BY members.endpoint_id
		)
		SELECT heads.group_id,device_group.name,heads.revision,heads.manifest_digest,manifest.snapshot_id,
			COALESCE(brewfile.source_digest IS DISTINCT FROM manifest.source_digest,false) AND heads.manifest_digest IS NOT NULL,
			heads.created_at,
			(SELECT count(*) FROM members WHERE members.group_id=heads.group_id),
			CASE WHEN heads.manifest_digest IS NULL THEN 0 ELSE (SELECT count(*) FROM members JOIN locked ON locked.endpoint_id=members.endpoint_id
				WHERE members.group_id=heads.group_id AND locked.manifests>1) END
		FROM heads
		JOIN device_groups AS device_group ON device_group.id=heads.group_id
		LEFT JOIN version_lock_manifests AS manifest ON manifest.manifest_digest=heads.manifest_digest
		LEFT JOIN brewfiles AS brewfile ON brewfile.id=manifest.brewfile_id
		ORDER BY device_group.name,heads.group_id LIMIT $1`, int64(service.pageItems)) // #nosec G115 -- read validates pageItems below MaxInt64.
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var groupID uuid.UUID
			var revision, members, conflicts int64
			var rawDigest []byte
			var item GroupLockVisibility
			if rows.Scan(&groupID, &item.GroupName, &revision, &rawDigest, &item.SnapshotID, &item.SourceStale, &item.ChangedAt, &members, &conflicts) != nil ||
				revision <= 0 || members < 0 || conflicts < 0 || (rawDigest != nil) != (item.SnapshotID != nil) || rawDigest != nil && len(rawDigest) != 32 {
				return ErrUnavailable
			}
			item.GroupID, item.ManifestDigest, item.ChangedAt = groupID.String(), hexOrNil(rawDigest), item.ChangedAt.UTC()
			item.Revision, item.Members, item.Conflicts = uint64(revision), uint64(members), uint64(conflicts)
			items = append(items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	return items, err
}

// Take the latest row before filtering withdrawals. Keep manifest joins out of
// selection: losing a document must not change the number of distinct locks.
const activeGroupLocks = `WITH active_locks AS (
	SELECT membership.endpoint_id, membership.group_id, head.manifest_digest
	FROM device_group_memberships AS membership
	JOIN device_groups AS g ON g.id=membership.group_id AND g.current_revision=membership.revision
	JOIN managed_endpoints AS endpoint ON endpoint.id=membership.endpoint_id AND endpoint.status='active'
	JOIN LATERAL (
		SELECT manifest_digest FROM version_lock_group_locks
		WHERE group_id=membership.group_id ORDER BY revision DESC LIMIT 1
	) AS head ON head.manifest_digest IS NOT NULL
)`

func groupProjectionRows(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID) (pgx.Rows, error) {
	return tx.Query(ctx, activeGroupLocks+`, selected AS (
		SELECT DISTINCT manifest_digest FROM active_locks WHERE endpoint_id=$1
	)
	SELECT selected.manifest_digest, m.manifest_id, m.source_digest, m.snapshot_id, m.canonical_document
	FROM managed_endpoints AS e LEFT JOIN selected ON true
	LEFT JOIN version_lock_manifests AS m ON m.manifest_digest=selected.manifest_digest
		AND octet_length(m.canonical_document) <= $2::bigint
	WHERE e.id=$1 AND e.status='active'`, endpoint, adminapi.VersionLockSignedDocumentBytes())
}

func (service *VisibilityService) Drift(ctx context.Context, session auth.Session) ([]DriftVisibility, error) {
	items := []DriftVisibility{}
	err := service.read(ctx, session, func(tx pgx.Tx) error {
		var optional []DriftVisibility
		// An endpoint's signed assignment at its policy head is what it was
		// told, so it wins. Otherwise the endpoint's current committed group
		// membership selects the group locks that apply to it: one manifest
		// across all of them is compared, attributed to the lowest group id;
		// two or more manifests are a conflict and compare nothing.
		rows, err := tx.Query(ctx, activeGroupLocks+`, assigned AS (
			SELECT assignment.endpoint_id,assignment.effective_revision,assignment.manifest_digest
			FROM version_lock_assignments AS assignment
			JOIN policy_device_heads AS policy_head ON policy_head.device_id=assignment.endpoint_id
				AND policy_head.highest_effective_revision=assignment.effective_revision
		), grouped AS (
			SELECT locks.endpoint_id,(array_agg(locks.group_id ORDER BY locks.group_id))[1] AS group_id,
				(array_agg(locks.manifest_digest ORDER BY locks.group_id))[1] AS manifest_digest
			FROM active_locks AS locks
			WHERE NOT EXISTS (SELECT 1 FROM assigned WHERE assigned.endpoint_id=locks.endpoint_id)
			GROUP BY locks.endpoint_id
			HAVING count(DISTINCT locks.manifest_digest)=1
		), selected AS (
			SELECT candidate.endpoint_id,candidate.effective_revision,candidate.group_id,candidate.manifest_digest,manifest.canonical_document,
				manifest.manifest_id,manifest.source_digest,manifest.snapshot_id
			FROM (
				SELECT assigned.endpoint_id,assigned.effective_revision,NULL::uuid AS group_id,assigned.manifest_digest FROM assigned
				UNION ALL
				SELECT grouped.endpoint_id,NULL::bigint,grouped.group_id,grouped.manifest_digest FROM grouped
			) AS candidate
			LEFT JOIN version_lock_manifests AS manifest ON manifest.manifest_digest=candidate.manifest_digest
				AND octet_length(manifest.canonical_document) <= $2::bigint
			ORDER BY candidate.endpoint_id LIMIT $1
		)
		SELECT selected.endpoint_id,selected.effective_revision,selected.group_id,selected.manifest_digest,selected.canonical_document,
			selected.manifest_id,selected.source_digest,selected.snapshot_id,head.observation_id,head.collected_at,inventory.packages
		FROM selected
		LEFT JOIN device_homebrew_inventory_heads AS head ON head.device_id=selected.endpoint_id
		LEFT JOIN LATERAL (
			SELECT jsonb_agg(jsonb_build_object('token',package.token,'tap',package.tap_key,'installed',package.facts->'installed',
				'matches',package.observation_id=head.history_observation_id)) AS packages
			FROM device_homebrew_inventory_current_packages AS package
			WHERE package.device_id=head.device_id AND package.kind='formula' AND package.tap_key IN ('homebrew/core','')
		) AS inventory ON true
		ORDER BY selected.endpoint_id`, int64(service.pageItems), adminapi.VersionLockSignedDocumentBytes()) // #nosec G115 -- read validates pageItems below MaxInt64.
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var endpointID uuid.UUID
			var revision *int64
			var groupID, observationID *uuid.UUID
			var collectedAt *time.Time
			var rawDigest, canonical, source, packages []byte
			var manifestID uuid.UUID
			var snapshotID string
			if rows.Scan(&endpointID, &revision, &groupID, &rawDigest, &canonical, &manifestID, &source, &snapshotID, &observationID, &collectedAt, &packages) != nil ||
				(revision == nil) == (groupID == nil) || revision != nil && *revision <= 0 || len(rawDigest) != 32 {
				return ErrUnavailable
			}
			var effectiveRevision *uint64
			var group *string
			if revision != nil {
				value := uint64(*revision) // #nosec G115 -- the row check above refuses a revision of zero or less.
				effectiveRevision = &value
			} else {
				value := groupID.String()
				group = &value
			}
			manifest, err := checkedManifest(canonical, rawDigest, manifestID, source, snapshotID)
			if err != nil {
				return ErrUnavailable
			}
			var observation InventoryObservation
			var id *string
			if observationID != nil && collectedAt != nil {
				observation, err = projectInventoryDrift(manifest, packages)
				if err != nil {
					return ErrUnavailable
				}
				value, utc := observationID.String(), collectedAt.UTC()
				id, collectedAt = &value, &utc
			}
			drift, err := ComputeDrift(manifest, observation)
			if err != nil {
				return ErrUnavailable
			}
			assigned := make(map[string]bool, len(manifest.Formulae))
			for _, formula := range manifest.Formulae {
				assigned[formula.Identity] = true
			}
			snapshot := DriftVisibility{
				EndpointID: endpointID.String(), ManifestDigest: hex.EncodeToString(rawDigest), EffectiveRevision: effectiveRevision, GroupID: group,
				ObservationID: id, CollectedAt: collectedAt, ObservedAt: collectedAt,
			}
			for _, fact := range drift {
				if uint64(len(items)) >= service.pageItems {
					break
				}
				item := snapshot
				item.Identity, item.Status = fact.Identity, fact.Status
				if assigned[fact.Identity] {
					items = append(items, item)
				} else if uint64(len(items))+uint64(len(optional)) < service.pageItems {
					optional = append(optional, item)
				}
			}
			if uint64(len(items)) >= service.pageItems {
				break
			}
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		// Fill any remaining slots only after assigned comparisons for all
		// selected endpoints have had priority, including unproven ones.
		items = append(items, optional[:min(uint64(len(optional)), service.pageItems-uint64(len(items)))]...)
		return nil
	})
	return items, err
}

func (service *VisibilityService) read(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil || operation == nil || (session.AgentGrant == nil && session.Scope != authz.GeneralSession) {
		return ErrUnavailable
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrForbidden
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return ErrForbidden
		}
		return operation(tx)
	})
}
