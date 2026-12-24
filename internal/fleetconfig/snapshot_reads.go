package fleetconfig

import (
	"context"
	"encoding/hex"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Called only after the metadata pass has bounded every selected payload.
// Ordinality keeps the results aligned with the scope-filtered metadata.
type groupPayload struct {
	Name, Description string
	Rule              []byte
	Members           []string
}

func groupPayloads(ctx context.Context, q Queryer, groups []groupMetadata, serialGroups map[string]uuid.UUID) ([]groupPayload, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	var ids []string
	var withMembers []bool
	for _, g := range groups {
		ids = append(ids, g.id)
		_, serial := serialGroups[g.key]
		withMembers = append(withMembers, g.kind == staticGroup && !serial)
	}
	rows, err := q.Query(ctx, `SELECT g.name,coalesce(g.description,''),r.rule::text,
 ARRAY(SELECT m.endpoint_id::text FROM device_group_memberships m
 WHERE wanted.members AND m.group_id=g.id AND m.revision=g.current_revision ORDER BY m.endpoint_id)
 FROM unnest($1::text[],$2::boolean[]) WITH ORDINALITY wanted(id,members,position)
 JOIN device_groups g ON g.id=wanted.id::uuid
 LEFT JOIN device_group_rules r ON r.group_id=g.id ORDER BY wanted.position`, ids, withMembers)
	if err != nil {
		return nil, failure("unavailable")
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowToStructByPos[groupPayload])
	if err != nil || len(payloads) != len(groups) {
		return nil, failure("unavailable")
	}
	return payloads, nil
}

type brewPayload struct {
	Name          string
	Source        []byte
	Authoritative bool
	TargetGroup   *string
	Revision      *int64
	Priority      *int32
	TargetDevice  *string
}

func brewPayloads(ctx context.Context, q Queryer, brews []brewMetadata) ([]brewPayload, error) {
	if len(brews) == 0 {
		return nil, nil
	}
	var ids []string
	for _, b := range brews {
		ids = append(ids, b.id)
	}
	rows, err := q.Query(ctx, `SELECT b.name,b.source,b.authoritative,b.target_group_id::text,b.target_group_revision,b.target_group_priority,b.target_device_id::text
 FROM unnest($1::text[]) WITH ORDINALITY wanted(id,position)
 JOIN brewfiles b ON b.id=wanted.id::uuid ORDER BY wanted.position`, ids)
	if err != nil {
		return nil, failure("unavailable")
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowToStructByPos[brewPayload])
	if err != nil || len(payloads) != len(brews) {
		return nil, failure("unavailable")
	}
	return payloads, nil
}

func observeRevisions(ctx context.Context, q Queryer, snapshot *Snapshot, targets map[string]targetSpec, groups map[string]groupMetadata) error {
	if len(targets) == 0 {
		return nil
	}
	keys := slices.Sorted(maps.Keys(targets))
	var ids []string
	var revisions []uint64
	for _, key := range keys {
		target := targets[key]
		g, ok := groups[target.Key]
		if !ok || g.kind != target.Kind || !selected(snapshot.Scope, g.kind, g.key) {
			return failure("unrepresentable-resource")
		}
		ids = append(ids, g.id)
		revisions = append(revisions, target.Revision)
	}
	rows, err := q.Query(ctx, `SELECT r.membership_digest
 FROM unnest($1::text[],$2::bigint[]) WITH ORDINALITY wanted(id,revision,position)
 JOIN device_group_revisions r ON r.group_id=wanted.id::uuid AND r.revision=wanted.revision ORDER BY wanted.position`, ids, revisions)
	if err != nil {
		return failure("unavailable")
	}
	digests, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return failure("unavailable")
	}
	if len(digests) != len(keys) {
		return failure("unrepresentable-resource")
	}
	for i, digest := range digests {
		if len(digest) != 32 {
			return failure("unavailable")
		}
		raw, _ := CanonicalJSON(struct {
			MembershipDigest string `json:"membershipDigest"`
		}{hex.EncodeToString(digest)})
		snapshot.Dependencies = append(snapshot.Dependencies, Observation{Class: "dependency", Kind: "GroupRevision", Key: keys[i], Exists: true, ObservedRevision: &revisions[i], CanonicalObservation: raw})
	}
	return nil
}
