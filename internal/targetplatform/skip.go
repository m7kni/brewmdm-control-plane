package targetplatform

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SkipReasonPlatform is why a group's device was left out of an action its
// platform does not take.
const SkipReasonPlatform = "platform-unsupported"

// Skipped is a group member an action left out, and why.
type Skipped struct {
	EndpointID string `json:"endpointId"`
	Reason     string `json:"reason"`
}

// DropLinux returns the targets that are not Linux devices, in their order. A
// selection of Linux devices alone has nothing left and returns ErrLinux.
func DropLinux(ctx context.Context, tx pgx.Tx, targets []string) ([]string, error) {
	linux, err := queryIDs(ctx, tx, `SELECT id::text FROM managed_endpoints WHERE id=ANY($1::uuid[]) AND platform='linux'`, targets)
	if err != nil {
		return nil, err
	}
	kept := slices.DeleteFunc(slices.Clone(targets), func(target string) bool { return slices.Contains(linux, target) })
	if len(targets) != 0 && len(kept) == 0 {
		return nil, ErrLinux
	}
	return kept, nil
}

// GroupProjection reports whether a response may include the original group
// and, if so, which skipped members of its frozen revision are still visible.
type GroupProjection func(context.Context, pgx.Tx, string, uint64) (skipped []Skipped, visible bool, err error)

const skippedMembers = `SELECT member.endpoint_id::text FROM device_group_memberships AS member
	JOIN managed_endpoints AS endpoint ON endpoint.id=member.endpoint_id AND endpoint.platform='linux'
	WHERE member.group_id=$1 AND member.revision=$2`

// VisibleGroup checks the source group independently of the operation's
// targets: another group can cover every device without covering the source.
func VisibleGroup(userID uuid.UUID, qualified []uuid.UUID) GroupProjection {
	return func(ctx context.Context, tx pgx.Tx, groupID string, revision uint64) ([]Skipped, bool, error) {
		var linux []string
		err := tx.QueryRow(ctx, `SELECT ARRAY(`+skippedMembers+`
			AND public.access_endpoint($3::uuid,$4::uuid[],false,NULL::uuid[],member.endpoint_id)
			ORDER BY member.endpoint_id)
			WHERE EXISTS (SELECT FROM public.access_rows($3::uuid,$4::uuid[],false,NULL::uuid[]) a
				WHERE a.fleet OR a.group_id=$1)`, groupID, revision, userID, qualified).Scan(&linux)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		skipped, err := platformSkips(linux, err)
		return skipped, err == nil, err
	}
}

// FullGroup is for internal materialisation or a caller already authorised
// for the group and every member of its pinned revision.
func FullGroup(ctx context.Context, tx pgx.Tx, groupID string, revision uint64) ([]Skipped, bool, error) {
	skipped, err := SkippedInGroup(ctx, tx, groupID, revision)
	return skipped, err == nil, err
}

// SkippedInGroup names all Linux members of the revision. Use VisibleGroup
// for a caller who may not have access to every historical member.
func SkippedInGroup(ctx context.Context, tx pgx.Tx, groupID string, revision uint64) ([]Skipped, error) {
	return platformSkips(queryIDs(ctx, tx, skippedMembers+` ORDER BY member.endpoint_id`, groupID, revision))
}

func platformSkips(linux []string, err error) ([]Skipped, error) {
	if err != nil {
		return nil, err
	}
	var skipped []Skipped
	for _, id := range linux {
		skipped = append(skipped, Skipped{EndpointID: id, Reason: SkipReasonPlatform})
	}
	return skipped, nil
}

// SkippedAmong is SkippedInGroup for a list of devices rather than a group.
func SkippedAmong(ctx context.Context, tx pgx.Tx, targets []string) ([]Skipped, error) {
	linux, err := queryIDs(ctx, tx, `SELECT id::text FROM managed_endpoints WHERE id=ANY($1::uuid[]) AND platform='linux' ORDER BY id`, targets)
	if err != nil {
		return nil, err
	}
	var skipped []Skipped
	for _, id := range linux {
		skipped = append(skipped, Skipped{EndpointID: id, Reason: SkipReasonPlatform})
	}
	return skipped, nil
}

// SkippedActive is SkippedInGroup for an action that goes to the whole fleet.
func SkippedActive(ctx context.Context, tx pgx.Tx) ([]Skipped, error) {
	linux, err := queryIDs(ctx, tx, `SELECT id::text FROM managed_endpoints WHERE status='active' AND platform='linux' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var skipped []Skipped
	for _, id := range linux {
		skipped = append(skipped, Skipped{EndpointID: id, Reason: SkipReasonPlatform})
	}
	return skipped, nil
}

func queryIDs(ctx context.Context, tx pgx.Tx, query string, arguments ...any) ([]string, error) {
	rows, err := tx.Query(ctx, query, arguments...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
