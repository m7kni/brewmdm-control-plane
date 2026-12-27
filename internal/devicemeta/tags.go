package devicemeta

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// FieldTags names the free-form device tags in an audit fact.
const FieldTags = "tags"

// TagsInput adds tags to, and removes tags from, one or more devices. A tag is
// free text, compared without regard to case. Adding a tag a device holds and
// removing one it lacks change nothing, so a repeated request is harmless.
type TagsInput struct {
	DeviceIDs []string `json:"deviceIds"`
	Add       []string `json:"add"`
	Remove    []string `json:"remove"`
}

// TagsReceipt counts the devices a tag change touched.
type TagsReceipt struct {
	Changed    int64     `json:"changed"`
	Unchanged  int64     `json:"unchanged"`
	RecordedAt time.Time `json:"recordedAt"`
}

// normalizeTags trims each tag and drops repeats, keeping the first spelling.
// A tag is one line of text within the label size bound.
func (service *Service) normalizeTags(tags []string) ([]string, bool) {
	result := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if !validText(tag, service.limits.CustodianLabelUTF8Bytes) || strings.IndexFunc(tag, unicode.IsControl) >= 0 {
			return nil, false
		}
		if !containsTag(result, tag) {
			result = append(result, tag)
		}
	}
	return result, true
}

func containsTag(tags []string, tag string) bool {
	return slices.ContainsFunc(tags, func(held string) bool { return strings.EqualFold(held, tag) })
}

// ChangeTags adds and removes tags on devices in one transaction. Every device
// is changed or none is. A device that does not exist refuses the whole request.
func (service *Service) ChangeTags(ctx context.Context, session auth.Session, input TagsInput) (TagsReceipt, error) {
	add, addValid := service.normalizeTags(input.Add)
	remove, removeValid := service.normalizeTags(input.Remove)
	maximumDevices := service.limits.DetailImportRows
	if !addValid || !removeValid || len(add)+len(remove) == 0 || maximumDevices == 0 || uint64(len(input.DeviceIDs)) == 0 || uint64(len(input.DeviceIDs)) > maximumDevices {
		return TagsReceipt{}, ErrInvalidInput
	}
	for _, tag := range add {
		if containsTag(remove, tag) {
			return TagsReceipt{}, ErrInvalidInput
		}
	}
	deviceIDs := slices.Clone(input.DeviceIDs)
	slices.Sort(deviceIDs)
	deviceIDs = slices.Compact(deviceIDs)
	for _, id := range deviceIDs {
		if !canonicalid.Valid(id) {
			return TagsReceipt{}, ErrInvalidInput
		}
	}
	var receipt TagsReceipt
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if _, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := requireEndpointsScope(ctx, tx, session, deviceIDs, "devicemeta.tags.change", authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := lockDevices(ctx, tx, deviceIDs); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT endpoint.id::text,COALESCE(details.tags,'{}'::text[])
FROM managed_endpoints AS endpoint LEFT JOIN device_details AS details ON details.device_id=endpoint.id
WHERE endpoint.id=ANY($1::uuid[]) AND endpoint.status='active' ORDER BY endpoint.id`, deviceIDs)
		if err != nil {
			return ErrUnavailable
		}
		type heldTags struct {
			ID   string
			Tags []string
		}
		held, err := pgx.CollectRows(rows, pgx.RowToStructByPos[heldTags])
		if err != nil {
			return ErrUnavailable
		}
		if len(held) != len(deviceIDs) {
			return ErrNotFound
		}
		type change struct {
			id   string
			tags []string
		}
		var changes []change
		for _, device := range held {
			next := slices.DeleteFunc(slices.Clone(device.Tags), func(tag string) bool { return containsTag(remove, tag) })
			for _, tag := range add {
				if !containsTag(next, tag) {
					next = append(next, tag)
				}
			}
			if slices.Equal(next, device.Tags) {
				receipt.Unchanged++
				continue
			}
			changes = append(changes, change{id: device.ID, tags: next})
		}
		receipt.Changed = int64(len(changes))
		if len(changes) == 0 {
			receipt.RecordedAt = time.Now().UTC()
			return nil
		}
		// The lock can have waited, so authority is proved again for the write.
		if err := requireEditable(ctx, tx, session.UserID, FieldTags); err != nil {
			return err
		}
		now, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage)
		if err != nil {
			return err
		}
		for _, item := range changes {
			if uint64(len(item.tags)) > service.limits.PageItems {
				return ErrInvalidInput
			}
		}
		for _, item := range changes {
			if _, err := tx.Exec(ctx, `INSERT INTO device_details(device_id,tags,updated_by_user_id,updated_at) VALUES($1::uuid,$2::text[],$3::uuid,$4)
ON CONFLICT (device_id) DO UPDATE SET tags=EXCLUDED.tags,updated_by_user_id=EXCLUDED.updated_by_user_id,updated_at=EXCLUDED.updated_at`,
				item.id, item.tags, session.UserID, now); err != nil {
				return classifyMutationError(err)
			}
			if err := appendDetailsAudit(ctx, tx, session, item.id, audit.DeviceDetailsSourceConsole, uuid.Nil, []string{FieldTags}, now); err != nil {
				return err
			}
		}
		receipt.RecordedAt = now.UTC()
		return nil
	})
	if err != nil {
		return TagsReceipt{}, classify(err)
	}
	return receipt, nil
}
