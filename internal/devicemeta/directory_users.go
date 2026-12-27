package devicemeta

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
)

// DirectoryUserPage is a page of the people who hold or have held a device.
type DirectoryUserPage struct {
	Items      []deviceassignment.DirectoryUser `json:"items"`
	NextCursor *string                          `json:"nextCursor"`
}

// DirectoryUserDevicePage is a person and a page of their devices, the current
// ones first.
type DirectoryUserDevicePage struct {
	User       deviceassignment.DirectoryUser         `json:"user"`
	Items      []deviceassignment.DirectoryUserDevice `json:"items"`
	NextCursor *string                                `json:"nextCursor"`
}

type directoryUserCursor struct {
	QueryFingerprint string `json:"queryFingerprint"`
	ID               string `json:"id"`
}

type directoryUserDeviceCursor struct {
	DirectoryUserID string `json:"directoryUserId"`
	Current         bool   `json:"current"`
	StartedAt       string `json:"startedAt"`
	ID              string `json:"id"`
}

// ListDirectoryUsers finds the people who hold or have held a device (#1588).
// Everyone it names is on a device record the same capability reads.
func (service *Service) ListDirectoryUsers(ctx context.Context, session auth.Session, input PageInput) (DirectoryUserPage, error) {
	if !validOptionalText(input.Search, service.limits.CursorUTF8Bytes) {
		return DirectoryUserPage{}, ErrInvalidInput
	}
	fingerprint := directorySearchFingerprint(input.Search)
	var cursor directoryUserCursor
	if input.Cursor != "" {
		raw, err := boundedCursor(input.Cursor, service.limits.CursorUTF8Bytes)
		if err != nil {
			return DirectoryUserPage{}, err
		}
		if !decodeCanonicalCursor(raw, input.Cursor, &cursor) || cursor.QueryFingerprint != fingerprint || !canonicalid.Valid(cursor.ID) {
			return DirectoryUserPage{}, ErrInvalidInput
		}
	}
	result := DirectoryUserPage{Items: []deviceassignment.DirectoryUser{}}
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		items, err := deviceassignment.ListDirectoryUsers(ctx, tx, input.Search, cursor.ID, service.pageQueryLimit())
		if err != nil {
			return directoryReadError(err)
		}
		result.Items = items
		return boundDirectoryPage(service.limits, &result, &result.Items, &result.NextCursor, func(last deviceassignment.DirectoryUser) any {
			return directoryUserCursor{QueryFingerprint: fingerprint, ID: last.ID}
		})
	})
	if err != nil {
		return DirectoryUserPage{}, classify(err)
	}
	return result, nil
}

// ListDirectoryUserDevices reads one person's current and earlier devices.
func (service *Service) ListDirectoryUserDevices(ctx context.Context, session auth.Session, directoryUserID string, input PageInput) (DirectoryUserDevicePage, error) {
	if !canonicalid.Valid(directoryUserID) || input.Search != "" {
		return DirectoryUserDevicePage{}, ErrInvalidInput
	}
	after, err := service.parseDirectoryUserDeviceCursor(input.Cursor, directoryUserID)
	if err != nil {
		return DirectoryUserDevicePage{}, err
	}
	result := DirectoryUserDevicePage{Items: []deviceassignment.DirectoryUserDevice{}}
	err = service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		user, err := deviceassignment.ReadDirectoryUser(ctx, tx, directoryUserID)
		if err != nil {
			return directoryReadError(err)
		}
		items, err := deviceassignment.ListDirectoryUserDevices(ctx, tx, user, after, service.pageQueryLimit())
		if err != nil {
			return directoryReadError(err)
		}
		result.User, result.Items = user, items
		return boundDirectoryPage(service.limits, &result, &result.Items, &result.NextCursor, func(last deviceassignment.DirectoryUserDevice) any {
			return directoryUserDeviceCursor{DirectoryUserID: directoryUserID, Current: last.EndedAt == nil, StartedAt: last.StartedAt.Format(time.RFC3339Nano), ID: last.ID}
		})
	})
	if err != nil {
		return DirectoryUserDevicePage{}, classify(err)
	}
	return result, nil
}

func (service *Service) parseDirectoryUserDeviceCursor(value, directoryUserID string) (*deviceassignment.DevicePosition, error) {
	if value == "" {
		return nil, nil
	}
	raw, err := boundedCursor(value, service.limits.CursorUTF8Bytes)
	if err != nil {
		return nil, err
	}
	var cursor directoryUserDeviceCursor
	if !decodeCanonicalCursor(raw, value, &cursor) || cursor.DirectoryUserID != directoryUserID || !canonicalid.Valid(cursor.ID) {
		return nil, ErrInvalidInput
	}
	startedAt, err := canonicalTime(cursor.StartedAt)
	if err != nil {
		return nil, err
	}
	return &deviceassignment.DevicePosition{Current: cursor.Current, StartedAt: startedAt, ID: cursor.ID}, nil
}

// boundDirectoryPage cuts items to the page and response bounds and names the
// next page when it cut anything. page must hold items and next, so its size is
// the size of what is sent.
func boundDirectoryPage[T any](limits Limits, page any, items *[]T, next **string, cursor func(T) any) error {
	hasMore := uint64(len(*items)) > limits.PageItems
	if hasMore {
		*items = (*items)[:limits.PageItems]
	}
	for {
		if hasMore {
			raw, err := json.Marshal(cursor((*items)[len(*items)-1]))
			if err != nil {
				return ErrUnavailable
			}
			value := base64.RawURLEncoding.EncodeToString(raw)
			if uint64(len(value)) > limits.CursorUTF8Bytes {
				return ErrUnavailable
			}
			*next = &value
		}
		if pageEncodedBytes(page) <= limits.ResponseBytes {
			return nil
		}
		if len(*items) <= 1 {
			return ErrUnavailable
		}
		*items = (*items)[:len(*items)-1]
		hasMore = true
	}
}

func directorySearchFingerprint(search string) string {
	sum := sha256.Sum256([]byte("brewmdm.device-metadata.directory-user-list/v1\x00" + search))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func directoryReadError(err error) error {
	switch {
	case errors.Is(err, deviceassignment.ErrInvalidInput):
		return ErrInvalidInput
	case errors.Is(err, deviceassignment.ErrNotFound):
		return ErrNotFound
	default:
		return ErrUnavailable
	}
}
