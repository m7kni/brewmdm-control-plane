package brewfile

import (
	"context"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SearchItem identifies a Brewfile without returning any of its source or targets.
type SearchItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SearchPage reports the first bounded set of matching Brewfile names.
type SearchPage struct {
	Items     []SearchItem `json:"items"`
	Truncated bool         `json:"truncated"`
}

// SearchNames requires BrewfilesManage authority and searches only the display name and ID.
func (s *Service) SearchNames(ctx context.Context, session auth.Session, search string, limits adminapi.Limits) (SearchPage, error) {
	if session.ReadGrant != nil {
		return SearchPage{}, ErrForbidden
	}
	if s == nil || s.pool == nil || ctx == nil || limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 ||
		uint64(len(search)) > limits.CursorUTF8Bytes || !utf8.ValidString(search) || strings.ContainsRune(search, 0) {
		return SearchPage{}, ErrInvalidInput
	}
	search = strings.TrimSpace(search)
	if search == "" {
		return SearchPage{}, ErrInvalidInput
	}
	page := SearchPage{Items: []SearchItem{}}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeOwnershipReadTx(ctx, tx, session); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text,name FROM brewfiles
			WHERE strpos(lower(name),lower($1))>0 OR strpos(id::text,lower($1))>0
			ORDER BY lower(name),id LIMIT $2`, search, limits.PageItems+1)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item SearchItem
			if err := rows.Scan(&item.ID, &item.Name); err != nil {
				return ErrUnavailable
			}
			page.Items = append(page.Items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(page.Items)) > limits.PageItems {
			page.Items = page.Items[:limits.PageItems]
			page.Truncated = true
		}
		return nil
	})
	if err != nil {
		return SearchPage{}, err
	}
	return page, nil
}
