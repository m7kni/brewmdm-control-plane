package accessread

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestConsoleCursorsKeepNearLimitSearchBoundWithoutEmbeddingIt(t *testing.T) {
	const cursorLimit = 4096
	search := strings.Repeat("a", cursorLimit)
	createdAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC).Format(time.RFC3339Nano)

	tests := []struct {
		name       string
		cursor     string
		continueOK func(string) error
		replay     func(string) error
	}{
		{
			name: "users",
			cursor: encodeConsoleUserCursor(consoleUserCursor{
				QueryFingerprint: consoleUserQueryFingerprint(UserQuery{Search: search, Sort: "createdAt", Direction: "desc"}),
				ID:               "00000000-0000-4000-8000-000000000001", CreatedAt: createdAt, RowRole: "owner", RowState: "active",
			}),
			continueOK: func(cursor string) error {
				_, _, err := normalizeUserQuery(UserQuery{Cursor: cursor, Search: search, Sort: "createdAt", Direction: "desc"})
				return err
			},
			replay: func(cursor string) error {
				_, _, err := normalizeUserQuery(UserQuery{Cursor: cursor, Search: strings.Repeat("b", cursorLimit), Sort: "createdAt", Direction: "desc"})
				return err
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(test.cursor) > cursorLimit {
				t.Fatalf("cursor bytes = %d, want <= %d", len(test.cursor), cursorLimit)
			}
			if err := test.continueOK(test.cursor); err != nil {
				t.Fatalf("continuation error = %v", err)
			}
			if err := test.replay(test.cursor); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("cross-query replay error = %v, want invalid input", err)
			}
		})
	}
}

func TestConsoleSearchRejectsNULBeforeDatabaseAccess(t *testing.T) {
	if _, err := NewService(nil, 1).ListUsersForConsole(t.Context(), auth.Session{}, UserQuery{Search: "user\x00search"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("NUL search error = %v, want invalid input", err)
	}
}

func TestConsoleCursorsRejectLegacyRawQueryFormats(t *testing.T) {
	legacy := base64URL(`{"role":"","state":"","search":"legacy","sort":"createdAt","direction":"desc","id":"00000000-0000-4000-8000-000000000001","createdAt":"2026-01-02T03:04:05Z","rowRole":"owner","rowState":"active"}`)
	if _, err := parseConsoleUserCursor(legacy); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("legacy user cursor error = %v, want invalid input", err)
	}
}

func TestConsoleListsRejectMutableSortCoordinates(t *testing.T) {
	for _, query := range []UserQuery{{Sort: "role", Direction: "asc"}, {Sort: "state", Direction: "asc"}} {
		if _, _, err := normalizeUserQuery(query); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("mutable user sort %q error = %v, want invalid input", query.Sort, err)
		}
	}
}
