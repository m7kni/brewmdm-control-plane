package ade

import (
	"context"
	"fmt"
	"io"
	"time"
)

// TokenExpiryAlarm is a renewal-only projection for BMC-0180. It contains no
// OAuth or session bytes. The account hint must be deliberately consumed by a
// renewal UI, never serialized into a generic notification, log or audit value.
// Version and WindowDays let the lifecycle consumer deduplicate each threshold.
// This read does not send notifications or claim that a token remains usable.
type TokenExpiryAlarm struct {
	Version     string    `json:"-"`
	ServerUUID  string    `json:"-"`
	ServerName  string    `json:"-"`
	AccountHint string    `json:"-"`
	ExpiresAt   time.Time `json:"-"`
	WindowDays  int       `json:"-"`
	Expired     bool      `json:"-"`
}

func (TokenExpiryAlarm) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE expiry alarm redacted]")
}

// ExpiryAlarm consumes authenticated custody metadata at the lifecycle task's
// 60/30/14/7-day boundaries. Expired tokens still need renewal attention, without
// making them usable for account reads or sync. Beyond 60 days there is no alarm.
func (s *PostgresTokenCustody) ExpiryAlarm(ctx context.Context) (*TokenExpiryAlarm, error) {
	coordinates, err := s.Coordinates(ctx)
	if err != nil {
		return nil, err
	}
	bound, err := s.loadBinding(ctx, coordinates)
	if err != nil {
		return nil, err
	}
	defer clear(bound.Token)
	// Check the sealed token's expiry agrees with its metadata without requiring
	// current usability. Normal Load still rejects at and after expiry.
	if s.preparation == nil {
		token, err := ParseServerToken(bound.Token, coordinates, bound.ExpiresAt.Add(-time.Nanosecond))
		if err != nil {
			return nil, ErrCustodyUnavailable
		}
		matches := token.expiresAt.Equal(bound.ExpiresAt)
		token.Clear()
		if !matches {
			return nil, ErrCustodyUnavailable
		}
	} // Prepared diagnostics already authenticated exact token/expiry equality.
	// The window comes from the node's own clock. Skew between nodes moves
	// the moment a window opens by the skew and nothing else: the alarm is
	// claimed once per expiry and window whichever node reports it.
	now := s.now()
	window := 0
	for _, days := range []int{60, 30, 14, 7} {
		if !now.Before(bound.ExpiresAt.Add(-time.Duration(days) * 24 * time.Hour)) {
			window = days
		}
	}
	if window == 0 {
		return nil, nil
	}
	return &TokenExpiryAlarm{coordinates.Version, bound.ServerUUID, bound.ServerName, bound.AccountHint, bound.ExpiresAt, window, !now.Before(bound.ExpiresAt)}, nil
}
