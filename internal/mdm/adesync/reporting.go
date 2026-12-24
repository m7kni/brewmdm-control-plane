package adesync

import (
	"context"
	"errors"
)

// ReadbackSummary is last-known local evidence, never a claim of instantaneous
// provider truth. Reporting neither starts nor schedules a device sync.
type ReadbackSummary struct {
	Current    int `json:"current"`
	NotCurrent int `json:"not_current"`
}

func (s *Service) CurrentReadback(ctx context.Context, profile string, serials []string) (ReadbackSummary, error) {
	reader, ok := s.store.(interface {
		CurrentReadback(context.Context, Binding, string, []string) (ReadbackSummary, error)
	})
	if !ok {
		return ReadbackSummary{}, ErrUnavailable
	}
	return reader.CurrentReadback(ctx, s.binding, profile, serials)
}

// SyncAssignmentReadback observes accepted serials without treating assignment
// success as device status. If a change feed did not establish their current
// status, take one fresh snapshot. A full attempt already made by cursor
// recovery is not repeated. Callers report readback failure independently of
// the completed assignment and must not replay that assignment.
func (s *Service) SyncAssignmentReadback(ctx context.Context, profile string, accepted []string) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	summary, err := s.SyncWithSummary(ctx)
	if err != nil || summary.Mode == "full" {
		return err
	}
	readback, err := s.CurrentReadback(ctx, profile, accepted)
	if err != nil || readback.NotCurrent == 0 {
		return err
	}
	_, err = s.FullSyncWithSummary(ctx)
	return err
}

// Reuse the complete retained assignment/readback predicate rather than invent
// a weaker CLI-only timestamp check. This read adds no producer or authority.
func (s *PostgresStore) CurrentReadback(ctx context.Context, b Binding, profile string, serials []string) (ReadbackSummary, error) {
	if !validBinding(b) || !ascii(profile, 255) || len(serials) == 0 || len(serials) > 1000 {
		return ReadbackSummary{}, ErrInvalid
	}
	for _, serial := range serials {
		if !ascii(serial, 127) {
			return ReadbackSummary{}, ErrInvalid
		}
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return ReadbackSummary{}, ErrUnavailable
	}
	defer rollback(tx)
	if err = HoldBridgeAssignmentFence(ctx, tx, b.ServerID); err != nil {
		return ReadbackSummary{}, err
	}
	var out ReadbackSummary
	for _, serial := range serials {
		_, err = ReadBridgeAssignmentHeld(ctx, tx, b, serial, profile)
		switch {
		case err == nil:
			out.Current++
		case errors.Is(err, ErrBridgeAssignmentUnproven):
			out.NotCurrent++
		default:
			return ReadbackSummary{}, ErrUnavailable
		}
	}
	return out, nil
}
