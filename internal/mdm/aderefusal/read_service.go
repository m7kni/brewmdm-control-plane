package aderefusal

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrForbidden means the browser session has no current fleet-read authority.
var ErrForbidden = errors.New("ADE refusal read forbidden")

// MinimumOSRefusals is the current configured floor and the retained reason
// slots. A slot's recorded floor can differ from the current configuration.
type MinimumOSRefusals struct {
	ConfiguredMinimumOS string             `json:"configuredMinimumOS"`
	Refusals            []MinimumOSRefusal `json:"refusals"`
}

// MinimumOSRefusal is the owner-safe projection of one reason slot. Absent
// versions are null. Storage identifiers deliberately have no wire fields.
type MinimumOSRefusal struct {
	Reason     Reason    `json:"reason"`
	ReceivedAt time.Time `json:"receivedAt"`
	MinimumOS  string    `json:"minimumOS"`
	ObservedOS *string   `json:"observedOS"`
	TargetOS   *string   `json:"targetOS"`
}

// ReadService exposes only the current reason slots to browser fleet readers.
type ReadService struct {
	repository *Repository
	minimumOS  string
	// minimumSource, when set, is the runtime floor the admission check also
	// reads (WithMinimumSource); minimumOS is its fallback.
	minimumSource func(context.Context) string
}

// WithMinimumSource reports the floor the admission check reads now, the
// Owner's runtime setting, instead of the composed value. The empty value means
// the setting could not be read and the read is unavailable; any other value
// outside the version grammar or the repository's byte budget is ignored.
func (s *ReadService) WithMinimumSource(source func(context.Context) string) *ReadService {
	if s != nil {
		s.minimumSource = source
	}
	return s
}

func (s *ReadService) currentMinimum(ctx context.Context) string {
	if s.minimumSource == nil {
		return s.minimumOS
	}
	value := s.minimumSource(ctx)
	if value == "" {
		return ""
	}
	if len(value) > s.repository.versionBytes || !canonicalVersion.MatchString(value) {
		return s.minimumOS
	}
	return value
}

// NewReadService takes the existing repository and the effective ADE floor
// used for admission, not a separate read-side default.
func NewReadService(repository *Repository, minimumOS string) (*ReadService, error) {
	if repository == nil || repository.pool == nil || repository.versionBytes <= 0 || len(minimumOS) > repository.versionBytes || !canonicalVersion.MatchString(minimumOS) {
		return nil, ErrInvalid
	}
	return &ReadService{repository: repository, minimumOS: minimumOS}, nil
}

// List resolves current browser authority and reads retained slots in the same
// read-only snapshot. Transport authentication alone never authorises the read.
func (s *ReadService) List(ctx context.Context, session auth.Session) (MinimumOSRefusals, error) {
	if s == nil || s.repository == nil || ctx == nil {
		return MinimumOSRefusals{}, ErrUnavailable
	}
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	delegated := session.AgentGrant != nil
	if userErr != nil || !delegated && (sessionErr != nil || session.Scope != auth.GeneralSession) {
		return MinimumOSRefusals{}, ErrForbidden
	}
	// Read before the snapshot: the setting has its own connection.
	minimum := s.currentMinimum(ctx)
	if minimum == "" {
		return MinimumOSRefusals{}, ErrUnavailable
	}
	var out MinimumOSRefusals
	err := store.WithTx(ctx, s.repository.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// An admitted agent grant issued by an Owner is rechecked in this
		// snapshot; the browser keeps its session check.
		if delegated {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.FleetRead, false); err != nil {
				return err
			}
		} else if err := auth.RequireSessionCapabilityRead(ctx, tx, userID, sessionID, now, authz.FleetRead); err != nil {
			return err
		}
		attempts, err := s.repository.ListInTransaction(ctx, tx)
		if err != nil {
			return err
		}
		out = MinimumOSRefusals{ConfiguredMinimumOS: minimum, Refusals: make([]MinimumOSRefusal, 0, len(attempts))}
		for _, attempt := range attempts {
			out.Refusals = append(out.Refusals, MinimumOSRefusal{
				Reason:     attempt.Reason,
				ReceivedAt: attempt.ReceivedAt.UTC(),
				MinimumOS:  attempt.MinimumOS,
				ObservedOS: attempt.ObservedOS,
				TargetOS:   attempt.TargetOS,
			})
		}
		return nil
	})
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return MinimumOSRefusals{}, ErrForbidden
	}
	if err != nil {
		return MinimumOSRefusals{}, ErrUnavailable
	}
	return out, nil
}
