package httpapi

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestGitProposalAuditAdmitsOnlyProposalFacts(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	data := `{"schemaVersion":1,"proposalId":"` + uuid.NewString() + `","baseCommit":"` + strings.Repeat("a", 40) + `","target":"prod"}`
	insert := func(extra string) error {
		_, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES('fleet-config.group.proposal',$1,$2,clock_timestamp(),$3::jsonb || $4::jsonb)`, f.owner.UserID, uuid.New(), data, extra)
		return err
	}
	for _, extra := range []string{`{}`, `{"pullRequest":7}`} {
		if err := insert(extra); err != nil {
			t.Fatalf("proposal audit was refused: %v", err)
		}
	}
	for _, extra := range []string{`{"rule":{}}`, `{"baseCommit":null}`, `{"target":"unknown"}`, `{"pullRequest":0}`} {
		var refusal *pgconn.PgError
		if err := insert(extra); !errors.As(err, &refusal) || refusal.ConstraintName != "audit_events_git_proposal_check" {
			t.Fatalf("invalid proposal %s: %v", extra, err)
		}
	}
}
