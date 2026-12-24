package cohort

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestChoicesStatementCountAndCurrentRoles(t *testing.T) {
	t.Parallel()
	_, h, owner, _, first := publicationFixture(t)
	ctx := t.Context()
	tally := &statementTally{}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	read := func(ids ...uuid.UUID) int {
		t.Helper()
		tally.take()
		choices, err := service.Choices(ctx, owner)
		count := tallyTotal(tally.take())
		if err != nil || len(choices.Devices) != len(ids) {
			t.Fatalf("got %d choices for %d devices: %v", len(choices.Devices), len(ids), err)
		}
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		want := make(map[string]ProfileRole, len(ids))
		for _, id := range ids {
			role, _, err := ReadCurrentProfileRoleTx(ctx, tx, id)
			if err != nil {
				t.Fatal(err)
			}
			want[id.String()] = role
		}
		for i, device := range choices.Devices {
			if i > 0 && choices.Devices[i-1].ID >= device.ID {
				t.Fatal("device choices out of order")
			}
			if expected, ok := want[device.ID]; !ok || device.Profile != expected {
				t.Errorf("choice %d has profile %+v, want %+v", i, device.Profile, expected)
			}
		}
		return count
	}
	one := read(first)
	other := additionalRoleTarget(t, h, owner, "laptop")
	disabled := additionalRoleTarget(t, h, owner, "server")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, disabled); err != nil {
		t.Fatal(err)
	}
	if many := read(first, other, disabled); many > one {
		t.Fatalf("Choices statements grew with the device count: one=%d three=%d", one, many)
	}
}
