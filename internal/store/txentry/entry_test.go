package txentry

import (
	"context"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestPrefixKeyFrozenVectors(t *testing.T) {
	for _, tt := range []struct {
		id   string
		want int32
	}{
		{"123e4567-e89b-42d3-a456-426614174088", 153130353},
		{"ffffffff-ffff-ffff-ffff-ffffffffffff", 1522967956},
	} {
		ns, key := prefixKey(uuid.MustParse(tt.id))
		if ns != 641841536 || key != tt.want {
			t.Fatal("prefix encoding changed")
		}
	}
}

func TestScopeExposesNoTransactionAndZeroRefuses(t *testing.T) {
	s := &EnvelopeScope{}
	if s.Valid(context.Background(), "anything") {
		t.Fatal("zero scope accepted")
	}
	if _, err := s.Snapshot(context.Background(), "anything"); err == nil {
		t.Fatal("zero scope produced a snapshot")
	}
	if reflect.TypeFor[*EnvelopeScope]().Implements(reflect.TypeFor[pgx.Tx]()) {
		t.Fatal("scope exposes transaction methods")
	}
	for _, name := range []string{"Begin", "Commit", "Rollback", "Conn", "Exec", "Query", "QueryRow"} {
		if _, ok := reflect.TypeFor[*EnvelopeScope]().MethodByName(name); ok {
			t.Fatalf("scope exposes %s", name)
		}
	}
}
