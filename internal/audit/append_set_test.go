package audit

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// refusingTx fails the test if anything reaches the database.
type refusingTx struct{ pgx.Tx }

// Append writes more than the event for some entries. A set must refuse those
// before it writes anything, or the rest of their record would be lost.
func TestAppendSetRefusesEntriesThatNeedMore(t *testing.T) {
	t.Parallel()
	removal, err := NewMDMProfileRemovalRequested(uuid.NewString(), uuid.NewString(), "com.example.profile", uuid.NewString(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewPostgresAppender().AppendSet(t.Context(), refusingTx{}, []Entry{removal, struct{ Entry }{removal}}); err == nil {
		t.Fatal("a set took an entry of another kind")
	}
	if err := NewPostgresAppender().AppendSet(t.Context(), refusingTx{}, nil); err != nil {
		t.Fatalf("an empty set: %v", err)
	}
}
