package managedscript

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type scriptQueryKey struct{}

type afterScriptQuery func(string, error)

func (afterScriptQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, scriptQueryKey{}, data.SQL)
}

func (after afterScriptQuery) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(scriptQueryKey{}).(string)
	after(sql, data.Err)
}

func TestManagedScriptDetailKeepsOneSnapshotDuringRevisionSave(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	reader := seedScriptUserSession(ctx, t, f.harness, "owner")
	group := seedScriptGroup(ctx, t, f.harness, f.owner, "Snapshot group")
	draft := Draft{Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "# first", TimeoutMilliseconds: 10000, OutputBytesPerStream: 1024}
	script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Snapshot fixture", Draft: draft})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{{ApprovedRevision: 1, GroupID: group.String(), Frequency: FrequencyOnce}}); err != nil {
		t.Fatal(err)
	}

	// Only trace the reader. Commit both changes on another connection after
	// the summary statement finishes, before any subsequent history or group
	// query can start. A single statement has already read all three by then.
	config := f.harness.ApplicationPool().Config()
	var saveErr error
	var saved Script
	config.ConnConfig.Tracer = afterScriptQuery(func(sql string, err error) {
		if err != nil || !strings.Contains(sql, "FROM managed_scripts s JOIN managed_script_revisions") {
			return
		}
		draft.Interpreter = "bash"
		saved, saveErr = f.service.Revise(ctx, f.owner, script.ID, draft)
		if saveErr == nil {
			_, saveErr = f.service.SetAssignments(ctx, f.owner, script.ID, nil)
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	before, err := NewService(pool).Get(ctx, reader, script.ID)
	if saveErr != nil || saved.LatestRevision != 2 {
		t.Fatalf("concurrent save and withdrawal: revision %d, err %v", saved.LatestRevision, saveErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if before.LatestRevision != 1 || before.Interpreter != "zsh" || len(before.Revisions) != 1 ||
		before.Revisions[0].Revision != 1 || before.Revisions[0].Interpreter != "zsh" {
		t.Fatalf("in-flight detail: summary %d (%s), history contains %d revisions; want only zsh revision 1", before.LatestRevision, before.Interpreter, len(before.Revisions))
	}
	if before.Assignments != 1 || len(before.AssignmentList) != 1 || before.AssignmentList[0].GroupID != group.String() {
		t.Fatal("in-flight detail lost the assigned group")
	}
	after, err := f.service.Get(ctx, reader, script.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.LatestRevision != 2 || after.Interpreter != "bash" || len(after.Revisions) != 2 ||
		after.Revisions[0].Revision != 2 || after.Revisions[0].Interpreter != "bash" ||
		after.Revisions[1].Revision != 1 || after.Revisions[1].Interpreter != "zsh" ||
		after.Assignments != 0 || len(after.AssignmentList) != 0 {
		t.Fatal("fresh detail did not reflect the save, original history and withdrawal")
	}
}
