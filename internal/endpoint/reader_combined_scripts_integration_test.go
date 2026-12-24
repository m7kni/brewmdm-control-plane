package endpoint_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

// An approved assignment and a Run now stay out of the policy that carries a
// paired Mac's trusted taps, and do not make it sign another one.
func TestReaderPairCombinedScripts(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "combined-scripts")
}

func proveCombinedScripts(t *testing.T, m *projectionMac) {
	t.Helper()
	c := mountTapTrustConsole(t, m)
	ctx, pool := t.Context(), m.f.harness.ApplicationPool()
	for _, statement := range []string{
		`UPDATE managed_script_readiness SET inspection_digest=sha256('fixture'::bytea) WHERE device_id=$1`,
		`UPDATE managed_script_readiness SET inspection_digest=NULL,publication_id=gen_random_uuid(),first_acknowledged_at=now() WHERE device_id=$1`,
	} {
		if tag, err := pool.Exec(ctx, statement, m.device); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("make the Mac ready for scripts: %v, %v", tag, err)
		}
	}
	group, _, _ := seedProjectionGroups(t, m, versionlock.NewService(pool))
	library := managedscript.NewService(pool)
	script, err := library.Create(ctx, m.f.session, managedscript.CreateInput{Name: "Combined fixture", Draft: managedscript.Draft{
		Interpreter: "zsh", ExecutionContext: managedscript.ContextRoot, Body: "true", TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096,
	}})
	if err != nil {
		t.Fatal(err)
	}
	c.publish(t, defaultTapRemote)
	token := m.session(t, "combined-scripts", combinedCandidateSchema, combinedReaders)
	before, _ := m.combined(t, token)
	if _, err := library.SetAssignments(ctx, m.f.session, script.ID, []managedscript.AssignmentInput{{ApprovedRevision: 1, GroupID: group.String(), Frequency: "once", RetryCount: 1}}); err != nil {
		t.Fatal(err)
	}
	if requests, err := library.RunNow(ctx, m.f.session, script.ID, []string{m.device.String()}, 1); err != nil || len(requests) != 1 {
		t.Fatalf("Run now queued %d requests: %v", len(requests), err)
	}
	after, _ := m.combined(t, token)
	if len(after.Payload.TapTrust) != 1 || len(after.Payload.ManagedScripts) != 0 || after.EffectiveRevision != before.EffectiveRevision {
		t.Fatalf("policy %d after %d carries %d trusted taps and %d scripts, want the same policy with one tap", after.EffectiveRevision, before.EffectiveRevision, len(after.Payload.TapTrust), len(after.Payload.ManagedScripts))
	}
}
