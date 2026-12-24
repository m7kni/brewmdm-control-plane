package schema_test

import (
	"bytes"
	"slices"
	"testing"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	advisorySourceAnswersStep        = "300"
	advisorySourceAnswersPredecessor = "dfa59d107208271a03b7b6081e5c2386b53e794e995085f837e37f83223e2ce4"
)

// The record starts empty, so an upgraded server owes every version an answer.
func TestAdvisorySourceAnswersMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == advisorySourceAnswersStep })
	if index < 1 || current.Steps[index].FromDigest != advisorySourceAnswersPredecessor {
		t.Fatalf("missing advisory source answers transition %s", advisorySourceAnswersStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	for name, statement := range map[string]string{
		"an answer that was never asked for": `INSERT INTO advisory_source_answers(ecosystem,name,version,target,answered_at) VALUES('CPE','cpe:2.3:a:vendor:app','1','',now())`,
		"findings that are not a list":       `INSERT INTO advisory_source_answers(ecosystem,name,version,target,findings) VALUES('CPE','cpe:2.3:a:vendor:app','1','','{}')`,
	} {
		if _, err := h.AdminPool().Exec(ctx, statement); err == nil {
			t.Errorf("stored %s", name)
		}
	}
}
