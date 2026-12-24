package schema_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestBindPublicOriginIsImmutableAndMigrationOwned(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	source, err := currentSchemaSource()
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("apply schema: %v", err)
	}

	const origin = "https://control.example.test"
	if err := appschema.BindPublicOrigin(ctx, harness.MigrationPool(), origin); err != nil {
		t.Fatalf("bind public origin: %v", err)
	}
	if err := appschema.BindPublicOrigin(ctx, harness.MigrationPool(), origin); err != nil {
		t.Fatalf("verify public origin on restart: %v", err)
	}
	if err := appschema.BindPublicOrigin(ctx, harness.MigrationPool(), "https://changed.example.test"); !errors.Is(err, appschema.ErrPublicOriginMismatch) {
		t.Fatalf("changed origin error = %v, want mismatch", err)
	}
	var persisted string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT public_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&persisted); err != nil {
		t.Fatalf("application read public origin: %v", err)
	}
	if persisted != origin {
		t.Fatalf("persisted origin = %q, want original", persisted)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin = $1 WHERE singleton`, "https://attacker.example.test"); err == nil {
		t.Fatal("application role changed public origin")
	}
}

func TestConcurrentPublicOriginBindHasOneImmutableWinner(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	source, err := currentSchemaSource()
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("apply schema: %v", err)
	}

	origins := []string{"https://first.example.test", "https://second.example.test"}
	errorsByOrigin := make([]error, len(origins))
	var start sync.WaitGroup
	start.Add(1)
	var workers sync.WaitGroup
	for index, origin := range origins {
		workers.Add(1)
		go func() {
			defer workers.Done()
			start.Wait()
			errorsByOrigin[index] = appschema.BindPublicOrigin(ctx, harness.MigrationPool(), origin)
		}()
	}
	start.Done()
	workers.Wait()

	successes, mismatches := 0, 0
	for _, err := range errorsByOrigin {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, appschema.ErrPublicOriginMismatch):
			mismatches++
		default:
			t.Fatalf("concurrent bind error = %v", err)
		}
	}
	if successes != 1 || mismatches != 1 {
		t.Fatalf("concurrent bind outcomes success=%d mismatch=%d", successes, mismatches)
	}
}

var (
	currentSchemaBuildOnce   sync.Once
	currentSchemaBuildCached appschema.Source
	currentSchemaBuildErr    error
)

func currentSchemaSource() (appschema.Source, error) {
	currentSchemaBuildOnce.Do(func() {
		entries, err := os.ReadDir("../../db/schema")
		if err != nil {
			currentSchemaBuildErr = err
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			content, err := os.ReadFile("../../db/schema/" + entry.Name())
			if err != nil {
				currentSchemaBuildErr = err
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: content}
		}
		currentSchemaBuildCached, currentSchemaBuildErr = appschema.Build(files)
	})
	return currentSchemaBuildCached, currentSchemaBuildErr
}
