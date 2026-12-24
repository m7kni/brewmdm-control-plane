package adebridge

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestRefusalCarriesCauseAndStillMatches(t *testing.T) {
	err := refused(obs.CauseADEEnrolBridgeExpired)
	if !errors.Is(err, errRefused) {
		t.Fatal("tagged refusal no longer matches errRefused")
	}
	if err.Error() != errRefused.Error() {
		t.Fatal("public message changed")
	}
	cause, ok := RefusalCause(fmt.Errorf("wrapped: %w", err))
	if !ok || cause != obs.CauseADEEnrolBridgeExpired {
		t.Fatalf("cause %q, %t", cause, ok)
	}
	if _, ok := RefusalCause(errors.New("other")); ok {
		t.Fatal("non-refusal reported a cause")
	}
	if _, ok := RefusalCause(nil); ok {
		t.Fatal("nil reported a cause")
	}
	// An undeclared value is never admitted as a cause.
	if cause, ok := RefusalCause(refused(obs.Cause("core.go:557"))); ok {
		t.Fatalf("a file:line value was admitted as cause %q", cause)
	}
	if assignmentCause(adesync.ErrBridgeAssignmentUnproven) != obs.CauseADEEnrolBridgeAssignmentUnproven || assignmentCause(adesync.ErrUnavailable) != obs.CauseADEEnrolBridgeStateUnavailable || assignmentCause(errors.New("x")) != obs.CauseADEEnrolBridgeStateUnavailable {
		t.Fatal("assignment readback errors map to the wrong cause")
	}
}

// Every refusing site in this package names a closed bridge cause: no zero
// argument refused(), no variable, no string, and every bridge cause in the
// vocabulary is used by at least one site. A file:line site cannot return.
func TestEveryRefusalSiteNamesAClosedBridgeCause(t *testing.T) {
	declared := map[string]obs.Cause{
		"CauseADEEnrolBridgePrecondition":        obs.CauseADEEnrolBridgePrecondition,
		"CauseADEEnrolBridgeRecheck":             obs.CauseADEEnrolBridgeRecheck,
		"CauseADEEnrolBridgeResourcesChanged":    obs.CauseADEEnrolBridgeResourcesChanged,
		"CauseADEEnrolBridgeSchemaUnavailable":   obs.CauseADEEnrolBridgeSchemaUnavailable,
		"CauseADEEnrolBridgeAssignmentUnproven":  obs.CauseADEEnrolBridgeAssignmentUnproven,
		"CauseADEEnrolBridgeAssignmentEvidence":  obs.CauseADEEnrolBridgeAssignmentEvidence,
		"CauseADEEnrolBridgeLockUnavailable":     obs.CauseADEEnrolBridgeLockUnavailable,
		"CauseADEEnrolBridgeCandidatesChanged":   obs.CauseADEEnrolBridgeCandidatesChanged,
		"CauseADEEnrolBridgeDeviceRetired":       obs.CauseADEEnrolBridgeDeviceRetired,
		"CauseADEEnrolBridgeExpired":             obs.CauseADEEnrolBridgeExpired,
		"CauseADEEnrolBridgePendingUnresolved":   obs.CauseADEEnrolBridgePendingUnresolved,
		"CauseADEEnrolBridgeStateUnavailable":    obs.CauseADEEnrolBridgeStateUnavailable,
		"CauseADEEnrolBridgeLifecycleMismatch":   obs.CauseADEEnrolBridgeLifecycleMismatch,
		"CauseADEEnrolBridgeOperationDuplicated": obs.CauseADEEnrolBridgeOperationDuplicated,
	}
	// The package's own copy of the vocabulary must match the registry: no bridge
	// cause is declared in the registry without a name here, or the reverse.
	registered := 0
	for _, cause := range obs.ADEEnrolCauses() {
		if strings.HasPrefix(string(cause), "bridge-") {
			registered++
		}
	}
	if registered != len(declared) {
		t.Fatalf("registry has %d bridge causes, test names %d", registered, len(declared))
	}
	used := map[string]int{}
	sites := 0
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name, ok := call.Fun.(*ast.Ident)
			if !ok || name.Name != "refused" {
				return true
			}
			if path == "refusal.go" {
				return true // the constructor itself
			}
			sites++
			// The assignment readback maps its error to one of two bridge causes.
			if helper, isCall := call.Args[0].(*ast.CallExpr); isCall {
				if name, ok := helper.Fun.(*ast.Ident); ok && name.Name == "assignmentCause" {
					used["CauseADEEnrolBridgeAssignmentUnproven"]++
					used["CauseADEEnrolBridgeStateUnavailable"]++
					return true
				}
			}
			selector, ok := call.Args[0].(*ast.SelectorExpr)
			if len(call.Args) != 1 || !ok {
				t.Errorf("%s: refused site without a named cause", path)
				return true
			}
			pkg, isIdent := selector.X.(*ast.Ident)
			if _, known := declared[selector.Sel.Name]; !isIdent || pkg.Name != "obs" || !known {
				t.Errorf("%s: refused(%s.%s) is not a closed bridge cause", path, pkg.Name, selector.Sel.Name)
				return true
			}
			used[selector.Sel.Name]++
			return true
		})
	}
	if sites < 100 {
		t.Fatalf("only %d refusing sites found; the package is not being inspected", sites)
	}
	for name := range declared {
		if used[name] == 0 {
			t.Errorf("bridge cause %s is declared but no site refuses with it", name)
		}
	}
}

// A failure of the pre-claims checks names its closed cause without any
// request data, through the real transaction and persisted reservation.
func TestBridgeRefusalsNameTheirCause(t *testing.T) {
	t.Parallel()
	f := newIssuedFixture(t)
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	for _, tc := range []struct {
		name                string
		serial, udid, apple string
		cause               obs.Cause
	}{
		// The device is not in the synced assignment readback for this profile.
		{"no synced readback for the device", "NOSUCHSERIAL", "NOSUCHUDID", "profile", obs.CauseADEEnrolBridgeAssignmentUnproven},
		{"readback names another profile", "SERIAL", "UDID", "other-profile", obs.CauseADEEnrolBridgeAssignmentUnproven},
		{"retained lineage belongs to another serial", "NOSUCHSERIAL", "UDID", "profile", obs.CauseADEEnrolBridgeCandidatesChanged},
		{"empty serial", "", "UDID", "profile", obs.CauseADEEnrolBridgePrecondition},
		{"non-ASCII udid", "SERIAL", "UDIDé", "profile", obs.CauseADEEnrolBridgePrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			_, err = f.core.beginPendingReservation(f.ctx, tx, p, tc.serial, tc.udid, tc.apple)
			if !errors.Is(err, errRefused) {
				t.Fatalf("refusal expected, got %v", err)
			}
			if cause, ok := RefusalCause(err); !ok || cause != tc.cause {
				t.Fatalf("cause %q (named=%t), want %q", cause, ok, tc.cause)
			}
		})
	}

	t.Run("assignment readback and evidence", func(t *testing.T) {
		tx, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if _, err = currentAssignment(f.ctx, tx, p, "SERIAL", "profile"); err != nil {
			t.Fatalf("the fixture's own assignment refused: %v", err)
		}
		// The readback names no such profile for the serial.
		_, err = currentAssignment(f.ctx, tx, p, "SERIAL", "other-profile")
		if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolBridgeAssignmentUnproven {
			t.Fatalf("readback: cause %q (named=%t) for %v", cause, ok, err)
		}
		// The readback is intact but the immutable assignment evidence behind it
		// is gone: a different fault, named differently.
		if _, err = tx.Exec(f.ctx, `DELETE FROM instance_dek_envelopes`); err != nil {
			t.Fatalf("the fixture cannot remove assignment evidence: %v", err)
		}
		_, err = currentAssignment(f.ctx, tx, p, "SERIAL", "profile")
		if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolBridgeAssignmentEvidence {
			t.Fatalf("evidence: cause %q (named=%t) for %v", cause, ok, err)
		}
	})
	t.Run("reservation without claims", func(t *testing.T) {
		tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		_, err = f.core.BeginReservation(f.ctx, tx, p, machineinfo.VerifiedClaims{}, "profile")
		if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolBridgeRecheck {
			t.Fatalf("cause %q (named=%t) for %v", cause, ok, err)
		}
	})
	t.Run("final recheck without a recorded operation", func(t *testing.T) {
		tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge)
		if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolBridgePrecondition {
			t.Fatalf("cause %q (named=%t) for %v", cause, ok, err)
		}
	})
}

// A fault of the final-tail writes names its own closed cause. It is neither
// the expiry of the reservation nor any cause the checks before the write could
// have produced: a state fault pages the state, not the clock.
func TestAcceptIssuedWriteFaultsNameTheirCause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, table string
	}{
		{"event insert fails", "mdm_ade_bridge_events"},
		{"admission insert fails", "mdm_ade_bridge_admissions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIssuedFixture(t)
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			tx, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			if err = mdmboundary.LockProfileLineage(f.ctx, tx, f.challenge[:]); err != nil {
				t.Fatal(err)
			}
			// A NOT VALID check is enforced on every new row, so the next insert
			// into the table fails as a plain write fault.
			if _, err = tx.Exec(f.ctx, `ALTER TABLE `+tc.table+` ADD CONSTRAINT write_fault CHECK (false) NOT VALID`); err != nil {
				t.Fatal(err)
			}
			err = f.core.AcceptIssued(f.ctx, tx, p, f.challenge, f.certificate)
			if !errors.Is(err, errRefused) {
				t.Fatalf("refusal expected, got %v", err)
			}
			if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolBridgeStateUnavailable {
				t.Fatalf("cause %q (named=%t), want %q", cause, ok, obs.CauseADEEnrolBridgeStateUnavailable)
			}
		})
	}
}

func TestWriteFaultCauseKeepsTheNamedCauseOfTheWrite(t *testing.T) {
	if cause, _ := RefusalCause(writeRefusal(refused(obs.CauseADEEnrolBridgeCandidatesChanged))); cause != obs.CauseADEEnrolBridgeCandidatesChanged {
		t.Fatalf("a named write cause was replaced by %q", cause)
	}
	if cause, _ := RefusalCause(writeRefusal(errors.New("connection reset"))); cause != obs.CauseADEEnrolBridgeStateUnavailable {
		t.Fatalf("an unnamed write fault was reported as %q", cause)
	}
}
