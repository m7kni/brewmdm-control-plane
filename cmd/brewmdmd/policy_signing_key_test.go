package main

import (
	"os"
	"strings"
	"testing"
)

// Without the policy keys the command store, the device reads and the package
// catalogue still work, but they call a Mac's key lost when that key opens.
// Nothing else would show that they are missing.
func TestTheReadersOfAMacsKeyGetThePolicyKeys(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if want := "ownerread.NewService(applicationPool, adminLimits.PageItems, adminLimits.ResponseBytes).WithPolicyKeys(policyKeys)"; strings.Count(string(source), "ownerread.NewService(") != 1 || !strings.Contains(string(source), want) {
		t.Error("main.go does not give the device reads the policy keys")
	}
	if !strings.Contains(string(source), "packageCatalogue.SetPolicyKeys(policyKeys)") {
		t.Error("main.go does not give the package catalogue the policy keys")
	}
	const wired = "command.NewStore(applicationPool, auditAppender).WithPolicyKeys(policyKeys)"
	if stores, withKeys := strings.Count(string(source), "command.NewStore("), strings.Count(string(source), wired); stores != 1 || withKeys != 1 {
		t.Errorf("main.go makes %d command stores and gives %d of them the policy keys, want 1 and 1", stores, withKeys)
	}
}
