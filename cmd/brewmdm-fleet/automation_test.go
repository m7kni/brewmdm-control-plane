package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestFleetCommandHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"plan", "--help"}, {"diff", "-h"}, {"help", "apply"}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out); err != nil {
			t.Errorf("%v: %v", args, err)
			continue
		}
		if !strings.Contains(out.String(), "brewmdm-fleet") || !strings.Contains(out.String(), "--json") {
			t.Errorf("incomplete help for %v: %s", args, out.String())
		}
		if args[0] == "plan" && (!strings.Contains(out.String(), "--git") || strings.Contains(out.String(), "--plan-digest")) {
			t.Errorf("plan help does not match its flags: %s", out.String())
		}
	}
}

func TestFleetCommandLocalErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"devices", "--json"}, "brewmdm-fleet"},
		{[]string{"diff", "--json"}, "--plan-file"},
		{[]string{"plan", "--git", "--plan-file", filepath.Join(t.TempDir(), "plan.json"), "--json"}, "--server"},
		{[]string{"apply", "--server", "https://example.test", "--token-file", "absent", "--plan-file", "absent", "--json"}, "--plan-digest"},
		{[]string{"validate", "--tree", t.TempDir(), "--json"}, "tree"},
	} {
		var out bytes.Buffer
		err := run(t.Context(), tc.args, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: error %v, want guidance naming %s", tc.args, err, tc.want)
		}
		var failure struct{ Error string }
		if json.Unmarshal(out.Bytes(), &failure) != nil || failure.Error == "" {
			t.Errorf("%v: no JSON error code in %q", tc.args, out.String())
		}
	}
}
