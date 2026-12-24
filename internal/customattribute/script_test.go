package customattribute

import (
	"errors"
	"strings"
	"testing"
)

func TestScriptLimitsReadTheEmbeddedFile(t *testing.T) {
	limits, err := ScriptLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.MaximumScripts != 16 || limits.BodyMaximumBytes != 2048 || limits.IntervalMinimumSeconds != 900 || limits.TimeoutMilliseconds != 30000 || limits.OutputBytesPerStream != 4096 {
		t.Fatalf("limits = %+v", limits)
	}
	for _, bad := range []string{
		`{"formatVersion":2}`,
		`{"formatVersion":1,"extra":1}`,
		strings.Replace(string(scriptLimitsJSON), `"intervalDefaultSeconds": 86400`, `"intervalDefaultSeconds": 1`, 1),
		strings.Replace(string(scriptLimitsJSON), `"interpreters": ["zsh", "bash", "python3"]`, `"interpreters": []`, 1),
	} {
		if _, err := parseScriptLimits([]byte(bad)); err == nil {
			t.Errorf("limits %q were accepted", bad)
		}
	}
}

func TestValidScriptsRefusesWhatTheAgentWouldRefuse(t *testing.T) {
	limits, err := ScriptLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	ok := Script{RunAs: "root", Interpreter: "bash", Body: "echo 1"}
	for name, script := range map[string]Script{
		"unknown interpreter": {Interpreter: "perl", Body: "1"},
		"unknown user":        {RunAs: "daemon-non-root", Interpreter: "bash", Body: "1"},
		"empty body":          {Interpreter: "bash"},
		"body over the cap":   {Interpreter: "bash", Body: strings.Repeat("a", limits.BodyMaximumBytes+1)},
		"NUL in the body":     {Interpreter: "bash", Body: "a\x00b"},
		"invalid UTF-8":       {Interpreter: "bash", Body: "\xff"},
		"interval too short":  {Interpreter: "bash", Body: "1", IntervalSeconds: limits.IntervalMinimumSeconds - 1},
		"interval too long":   {Interpreter: "bash", Body: "1", IntervalSeconds: limits.IntervalMaximumSeconds + 1},
	} {
		script := script
		if _, err := validScripts([]Definition{{DefinitionID: "a", Script: &script}}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
	for _, runAs := range []string{"root", "signed-in-user"} {
		script := ok
		script.RunAs = runAs
		scripts, err := validScripts([]Definition{{DefinitionID: "a", Script: &script}, {DefinitionID: "b"}})
		if err != nil || len(scripts) != 1 || scripts["a"].IntervalSeconds != limits.IntervalDefaultSeconds || scripts["a"].RunAs != runAs {
			t.Fatalf("scripts = %+v, err = %v; want one that runs as %s with the default interval", scripts, err, runAs)
		}
	}
	many := make([]Definition, limits.MaximumScripts+1)
	for i := range many {
		many[i] = Definition{DefinitionID: string(rune('a' + i)), Script: &ok}
	}
	if _, err := validScripts(many); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("one script over the count cap = %v, want ErrInvalidInput", err)
	}
}

func TestScriptChangesNamesAddedChangedAndRemovedScripts(t *testing.T) {
	current := map[string]scriptRow{
		"kept":    {active: true, Script: Script{Interpreter: "bash", Body: "a", IntervalSeconds: 900}},
		"changed": {active: true, Script: Script{Interpreter: "bash", Body: "a", IntervalSeconds: 900}},
		"removed": {active: true, Script: Script{Interpreter: "bash", Body: "a", IntervalSeconds: 900}},
		"retired": {},
		"user":    {active: true, Script: Script{Interpreter: "bash", Body: "a", IntervalSeconds: 900}},
		"swapped": {active: true, Script: Script{RunAs: "root", Interpreter: "bash", Body: "a", IntervalSeconds: 900}},
	}
	authored := map[string]Script{
		"kept":    {Interpreter: "bash", Body: "a", IntervalSeconds: 900},
		"changed": {Interpreter: "bash", Body: "b", IntervalSeconds: 900},
		"added":   {Interpreter: "zsh", Body: "a", IntervalSeconds: 900},
		"retired": {Interpreter: "zsh", Body: "a", IntervalSeconds: 900},
		"user":    {RunAs: "root", Interpreter: "bash", Body: "a", IntervalSeconds: 900},
		"swapped": {RunAs: "signed-in-user", Interpreter: "bash", Body: "a", IntervalSeconds: 900},
	}
	definitions := []Definition{{DefinitionID: "kept"}, {DefinitionID: "changed"}, {DefinitionID: "added"}, {DefinitionID: "retired"}, {DefinitionID: "user"}, {DefinitionID: "swapped"}}
	got := strings.Join(scriptChanges(current, authored, definitions), ",")
	if want := "added,changed,removed,retired,swapped,user"; got != want {
		t.Fatalf("changes = %s, want %s", got, want)
	}
}

func TestScriptValueJSONAdmitsOnlyTheProtocolsTypedValues(t *testing.T) {
	for _, accepted := range []struct {
		valueType string
		value     any
		want      string
	}{
		{"string", "Engineering", `"Engineering"`},
		{"integer", float64(7), "7"},
		{"integer", int64(-9007199254740991), "-9007199254740991"},
		{"boolean", false, "false"},
		{"date-time", "2027-01-01T00:00:00Z", `"2027-01-01T00:00:00Z"`},
	} {
		got, err := scriptValueJSON(accepted.valueType, accepted.value)
		if err != nil || string(got) != accepted.want {
			t.Errorf("%s %v = %s, %v; want %s", accepted.valueType, accepted.value, got, err, accepted.want)
		}
	}
	for _, refused := range []struct {
		valueType string
		value     any
	}{
		{"string", "a\x00b"},
		{"string", "bell\a"},
		{"string", "replacement\ufffd"},
		{"string", strings.Repeat("a", 4097)},
		{"string", 1},
		{"integer", 1.5},
		{"integer", int64(9007199254740992)},
		{"integer", "7"},
		{"boolean", "true"},
		{"date-time", "2027-01-01T00:00:00+01:00"},
		{"date-time", "2027-01-01"},
		{"date-time", nil},
		{"text", "x"},
	} {
		if got, err := scriptValueJSON(refused.valueType, refused.value); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s %v = %s, %v; want ErrInvalidInput", refused.valueType, refused.value, got, err)
		}
	}
}
