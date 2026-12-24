package managedscript

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestParseResultRefusesMalformedRecords(t *testing.T) {
	valid := `{"schemaId":"urn:brewmdm:protocol:managed-script-result:v1","instanceId":"11111111-1111-4111-8111-111111111111","deviceId":"22222222-2222-4222-8222-222222222222","effectiveRevision":1,"scriptId":"33333333-3333-4333-8333-333333333333","scriptRevision":1,"runId":"44444444-4444-4444-8444-444444444444","purpose":"admin","startedAt":1800000000,"durationMilliseconds":100,"outcome":{"kind":"exited","exitCode":0},"stdout":{"maskedText":"ok\n","truncated":false},"stderr":{"maskedText":"","truncated":false}}`
	if _, err := parseResult([]byte(valid)); err != nil {
		t.Fatalf("valid result was refused: %v", err)
	}
	for name, raw := range map[string]string{
		"empty":           "",
		"not json":        "x",
		"unknown member":  `{"extra":1}`,
		"utf8 bom":        "\xef\xbb\xbf" + valid,
		"case mismatch":   strings.Replace(valid, `"schemaId"`, `"SCHEMAID"`, 1),
		"duplicate key":   strings.Replace(valid, `"purpose":"admin"`, `"purpose":"admin","purpose":"admin"`, 1),
		"null extra":      strings.Replace(valid, `"exitCode":0`, `"exitCode":0,"signal":null`, 1),
		"attribute scope": strings.Replace(valid, `"purpose":"admin"`, `"purpose":"attribute"`, 1),
	} {
		if _, err := parseResult([]byte(raw)); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

func TestDraftValidation(t *testing.T) {
	valid := func() Draft {
		return Draft{Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "true", Parameters: []Parameter{{Name: "PARAM_GREETING", Value: "it's $(id)"}}, TimeoutMilliseconds: 1000, OutputBytesPerStream: 1024}
	}
	for _, runAs := range []string{ContextRoot, ContextSignedInUser} {
		draft := valid()
		draft.ExecutionContext = runAs
		if err := draft.validate(); err != nil {
			t.Fatalf("%s: %v", runAs, err)
		}
	}
	for name, change := range map[string]func(*Draft){
		"no user":                 func(d *Draft) { d.ExecutionContext = "" },
		"retired root":            func(d *Draft) { d.ExecutionContext = ContextCoordinatorRoot },
		"retired daemon":          func(d *Draft) { d.ExecutionContext = ContextDaemonNonRoot },
		"byte order mark":         func(d *Draft) { d.Body = "\xef\xbb\xbftrue" },
		"NUL":                     func(d *Draft) { d.Body = "true\x00" },
		"body too long":           func(d *Draft) { d.Body = strings.Repeat("#", int(protocol.ScriptWorkV1LibraryBodyBytes)+1) },
		"time limit too long":     func(d *Draft) { d.TimeoutMilliseconds = int(protocol.ScriptWorkV1LibraryTimeoutMilliseconds) + 1 },
		"secret parameter name":   func(d *Draft) { d.Parameters[0].Name = "PARAM_API_TOKEN" },
		"parameter without PARAM": func(d *Draft) { d.Parameters[0].Name = "GREETING" },
		"parameter value line":    func(d *Draft) { d.Parameters[0].Value = "one\ntwo" },
		"unknown source":          func(d *Draft) { d.Parameters[0] = Parameter{Name: "PARAM_MAC", Source: "hostname"} },
		"source and value":        func(d *Draft) { d.Parameters[0].Source = SourceDeviceName },
		"same parameter twice":    func(d *Draft) { d.Parameters = append(d.Parameters, d.Parameters[0]) },
	} {
		draft := valid()
		change(&draft)
		if draft.validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, source := range ParameterSources() {
		draft := valid()
		draft.Parameters[0] = Parameter{Name: "PARAM_MAC", Source: source}
		if err := draft.validate(); err != nil {
			t.Errorf("source %s: %v", source, err)
		}
	}
	longest := valid()
	longest.Body = strings.Repeat("#", int(protocol.ScriptWorkV1LibraryBodyBytes))
	longest.TimeoutMilliseconds = int(protocol.ScriptWorkV1LibraryTimeoutMilliseconds)
	if err := longest.validate(); err != nil {
		t.Errorf("the largest script the protocol carries: %v", err)
	}
}

// A script this server saves must fit the document it signs.
func TestScriptLimitsMatchTheProtocol(t *testing.T) {
	for name, pair := range map[string][2]int{
		"body":             {limits.Protocol.BodyBytes, int(protocol.ScriptWorkV1LibraryBodyBytes)},
		"timeout":          {limits.Protocol.TimeoutMillisecondsMaximum, int(protocol.ScriptWorkV1LibraryTimeoutMilliseconds)},
		"output":           {limits.Protocol.OutputBytesPerStreamMaximum, int(protocol.ScriptWorkV1LibraryOutputBytesPerStream)},
		"least interval":   {limits.Protocol.IntervalSecondsMinimum, int(protocol.ScriptWorkV1LibraryMinimumIntervalSeconds)},
		"longest interval": {limits.Protocol.IntervalSecondsMaximum, int(protocol.ScriptWorkV1MaximumIntervalSeconds)},
		"parameters":       {limits.Parameters, int(protocol.ScriptWorkV1ParametersPerEntry)},
		"parameter name":   {limits.ParameterNameBytes, int(protocol.ScriptWorkV1ParameterNameBytes)},
		"parameter value":  {limits.ParameterValueBytes, int(protocol.ScriptWorkV1ParameterValueBytes)},
	} {
		if pair[0] > pair[1] {
			t.Errorf("%s limit %d is above the protocol's %d", name, pair[0], pair[1])
		}
	}
}
