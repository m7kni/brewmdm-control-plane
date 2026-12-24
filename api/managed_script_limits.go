package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
)

//go:embed managed-script-limits.v1.json
var managedScriptLimitsJSON []byte

// ManagedScriptProtocolLimits mirrors the protocol's numeric bounds. Authoring
// follows the library entries of script-work-limits.v1.json, and a test in
// internal/managedscript holds the two equal. Result ingress, duration, exit and
// signal follow managed-script-limits.v1.json, for results of runs that an older
// policy started.
type ManagedScriptProtocolLimits struct {
	BodyBytes                   int `json:"bodyBytes"`
	TimeoutMillisecondsMaximum  int `json:"timeoutMillisecondsMaximum"`
	OutputBytesPerStreamMaximum int `json:"outputBytesPerStreamMaximum"`
	IntervalSecondsMinimum      int `json:"intervalSecondsMinimum"`
	IntervalSecondsMaximum      int `json:"intervalSecondsMaximum"`
	ResultIngressBytes          int `json:"resultIngressBytes"`
	DurationMillisecondsMaximum int `json:"durationMillisecondsMaximum"`
	ExitCodeMaximum             int `json:"exitCodeMaximum"`
	SignalMaximum               int `json:"signalMaximum"`
}

// ManagedScriptLimits bounds script authoring, assignment, run-now selection and
// result reads. Every bound is an int the loader has range-checked below 2^31.
type ManagedScriptLimits struct {
	RequestBytes        int                         `json:"requestBytes"`
	NameBytes           int                         `json:"nameBytes"`
	DescriptionBytes    int                         `json:"descriptionBytes"`
	Parameters          int                         `json:"parameters"`
	ParameterNameBytes  int                         `json:"parameterNameBytes"`
	ParameterValueBytes int                         `json:"parameterValueBytes"`
	RetryCountMaximum   int                         `json:"retryCountMaximum"`
	AssignmentGroups    int                         `json:"assignmentGroups"`
	RunNowDevices       int                         `json:"runNowDevices"`
	RunNowWindowSeconds int                         `json:"runNowWindowSeconds"`
	PageSize            int                         `json:"pageSize"`
	Protocol            ManagedScriptProtocolLimits `json:"protocol"`
}

type managedScriptLimitsDocument struct {
	FormatVersion int `json:"formatVersion"`
	ManagedScriptLimits
}

// ManagedScriptLimitsV1 returns the strictly parsed limits.
func ManagedScriptLimitsV1() (ManagedScriptLimits, error) {
	return parseManagedScriptLimits(managedScriptLimitsJSON)
}

func parseManagedScriptLimits(raw []byte) (ManagedScriptLimits, error) {
	invalid := errors.New("invalid managed script limits")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document managedScriptLimitsDocument
	if decoder.Decode(&document) != nil {
		return ManagedScriptLimits{}, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ManagedScriptLimits{}, invalid
	}
	out := document.ManagedScriptLimits
	p := out.Protocol
	for _, value := range []int{
		out.RequestBytes, out.NameBytes, out.DescriptionBytes, out.Parameters, out.ParameterNameBytes, out.ParameterValueBytes,
		out.RetryCountMaximum, out.AssignmentGroups, out.RunNowDevices, out.RunNowWindowSeconds, out.PageSize,
		p.BodyBytes, p.TimeoutMillisecondsMaximum, p.OutputBytesPerStreamMaximum, p.IntervalSecondsMinimum, p.IntervalSecondsMaximum,
		p.ResultIngressBytes, p.DurationMillisecondsMaximum, p.ExitCodeMaximum, p.SignalMaximum,
	} {
		if value <= 0 || value >= math.MaxInt32 {
			return ManagedScriptLimits{}, invalid
		}
	}
	// A request carries a body that JSON may escape at up to six bytes a byte, and
	// a run-now selection of canonical 36 byte device ids with quotes and commas.
	if document.FormatVersion != 1 || p.IntervalSecondsMinimum > p.IntervalSecondsMaximum ||
		p.BodyBytes*6+out.RequestBytes/2 > out.RequestBytes || out.RunNowDevices*39+512 > out.RequestBytes ||
		out.AssignmentGroups*128+512 > out.RequestBytes {
		return ManagedScriptLimits{}, invalid
	}
	return out, nil
}
