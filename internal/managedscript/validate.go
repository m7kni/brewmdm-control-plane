package managedscript

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
)

// A parameter name starts PARAM_. The value reaches the script as an environment
// variable, and shells, Python and macOS act on many names that no listing gives
// in full. None starts this way.
var parameterName = regexp.MustCompile(`^PARAM_[A-Za-z0-9_]+$`)

func validInterpreter(value string) bool {
	return value == "zsh" || value == "bash" || value == "python3"
}

// plainText reports whether value is well-formed UTF-8 without control
// characters other than a tab. NUL is a control character.
func plainText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return false
		}
	}
	return true
}

// ValidParameterValue reports whether a script can be given this value. One rule
// covers a typed value and a value that the signer reads for a Mac.
func ValidParameterValue(value string) bool {
	return len(value) <= limits.ParameterValueBytes && plainText(value)
}

func validName(value string) bool {
	return value != "" && value == strings.TrimSpace(value) && len(value) <= limits.NameBytes && plainText(value)
}

func validDescription(value string) bool {
	return len(value) <= limits.DescriptionBytes && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

// startsWithMark reports a leading byte order mark. It hides the interpreter
// line from macOS, and no signed document may carry it.
func startsWithMark(body string) bool { return strings.HasPrefix(body, "\xef\xbb\xbf") }

// validate checks one revision's content against the manifest bounds.
func (draft Draft) validate() error {
	p := limits.Protocol
	if !validInterpreter(draft.Interpreter) || (draft.ExecutionContext != ContextRoot && draft.ExecutionContext != ContextSignedInUser) {
		return ErrInvalid
	}
	if startsWithMark(draft.Body) {
		return ErrBodyMark
	}
	if draft.Body == "" || len(draft.Body) > p.BodyBytes || !utf8.ValidString(draft.Body) || strings.ContainsRune(draft.Body, 0) {
		return ErrInvalid
	}
	if draft.TimeoutMilliseconds < 1 || draft.TimeoutMilliseconds > p.TimeoutMillisecondsMaximum ||
		draft.OutputBytesPerStream < 1 || draft.OutputBytesPerStream > p.OutputBytesPerStreamMaximum {
		return ErrInvalid
	}
	if len(draft.Parameters) > limits.Parameters {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, parameter := range draft.Parameters {
		// A secret is referenced, never carried: a name the audit export treats as
		// sensitive is refused so a secret cannot be typed in as a parameter value.
		if !parameterName.MatchString(parameter.Name) || len(parameter.Name) > limits.ParameterNameBytes || seen[parameter.Name] ||
			auditexport.SensitiveKey(parameter.Name) || !ValidParameterValue(parameter.Value) {
			return ErrInvalid
		}
		if parameter.Source != "" && (parameter.Value != "" || !slices.Contains(ParameterSources(), parameter.Source)) {
			return ErrInvalid
		}
		seen[parameter.Name] = true
	}
	return nil
}

func (assignment AssignmentInput) validate() error {
	p := limits.Protocol
	if assignment.RetryCount < 0 || assignment.RetryCount > limits.RetryCountMaximum {
		return ErrInvalid
	}
	switch assignment.Frequency {
	case FrequencyRecurring:
		if assignment.IntervalSeconds < p.IntervalSecondsMinimum || assignment.IntervalSeconds > p.IntervalSecondsMaximum {
			return ErrInvalid
		}
	case FrequencyOnce, FrequencyOnDemand:
		if assignment.IntervalSeconds != 0 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	// On demand delivers nothing by itself, so a retry has nothing to repeat.
	if assignment.Frequency == FrequencyOnDemand && assignment.RetryCount != 0 {
		return ErrInvalid
	}
	return nil
}
