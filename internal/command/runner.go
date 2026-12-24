package command

// ReadOnlySubcommand is deliberately a closed server-side allowlist.  The
// endpoint independently validates the same vocabulary before spawning brew.
type ReadOnlySubcommand string

const (
	CommandConfig   ReadOnlySubcommand = "config"
	CommandDoctor   ReadOnlySubcommand = "doctor"
	CommandInfo     ReadOnlySubcommand = "info"
	CommandLeaves   ReadOnlySubcommand = "leaves"
	CommandList     ReadOnlySubcommand = "list"
	CommandOutdated ReadOnlySubcommand = "outdated"
	CommandSearch   ReadOnlySubcommand = "search"
	CommandServices ReadOnlySubcommand = "services"
	CommandDeps     ReadOnlySubcommand = "deps"
	CommandUses     ReadOnlySubcommand = "uses"
)

func (v ReadOnlySubcommand) Valid() bool {
	switch v {
	case CommandConfig, CommandDoctor, CommandInfo, CommandLeaves, CommandList, CommandOutdated, CommandSearch, CommandServices, CommandDeps, CommandUses:
		return true
	}
	return false
}

// CommandOutcome deliberately keeps process exit status separate from the
// operation verdict: doctor may exit non-zero for a healthy report.
type CommandOutcome struct {
	ExitStatus  uint64
	TargetState string
	Output      string
	Truncated   bool
}

// RedactOutput runs captured output through the conservative secret pass used
// by command persistence. It never logs or returns the original match.
func RedactOutput(value string) string {
	// Values commonly emitted by credentials are removed before persistence.
	for _, marker := range []string{"Authorization:", "token=", "password=", "secret="} {
		for {
			i := indexFold(value, marker)
			if i < 0 {
				break
			}
			end := i + len(marker)
			for end < len(value) && value[end] != ' ' && value[end] != '\n' && value[end] != '\r' {
				end++
			}
			value = value[:i] + "[REDACTED]" + value[end:]
		}
	}
	return value
}
func indexFold(s, needle string) int {
	for i := 0; i+len(needle) <= len(s); i++ {
		if equalFoldASCII(s[i:i+len(needle)], needle) {
			return i
		}
	}
	return -1
}
func equalFoldASCII(a, b string) bool {
	for i := range a {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 32
		}
		if y >= 'A' && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}
