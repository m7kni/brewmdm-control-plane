package brewfile

import (
	"errors"
	"regexp"
	"strings"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// StructuredEntry carries only the secret-incapable subset of a Brewfile directive.
type StructuredEntry struct {
	Kind  Kind
	Value string
}

// StructuredDocument represents complete compiled semantics as canonical source.
type StructuredDocument struct {
	Entries         []StructuredEntry
	CanonicalSource string
}

var structuredBounds, structuredBoundsErr = adminapi.FleetConfigLimitsV1()

var (
	structuredComponent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_@-]*$`)
	// Match paired quotes and consume the entire line. In particular, the ordinary
	// Parse seam intentionally permits arguments that this subset cannot preserve.
	structuredDirective = regexp.MustCompile(`^[\t ]*(brew|cask|tap)[\t ]+(?:"([^"]*)"|'([^']*)')[\t ]*(?:#.*)?\r?$`)
	errStructuredEntry  = errors.New("brewfile structured entry is invalid")
	errStructuredSource = errors.New("brewfile source is not strictly structured")
)

// CanonicalizeStructured validates entries before rendering, and derives canonical
// entries from the authoritative compiler rather than maintaining package-identity
// expansion or deduplication rules separately from the domain.
func CanonicalizeStructured(entries []StructuredEntry, authoritative bool) (StructuredDocument, error) {
	if structuredBoundsErr != nil {
		return StructuredDocument{}, errors.New("brewfile structured limits unavailable")
	}
	if uint64(len(entries)) > structuredBounds.BrewfileEntries {
		return StructuredDocument{}, errors.New("brewfile structured entry count is out of bounds")
	}
	for _, entry := range entries {
		components := strings.Split(entry.Value, "/")
		switch entry.Kind {
		case KindBrew, KindCask:
			if len(components) != 1 && len(components) != 3 {
				return StructuredDocument{}, errStructuredEntry
			}
		case KindTap:
			if len(components) != 2 {
				return StructuredDocument{}, errStructuredEntry
			}
		default:
			return StructuredDocument{}, errStructuredEntry
		}
		for _, component := range components {
			if uint64(len(component)) > structuredBounds.BrewfileComponentASCIIBytes || !structuredComponent.MatchString(component) {
				return StructuredDocument{}, errStructuredEntry
			}
		}
	}
	document, err := Parse(renderStructured(entries))
	if err != nil {
		return StructuredDocument{}, errStructuredSource
	}
	compiled, err := document.Compile(authoritative)
	if err != nil {
		// Domain errors may include rejected values. This public seam never does.
		return StructuredDocument{}, errors.New("brewfile structured policy cannot be compiled")
	}
	canonical := make([]StructuredEntry, 0, len(entries))
	for _, value := range compiled.Formulae.Required {
		canonical = append(canonical, StructuredEntry{Kind: KindBrew, Value: value})
	}
	for _, value := range compiled.Casks.Required {
		canonical = append(canonical, StructuredEntry{Kind: KindCask, Value: value})
	}
	if compiled.AllowedTaps != nil {
		for _, value := range *compiled.AllowedTaps {
			canonical = append(canonical, StructuredEntry{Kind: KindTap, Value: value})
		}
	}
	return StructuredDocument{Entries: canonical, CanonicalSource: renderStructured(canonical)}, nil
}

// ParseStructuredSource refuses any stored semantics that cannot be carried by
// StructuredEntry, including trailing options and remote tap arguments.
func ParseStructuredSource(source string, authoritative bool) (StructuredDocument, error) {
	if structuredBoundsErr != nil {
		return StructuredDocument{}, errors.New("brewfile structured limits unavailable")
	}
	entries := []StructuredEntry{}
	for line := range strings.SplitSeq(source, "\n") {
		trimmed := strings.Trim(line, " \t\r")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		match := structuredDirective.FindStringSubmatch(line)
		if match == nil {
			return StructuredDocument{}, errStructuredSource
		}
		value := match[2]
		if value == "" {
			value = match[3]
		}
		entries = append(entries, StructuredEntry{Kind: Kind(match[1]), Value: value})
		if uint64(len(entries)) > structuredBounds.BrewfileEntries {
			return StructuredDocument{}, errors.New("brewfile structured entry count is out of bounds")
		}
	}
	return CanonicalizeStructured(entries, authoritative)
}

func renderStructured(entries []StructuredEntry) string {
	if len(entries) == 0 {
		return "# No package declarations.\n"
	}
	var source strings.Builder
	for _, entry := range entries {
		source.WriteString(string(entry.Kind))
		source.WriteString(" \"")
		source.WriteString(entry.Value)
		source.WriteString("\"\n")
	}
	return source.String()
}
