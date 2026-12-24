// Package syntax parses preserved Brewfile source without policy dependencies.
package syntax

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var ErrUnsupportedDirective = errors.New("brewfile directive is not supported")

type Kind string

const (
	KindBrew Kind = "brew"
	KindCask Kind = "cask"
	KindTap  Kind = "tap"
)

type Entry struct {
	Kind       Kind
	Value      string
	Line       int
	HasOptions bool
	// Remote is a tap line's second positional string, the custom remote
	// Homebrew Bundle passes to brew tap. It is empty when the line has none.
	Remote string
	// UnreadOptions marks a tap line whose remote this parser cannot vouch for.
	// Either it has no Remote and its options are more than known keywords with
	// literal values, or it holds what UnreadStatements describes. Ruby has many
	// ways to write a string, so such a line may name another remote.
	UnreadOptions bool
}

type Document struct {
	Source  string
	Entries []Entry
	// UnreadStatements says that a line may hold a tap statement that is not in
	// Entries: text after a semicolon, another tap call, or quotes that do not
	// match.
	UnreadStatements bool
}

var directive = regexp.MustCompile(`^\s*([a-z][a-z0-9_-]*)\s+["']([^"']+)["'](\s*,[^#]*)?(?:\s+#.*)?\s*$`)

var positionalString = regexp.MustCompile(`^\s*,\s*["']([^"']+)["']\s*(?:,|$)`)

var quotedString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`)

// secondStatement matches what a single statement never holds outside its
// quoted strings.
var secondStatement = regexp.MustCompile(`[;"']|\btap\b`)

// literalTapOptions is the only text after a tap name that certainly names no
// remote. Anything else counts as unread.
var literalTapOptions = regexp.MustCompile(`^\s*(?:,\s*trusted:\s*(?:true|false)\s*)?$`)

func Parse(source string) (Document, error) {
	document := Document{Source: source, Entries: []Entry{}}
	for number, line := range strings.SplitAfter(source, "\n") {
		text := strings.TrimSuffix(line, "\n")
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		match := directive.FindStringSubmatch(text)
		if match == nil {
			return Document{}, fmt.Errorf("line %d: Brewfile entry is invalid", number+1)
		}
		kind, reason := SupportedKind(match[1])
		if reason != "" {
			return Document{}, fmt.Errorf("line %d: %w: %s", number+1, ErrUnsupportedDirective, reason)
		}
		entry := Entry{Kind: kind, Value: match[2], Line: number + 1, HasOptions: match[3] != ""}
		// The arguments start at the quote before the name. A comment is not one.
		span := directive.FindStringSubmatchIndex(text)
		arguments := text[span[4]-1 : span[5]+1]
		if span[6] >= 0 {
			arguments = text[span[4]-1 : span[7]]
		}
		second := secondStatement.MatchString(quotedString.ReplaceAllLiteralString(arguments, " "))
		document.UnreadStatements = document.UnreadStatements || second
		if kind == KindTap {
			if second {
				entry.UnreadOptions = true
			} else if remote := positionalString.FindStringSubmatch(match[3]); remote != nil {
				entry.Remote = remote[1]
			} else {
				entry.UnreadOptions = !literalTapOptions.MatchString(match[3])
			}
		}
		document.Entries = append(document.Entries, entry)
	}
	return document, nil
}

func SupportedKind(value string) (Kind, string) {
	switch value {
	case string(KindBrew):
		return KindBrew, ""
	case string(KindCask):
		return KindCask, ""
	case string(KindTap):
		return KindTap, ""
	case "mas":
		return "", "mas entries are not managed by BrewMDM"
	case "whalebrew":
		return "", "whalebrew entries are not managed by BrewMDM"
	default:
		return "", fmt.Sprintf("%q entries are not supported", value)
	}
}
