// Package textpredicate shares the group text comparison between rule
// evaluation and edits that must preserve the result of each predicate.
package textpredicate

import (
	"regexp"
	"strings"
	"sync"
)

// Match returns the predicate result and whether it is known. The caller
// checks for a missing fact before comparing its value.
func Match(value, op, expected string) (matched, known bool) {
	switch op {
	case "equals", "not_equals":
		return (value == expected) == (op == "equals"), true
	case "contains", "not_contains":
		return strings.Contains(strings.ToLower(value), strings.ToLower(expected)) == (op == "contains"), true
	case "one_of":
		for _, choice := range textMatcherFor(op, expected).choices {
			if strings.EqualFold(value, choice) {
				return true, true
			}
		}
		return false, true
	case "matches":
		if pattern := textMatcherFor(op, expected).pattern; pattern != nil {
			return pattern.MatchString(value), true
		}
	}
	return false, false
}

// textMatcher is the part of an extended text predicate that does not depend
// on the subject. It is read-only once stored.
type textMatcher struct {
	choices []string
	pattern *regexp.Regexp // nil when the pattern does not compile
}

// A fleet evaluation asks for the same few predicates once per subject, so they
// are prepared once and kept. The bound stops previews of changing values from
// growing the table; a dropped entry is only prepared again.
const maximumTextMatchers = 256

var textMatchers = struct {
	sync.RWMutex
	entries map[[2]string]textMatcher
}{entries: map[[2]string]textMatcher{}}

func textMatcherFor(op, expected string) textMatcher {
	key := [2]string{op, expected}
	textMatchers.RLock()
	matcher, found := textMatchers.entries[key]
	textMatchers.RUnlock()
	if found {
		return matcher
	}
	switch op {
	case "one_of":
		for _, choice := range strings.Split(expected, "\n") {
			matcher.choices = append(matcher.choices, strings.TrimSpace(choice))
		}
	case "matches":
		matcher.pattern, _ = regexp.Compile(expected)
	}
	textMatchers.Lock()
	defer textMatchers.Unlock()
	if len(textMatchers.entries) >= maximumTextMatchers {
		clear(textMatchers.entries)
	}
	textMatchers.entries[key] = matcher
	return matcher
}
