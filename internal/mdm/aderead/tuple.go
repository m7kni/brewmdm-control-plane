package aderead

import (
	"regexp"
	"strings"
	"sync"
	"unicode"

	"github.com/m7kni/brewmdm-control-plane/internal/osversion"
)

// Match the existing Go correlation normalization, not database-locale case
// conversion (which can expand or fold different Unicode characters). These
// literal, anchored expressions select exactly the complete tuple's equivalence
// class. The unchanged correlation helper remains the final verdict.
const tupleTrim = "\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"

var tupleCases = sync.OnceValue(func() [2]map[rune][]rune {
	out := [2]map[rune][]rune{{}, {}}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		for i, normalized := range []rune{unicode.ToUpper(r), unicode.ToLower(r)} {
			if normalized != r {
				out[i][normalized] = append(out[i][normalized], r)
			}
		}
	}
	return out
})

func tuplePattern(value string, upper bool) string {
	index := 1
	if upper {
		value = strings.ToUpper(value)
		index = 0
	} else {
		value = strings.ToLower(value)
	}
	var out strings.Builder
	out.WriteString("^")
	for _, r := range value {
		alternatives := tupleCases()[index][r]
		if len(alternatives) > 0 {
			out.WriteString("(?:")
		}
		out.WriteString(regexp.QuoteMeta(string(r)))
		for _, other := range alternatives {
			out.WriteString("|")
			out.WriteString(regexp.QuoteMeta(string(other)))
		}
		if len(alternatives) > 0 {
			out.WriteString(")")
		}
	}
	out.WriteString("$")
	return out.String()
}

// tupleClass selects one complete tuple's equivalence class. Two tuples that
// normalise to the same values give equal classes.
type tupleClass struct{ serial, model, os, version string }

func newTupleClass(serial, model, os, version string) (tupleClass, bool) {
	serial, model, os, version = strings.TrimSpace(serial), strings.TrimSpace(model), strings.TrimSpace(os), strings.TrimSpace(version)
	if serial == "" || model == "" || os == "" || version == "" {
		return tupleClass{}, false
	}
	return tupleClass{serial: tuplePattern(serial, true), model: model, os: tuplePattern(os, false), version: versionPattern(version)}, true
}

// versionPattern matches every spelling osversion.Canonical reads as version.
func versionPattern(version string) string {
	zeros := ""
	if osversion.Numeric(version) {
		zeros = `(?:\.0)*`
	}
	return "^" + regexp.QuoteMeta(osversion.Canonical(version)) + zeros + "$"
}
