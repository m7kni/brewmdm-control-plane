package customrole

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
	"golang.org/x/text/unicode/norm"
)

// NormaliseName returns the stored form of a role name, or false when the name
// is refused. The stored form is NFKC. A name holds letters and digits of one
// script, ASCII digits, and single spaces, hyphens and full stops inside it; it
// has at least one letter, is no longer than the protocol bound, and neither
// spells nor looks like a built-in role. Uniqueness is the database's to decide.
func NormaliseName(raw string) (string, bool) {
	if !utf8.ValidString(raw) {
		return "", false
	}
	name := norm.NFKC.String(raw)
	if accesscontrol.ValidateBoundV1("customRoleNameMaximumCodePoints", int64(utf8.RuneCountInString(name))) != nil {
		return "", false
	}
	script := ""
	letters := false
	previous := rune(0)
	for _, character := range name {
		before := previous
		previous = character
		if character == ' ' || character == '-' || character == '.' {
			// A name starts with a letter or digit and never doubles a space.
			if before == 0 || character == ' ' && before == ' ' {
				return "", false
			}
			continue
		}
		if character >= '0' && character <= '9' {
			continue
		}
		letter := unicode.IsLetter(character)
		if !letter && !unicode.Is(unicode.Nd, character) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, character) {
			return "", false
		}
		used := scriptOf(character)
		if used == "" || script != "" && used != script {
			return "", false
		}
		script = used
		letters = letters || letter
	}
	if !letters || strings.HasSuffix(name, " ") || reservedName(skeleton(name)) {
		return "", false
	}
	return name, true
}

func reservedName(name string) bool {
	return authz.ValidRole(authz.Role(name)) || authz.Role(name) == authz.Custom
}

// scriptOf names the one script a character belongs to, or nothing for a
// character shared between scripts.
func scriptOf(character rune) string {
	for name, table := range unicode.Scripts {
		if name != "Common" && name != "Inherited" && unicode.Is(table, character) {
			return name
		}
	}
	return ""
}

// skeleton reduces a name to what a reader may take it for, so that a name that
// looks like a built-in role is refused with it. It is only ever compared with
// the reserved names: accents and separators go, and characters that resemble a
// letter of a reserved name become that letter.
func skeleton(name string) string {
	var reduced strings.Builder
	for _, character := range norm.NFD.String(name) {
		character = unicode.ToLower(character)
		if character == ' ' || character == '-' || character == '.' || unicode.Is(unicode.Mn, character) {
			continue
		}
		if letter, ok := lookalikes[character]; ok {
			character = letter
		}
		reduced.WriteRune(character)
	}
	return strings.NewReplacer("rn", "m", "vv", "w").Replace(reduced.String())
}

// lookalikes are written as code points: a reader of this file could not tell
// the characters themselves from the letters they resemble.
var lookalikes = map[rune]rune{
	// ASCII and Latin.
	'0': 'o', '1': 'i', 'l': 'i', '5': 's',
	0x0131: 'i', 0x0251: 'a', 0x0254: 'c', 0x0269: 'i', 0x026A: 'i', 0x0274: 'n', 0x0280: 'r', 0x028B: 'u',
	0x1D00: 'a', 0x1D04: 'c', 0x1D05: 'd', 0x1D07: 'e', 0x1D0D: 'm', 0x1D0F: 'o', 0x1D18: 'p', 0x1D1B: 't',
	0x1D1C: 'u', 0x1D21: 'w', 0xA731: 's',
	// Greek.
	0x03B1: 'a', 0x03B4: 'd', 0x03B5: 'e', 0x03B7: 'n', 0x03B9: 'i', 0x03BC: 'm', 0x03BF: 'o', 0x03C1: 'p',
	0x03C2: 'c', 0x03C3: 'o', 0x03C4: 't', 0x03C5: 'u', 0x03C9: 'w',
	// Cyrillic.
	0x0430: 'a', 0x0433: 'r', 0x0435: 'e', 0x0438: 'u', 0x043C: 'm', 0x043E: 'o', 0x043F: 'n', 0x0440: 'p',
	0x0441: 'c', 0x0442: 't', 0x0448: 'w', 0x0455: 's', 0x0456: 'i', 0x0475: 'u', 0x04AF: 'u', 0x04CF: 'i',
	0x0501: 'd', 0x051D: 'w',
	// Armenian.
	0x0561: 'w', 0x0578: 'n', 0x057D: 'u', 0x0585: 'o',
}
