package actorname

import "testing"

// invisibleClasses lists one code point per refused class, with the boundaries of
// the two bidirectional ranges.
var invisibleClasses = []struct {
	class string
	char  rune
}{
	{"line separator", 0x2028}, {"paragraph separator", 0x2029},
	{"left-to-right mark", 0x200e}, {"right-to-left mark", 0x200f}, {"arabic letter mark", 0x061c},
	{"zero width space", 0x200b}, {"zero width non-joiner", 0x200c}, {"zero width joiner", 0x200d}, {"word joiner", 0x2060},
	{"byte order mark", 0xfeff},
	{"embedding first", 0x202a}, {"embedding last", 0x202e}, {"override", 0x202d},
	{"isolate first", 0x2066}, {"isolate last", 0x2069}, {"right-to-left isolate", 0x2067},
	{"soft hyphen", 0x00ad}, {"combining grapheme joiner", 0x034f}, {"Arabic number sign", 0x0600},
	{"Mongolian vowel separator", 0x180e}, {"function application", 0x2061}, {"invisible times", 0x2062},
	{"invisible separator", 0x2063}, {"invisible plus", 0x2064}, {"reserved format code point", 0x2065},
	{"inhibit symmetric swapping", 0x206a}, {"activate symmetric swapping", 0x206b},
	{"inhibit Arabic form shaping", 0x206c}, {"activate Arabic form shaping", 0x206d},
	{"national digit shapes", 0x206e}, {"nominal digit shapes", 0x206f},
	{"Hangul filler", 0x3164}, {"halfwidth Hangul filler", 0xffa0},
	{"Mongolian variation selector", 0x180b}, {"variation selector first", 0xfe00}, {"variation selector last", 0xfe0f},
	{"supplementary variation selector first", 0xe0100}, {"supplementary variation selector last", 0xe01ef},
	{"language tag", 0xe0001}, {"tag space", 0xe0020}, {"cancel tag", 0xe007f},
}

func TestValidRefusesEveryInvisibleAndBidirectionalClassInsideAndAtTheEdges(t *testing.T) {
	for _, test := range invisibleClasses {
		for _, name := range []string{"Ada" + string(test.char) + "Example", string(test.char) + "Ada", "Ada" + string(test.char)} {
			value := name
			if Valid(&value) {
				t.Errorf("%s: Valid(%q) = true, want false", test.class, name)
			}
		}
	}
}

func TestValidKeepsOrdinaryInternationalNames(t *testing.T) {
	for _, name := range []string{"Ada Example", "Zoë Müller", "Zoe\u0308", "山田 太郎", "عبد الله", "Ada\u00a0Example", "O'Brien-Smith"} {
		value := name
		if !Valid(&value) {
			t.Errorf("Valid(%q) = false, want true", name)
		}
	}
	if Valid(ptr("")) || Valid(ptr(" ")) {
		t.Fatal("empty and whitespace-only names must stay refused")
	}
}

func TestRefusalNamesAFixedClassNeverTheValue(t *testing.T) {
	for _, test := range []struct{ name, want string }{
		{"Ada Example", ""}, {"", ReasonEmpty}, {" Ada", ReasonPadded}, {"A\x00da", ReasonControl}, {"A\xffda", ReasonInvalidUTF8},
		{"Ada\u200bX", ReasonInvisible}, {"Ada\u202eX", ReasonInvisible},
	} {
		if got := Refusal(test.name); got != test.want {
			t.Errorf("Refusal(%q) = %q, want %q", test.name, got, test.want)
		}
	}
	long := make([]rune, 201)
	for i := range long {
		long[i] = 'a'
	}
	if got := Refusal(string(long)); got != ReasonTooLong {
		t.Errorf("Refusal(201 runes) = %q, want %q", got, ReasonTooLong)
	}
}

func TestFromIdentityProviderStripsEveryClassAndThenValidates(t *testing.T) {
	for _, test := range invisibleClasses {
		if got := FromIdentityProvider(ptr(string(test.char))); got != nil {
			t.Errorf("%s: a name consisting of one such character must be absent", test.class)
		}
		for _, name := range []string{"Ada " + string(test.char) + "Example", string(test.char) + "Ada Example", "Ada Example" + string(test.char)} {
			got := FromIdentityProvider(ptr(name))
			if got == nil || *got != "Ada Example" || !Valid(got) {
				t.Errorf("%s: FromIdentityProvider(%q) = %v, want %q", test.class, name, got, "Ada Example")
			}
		}
	}
}

func TestFromIdentityProviderLeavesCleanNamesAndAbsenceAlone(t *testing.T) {
	if FromIdentityProvider(nil) != nil {
		t.Fatal("absent name must stay absent")
	}
	clean := "Zoë Müller 山田"
	if got := FromIdentityProvider(&clean); got == nil || *got != clean {
		t.Fatalf("clean name changed: %v", got)
	}
}

func TestFromIdentityProviderTreatsANameOfOnlyInvisibleCharactersAsAbsent(t *testing.T) {
	if got := FromIdentityProvider(ptr("\u200b\u200e\ufeff\u2028")); got != nil {
		t.Fatalf("name of only invisible characters = %q, want absent", *got)
	}
}

func TestFromIdentityProviderStillLeavesEveryOtherRefusalToValid(t *testing.T) {
	for _, name := range []string{"", " ", " Ada", "Ada ", "A\x00da", "A\x1bda", "A\xffda", "A\u200bd\x00a"} {
		got := FromIdentityProvider(ptr(name))
		if got == nil || Valid(got) {
			t.Errorf("FromIdentityProvider(%q) = %v, want a value Valid still refuses", name, got)
		}
	}
}

// Stripping can leave padding behind. A name changed by stripping is trimmed, so a
// provider that wraps a name in direction marks with spaces inside, or puts an
// invisible character next to padding, still provisions; the base accepted these.
func TestFromIdentityProviderTrimsPaddingLeftBehindByStripping(t *testing.T) {
	for _, test := range []struct{ name, want string }{
		{"\u200b Ada", "Ada"}, {"Ada \u200b", "Ada"}, {"\u200f Ada Example \u200f", "Ada Example"},
		{"\u202b \u05d0\u05d1 \u202c", "\u05d0\u05d1"}, {"\ufeff Ada", "Ada"}, {"\u2028 Ada\u2029", "Ada"},
	} {
		got := FromIdentityProvider(ptr(test.name))
		if got == nil || *got != test.want || !Valid(got) {
			t.Errorf("FromIdentityProvider(%q) = %v, want %q", test.name, got, test.want)
		}
	}
}

// Padding and nothing else is not trimmed: only a name that stripping changed is.
func TestFromIdentityProviderDoesNotTrimAnUnchangedPaddedName(t *testing.T) {
	for _, name := range []string{" Ada", "Ada ", " Ada Example ", "\u00a0Ada"} {
		if got := FromIdentityProvider(ptr(name)); got == nil || *got != name || Valid(got) {
			t.Errorf("FromIdentityProvider(%q) = %v, want it unchanged and still refused", name, got)
		}
	}
}

// Invisible characters around whitespace only leave nothing, which is the absent name.
func TestFromIdentityProviderTreatsInvisibleCharactersAroundOnlyWhitespaceAsAbsent(t *testing.T) {
	for _, name := range []string{"\u200b ", " \u200b ", "\u200f \u200f"} {
		if got := FromIdentityProvider(ptr(name)); got != nil {
			t.Errorf("FromIdentityProvider(%q) = %q, want absent", name, *got)
		}
	}
}

func ptr(value string) *string { return &value }
