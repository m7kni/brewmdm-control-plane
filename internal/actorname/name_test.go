package actorname

import "testing"

// The U+2028 case was pinned as valid before BMC-0430; refusing it is the intended change.
func TestValidNameRejectsControlAndMalformedText(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{"Ada Example", true}, {"", false}, {" padded ", false}, {"Ada\x00 Example", false}, {"Ada\x1b Example", false}, {"Ada\xff Example", false}, {"Ada\u2028 Example", false},
	} {
		value := test.name
		if got := Valid(&value); got != test.want {
			t.Errorf("Valid(%q)=%v, want %v", test.name, got, test.want)
		}
	}
	if !Valid(nil) {
		t.Fatal("absent name must remain valid")
	}
}
