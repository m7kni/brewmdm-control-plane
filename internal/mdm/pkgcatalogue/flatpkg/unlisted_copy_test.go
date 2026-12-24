package flatpkg_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// Apple's productbuild can store an installer picture twice and list only the
// second copy. App Auto-Patch 4.1.0 is one such package, and macOS accepts it.
// The copy is accepted only while it matches the listed member's signed checksum.
func TestVerifyAcceptsOnlyAnExactUnlistedCopyOfTheNextMember(t *testing.T) {
	a := defaultAuthority(t)
	const member = "Resources/background.png"
	picture := []byte("inert background picture")
	readme := []byte("inert text, not the same length")
	changed := bytes.Clone(picture)
	changed[3] ^= 1
	for _, test := range []struct {
		name     string
		before   string
		unlisted []byte
		trailing []byte
		noTicket bool
		reason   string
	}{
		{name: "one exact copy", before: member, unlisted: picture},
		{name: "a copy with one changed bit", before: member, unlisted: changed, reason: flatpkg.ReasonIntegrity},
		{name: "a copy with an extra byte", before: member, unlisted: append(bytes.Clone(picture), 0), reason: flatpkg.ReasonIntegrity},
		{name: "a copy that is cut short", before: member, unlisted: picture[1:], reason: flatpkg.ReasonIntegrity},
		{name: "two copies", before: member, unlisted: bytes.Repeat(picture, 2), reason: flatpkg.ReasonIntegrity},
		{name: "a copy before another member", before: "Resources/readme.txt", unlisted: picture, reason: flatpkg.ReasonIntegrity},
		{name: "a copy after the last member", trailing: readme, reason: flatpkg.ReasonIntegrity},
		{name: "a copy that ends the archive", trailing: readme, noTicket: true, reason: flatpkg.ReasonIntegrity},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := appleShaped()
			p.Files = []flatpkgtest.File{
				{Path: []string{"Resources", "background.png"}, Data: picture},
				{Path: []string{"Resources", "readme.txt"}, Data: readme},
			}
			p.Unlisted = map[string][]byte{test.before: test.unlisted}
			if test.noTicket {
				p.Trailing = nil
			}
			p.Trailing = append(bytes.Clone(test.trailing), p.Trailing...)
			raw, _ := build(t, a, p)
			verdict, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), a.Policy(), shortTarget, time.Now())
			if reason := flatpkg.ReasonOf(err); reason != test.reason || test.reason == "" && (err != nil || verdict.TargetVersion != "1.2.3") {
				t.Fatalf("verify = %+v, %v (reason %q), want reason %q", verdict, err, reason, test.reason)
			}
		})
	}
}
