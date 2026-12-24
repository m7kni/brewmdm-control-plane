package flatpkg_test

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// readSpy records every ReadAt on the archive.
type readSpy struct {
	mu    sync.Mutex
	inner *bytes.Reader
	reads [][2]int64 // offset, length
}

func (s *readSpy) ReadAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	s.reads = append(s.reads, [2]int64{off, int64(len(p))})
	s.mu.Unlock()
	return s.inner.ReadAt(p, off)
}

// A layout that is out of bounds, overlapping or gapped is refused from the
// table of contents alone: nothing past the recorded table of contents digest
// (the signature and every member) is read or hashed.
func TestVerifyRefusesBadRegionLayoutBeforeReadingContent(t *testing.T) {
	a := defaultAuthority(t)
	const digestSize = 20 // sha1, the fixture default
	for _, test := range []struct {
		name   string
		mutate func(*flatpkgtest.Package)
	}{
		{"member overlaps the signature", func(p *flatpkgtest.Package) { p.PayloadOffsetShift = -1 }},
		{"member overlaps the next region", func(p *flatpkgtest.Package) {
			p.PayloadLengthShift = 1
			p.Files = []flatpkgtest.File{{Path: []string{"Extra"}, Data: []byte("more")}}
		}},
		{"member ends beyond the heap", func(p *flatpkgtest.Package) { p.PayloadLengthShift = 1 }},
		{"member starts beyond the heap", func(p *flatpkgtest.Package) { p.PayloadOffsetShift = 1 << 20 }},
		{"member length overflows the heap", func(p *flatpkgtest.Package) { p.PayloadLengthShift = 1 << 40 }},
		{"gap before a member", func(p *flatpkgtest.Package) { p.PayloadOffsetShift = 1 }},
		{"gap after the last member", func(p *flatpkgtest.Package) { p.PayloadLengthShift = -1 }},
		{"unreferenced trailing bytes", func(p *flatpkgtest.Package) { p.Trailing = []byte("unreferenced") }},
		{"signature overlaps the digest", func(p *flatpkgtest.Package) { p.SignatureOffsetShift = -1 }},
		{"gap between digest and signature", func(p *flatpkgtest.Package) { p.SignatureOffsetShift = 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := flatpkgtest.Default()
			test.mutate(&p)
			raw, layout, err := a.Build(p)
			if err != nil {
				t.Fatal(err)
			}
			spy := &readSpy{inner: bytes.NewReader(raw)}
			_, err = flatpkg.Verify(spy, int64(len(raw)), a.Policy(), shortTarget, time.Now())
			if flatpkg.ReasonOf(err) == "" {
				t.Fatalf("verify = %v, want a refusal", err)
			}
			if len(spy.reads) == 0 {
				t.Fatal("spy saw no reads: it is not wired in")
			}
			contentStart := int64(layout.HeapStart + digestSize)
			for _, r := range spy.reads {
				if r[0]+r[1] > contentStart {
					t.Errorf("read of %d bytes at %d reaches heap content (starts at %d)", r[1], r[0], contentStart)
				}
			}
		})
	}
}
