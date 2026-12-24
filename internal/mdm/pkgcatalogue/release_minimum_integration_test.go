package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func withDistributionCheck(p *flatpkgtest.Package, check string) {
	p.Product = true
	p.Distribution = bytes.Replace(flatpkgtest.DefaultDistribution(p.Identifier, p.Version), []byte("<choices-outline>"), []byte(check+"<choices-outline>"), 1)
}

func TestSignedReleaseMinimumFollowsOnlyItsRevision(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	assertMinimum := func(value any, want string) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		minimum, source := "null", "null"
		if want != "" {
			minimum, source = `"`+want+`"`, `"signed-distribution"`
		}
		if string(fields["minimumMacOS"]) != minimum || string(fields["minimumMacOSSource"]) != source {
			t.Fatalf("revision minimum/source = %s/%s, want %s/%s", fields["minimumMacOS"], fields["minimumMacOSSource"], minimum, source)
		}
	}
	const start = `<volume-check><allowed-os-versions>`
	const end = `</allowed-os-versions></volume-check>`
	cases := []struct{ check, want string }{
		{start + `<os-version min="13.3.1"/>` + end, "13.3.1"},
		{"", ""},
		{start + `<os-version min="11.0"/><os-version min="14.0"/>` + end, ""},
		{start + `<os-version min="13.0" min="14.0"/>` + end, ""},
		{start + `<os-version min="not-a-version"/>` + end, ""},
		{`<other>` + start + `<os-version min="12.0"/>` + end + `</other>`, ""},
		{`<volume-check script="check()"><allowed-os-versions><os-version min="12.0"/>` + end, ""},
		{start + `<os-version min="15.0"/>` + end, "15.0"},
	}
	var first uuid.UUID
	var digest [sha256.Size]byte
	for i, tc := range cases {
		raw := f.build(t, "trusted", func(p *flatpkgtest.Package) {
			if tc.check != "" {
				withDistributionCheck(p, tc.check)
			}
		})
		rev, created, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(raw), -1, nil)
		if err != nil || !created {
			t.Fatalf("case %d: admission changed: created=%t err=%v", i, created, err)
		}
		assertMinimum(rev, tc.want)
		if i == 0 {
			first, digest = uuid.MustParse(rev.ID), sha256.Sum256(raw)
			approved, err := f.service.ApproveRevision(f.ctx, f.owner, item, first, digest)
			if err != nil {
				t.Fatal(err)
			}
			assertMinimum(approved, tc.want)
			active, err := f.service.PromoteRevision(f.ctx, f.owner, item, first, digest)
			if err != nil {
				t.Fatal(err)
			}
			assertMinimum(active.ActiveRevision, tc.want)
		}
	}
	detail, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil || len(detail.Revisions) != len(cases) {
		t.Fatalf("history: %d revisions, err=%v", len(detail.Revisions), err)
	}
	assertMinimum(detail.Item.ActiveRevision, cases[0].want)
	for i, rev := range detail.Revisions {
		assertMinimum(rev, cases[len(cases)-1-i].want)
	}
	retired, err := f.service.RetireRevision(f.ctx, f.owner, item, first, digest)
	if err != nil || retired.RetiredAt == nil {
		t.Fatalf("retire: %v", err)
	}
	assertMinimum(retired, cases[0].want)
}
