package fleetconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

const katResource = `{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":"base","desiredState":"present","spec":{"name":"Base","entries":[{"kind":"brew","value":"homebrew/core/git"}],"authoritative":false}}`
const katRoot = `{"apiVersion":"config.brewmdm.io/v2","kind":"Fleet","instance":"11111111-1111-4111-8111-111111111111","sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":{"mode":"complete"},"resources":[{"path":"resources/brewfiles/base--base.json","sha256":"d300935b982772465e9aa2a40855744bcf56f9eedbb93c770ece4639757beff3"}]}`

func TestLiteralKnownAnswer(t *testing.T) {
	c := Codec{Limits: Limits{MaximumTargets: 100}}
	b, err := c.DecodeAndCanonicalize(Input{Root: File{Path: "fleet.json", Content: []byte(katRoot)}, Files: []File{{Path: "resources/brewfiles/base--base.json", Content: []byte(katResource)}}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b.Root) != katRoot || string(b.Documents[0].Canonical) != katResource {
		t.Fatal("canonical bytes differ")
	}
	for _, v := range []struct {
		data   []byte
		length int
		want   string
	}{{b.Root, 327, "2e66a8bc549a1dca9de035d5a170e863d8878bbecd66a4b1284c8f66f2cb9a3d"}, {b.Documents[0].Canonical, 194, "d300935b982772465e9aa2a40855744bcf56f9eedbb93c770ece4639757beff3"}} {
		s := sha256.Sum256(v.data)
		if len(v.data) != v.length || hex.EncodeToString(s[:]) != v.want {
			t.Fatal("literal hash mismatch")
		}
	}
	if b.BundleDigest != "0553841563415b6c0c5fb7ea3fde6eed6f8f12784c1f77c2416e494b2d86eb3e" {
		t.Fatal(b.BundleDigest)
	}
	s := &Snapshot{Instance: b.Fleet.Instance, Scope: b.Fleet.Scope, GeneratedAt: time.Date(2026, 9, 22, 0, 0, 0, 0, time.UTC), Resources: []LiveResource{{Path: b.Documents[0].Path, Kind: "Brewfile", Key: "base", Revision: 7, Canonical: []byte(katResource)}}}
	p, err := (Planner{}).PlanSnapshot(context.Background(), s, b)
	if err != nil {
		t.Fatal(err)
	}
	if p.ObservedStateDigest != "53e23bb87099198021f63329a04d688d2dcc5af9f3f8634156a068f064995edd" {
		t.Fatal(p.ObservedStateDigest)
	}
	if p.PlanDigest != "fb650d5c47bb81ceb27f401e40cac40791234f1f494486c79f4f308b223bc049" {
		t.Fatal(p.PlanDigest)
	}
}
