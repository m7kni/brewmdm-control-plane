package catalogue

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"testing"
)

func TestHomebrewPresentationFollowsEligibleTitles(t *testing.T) {
	t.Parallel()
	harness := startCatalogueSchema(t)
	ctx := context.Background()
	token, _ := seedAgentCatalogueProjection(ctx, t, harness)
	owner := seedCatalogueSession(ctx, t, harness, "owner")
	auditor := seedCatalogueSession(ctx, t, harness, "auditor")
	browser, err := newPostgresBrowserService(harness.ApplicationPool(), BrowserServiceLimits{PageItems: 10}, testCatalogueEnricher{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := NewPostgresAgentStore(harness.ApplicationPool(), agentCatalogueAdmissionStub{})
	if err != nil {
		t.Fatal(err)
	}
	const identity = "homebrew/core/hello"
	var icon bytes.Buffer
	if err := png.Encode(&icon, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.SetPresentation(ctx, auditor, "formula", identity, "No", "", ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor write: %v", err)
	}
	if _, err := browser.SetPresentation(ctx, owner, "formula", identity, " Say hello ", " Tools ", base64.StdEncoding.EncodeToString(icon.Bytes())); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.SetPresentation(ctx, owner, "formula", identity, "Overwrite", "", "bm90LXBuZw=="); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid PNG: %v", err)
	}
	page, err := browser.Catalogue(ctx, auditor, BrowserCatalogueListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	p := catalogueEntriesByIdentity(page.Items)[identity].Presentation
	if p == nil || p.Description != "Say hello" || p.Category != "Tools" || len(p.IconPNG) == 0 {
		t.Fatalf("browser presentation: %#v", p)
	}
	read := func() *Presentation {
		t.Helper()
		result, err := agent.Catalogue(ctx, token, AgentLocalUser{UID: 501, AuditSessionID: 7})
		if err != nil || len(result.Entries) != 1 || result.Entries[0].Identity != identity || !result.Entries[0].SelfInstallable {
			t.Fatalf("device catalogue: %#v %v", result, err)
		}
		return result.Entries[0].Presentation
	}
	if got := read(); got == nil || got.Description != p.Description || got.Category != p.Category || !bytes.Equal(got.IconPNG, p.IconPNG) {
		t.Fatalf("device presentation: %#v", got)
	}
	if _, err := browser.SetPresentation(ctx, owner, "formula", identity, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if read() != nil {
		t.Fatal("cleared presentation still present")
	}
}
