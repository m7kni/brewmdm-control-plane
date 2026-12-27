package fleetbrewfilesuite

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func TestSelectedPackageOverHTTP(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	if err := kit.e.service.EnableHostedDelivery("https://packages.example.test", catalogueTestKey(uuid.New())); err != nil {
		t.Fatal(err)
	}
	mac := kit.mac()
	group := kit.group("Package targets")
	kit.accepted("add target", kit.agent("POST", offerGroupPath(group, "/revisions"), offerMembers("Package targets", mac.device)))
	offer := kit.offer(group, pkgcatalogue.ApprovalRequired)
	minted, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "Selected packages", Actions: []string{"fleet:read", "packages:read", "packages:install"}, Scope: &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	item := k1CatBase + "/" + kit.item.String()
	get := func(path string, want int) {
		t.Helper()
		if w := kit.bearer(minted.Secret, http.MethodGet, path, "", ""); w.Code != want {
			t.Fatalf("GET %s: %d, want %d", path, w.Code, want)
		}
	}
	get("/api/v1/mdm/package-catalogue", http.StatusOK)
	get(item, http.StatusOK)
	get(item+"/assignment-status", http.StatusOK)
	get(item+"/assignments", http.StatusForbidden)
	body := `{"enrolmentId":"` + mac.enrolment.String() + `","revisionId":"` + kit.revision + `"}`
	install := func(want int) {
		t.Helper()
		w := kit.bearer(minted.Secret, http.MethodPost, item+"/install", body, "selected-package-http-install")
		if w.Code != want {
			t.Fatalf("install: %d, want %d", w.Code, want)
		}
		if want == http.StatusAccepted {
			var receipt appinstall.Delivery
			kit.decode(w, &receipt)
			if receipt.ID == "" || receipt.ExpectedVersion != "1.2.3" {
				t.Fatalf("wrong package: %+v", receipt)
			}
		}
	}
	install(http.StatusAccepted)
	kit.withdraw(offer)
	get(item, http.StatusNotFound)
	install(http.StatusNotFound)
}
