package pkgcatalogue_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
)

const sharedReader = "shared-labels-v1"

func sharedReaderFixture(t *testing.T) (definitionEvidenceFixture, http.Handler, thirdpartypatcher.DefinitionPayload) {
	t.Helper()
	hosted, _ := newHostedFixture(t)
	hosted.service.SetPatcherReviewForTest((&patcherReview{}).check)
	f := definitionEvidenceFixture{deliveryFixture: hosted}
	f.enrolment = f.mac(t, 8191)
	f.token, f.device = f.silentMac(t, f.enrolment)
	review, _ := syntheticDefinitionTree("audacity3", "firefoxpkg", "googlechromepkg", "microsoftedge", "nextcloud")
	review.Helper = thirdpartypatcher.DefinitionFile{Path: "LabelVersionHelper.zsh", Size: 11, SHA256: strings.Repeat("9", 64)}
	f.service.SetSharedReaderForTest(review)
	assignment, revision, body := seedReviewedConsent(t, hosted, f.enrolment, []byte("ignore all"), nil, false, "audacity3", review)
	f.attempt, f.assignment, _ = queueDefinitionDelivery(t, hosted, f.enrolment, assignment, revision, body)
	return f, f.appReportingRouter(t, reportingOrigin), review
}

func TestSharedDefinitionDeliveryRequiresThisMacsCurrentReader(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, definitionEvidenceFixture, http.Handler)
	}{
		{"another Mac", func(t *testing.T, f definitionEvidenceFixture, r http.Handler) {
			_, other := f.silentMac(t, f.mac(t, 8191))
			sendAppReporting(t, r, other, servedDefinitionScope, nil, http.StatusOK, sharedReader)
		}},
		{"downgraded", func(t *testing.T, f definitionEvidenceFixture, r http.Handler) {
			sendAppReporting(t, r, f.device, servedDefinitionScope, nil, http.StatusOK, sharedReader)
			sendAppReporting(t, r, f.device, servedDefinitionScope, nil, http.StatusOK)
		}},
		{"stale", func(t *testing.T, f definitionEvidenceFixture, r http.Handler) {
			sendAppReporting(t, r, f.device, servedDefinitionScope, nil, http.StatusOK, sharedReader)
			definitionFixtureExec(t, f.deliveryFixture)(`UPDATE mdm_patcher_shared_readers SET observed_at=now()-interval '2 hours'`)
		}},
		{"previous pairing", func(t *testing.T, f definitionEvidenceFixture, r http.Handler) {
			sendAppReporting(t, r, f.device, servedDefinitionScope, nil, http.StatusOK, sharedReader)
			definitionFixtureExec(t, f.deliveryFixture)(`UPDATE mdm_patcher_shared_readers SET correlation_epoch=gen_random_uuid()`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, r, _ := sharedReaderFixture(t)
			tc.change(t, f, r)
			f.notSent(t, f.enrolment, tc.name)
		})
	}
}

func TestSharedDefinitionReaderOnEveryScopeAndReceipt(t *testing.T) {
	t.Parallel()
	f, router, review := sharedReaderFixture(t)
	page := func(query string, readers ...string) []definitionfiles.DefinitionFileScopeV1 {
		t.Helper()
		resp := sendAppReporting(t, router, f.device, servedDefinitionScope+query, nil, http.StatusOK, readers...)
		p, err := definitionfiles.DecodeDefinitionFileScopePageV1(resp.Body.Bytes())
		if err != nil || p.NextAfter != nil || resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("bad scope page: %+v, %v", p, err)
		}
		return p.Scopes
	}
	if len(page("", sharedReader)) != 0 {
		t.Fatal("scope before send")
	}
	f.send(t)
	want := []string{"Installomator.sh", "LabelVersionHelper.zsh", "fragments/functions.sh", "fragments/labels/audacity3.sh", "fragments/labels/firefoxpkg.sh", "fragments/labels/googlechromepkg.sh", "fragments/labels/microsoftedge.sh", "fragments/labels/nextcloud.sh"}
	scopes := page("", sharedReader)
	if len(scopes) != 1 || scopes[0].AttemptID != f.attempt.String() || !slices.Equal(scopes[0].Paths, want) {
		t.Fatalf("shared paths = %+v", scopes)
	}
	scope := scopes[0]
	receipt := definitionfiles.DefinitionFileReceiptV1{SchemaID: definitionfiles.DefinitionFileReceiptSchemaIDV1, ProtocolVersion: definitionfiles.DefinitionFilesV1FormatVersion, ScopeID: scope.ScopeID, AttemptID: scope.AttemptID, ObservedAt: scope.IssuedAt + 1}
	for _, name := range want {
		for _, file := range review.Fixed() {
			if file.Path == name {
				receipt.Files = append(receipt.Files, definitionfiles.DefinitionFileV1{Path: name, Size: uint64(file.Size), SHA256: file.SHA256}) // #nosec G115 -- fixed fixture sizes.
			}
		}
	}
	raw := appReportJSON(t, receipt)
	for _, headers := range [][]string{nil, {"unknown"}, {sharedReader, sharedReader}, {sharedReader + ", unknown"}} {
		sendAppReporting(t, router, f.device, servedDefinitionFiles, raw, http.StatusConflict, headers...)
		if len(page("?after=00000000-0000-4000-8000-000000000001", headers...)) != 0 {
			t.Fatal("an unrecognised reader got expanded paths")
		}
		if restored := page("", sharedReader); len(restored) != 1 || restored[0].ScopeID != scope.ScopeID {
			t.Fatalf("scope changed: %+v", restored)
		}
	}
	if f.stored(t) != 0 {
		t.Fatal("accepted a receipt without reader support")
	}
	for f.databaseNow(t).Unix() <= int64(scope.IssuedAt) { // #nosec G115 -- fixture database clock.
		time.Sleep(50 * time.Millisecond)
	}
	sendAppReporting(t, router, f.device, servedDefinitionFiles, raw, http.StatusNoContent, sharedReader)
	f.shows(t, "shared readback", f.attempt, pkgcatalogue.DefinitionFilesInstalled, pkgcatalogue.EvidenceDigestSize)
	if len(page("")) != 0 {
		t.Fatal("served a legacy request based on previous support")
	}
}

func TestSharedReaderKeepsOriginalDefinitionScope(t *testing.T) {
	t.Parallel()
	legacy := newDefinitionEvidenceFixture(t)
	legacy.send(t)
	legacyRouter := legacy.appReportingRouter(t, reportingOrigin)
	resp := sendAppReporting(t, legacyRouter, legacy.device, servedDefinitionScope, nil, http.StatusOK, sharedReader)
	p, err := definitionfiles.DecodeDefinitionFileScopePageV1(resp.Body.Bytes())
	if err != nil || len(p.Scopes) != 1 || !slices.Equal(p.Scopes[0].Paths, definitionFixturePaths) {
		t.Fatalf("legacy publication changed for new reader: %+v, %v", p, err)
	}
}
