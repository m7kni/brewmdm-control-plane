package appsbooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Keep the production HTTPS URL checks and HTTP client; only dial the local fixture.
func catalogueFixture(t *testing.T, configURL, body string, status int, query string) (*Client, *atomic.Int32) {
	t.Helper()
	var config ServiceConfig
	if err := json.Unmarshal(fixture(t, "service-config.json"), &config); err != nil {
		t.Fatal(err)
	}
	config.URLs["getAssets"] = configURL
	calls := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mdm/v2/service/config" {
			if r.Header.Get("Authorization") != "" {
				t.Error("config authenticated")
			}
			_ = json.NewEncoder(w).Encode(config)
			return
		}
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/mdm/v2/catalogue-fixture" || r.URL.RawQuery != query || r.Header.Get("Authorization") != "Bearer constructed-fixture-bearer" {
			t.Error("incorrect catalogue HTTP request")
		}
		if status == 0 {
			<-r.Context().Done()
			return
		}
		if status == 302 {
			w.Header().Set("Location", "https://vpp.itunes.apple.com/mdm/v2/redirect-secret")
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return NewClient(transport, fixtureTokens{}), calls
}

func TestCatalogueRejectsUntrustedServedURL(t *testing.T) {
	for _, endpoint := range []string{"", "https://private.invalid/mdm/v2/assets?secret=fixture", "http://vpp.itunes.apple.com/mdm/v2/assets"} {
		c, calls := catalogueFixture(t, endpoint, "", 200, "")
		if err := c.SyncConfig(t.Context()); !errors.Is(err, ErrLimits) || calls.Load() != 0 {
			t.Fatal("untrusted getAssets service URL accepted")
		}
	}
}

const catalogueURL = "https://vpp.itunes.apple.com/mdm/v2/catalogue-fixture"
const catalogueBody = `{"uId":"fixture-library","mdmInfo":{"id":"fixture-service","name":"BrewMDM","metadata":"fixture-instance"},"currentPageIndex":2,"nextPageIndex":3,"totalPages":4,"size":2,"versionId":"fixture-version","tokenExpirationDate":"private-expiry","assets":[{"adamId":"opaque-id","pricingParam":"STDQ","productType":"App","deviceAssignable":true,"supportedPlatforms":["iOS","macOS"],"availableCount":0,"assignedCount":2147483647,"totalCount":10,"retiredCount":0},{"adamId":"opaque-id","pricingParam":"PLUS","productType":"Book","supportedPlatforms":["iOS"]}]}`

func TestCataloguePageHTTPObservation(t *testing.T) {
	for _, unlimited := range []bool{false, true} {
		t.Run(fmt.Sprint(unlimited), func(t *testing.T) {
			body := catalogueBody
			if unlimited {
				body = strings.Replace(body, `"assets":`, `"unlimitedAssets":`, 1)
				body = strings.ReplaceAll(body, `"availableCount":0,`, "")
				body = strings.ReplaceAll(body, `,"totalCount":10,"retiredCount":0`, "")
			}
			c, calls := catalogueFixture(t, catalogueURL, body, 200, fmt.Sprintf("pageIndex=2&unlimited=%t", unlimited))
			now := time.Date(2026, 10, 20, 10, 0, 0, 0, time.UTC)
			c.now = func() time.Time { return now }
			if err := c.SyncConfig(t.Context()); err != nil {
				t.Fatal(err)
			}
			page, err := c.GetAssets(t.Context(), fixtureUnit(), AssetsPageRequest{2, unlimited})
			if err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 1 || page.UnitID != fixtureUnit().ID || page.LibraryUID != fixtureUnit().UID || page.CurrentPageIndex != 2 || page.NextPageIndex == nil || *page.NextPageIndex != 3 || page.TotalPages != 4 || page.Size != 2 || page.VersionID != "fixture-version" || !page.RecordedAt.Equal(now) || page.Request != (AssetsPageRequest{2, unlimited}) {
				t.Fatal("page provenance lost or automatic traversal occurred")
			}
			var rows []AssetDetails
			if unlimited {
				if len(page.Assets) != 0 || len(page.UnlimitedAssets) != 2 {
					t.Fatal("unlimited became finite")
				}
				rows = page.UnlimitedAssets
			} else {
				if len(page.Assets) != 2 || len(page.UnlimitedAssets) != 0 || page.Assets[0].AvailableCount == nil || *page.Assets[0].AvailableCount != 0 || page.Assets[1].AvailableCount != nil {
					t.Fatal("finite zero confused with missing")
				}
				rows = []AssetDetails{page.Assets[0].AssetDetails, page.Assets[1].AssetDetails}
			}
			if rows[0].AssignedCount == nil || *rows[0].AssignedCount != 2147483647 || rows[1].AssignedCount != nil || !rows[0].IOSQualified() || rows[1].IOSQualified() || rows[0].DeviceAssignable == nil || !*rows[0].DeviceAssignable || rows[1].DeviceAssignable != nil || len(rows[0].SupportedPlatforms) != 2 {
				t.Fatal("source counts, platform or flags changed")
			}
			encoded, _ := json.Marshal(page)
			for _, private := range []string{"constructed-fixture-bearer", "private-expiry", "fixture-instance", catalogueURL} {
				if strings.Contains(string(encoded), private) {
					t.Fatal("private input escaped typed output")
				}
			}
		})
	}
}

func TestCataloguePageRefusesAmbiguityAndUnownedResponses(t *testing.T) {
	cases := map[string]string{
		"missing-owner":      strings.Replace(catalogueBody, `"mdmInfo":{"id":"fixture-service","name":"BrewMDM","metadata":"fixture-instance"},`, "", 1),
		"rival-owner":        strings.Replace(catalogueBody, "fixture-service", "rival", 1),
		"other-library":      strings.Replace(catalogueBody, "fixture-library", "other", 1),
		"wrong-page":         strings.Replace(catalogueBody, `"currentPageIndex":2`, `"currentPageIndex":1`, 1),
		"duplicate-field":    strings.Replace(catalogueBody, `"availableCount":0`, `"availableCount":0,"AvailableCount":99`, 1),
		"duplicate-identity": strings.Replace(catalogueBody, `"pricingParam":"PLUS"`, `"pricingParam":"STDQ"`, 1),
		"negative-count":     strings.Replace(catalogueBody, `"availableCount":0`, `"availableCount":-1`, 1),
		"overflow-count":     strings.Replace(catalogueBody, `"availableCount":0`, `"availableCount":2147483648`, 1),
		"missing-page":       strings.Replace(catalogueBody, `"currentPageIndex":2,`, "", 1),
		"overflow-page":      strings.Replace(catalogueBody, `"totalPages":4`, `"totalPages":2147483648`, 1),
		"wrong-size":         strings.Replace(catalogueBody, `"size":2`, `"size":0`, 1),
		"missing-version":    strings.Replace(catalogueBody, `"versionId":"fixture-version",`, "", 1),
		"backward-next":      strings.Replace(catalogueBody, `"nextPageIndex":3`, `"nextPageIndex":2`, 1),
		"duplicate-envelope": strings.Replace(catalogueBody, `"uId":"fixture-library"`, `"uId":"other","uId":"fixture-library"`, 1),
		"wrong-selection":    strings.Replace(catalogueBody, `"assets":`, `"unlimitedAssets":`, 1),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			c, calls := catalogueFixture(t, catalogueURL, body, 200, "pageIndex=2&unlimited=false")
			if err := c.SyncConfig(t.Context()); err != nil {
				t.Fatal(err)
			}
			page, err := c.GetAssets(t.Context(), fixtureUnit(), AssetsPageRequest{2, false})
			if err == nil || page != nil || calls.Load() != 1 {
				t.Fatal("ambiguous/unowned page accepted")
			}
		})
	}
}

func TestCataloguePageControls(t *testing.T) {
	for _, mode := range []string{"unsynced", "expired", "rate", "redirect", "bytes", "error", "cancel", "deadline", "missing-url", "negative-page", "unlimited-count", "timeout", "parent-deadline"} {
		t.Run(mode, func(t *testing.T) {
			body, status, query := catalogueBody, 200, "pageIndex=2&unlimited=false"
			request := AssetsPageRequest{2, false}
			if mode == "timeout" || mode == "parent-deadline" {
				status = 0
			}
			if mode == "redirect" {
				status = 302
			}
			if mode == "bytes" {
				body = strings.Repeat("x", limits.ResponseBytes+1)
			}
			if mode == "error" {
				body = `{"errorMessage":"constructed-fixture-bearer private.invalid"}`
				status = 500
			}
			if mode == "unlimited-count" {
				body = strings.Replace(body, `"assets":`, `"unlimitedAssets":`, 1)
				request.Unlimited = true
				query = "pageIndex=2&unlimited=true"
			}
			c, calls := catalogueFixture(t, catalogueURL, body, status, query)
			now := time.Now()
			c.now = func() time.Time { return now }
			if mode != "unsynced" {
				if err := c.SyncConfig(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "expired" {
				now = now.Add(time.Duration(limits.ConfigRefreshSeconds) * time.Second)
			}
			if mode == "rate" {
				c.rate[fixtureUnit().UID] = rateWindow{now.Unix(), c.config.Limits["maxRequestPerSecond"]}
			}
			if mode == "missing-url" {
				delete(c.config.URLs, "getAssets")
			}
			if mode == "negative-page" {
				request.PageIndex = -1
			}
			ctx := t.Context()
			if mode == "cancel" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if mode == "deadline" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, now.Add(-time.Second))
				defer cancel()
			}
			if mode == "parent-deadline" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			started := time.Now()
			page, err := c.GetAssets(ctx, fixtureUnit(), request)
			if mode == "timeout" && time.Since(started) > time.Duration(limits.RequestSeconds+5)*time.Second {
				t.Fatal("client timeout not preserved")
			}
			if mode == "parent-deadline" && time.Since(started) > time.Second {
				t.Fatal("parent deadline not preserved")
			}
			if err == nil || page != nil {
				t.Fatal("control bypassed")
			}
			if strings.Contains(fmt.Sprint(err), "constructed-fixture-bearer") || strings.Contains(fmt.Sprint(err), "private.invalid") || strings.Contains(fmt.Sprint(err), "redirect-secret") {
				t.Fatal("diagnostic leaked")
			}
			expected := int32(0)
			switch mode {
			case "redirect", "bytes", "error", "unlimited-count", "timeout", "parent-deadline":
				expected = 1
			}
			if calls.Load() != expected {
				t.Fatal("unexpected I/O or redirect followed")
			}
		})
	}
}
