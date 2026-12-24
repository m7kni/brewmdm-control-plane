package appsbooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const metadataConfigURL = "https://uclient-api.itunes.apple.com/WebObjects/MZStorePlatform.woa/wa/lookup?version=2"

// metadataFixture keeps the production HTTPS URL checks and HTTP client and only
// dials the local fixture. query receives the lookup request's query.
func metadataFixture(t *testing.T, configURL, body string, query func(url.Values)) *Client {
	t.Helper()
	var config ServiceConfig
	if err := json.Unmarshal(fixture(t, "service-config.json"), &config); err != nil {
		t.Fatal(err)
	}
	if configURL == "" {
		delete(config.URLs, metadataLookupKey)
	} else {
		config.URLs[metadataLookupKey] = configURL
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mdm/v2/service/config" {
			_ = json.NewEncoder(w).Encode(config)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("content metadata lookup must be an unauthenticated GET")
		}
		if query != nil {
			query(r.URL.Query())
		}
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return NewClient(transport, nil)
}

const pagesBody = `{"results":{"361309726":{"id":361309726,"name":"Pages","bundleId":"com.apple.Pages","kind":"iosSoftware"}}}`

func TestContentMetadataVerifiesBundleIdentifierAndSendsDocumentedQuery(t *testing.T) {
	var got url.Values
	c := metadataFixture(t, metadataConfigURL, pagesBody, func(q url.Values) { got = q })
	if err := c.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	meta, err := c.LookupContentMetadata(t.Context(), "361309726")
	if err != nil || meta.BundleID != "com.apple.Pages" || meta.Name != "Pages" || meta.Kind != "iosSoftware" || meta.AdamID != "361309726" {
		t.Fatalf("metadata = %+v, %v", meta, err)
	}
	for key, want := range map[string]string{"version": "2", "id": "361309726", "p": "mdm-lockup", "caller": "MDM", "platform": "enterprisestore"} {
		if got.Get(key) != want {
			t.Fatalf("query %s = %q, want %q (%v)", key, got.Get(key), want, got)
		}
	}
}

func TestContentMetadataRefusesEntriesItCannotVerify(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want error
	}{
		"asset absent":        {`{"results":{}}`, ErrMetadataUnavailable},
		"other asset only":    {strings.Replace(pagesBody, "361309726\":{", "999\":{", 1), ErrMetadataUnavailable},
		"entry names another": {strings.Replace(pagesBody, `"id":361309726`, `"id":999`, 1), ErrUpstream},
		"no bundle":           {strings.Replace(pagesBody, `"bundleId":"com.apple.Pages"`, `"bundleId":""`, 1), ErrUpstream},
		"malformed bundle":    {strings.Replace(pagesBody, "com.apple.Pages", "not a bundle", 1), ErrUpstream},
		"duplicate key":       {`{"results":{"361309726":{"bundleId":"a.b","bundleId":"c.d"}}}`, ErrUpstream},
		"no results":          {`{}`, ErrUpstream},
	} {
		t.Run(name, func(t *testing.T) {
			c := metadataFixture(t, metadataConfigURL, tc.body, nil)
			if err := c.SyncConfig(t.Context()); err != nil {
				t.Fatal(err)
			}
			if meta, err := c.LookupContentMetadata(t.Context(), "361309726"); !errors.Is(err, tc.want) || meta.BundleID != "" {
				t.Fatalf("metadata = %+v, %v; want %v", meta, err, tc.want)
			}
		})
	}
}

// Apple's service config names its URLs by key without promising any one key, so
// a config without the metadata lookup leaves bundle identifiers unverified for
// now: it is not a limits failure that stops the rest of reconciliation.
func TestContentMetadataWithoutALookupURLIsUnavailable(t *testing.T) {
	c := metadataFixture(t, "", pagesBody, func(url.Values) {
		t.Error("a config without the lookup URL must send no lookup")
	})
	if err := c.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if meta, err := c.LookupContentMetadata(t.Context(), "361309726"); !errors.Is(err, ErrMetadataUnavailable) || meta.BundleID != "" {
		t.Fatalf("metadata = %+v, %v; want %v", meta, err, ErrMetadataUnavailable)
	}
}

func TestContentMetadataNeedsFreshConfigAndAppleHost(t *testing.T) {
	c := metadataFixture(t, metadataConfigURL, pagesBody, nil)
	if _, err := c.LookupContentMetadata(t.Context(), "361309726"); !errors.Is(err, ErrLimits) {
		t.Fatalf("lookup before a config sync: %v", err)
	}
	for _, bad := range []string{"http://uclient-api.itunes.apple.com/WebObjects/MZStorePlatform.woa/wa/lookup", "https://private.invalid/WebObjects/MZStorePlatform.woa/wa/lookup", "https://uclient-api.itunes.apple.com/other"} {
		c := metadataFixture(t, bad, pagesBody, nil)
		if err := c.SyncConfig(t.Context()); !errors.Is(err, ErrLimits) {
			t.Fatalf("untrusted metadata URL %q accepted: %v", bad, err)
		}
	}
	c = metadataFixture(t, metadataConfigURL, pagesBody, nil)
	if err := c.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "12a", "../1", strings.Repeat("1", 21)} {
		if _, err := c.LookupContentMetadata(t.Context(), id); !errors.Is(err, ErrInvalid) {
			t.Fatalf("adamId %q accepted: %v", id, err)
		}
	}
}
