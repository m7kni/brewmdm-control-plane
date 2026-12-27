package packagebucket

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlDialAddress(t *testing.T) {
	for _, address := range []string{
		"169.254.169.254:443",
		"169.254.1.2:9000",
		"[fe80::1]:443",
		"[fe80::1%eth0]:443",
		"[::ffff:169.254.169.254]:443",
		"0.0.0.0:443",
		"0.1.2.3:443",
		"[::]:443",
		"[::ffff:0.0.0.0]:443",
		"224.0.0.1:443",
		"[ff02::1]:443",
		"not-an-address",
	} {
		if err := controlDialAddress("tcp", address, nil); !errors.Is(err, errDisallowedAddress) {
			t.Errorf("controlDialAddress(%q) = %v, want %v", address, err, errDisallowedAddress)
		}
	}
	for _, address := range []string{
		"127.0.0.1:9000",
		"[::1]:9000",
		"[::ffff:127.0.0.1]:9000",
		"10.1.2.3:9000",
		"172.16.0.1:9000",
		"192.168.250.10:9000",
		"[fd12::1]:9000",
		"198.51.100.10:443",
		"[2001:db8::1]:443",
	} {
		if err := controlDialAddress("tcp", address, nil); err != nil {
			t.Errorf("controlDialAddress(%q) = %v, want nil", address, err)
		}
	}
}

func TestOpenWiresDialAddressGuard(t *testing.T) {
	bucket, err := Open(Connection{
		Endpoint:        "https://storage.example.test",
		Region:          "auto",
		Bucket:          "brewmdm-packages",
		AccessKeyID:     "synthetic-access-key",
		SecretAccessKey: "synthetic-secret-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	httpClient := bucket.client.Options().HTTPClient
	for _, target := range []string{
		"http://169.254.169.254:80/",
		"http://0.0.0.0:80/",
	} {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := httpClient.Do(request)
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			if !errors.Is(err, errDisallowedAddress) {
				t.Fatalf("client dial to %s = %v, want %v", target, err, errDisallowedAddress)
			}
		})
	}
}

func TestOpenIgnoresOutboundProxy(t *testing.T) {
	if transport := newHTTPTransport(); transport.Proxy != nil {
		t.Fatal("storage transport configured a proxy function, want direct connections only")
	}
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		writer.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(proxy.Close)

	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	bucket, err := Open(Connection{
		Endpoint:        "https://storage.example.test",
		Region:          "auto",
		Bucket:          "brewmdm-packages",
		AccessKeyID:     "synthetic-access-key",
		SecretAccessKey: "synthetic-secret-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	httpClient := bucket.client.Options().HTTPClient
	for _, target := range []string{
		"https://169.254.169.254/",
		"http://169.254.169.254:80/",
	} {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := httpClient.Do(request)
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			if !errors.Is(err, errDisallowedAddress) {
				t.Fatalf("client dial to %s = %v, want %v", target, err, errDisallowedAddress)
			}
			if hits := proxyHits.Load(); hits != 0 {
				t.Fatalf("storage client routed %d request(s) through proxy for %s", hits, target)
			}
		})
	}
}
