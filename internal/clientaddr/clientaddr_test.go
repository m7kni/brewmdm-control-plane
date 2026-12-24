package clientaddr

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOnlyATrustedProxyNamesTheClient(t *testing.T) {
	t.Parallel()
	proxies, err := Parse("10.89.0.0/28, fd00:89::/64", "X-Forwarded-For")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, peer, remote, source string
		header                     []string
	}{
		{"named by the proxy", "10.89.0.2:5000", "192.0.2.7:0", "192.0.2.7", []string{"192.0.2.7"}},
		{"IPv6 proxy and client", "[fd00:89::2]:5000", "[2001:db8::7]:0", "2001:db8::7", []string{"2001:db8::7"}},
		{"what the client sent is passed over", "10.89.0.2:5000", "192.0.2.7:0", "192.0.2.7", []string{"203.0.113.1", "192.0.2.7, 10.89.0.3"}},
		{"untrusted peer", "198.51.100.9:5000", "198.51.100.9:5000", "198.51.100.9", []string{"192.0.2.7"}},
		{"private peer outside the networks", "10.90.0.2:5000", "10.90.0.2:5000", "", []string{"192.0.2.7"}},
		{"no header", "10.89.0.2:5000", "10.89.0.2:5000", "", nil},
		{"not an address", "10.89.0.2:5000", "10.89.0.2:5000", "", []string{"192.0.2.7, unknown"}},
		{"private client", "10.89.0.2:5000", "192.168.1.4:0", "", []string{"192.168.1.4"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var remote, source string
			handler := proxies.Compose(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				remote = r.RemoteAddr
				if address, ok := Source(r.Context()); ok {
					source = address.String()
				}
			}))
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			request.RemoteAddr = test.peer
			for _, value := range test.header {
				request.Header.Add("X-Forwarded-For", value)
			}
			handler.ServeHTTP(httptest.NewRecorder(), request)
			if remote != test.remote || source != test.source {
				t.Fatalf("remote=%q source=%q, want %q and %q", remote, source, test.remote, test.source)
			}
		})
	}
}

func TestParseRefusesAnIncompleteOrOpenContract(t *testing.T) {
	t.Parallel()
	for _, settings := range [][2]string{
		{"10.89.0.0/28", ""}, {"", "X-Forwarded-For"}, {"0.0.0.0/0", "X-Forwarded-For"}, {"::/0", "X-Forwarded-For"},
		{"10.89.0.2", "X-Forwarded-For"}, {"10.89.0.2/28", "X-Forwarded-For"}, {"10.89.0.0/28,", "X-Forwarded-For"}, {"10.89.0.0/28", "X Forwarded For"},
	} {
		if _, err := Parse(settings[0], settings[1]); err == nil {
			t.Errorf("Parse(%q, %q) was accepted", settings[0], settings[1])
		}
	}
	if _, err := Parse("", ""); err != nil {
		t.Fatal(err)
	}
}
