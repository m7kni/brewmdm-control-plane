package enrol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// One account may hold only a few orders open at once.
func TestACMEOpenOrdersAreCapped(t *testing.T) {
	t.Parallel()
	f := newDeviceIdentityFixture(t, time.Hour, true)
	s, err := NewACMEIssuer("https://device.example.test", &f.authority, f.store, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	account := acmeTestKey(t)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodHead, s.base+"new-nonce", nil))
	nonce, kid := w.Header().Get("Replay-Nonce"), ""
	post := func(url string, body any) *httptest.ResponseRecorder {
		t.Helper()
		opts := (&jose.SignerOptions{EmbedJWK: kid == ""}).WithHeader("url", url).WithHeader("nonce", nonce)
		if kid != "" {
			opts.WithHeader("kid", kid)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: account}, opts)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, url, strings.NewReader(signed.FullSerialize()))
		r.Header.Set("Content-Type", "application/jose+json")
		answer := httptest.NewRecorder()
		s.ServeHTTP(answer, r)
		nonce = answer.Header().Get("Replay-Nonce")
		return answer
	}
	created := post(s.base+"new-account", acmeJSON{})
	if created.Code != http.StatusCreated {
		t.Fatalf("new-account = %d %s", created.Code, created.Body)
	}
	kid = created.Header().Get("Location")
	order := func() *httptest.ResponseRecorder {
		return post(s.base+"new-order", acmeJSON{"identifiers": []acmeJSON{{"type": "permanent-identifier", "value": f.challenge}}})
	}
	for i := range 5 {
		if answer := order(); answer.Code != http.StatusCreated {
			t.Fatalf("order %d = %d %s", i+1, answer.Code, answer.Body)
		}
	}
	answer := order()
	if answer.Code != http.StatusTooManyRequests || !strings.Contains(answer.Body.String(), "urn:ietf:params:acme:error:rateLimited") || answer.Header().Get("Retry-After") == "" {
		t.Fatalf("sixth open order = %d %s, Retry-After %q; want rateLimited", answer.Code, answer.Body, answer.Header().Get("Retry-After"))
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_acme_orders SET expires_at=clock_timestamp()-interval '1 second'
 WHERE id=(SELECT id FROM mdm_acme_orders LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	if answer := order(); answer.Code != http.StatusCreated {
		t.Fatalf("order after one expired = %d %s", answer.Code, answer.Body)
	}
}
