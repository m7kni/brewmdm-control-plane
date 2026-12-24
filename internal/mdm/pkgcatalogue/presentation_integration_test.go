package pkgcatalogue_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestCataloguePresentationIsOptionalAndReplaceable(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	f.first = f.admitApproved(t, nil)
	pool := f.h.ApplicationPool()
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
	if _, err := pool.Exec(f.ctx, `UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, f.owner.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	csrfCookie := encode(credentials.CSRFToken)
	itemPath := "/api/v1/mdm/package-catalogue/items/" + f.item.String()
	call := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(f.ctx, method, path, strings.NewReader(body))
		req.Header.Set("Cookie", "__Host-brewmdm-session="+encode(credentials.SessionToken)+"; __Host-brewmdm-csrf="+csrfCookie)
		req.Header.Set("X-CSRF-Token", csrfCookie)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if method == http.MethodPost {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != want {
			t.Fatalf("%s %s: status %d, want %d", method, path, response.Code, want)
		}
		return response
	}
	read := func() (map[string]string, json.RawMessage) {
		t.Helper()
		result := call(http.MethodGet, itemPath, "", http.StatusOK)
		var detail struct {
			Presentation map[string]string `json:"presentation"`
			Revisions    json.RawMessage   `json:"revisions"`
		}
		if err := json.Unmarshal(result.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		return detail.Presentation, detail.Revisions
	}
	original, revisions := read()
	if original != nil {
		t.Fatalf("unconfigured item has presentation: %+v", original)
	}
	icon := image.NewNRGBA(image.Rect(0, 0, 1, 1))
	icon.Set(0, 0, color.NRGBA{R: 255, A: 255})
	var raw bytes.Buffer
	if err := png.Encode(&raw, icon); err != nil {
		t.Fatal(err)
	}
	iconText := base64.StdEncoding.EncodeToString(raw.Bytes())
	post := func(body string, want int) { t.Helper(); call(http.MethodPost, itemPath+"/presentation", body, want) }
	post(`{"description":"Edit diagrams","category":"Design","iconPNG":"`+iconText+`"}`, http.StatusOK)
	got, _ := read()
	gotPNG, err := base64.StdEncoding.DecodeString(got["iconPNG"])
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := png.Decode(bytes.NewReader(gotPNG))
	if err != nil || color.NRGBAModel.Convert(decoded.At(0, 0)) != (color.NRGBA{R: 255, A: 255}) || got["description"] != "Edit diagrams" || got["category"] != "Design" {
		t.Fatalf("first presentation did not round trip: %v", err)
	}
	post(`{"description":"Discarded","iconPNG":"`+base64.StdEncoding.EncodeToString([]byte("not an image"))+`"}`, http.StatusBadRequest)
	got, _ = read()
	if got["description"] != "Edit diagrams" {
		t.Fatalf("refused replacement changed the description: %+v", got)
	}
	post(`{"description":"Review diagrams","category":"Productivity"}`, http.StatusOK)
	got, current := read()
	if len(got) != 2 || got["description"] != "Review diagrams" || got["category"] != "Productivity" || !bytes.Equal(revisions, current) {
		t.Fatalf("replacement kept stale metadata or changed installer revisions: %+v", got)
	}
	post(`{}`, http.StatusOK)
	got, _ = read()
	if got != nil {
		t.Fatalf("cleared presentation is still present: %+v", got)
	}
}
