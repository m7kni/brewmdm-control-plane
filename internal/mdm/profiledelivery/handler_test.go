package profiledelivery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

type repositoryFunc func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (Profile, error)

func (function repositoryFunc) Profile(ctx context.Context, id uuid.UUID, der []byte, digest [sha256.Size]byte) (Profile, error) {
	return function(ctx, id, der, digest)
}

func TestHandlerUsesUniformRefusalAndExactSuccessHeaders(t *testing.T) {
	certificate := forwardedCertificateFixture(t)
	request := httptest.NewRequest(http.MethodGet, "https://mdm-assets.brewmdm.uk/mdm/v1/profiles/11111111-1111-4111-8111-111111111111", nil)
	request.Header.Set(certificateHeader, certificate)
	response := httptest.NewRecorder()
	NewHandler(repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (Profile, error) {
		return Profile{}, ErrRefused
	})).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" {
		t.Fatalf("refusal=%d %v %q", response.Code, response.Header(), response.Body.Bytes())
	}
	raw := []byte("profile bytes")
	digest := sha256.Sum256(raw)
	request = httptest.NewRequest(http.MethodGet, "https://mdm-assets.brewmdm.uk/mdm/v1/profiles/11111111-1111-4111-8111-111111111111", nil)
	request.Header.Set(certificateHeader, certificate)
	response = httptest.NewRecorder()
	NewHandler(repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (Profile, error) {
		return Profile{Bytes: raw, Length: int64(len(raw)), SHA256: digest}, nil
	})).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), raw) || response.Header().Get("Content-Type") != profileContentType || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("success=%d %v %q", response.Code, response.Header(), response.Body.Bytes())
	}
}

func TestHandlerRejectsAliasCertificateHeaderAndPathVariants(t *testing.T) {
	certificate := forwardedCertificateFixture(t)
	for _, path := range []string{"/mdm/v1/profiles/11111111-1111-4111-8111-111111111111/", "/mdm/v1/profiles/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "/mdm/v1/assets/11111111-1111-4111-8111-111111111111"} {
		request := httptest.NewRequest(http.MethodGet, "https://mdm-assets.brewmdm.uk"+path, nil)
		request.Header.Set(certificateHeader, certificate)
		response := httptest.NewRecorder()
		NewHandler(nil).ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("path %q status=%d", path, response.Code)
		}
	}
	for _, candidate := range []struct {
		alias        string
		withVerified bool
	}{
		{alias: "X_Forwarded_Tls_Client_Cert"},
		{alias: "X_Forwarded_Tls_Client_Cert", withVerified: true},
		{alias: "X.Forwarded.Tls.Client.Cert", withVerified: true},
	} {
		request := httptest.NewRequest(http.MethodGet, "https://assets.example.test/mdm/v1/profiles/11111111-1111-4111-8111-111111111111", nil)
		if candidate.withVerified {
			request.Header.Set(certificateHeader, certificate)
		}
		request.Header.Set(candidate.alias, certificate)
		response := httptest.NewRecorder()
		NewHandler(nil).ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || response.Body.Len() != 0 {
			t.Fatalf("alias %s (with canonical header: %t) did not get an empty refusal", candidate.alias, candidate.withVerified)
		}
	}
}

func forwardedCertificateFixture(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "profile-test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}
