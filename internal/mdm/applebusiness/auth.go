package applebusiness

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

const businessScope = "business.api"

type accessToken struct {
	value     string
	version   string
	expiresAt time.Time
	rejected  atomic.Bool
}

// CredentialStatus resolves only through this client's instance and path. It
// returns the known expiry even when the error is ErrCredentialExpired.
// It does not sign an assertion or check whether Apple accepts the credential.
func (c *Client) CredentialStatus(ctx context.Context) (CredentialStatus, error) {
	material, err := c.resolve(ctx)
	return CredentialStatus{ExpiresAt: material.ExpiresAt}, err
}

func (c *Client) resolve(ctx context.Context) (CredentialMaterial, error) {
	if err := ctx.Err(); err != nil {
		return CredentialMaterial{}, err
	}
	material, err := c.resolver.Resolve(ctx, c.instance, c.path)
	if err != nil || ctx.Err() != nil {
		return CredentialMaterial{}, safeFailure(ctx, ErrCredentialUnavailable)
	}
	if material.Version == "" || material.ExpiresAt.IsZero() || !safeSegment(material.ClientID) || !safeSegment(material.KeyID) ||
		len(material.PrivateKeyPEM) == 0 || len(material.PrivateKeyPEM) > limits.CredentialPEMBytes {
		return CredentialMaterial{}, ErrCredentialInvalid
	}
	if !c.now().Before(material.ExpiresAt) {
		return material, ErrCredentialExpired
	}
	return material, nil
}

func (c *Client) lockAuth(ctx context.Context) error {
	select {
	case c.authGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) unlockAuth() { <-c.authGate }

func (c *Client) token(ctx context.Context, requiredVersion string) (*accessToken, error) {
	if err := c.lockAuth(ctx); err != nil {
		return nil, err
	}
	defer c.unlockAuth()
	material, err := c.resolve(ctx)
	if err != nil {
		c.cached = nil
		return nil, err
	}
	if c.cached != nil && c.cached.version != material.Version {
		c.cached = nil
	}
	if requiredVersion != "" && material.Version != requiredVersion {
		return nil, ErrUntrustedReference
	}
	if c.cached != nil && !c.cached.rejected.Load() && c.now().Add(time.Duration(limits.RefreshBeforeSeconds)*time.Second).Before(c.cached.expiresAt) {
		return c.cached, nil
	}
	c.cached = nil
	token, err := c.exchange(ctx, material)
	if err != nil {
		return nil, err
	}
	if err := c.checkCurrent(ctx, material.Version); err != nil {
		return nil, err
	}
	if !c.now().Before(token.expiresAt) {
		return nil, ErrInvalidResponse
	}
	c.cached = token
	return token, nil
}

func (c *Client) checkCurrent(ctx context.Context, version string) error {
	current, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if current.Version != version {
		return ErrCredentialChanged
	}
	return nil
}

func (c *Client) exchange(ctx context.Context, material CredentialMaterial) (*accessToken, error) {
	started := c.now()
	assertion, err := signAssertion(material, started)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {material.ClientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
		"scope":                 {businessScope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrInvalidInput
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var response struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Scope       string `json:"scope"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := c.requestJSON(req, limits.TokenResponseBytes, &response); err != nil {
		return nil, err
	}
	if !strings.EqualFold(response.TokenType, "Bearer") || response.Scope != businessScope || !validBearer(response.AccessToken) ||
		response.ExpiresIn <= 0 || response.ExpiresIn > limits.MaxAccessTokenTTLSeconds {
		return nil, ErrInvalidResponse
	}
	return &accessToken{
		value: response.AccessToken, version: material.Version,
		// Measured from before the exchange so latency never extends validity.
		expiresAt: started.Add(time.Duration(response.ExpiresIn) * time.Second),
	}, nil
}

func validBearer(value string) bool {
	body := strings.TrimRight(value, "=")
	if body == "" {
		return false
	}
	for i := range len(body) {
		b := body[i]
		if !asciiAlnum(b) && !strings.ContainsRune("-._~+/", rune(b)) {
			return false
		}
	}
	return true
}

func signAssertion(material CredentialMaterial, now time.Time) (string, error) {
	key, err := parseSigningKey(material.PrivateKeyPEM)
	if err != nil {
		return "", err
	}
	header, err := json.Marshal(struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}{"ES256", material.KeyID})
	if err != nil {
		return "", ErrCredentialInvalid
	}
	iat := now.Unix()
	exp := min(iat+limits.AssertionLifetimeSeconds, material.ExpiresAt.Unix())
	if exp <= iat {
		return "", ErrCredentialExpired
	}
	claims, err := json.Marshal(struct {
		Issuer   string `json:"iss"`
		Subject  string `json:"sub"`
		Audience string `json:"aud"`
		IssuedAt int64  `json:"iat"`
		Expires  int64  `json:"exp"`
		JWTID    string `json:"jti"`
	}{material.ClientID, material.ClientID, assertionAudience, iat, exp, rand.Text()})
	if err != nil {
		return "", ErrCredentialInvalid
	}
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", ErrCredentialInvalid
	}
	// JOSE uses fixed-width R || S, not an ASN.1 encoded signature.
	var sig [2 * sha256.Size]byte
	r.FillBytes(sig[:sha256.Size])
	s.FillBytes(sig[sha256.Size:])
	return unsigned + "." + enc.EncodeToString(sig[:]), nil
}

func parseSigningKey(keyPEM string) (*ecdsa.PrivateKey, error) {
	keyPEM = strings.TrimSpace(keyPEM)
	if !strings.HasPrefix(keyPEM, "-----BEGIN ") || strings.Count(keyPEM, "-----BEGIN ") != 1 {
		return nil, ErrCredentialInvalid
	}
	block, rest := pem.Decode([]byte(keyPEM))
	if block == nil || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, ErrCredentialInvalid
	}
	var parsed any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			// Some PKCS#8 keys use the SEC1 PEM label. Keep the same P-256 check below.
			parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		}
	default:
		return nil, ErrCredentialInvalid
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, ErrCredentialInvalid
	}
	return key, nil
}
