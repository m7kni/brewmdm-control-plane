package appsbooks

import (
	"bytes"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalid   = errors.New("invalid Apps and Books request")
	ErrOwnership = errors.New("apps and books organizational unit ownership mismatch")
	ErrUpstream  = errors.New("apps and books response unavailable")
	ErrLimits    = errors.New("apps and books service limits unavailable or exceeded")
	ErrConflict  = errors.New("apps and books job conflict")
	// ErrNotSent joins an error raised before any request reached Apple, so a
	// caller may release a prepared job. ErrRejected joins a 4xx answer to a
	// write: Apple refused it and created no event.
	ErrNotSent  = errors.New("apps and books request was not sent")
	ErrRejected = errors.New("apps and books request rejected")
)

//go:embed apps-books-limits.v1.json
var limitsJSON []byte

type serviceLimits struct {
	FormatVersion, ResponseBytes, RequestSeconds, ConfigRefreshSeconds, UnassignedGraceDays, AssignmentExpansion int
	LicenceBatch, LicenceAttempts, LicencePolls, LicenceObservationSeconds                                       int
}

var limits = func() serviceLimits {
	var result serviceLimits
	if json.Unmarshal(limitsJSON, &result) != nil || result.FormatVersion != 1 || result.ResponseBytes <= 0 || result.RequestSeconds <= 0 || result.ConfigRefreshSeconds <= 0 || result.UnassignedGraceDays <= 0 || result.AssignmentExpansion <= 0 || result.LicenceBatch <= 0 || result.LicenceAttempts <= 0 || result.LicencePolls <= 0 || result.LicenceObservationSeconds <= 0 {
		panic("invalid Apps and Books limits")
	}
	return result
}()

// Wire shapes: https://developer.apple.com/documentation/devicemanagement/eventresponse
// and https://developer.apple.com/documentation/devicemanagement/service-config
type MdmInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Metadata string `json:"metadata"`
}

func (m MdmInfo) valid() bool { return m.ID != "" && m.Name != "" && m.Metadata != "" }

type Unit struct {
	ID      string  `json:"id"`
	UID     string  `json:"uId"`
	MdmInfo MdmInfo `json:"mdmInfo"`
}

func (u Unit) check(raw []byte) error {
	if len(raw) > limits.ResponseBytes {
		return ErrInvalid
	}
	var envelope struct {
		UID     string   `json:"uId"`
		MdmInfo *MdmInfo `json:"mdmInfo"`
	}
	if !u.MdmInfo.valid() || u.UID == "" || json.Unmarshal(raw, &envelope) != nil || envelope.UID != u.UID || envelope.MdmInfo == nil || *envelope.MdmInfo != u.MdmInfo {
		return ErrOwnership
	}
	return nil
}

type Asset struct {
	AdamID       string `json:"adamId"`
	PricingParam string `json:"pricingParam"`
}

// Assignment is one licence of an asset. SerialNumber is the licence's holder on
// the local ledger: a device's serial number, or for a licence assigned to a
// person the clientUserId BrewMDM registered for them (mdm_apps_books_users).
type Assignment struct {
	AdamID       string `json:"adamId"`
	PricingParam string `json:"pricingParam"`
	SerialNumber string `json:"serialNumber"`
}

// UnmarshalJSON reads Apple's assignment, which names either a device or a user.
// One that names both or neither has no holder, so it is not valid.
func (a *Assignment) UnmarshalJSON(raw []byte) error {
	var wire struct {
		AdamID       string `json:"adamId"`
		PricingParam string `json:"pricingParam"`
		SerialNumber string `json:"serialNumber"`
		ClientUserID string `json:"clientUserId"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	*a = Assignment{AdamID: wire.AdamID, PricingParam: wire.PricingParam}
	if wire.SerialNumber == "" || wire.ClientUserID == "" {
		a.SerialNumber = wire.SerialNumber + wire.ClientUserID
	}
	return nil
}

func (a Assignment) valid() bool {
	return a.AdamID != "" && a.PricingParam != "" && a.SerialNumber != ""
}
func (a Assignment) key() string { b, _ := json.Marshal(a); return string(b) }

type ManageRequest struct {
	Assets        []Asset  `json:"assets"`
	SerialNumbers []string `json:"serialNumbers"`
}

func (r ManageRequest) Assignments() ([]Assignment, error) {
	if len(r.Assets) == 0 || len(r.SerialNumbers) == 0 {
		return nil, ErrInvalid
	}
	// This is a local allocation ceiling, separate from Apple's dynamic limits.
	// Divide before multiplying to avoid overflowing on a hostile Cartesian product.
	if len(r.Assets) > limits.AssignmentExpansion/len(r.SerialNumbers) {
		return nil, ErrLimits
	}
	seen := map[string]bool{}
	out := []Assignment{}
	for _, asset := range r.Assets {
		for _, serial := range r.SerialNumbers {
			a := Assignment{asset.AdamID, asset.PricingParam, serial}
			if !a.valid() || seen[a.key()] {
				return nil, ErrInvalid
			}
			seen[a.key()] = true
			out = append(out, a)
		}
	}
	return out, nil
}

type ServiceConfig struct {
	Limits            map[string]int    `json:"limits"`
	URLs              map[string]string `json:"urls"`
	NotificationTypes []string          `json:"notificationTypes"`
}

func serviceURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host == "vpp.itunes.apple.com" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && strings.HasPrefix(u.Path, "/mdm/v2/")
}

// Tokens supplies an org-unit-scoped token from the existing credential store.
// This package never persists or returns bearer material, error bodies or URLs.
type Tokens interface {
	Token(context.Context, string) ([]byte, error)
}
type rateWindow struct {
	second int64
	used   int
}
type Client struct {
	http   *http.Client
	tokens Tokens
	mu     sync.Mutex
	config ServiceConfig
	synced time.Time
	rate   map[string]rateWindow
	now    func() time.Time
}

func NewClient(transport http.RoundTripper, tokens Tokens) *Client {
	if transport == nil {
		transport = http.DefaultTransport
	}
	return &Client{http: &http.Client{Transport: obs.OutboundTransport(transport), Timeout: time.Duration(limits.RequestSeconds) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrUpstream }}, tokens: tokens, rate: map[string]rateWindow{}, now: time.Now}
}

// SyncConfig is unauthenticated. It must be refreshed within Apple's served
// configuration interval; an expired snapshot refuses requests rather than
// substituting hardcoded batch/rate limits or service URLs.
func (c *Client) SyncConfig(ctx context.Context) error {
	raw, err := c.request(ctx, http.MethodGet, "https://vpp.itunes.apple.com/mdm/v2/service/config", nil, nil, nil)
	if err != nil {
		return err
	}
	var config ServiceConfig
	if json.Unmarshal(raw, &config) != nil {
		return ErrLimits
	}
	for _, key := range []string{"maxAssets", "maxSerialNumbers", "maxRequestPerSecond", "maxNotificationLength", "maxMdmNameLength", "maxMdmIdLength", "maxMdmMetadataLength"} {
		if config.Limits[key] <= 0 {
			return ErrLimits
		}
	}
	for _, key := range []string{"associateAssets", "disassociateAssets", "eventStatus", "clientConfig"} {
		if !serviceURL(config.URLs[key]) {
			return ErrLimits
		}
	}
	// Mutation capabilities do not depend on catalogue availability. Validate
	// any other supplied URL here; each caller also requires its own before use.
	for _, key := range []string{"getAssets", getUsersKey, createUsersKey} {
		if endpoint, present := config.URLs[key]; present && !serviceURL(endpoint) {
			return ErrLimits
		}
	}
	if endpoint, present := config.URLs[metadataLookupKey]; present && !metadataURL(endpoint) {
		return ErrLimits
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.config = config
	c.synced = c.now()
	return nil
}
func (c *Client) endpoint(unit Unit, key string, check func(ServiceConfig) bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.synced.IsZero() || now.Before(c.synced) || now.Sub(c.synced) >= time.Duration(limits.ConfigRefreshSeconds)*time.Second || !check(c.config) {
		return "", ErrLimits
	}
	window := c.rate[unit.UID]
	if window.second != now.Unix() {
		window = rateWindow{second: now.Unix()}
	}
	if window.used >= c.config.Limits["maxRequestPerSecond"] {
		return "", ErrLimits
	}
	window.used++
	c.rate[unit.UID] = window
	return c.config.URLs[key], nil
}

func (c *Client) manage(ctx context.Context, unit Unit, key string, body ManageRequest) ([]byte, error) {
	if _, err := body.Assignments(); err != nil {
		return nil, err
	}
	endpoint, err := c.endpoint(unit, key, func(config ServiceConfig) bool {
		return len(body.Assets) <= config.Limits["maxAssets"] && len(body.SerialNumbers) <= config.Limits["maxSerialNumbers"]
	})
	if err != nil {
		return nil, errors.Join(err, ErrNotSent)
	}
	raw, _ := json.Marshal(body)
	return c.authenticated(ctx, unit, http.MethodPost, endpoint, raw)
}
func (c *Client) Associate(ctx context.Context, unit Unit, body ManageRequest) ([]byte, error) {
	return c.manage(ctx, unit, "associateAssets", body)
}
func (c *Client) Disassociate(ctx context.Context, unit Unit, body ManageRequest) ([]byte, error) {
	return c.manage(ctx, unit, "disassociateAssets", body)
}
func (c *Client) Status(ctx context.Context, unit Unit, eventID string) ([]byte, error) {
	if eventID == "" {
		return nil, ErrInvalid
	}
	endpoint, err := c.endpoint(unit, "eventStatus", func(ServiceConfig) bool { return true })
	if err != nil {
		return nil, err
	}
	return c.authenticated(ctx, unit, http.MethodGet, endpoint+"?"+url.Values{"eventId": {eventID}}.Encode(), nil)
}

// RegisterNotifications only works for an already owned unit. It does not take
// over another service's organizational unit. Secrets appear only in the
// provider request body/authorization header and never in returned diagnostics.
func (c *Client) RegisterNotifications(ctx context.Context, unit Unit, notificationURL string, authToken []byte) error {
	u, err := url.Parse(notificationURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(authToken) == 0 {
		return ErrInvalid
	}
	// Custody holds random bytes; the provider echoes a JSON/header token.
	// Use one lossless, canonical text representation at that boundary.
	encodedToken := base64.RawURLEncoding.EncodeToString(authToken)
	endpoint, err := c.endpoint(unit, "clientConfig", func(config ServiceConfig) bool {
		supported := false
		for _, kind := range config.NotificationTypes {
			if kind == "ASSET_MANAGEMENT" {
				supported = true
			}
		}
		return supported && unit.MdmInfo.valid() && len(notificationURL) <= config.Limits["maxNotificationLength"] && len(encodedToken) <= config.Limits["maxNotificationLength"] && len(unit.MdmInfo.Name) <= config.Limits["maxMdmNameLength"] && len(unit.MdmInfo.ID) <= config.Limits["maxMdmIdLength"] && len(unit.MdmInfo.Metadata) <= config.Limits["maxMdmMetadataLength"]
	})
	if err != nil {
		return err
	}
	if _, err = c.authenticated(ctx, unit, http.MethodGet, endpoint, nil); err != nil {
		return err
	}
	// Reserve a second request in the served rate budget.
	endpoint, err = c.endpoint(unit, "clientConfig", func(ServiceConfig) bool { return true })
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(struct { // #nosec G117 -- The provider requires this bearer in the authenticated HTTPS registration body; it is never persisted or logged.
		NotificationTypes []string `json:"notificationTypes"`
		NotificationURL   string   `json:"notificationUrl"`
		AuthToken         string   `json:"notificationAuthToken"`
		MdmInfo           MdmInfo  `json:"mdmInfo"`
	}{[]string{"ASSET_MANAGEMENT"}, notificationURL, encodedToken, unit.MdmInfo})
	_, err = c.authenticated(ctx, unit, http.MethodPost, endpoint, raw)
	return err
}
func (c *Client) authenticated(ctx context.Context, unit Unit, method, endpoint string, body []byte) ([]byte, error) {
	if c.tokens == nil {
		return nil, errors.Join(ErrUpstream, ErrNotSent)
	}
	token, err := c.tokens.Token(ctx, unit.ID)
	if err != nil || len(token) == 0 {
		return nil, errors.Join(ErrUpstream, ErrNotSent)
	}
	raw, err := c.request(ctx, method, endpoint, body, token, &unit)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
func (c *Client) request(ctx context.Context, method, endpoint string, body, token []byte, unit *Unit) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, ErrUpstream
	}
	if len(token) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(token))
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUpstream
	}
	defer func() { _ = response.Body.Close() }()
	// Apple documents 401 for invalid, expired or revoked tokens and 403
	// for unsupported account or token types on the configuration read.
	if method == http.MethodGet && endpoint == clientConfigURL &&
		(response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden) {
		return nil, ErrTokenRejected
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limits.ResponseBytes)+1))
	if err != nil || len(raw) > limits.ResponseBytes {
		return nil, ErrUpstream
	}
	// Apple ErrorResponse and gateway bodies have no ownership envelope. They
	// remain opaque upstream failures, never a successful action or takeover
	// assertion. An ownership envelope that is present must still match.
	if response.StatusCode != http.StatusOK {
		var envelope map[string]json.RawMessage
		if unit != nil && json.Unmarshal(raw, &envelope) == nil {
			if _, present := envelope["mdmInfo"]; present {
				if err := unit.check(raw); err != nil {
					return nil, err
				}
			}
		}
		if method == http.MethodPost && response.StatusCode >= 400 && response.StatusCode < 500 && response.StatusCode != http.StatusRequestTimeout && response.StatusCode != http.StatusTooManyRequests {
			return nil, errors.Join(ErrUpstream, ErrRejected)
		}
		return nil, ErrUpstream
	}
	if unit != nil {
		if err := unit.check(raw); err != nil {
			return nil, err
		}
	}
	return raw, nil
}
func validWebhookToken(provided, expected []byte) bool {
	return len(expected) > 0 && subtle.ConstantTimeCompare(provided, expected) == 1
}
