package appsbooks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// metadataLookupKey is the service-config URL Apple serves for app and book
// metadata. Apple documents it as the content metadata lookup, a store call that
// returns each asset's bundleId. It is not part of the authenticated Apps and
// Books API: no token is sent and no library identity is claimed.
// https://developer.apple.com/documentation/devicemanagement/getting-app-and-book-information-legacy
const (
	metadataLookupKey  = "contentMetadataLookup"
	metadataHost       = "uclient-api.itunes.apple.com"
	metadataPathPrefix = "/WebObjects/MZStorePlatform.woa/"
	maxBundleBytes     = 155
	maxStoreTextBytes  = 256
	maxAdamIDDigits    = 20
)

// ErrMetadataUnavailable means Apple's lookup answered but had no verifiable
// entry for the asset (an unknown app, or a custom app the unauthenticated
// lookup cannot see), or the service config names no lookup URL. The asset
// keeps no bundle identifier.
var ErrMetadataUnavailable = errors.New("apps and books content metadata unavailable")

func metadataURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host == metadataHost && u.User == nil && u.Fragment == "" && strings.HasPrefix(u.Path, metadataPathPrefix)
}

// ContentMetadata is what a verified lookup returns for one asset.
type ContentMetadata struct {
	AdamID   string
	BundleID string
	Name     string
	Kind     string
}

func validAdamID(value string) bool {
	if value == "" || len(value) > maxAdamIDDigits {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (c *Client) metadataEndpoint() (*url.URL, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.synced.IsZero() || now.Before(c.synced) || now.Sub(c.synced) >= time.Duration(limits.ConfigRefreshSeconds)*time.Second {
		return nil, ErrLimits
	}
	raw, present := c.config.URLs[metadataLookupKey]
	if !present {
		return nil, ErrMetadataUnavailable
	}
	if !metadataURL(raw) {
		return nil, ErrLimits
	}
	return url.Parse(raw)
}

// LookupContentMetadata asks Apple's content metadata lookup for one asset. A
// bundle identifier is verified only when Apple's entry is keyed by, and names,
// the requested adamId and carries a well-formed bundleId. Anything else is an
// error, never a guess: a wrong bundle identifier would aim removal at another app.
func (c *Client) LookupContentMetadata(ctx context.Context, adamID string) (ContentMetadata, error) {
	if !validAdamID(adamID) {
		return ContentMetadata{}, ErrInvalid
	}
	endpoint, err := c.metadataEndpoint()
	if err != nil {
		return ContentMetadata{}, err
	}
	query := endpoint.Query()
	if query.Get("version") == "" {
		query.Set("version", "2")
	}
	query.Set("id", adamID)
	query.Set("p", "mdm-lockup")
	query.Set("caller", "MDM")
	query.Set("platform", "enterprisestore")
	query.Set("cc", "us")
	query.Set("l", "en")
	endpoint.RawQuery = query.Encode()
	raw, err := c.request(ctx, http.MethodGet, endpoint.String(), nil, nil, nil)
	if err != nil {
		return ContentMetadata{}, err
	}
	if !catalogueUniqueJSON(raw) {
		return ContentMetadata{}, ErrUpstream
	}
	var wire struct {
		Results map[string]struct {
			ID       json.Number `json:"id"`
			BundleID string      `json:"bundleId"`
			Name     string      `json:"name"`
			Kind     string      `json:"kind"`
		} `json:"results"`
	}
	if json.Unmarshal(raw, &wire) != nil || wire.Results == nil {
		return ContentMetadata{}, ErrUpstream
	}
	entry, found := wire.Results[adamID]
	if !found {
		return ContentMetadata{}, ErrMetadataUnavailable
	}
	if entry.ID != "" && entry.ID.String() != adamID {
		return ContentMetadata{}, ErrUpstream
	}
	if len(entry.BundleID) > maxBundleBytes || !removalBundle.MatchString(entry.BundleID) || len(entry.Name) > maxStoreTextBytes || len(entry.Kind) > maxStoreTextBytes {
		return ContentMetadata{}, ErrUpstream
	}
	return ContentMetadata{AdamID: adamID, BundleID: entry.BundleID, Name: entry.Name, Kind: entry.Kind}, nil
}
