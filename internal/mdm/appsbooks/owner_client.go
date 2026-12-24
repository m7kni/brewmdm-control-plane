package appsbooks

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const clientConfigURL = "https://vpp.itunes.apple.com/mdm/v2/client/config"

type locationContext struct {
	UID           string
	Name          string
	MdmInfo       *MdmInfo
	Notifications bool
	ExpiresAt     time.Time
}

func (c *Client) readLocation(ctx context.Context, token []byte) (locationContext, error) {
	if len(token) == 0 {
		return locationContext{}, ErrInvalid
	}
	raw, err := c.request(ctx, http.MethodGet, clientConfigURL, nil, token, nil)
	if err != nil {
		return locationContext{}, err
	}
	defer clear(raw)
	return decodeLocationContext(raw)
}

func decodeLocationContext(raw []byte) (locationContext, error) {
	var wire struct {
		UID              string   `json:"uId"`
		Name             string   `json:"locationName"`
		MdmInfo          *MdmInfo `json:"mdmInfo"`
		Notification     string   `json:"notificationUrl"`
		NotificationAuth string   `json:"notificationAuthToken"`
		Subscriptions    []string `json:"subscribedNotificationTypes"`
		Expiry           string   `json:"tokenExpirationDate"`
	}
	if !catalogueUniqueJSON(raw) || json.Unmarshal(raw, &wire) != nil || wire.UID == "" || (wire.MdmInfo != nil && !wire.MdmInfo.valid()) {
		return locationContext{}, ErrUpstream
	}
	expiry, err := appleExpiry(wire.Expiry)
	if err != nil {
		return locationContext{}, ErrUpstream
	}
	return locationContext{
		UID: wire.UID, Name: wire.Name, MdmInfo: wire.MdmInfo, ExpiresAt: expiry,
		Notifications: wire.Notification != "" || wire.NotificationAuth != "" || len(wire.Subscriptions) != 0,
	}, nil
}

func appleExpiry(value string) (time.Time, error) {
	if date, err := time.Parse(time.RFC3339, value); err == nil {
		return date.UTC(), nil
	}
	date, err := time.Parse("2006-01-02T15:04:05-0700", value)
	return date.UTC(), err
}

func (c *Client) claimLocation(ctx context.Context, token []byte, unit Unit, current locationContext, authorize func(bool) error) (locationContext, error) {
	alreadyOwned, err := c.checkLocationClaim(current, unit)
	if err != nil {
		return current, err
	}
	if alreadyOwned {
		return current, authorize(false)
	}
	if err = c.SyncConfig(ctx); err != nil {
		return locationContext{}, err
	}
	endpoint, err := c.endpoint(unit, "clientConfig", func(config ServiceConfig) bool {
		return config.URLs["clientConfig"] == clientConfigURL &&
			len(unit.MdmInfo.ID) <= config.Limits["maxMdmIdLength"] &&
			len(unit.MdmInfo.Name) <= config.Limits["maxMdmNameLength"] &&
			len(unit.MdmInfo.Metadata) <= config.Limits["maxMdmMetadataLength"]
	})
	if err != nil {
		return locationContext{}, err
	}
	// Recheck the provider immediately before an explicit first claim. Apple
	// offers no conditional write, so callers must require an exclusive unit.
	current, err = c.readLocation(ctx, token)
	if err != nil {
		return locationContext{}, err
	}
	alreadyOwned, err = c.checkLocationClaim(current, unit)
	if err != nil {
		return current, err
	}
	if err = authorize(!alreadyOwned); err != nil {
		return locationContext{}, err
	}
	if alreadyOwned {
		return current, nil
	}
	request, err := json.Marshal(struct {
		MdmInfo MdmInfo `json:"mdmInfo"`
	}{unit.MdmInfo})
	if err != nil {
		return locationContext{}, ErrInvalid
	}
	raw, err := c.request(ctx, http.MethodPost, endpoint, request, token, &unit)
	clear(raw)
	if err != nil {
		// An uncertain POST is never retried automatically. The same setup
		// intent can verify the exact deterministic claim in a later request.
		return locationContext{}, err
	}
	current, err = c.readLocation(ctx, token)
	if err != nil {
		return locationContext{}, err
	}
	if owned, err := c.checkLocationClaim(current, unit); err != nil || !owned {
		return locationContext{}, ErrOwnership
	}
	return current, nil
}

func (c *Client) checkLocationClaim(current locationContext, unit Unit) (bool, error) {
	if current.UID != unit.UID || !current.ExpiresAt.After(c.now()) {
		return false, ErrOwnership
	}
	if current.MdmInfo != nil {
		if *current.MdmInfo != unit.MdmInfo {
			return false, ErrOwnership
		}
		return true, nil
	}
	if current.Notifications {
		return false, ErrOwnership
	}
	return false, nil
}
