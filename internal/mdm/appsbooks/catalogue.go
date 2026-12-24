package appsbooks

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AssetDetails contains only source observations, not enriched metadata or
// installation authority. Nil counts/flags mean unknown, never zero/false.
type AssetDetails struct {
	AdamID             string   `json:"adamId"`
	PricingParam       string   `json:"pricingParam"`
	ProductType        string   `json:"productType"`
	DeviceAssignable   *bool    `json:"deviceAssignable"`
	Revocable          *bool    `json:"revocable"`
	SupportedPlatforms []string `json:"supportedPlatforms"`
	AssignedCount      *int32   `json:"assignedCount"`
}

func (a AssetDetails) IOSQualified() bool {
	if a.ProductType != "App" {
		return false
	}
	for _, platform := range a.SupportedPlatforms {
		if platform == "iOS" {
			return true
		}
	}
	return false
}

type FiniteAsset struct {
	AssetDetails
	AvailableCount *int32 `json:"availableCount"`
	TotalCount     *int32 `json:"totalCount"`
	RetiredCount   *int32 `json:"retiredCount"`
}

type AssetsPageRequest struct {
	PageIndex int32
	Unlimited bool
}

// AssetsPage is one page, not a complete snapshot. A future collector must
// require one version across pages and impose finite traversal budgets.
type AssetsPage struct {
	UnitID           string
	LibraryUID       string
	RecordedAt       time.Time
	Request          AssetsPageRequest
	CurrentPageIndex int32
	NextPageIndex    *int32
	TotalPages       int32
	Size             int32
	VersionID        string
	Assets           []FiniteAsset
	UnlimitedAssets  []AssetDetails
}

// GetAssets observes exactly one page through the existing owned, bounded
// client boundary. No token, token expiration, MDM metadata or raw body escapes.
func (c *Client) GetAssets(ctx context.Context, unit Unit, page AssetsPageRequest) (*AssetsPage, error) {
	if page.PageIndex < 0 || unit.ID == "" || unit.UID == "" || !unit.MdmInfo.valid() {
		return nil, ErrInvalid
	}
	endpoint, err := c.endpoint(unit, "getAssets", func(config ServiceConfig) bool { return serviceURL(config.URLs["getAssets"]) })
	if err != nil {
		return nil, err
	}
	query := url.Values{"pageIndex": {strconv.FormatInt(int64(page.PageIndex), 10)}, "unlimited": {strconv.FormatBool(page.Unlimited)}}
	raw, err := c.authenticated(ctx, unit, http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	// encoding/json accepts duplicate and case-insensitive field names. Refuse
	// ambiguous input before decoding any ownership or observation fields.
	if !catalogueUniqueJSON(raw) {
		return nil, ErrUpstream
	}
	var wire struct {
		Assets          json.RawMessage `json:"assets"`
		UnlimitedAssets json.RawMessage `json:"unlimitedAssets"`
		Current         *int32          `json:"currentPageIndex"`
		Next            *int32          `json:"nextPageIndex"`
		Total           *int32          `json:"totalPages"`
		Size            *int32          `json:"size"`
		Version         string          `json:"versionId"`
	}
	if json.Unmarshal(raw, &wire) != nil || wire.Current == nil || wire.Total == nil || wire.Size == nil || *wire.Current != page.PageIndex || *wire.Total < 0 || *wire.Size < 0 || wire.Version == "" {
		return nil, ErrUpstream
	}
	if (*wire.Total == 0 && (*wire.Current != 0 || *wire.Size != 0)) || (*wire.Total > 0 && *wire.Current >= *wire.Total) || (wire.Next != nil && (*wire.Next <= *wire.Current || *wire.Next >= *wire.Total)) {
		return nil, ErrUpstream
	}
	out := &AssetsPage{UnitID: unit.ID, LibraryUID: unit.UID, Request: page, CurrentPageIndex: *wire.Current, NextPageIndex: wire.Next, TotalPages: *wire.Total, Size: *wire.Size, VersionID: wire.Version}
	selected, other := wire.Assets, wire.UnlimitedAssets
	if page.Unlimited {
		selected, other = wire.UnlimitedAssets, wire.Assets
	}
	var rows []json.RawMessage
	var others []json.RawMessage
	if len(selected) == 0 || bytes.Equal(bytes.TrimSpace(selected), []byte("null")) || json.Unmarshal(selected, &rows) != nil || (len(other) > 0 && json.Unmarshal(other, &others) != nil) || len(others) != 0 || int64(len(rows)) != int64(out.Size) {
		return nil, ErrUpstream
	}
	seen := map[Asset]bool{}
	for _, row := range rows {
		var asset FiniteAsset
		if json.Unmarshal(row, &asset) != nil || asset.AdamID == "" || asset.PricingParam == "" {
			return nil, ErrUpstream
		}
		key := Asset{asset.AdamID, asset.PricingParam}
		if seen[key] {
			return nil, ErrUpstream
		}
		seen[key] = true
		for _, count := range []*int32{asset.AssignedCount, asset.AvailableCount, asset.TotalCount, asset.RetiredCount} {
			if count != nil && *count < 0 {
				return nil, ErrUpstream
			}
		}
		if page.Unlimited {
			var fields map[string]json.RawMessage
			if json.Unmarshal(row, &fields) != nil {
				return nil, ErrUpstream
			}
			for field := range fields {
				switch strings.ToLower(field) {
				case "availablecount", "totalcount", "retiredcount":
					return nil, ErrUpstream
				}
			}
			out.UnlimitedAssets = append(out.UnlimitedAssets, asset.AssetDetails)
		} else {
			out.Assets = append(out.Assets, asset)
		}
	}
	out.RecordedAt = c.now()
	return out, nil
}

// Iterative token walk avoids adding recursive stack growth to bounded bodies.
func catalogueUniqueJSON(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		keys map[string]bool
		key  bool
	}
	var stack []frame
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return len(stack) == 0
		}
		if err != nil {
			return false
		}
		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.keys != nil && top.key && token != json.Delim('}') {
				key, ok := token.(string)
				if !ok {
					return false
				}
				key = strings.ToLower(key)
				if top.keys[key] {
					return false
				}
				top.keys[key] = true
				top.key = false
				continue
			}
			if top.keys != nil {
				top.key = true
			}
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, frame{keys: map[string]bool{}, key: true})
			case '[':
				stack = append(stack, frame{})
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				stack = stack[:len(stack)-1]
			}
		}
	}
}
