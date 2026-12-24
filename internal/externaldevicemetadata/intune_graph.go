package externaldevicemetadata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	managedDevicesSelect     = "id,deviceName,serialNumber,model,operatingSystem,osVersion,managedDeviceOwnerType,complianceState,enrolledDateTime,lastSyncDateTime,deviceEnrollmentType,azureADDeviceId,deviceRegistrationState"
	managedDevicesFilter     = "operatingSystem eq 'macOS'"
	graphScope               = "https://graph.microsoft.com/.default"
	maxProviderResponseBytes = 8 << 20
	maxManagedDevicePages    = 256
	maxGroupPages            = 128
	maxManagedDevices        = 100000
	maxMembershipDevices     = 512
)

// SecretResolver is intentionally narrower than a generic secret store.  It
// resolves an opaque, versioned custody coordinate only when a sync runs.
type SecretResolver interface {
	Resolve(context.Context, string, int64) (string, error)
}

type IntuneGraphConfig struct {
	ProviderConfigurationID uuid.UUID
	TenantID                uuid.UUID
	ClientID                uuid.UUID
	SecretReference         string
	SecretVersion           int64
	HTTPClient              *http.Client
	TokenEndpoint           string
	GraphEndpoint           string
	CollectGroupMembership  bool
}

// MicrosoftIntuneGraphProvider is the first runtime provider.  It has no
// mutation methods: Inventory only performs the app-only token POST and the
// allowlisted Graph GET requests.
type MicrosoftIntuneGraphProvider struct {
	config   IntuneGraphConfig
	secret   SecretResolver
	client   *http.Client
	tokenURL *url.URL
	graphURL *url.URL
}

// NewMicrosoftIntuneGraphProvider validates the fixed endpoint allowlist and
// returns the first provider implementation. Tests can replace HTTPClient's
// transport while requests still target the fixed Microsoft hosts and paths.
func NewMicrosoftIntuneGraphProvider(config IntuneGraphConfig, secret SecretResolver) (*MicrosoftIntuneGraphProvider, error) {
	if config.ProviderConfigurationID == uuid.Nil || config.TenantID == uuid.Nil || config.ClientID == uuid.Nil || config.SecretReference == "" || config.SecretVersion <= 0 || secret == nil {
		return nil, ErrInvalidInput
	}
	tokenEndpoint := config.TokenEndpoint
	if tokenEndpoint == "" {
		tokenEndpoint = "https://login.microsoftonline.com/" + config.TenantID.String() + "/oauth2/v2.0/token"
	}
	graphEndpoint := config.GraphEndpoint
	if graphEndpoint == "" {
		graphEndpoint = "https://graph.microsoft.com/v1.0"
	}
	tokenURL, err := parseHTTPSURL(tokenEndpoint)
	if err != nil {
		return nil, err
	}
	graphURL, err := parseHTTPSURL(graphEndpoint)
	if err != nil {
		return nil, err
	}
	if tokenURL.RawQuery != "" || tokenURL.Fragment != "" || graphURL.RawQuery != "" || graphURL.Fragment != "" || graphURL.Path == "/" {
		return nil, ErrInvalidInput
	}
	wantTokenPath := "/" + config.TenantID.String() + "/oauth2/v2.0/token"
	if tokenURL.Host != "login.microsoftonline.com" || tokenURL.Path != wantTokenPath || graphURL.Host != "graph.microsoft.com" || graphURL.Path != "/v1.0" {
		return nil, ErrInvalidInput
	}
	client := config.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	clientCopy := *client
	clientCopy.Transport = obs.OutboundTransport(clientCopy.Transport)
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &clientCopy
	return &MicrosoftIntuneGraphProvider{config: config, secret: secret, client: client, tokenURL: tokenURL, graphURL: graphURL}, nil
}

// NewIntuneGraphProvider is the short constructor retained for composition
// sites that name the provider by its product integration rather than its
// full type name.
func NewIntuneGraphProvider(config IntuneGraphConfig, secret SecretResolver) (*MicrosoftIntuneGraphProvider, error) {
	return NewMicrosoftIntuneGraphProvider(config, secret)
}

func (provider *MicrosoftIntuneGraphProvider) Kind() string {
	if provider == nil {
		return ""
	}
	return ProviderKindMicrosoftIntuneGraph
}

func (provider *MicrosoftIntuneGraphProvider) Inventory(ctx context.Context, snapshotID, syncRunID uuid.UUID, retrievedAt time.Time) ([]ExternalDeviceRecord, error) {
	if provider == nil || ctx == nil || snapshotID == uuid.Nil || syncRunID == uuid.Nil || retrievedAt.IsZero() {
		return nil, ErrUnavailable
	}
	secret, err := provider.secret.Resolve(ctx, provider.config.SecretReference, provider.config.SecretVersion)
	if err != nil || secret == "" {
		return nil, ErrConnectionMaterialUnavailable
	}
	accessToken, err := provider.acquireToken(ctx, secret)
	if err != nil {
		return nil, err
	}
	devices, err := provider.readManagedDevices(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	if provider.config.CollectGroupMembership && len(devices) > maxMembershipDevices {
		return nil, ErrUnavailable
	}
	records := make([]ExternalDeviceRecord, 0, len(devices))
	seen := make(map[string]struct{}, len(devices))
	for _, device := range devices {
		if _, exists := seen[device.ID]; exists {
			return nil, ErrInvalidInput
		}
		seen[device.ID] = struct{}{}
		groupState := GroupMembershipNotCollected
		var groupIDs []string
		if provider.config.CollectGroupMembership {
			if device.AzureADDeviceID == nil || strings.TrimSpace(*device.AzureADDeviceID) == "" {
				groupState = GroupMembershipUnavailable
			} else {
				groupIDs, err = provider.readTransitiveGroups(ctx, accessToken, *device.AzureADDeviceID)
				if err != nil {
					return nil, err
				}
				groupState = GroupMembershipCollected
			}
		}
		record, err := NormalizeManagedDevice(provider.config.ProviderConfigurationID, snapshotID, syncRunID, provider.Kind(), retrievedAt, device, groupState, groupIDs)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

type managedDevicePage struct {
	Value    []GraphManagedDevice `json:"value"`
	NextLink string               `json:"@odata.nextLink"`
}

type groupPage struct {
	Value    []graphGroup `json:"value"`
	NextLink string       `json:"@odata.nextLink"`
}

type graphGroup struct {
	ID string `json:"id"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

func (provider *MicrosoftIntuneGraphProvider) acquireToken(ctx context.Context, secret string) (string, error) {
	form := url.Values{}
	form.Set("client_id", provider.config.ClientID.String())
	form.Set("client_secret", secret)
	form.Set("scope", graphScope)
	form.Set("grant_type", "client_credentials")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, provider.tokenURL.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := provider.client.Do(request)
	if err != nil {
		return "", ErrUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return "", graphFailure(response.StatusCode, true)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponseBytes+1))
	if err != nil || len(body) > maxProviderResponseBytes {
		return "", ErrUnavailable
	}
	var token tokenResponse
	if err := json.Unmarshal(body, &token); err != nil || token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") {
		return "", ErrUnavailable
	}
	return token.AccessToken, nil
}

func (provider *MicrosoftIntuneGraphProvider) readManagedDevices(ctx context.Context, accessToken string) ([]GraphManagedDevice, error) {
	basePath := joinURLPath(provider.graphURL.Path, "deviceManagement", "managedDevices")
	query := url.Values{}
	query.Set("$filter", managedDevicesFilter)
	query.Set("$select", managedDevicesSelect)
	query.Set("$top", "100")
	requestURL, err := provider.graphURLForPath(basePath, query)
	if err != nil {
		return nil, ErrUnavailable
	}
	devices := make([]GraphManagedDevice, 0)
	for page := 0; page < maxManagedDevicePages; page++ {
		var response managedDevicePage
		next, err := provider.getJSON(ctx, accessToken, requestURL, &response)
		if err != nil {
			return nil, err
		}
		devices = append(devices, response.Value...)
		if len(devices) > maxManagedDevices {
			return nil, ErrUnavailable
		}
		if next == "" {
			return devices, nil
		}
		requestURL, err = provider.validatePaginationURL(next, basePath)
		if err != nil {
			return nil, err
		}
	}
	return nil, ErrUnavailable
}

func (provider *MicrosoftIntuneGraphProvider) readTransitiveGroups(ctx context.Context, accessToken, entraDeviceID string) ([]string, error) {
	parsed, err := uuid.Parse(strings.TrimSpace(entraDeviceID))
	if err != nil {
		return nil, ErrInvalidInput
	}
	deviceKey := "devices(deviceId='" + parsed.String() + "')/transitiveMemberOf/microsoft.graph.group"
	basePath := joinURLPath(provider.graphURL.Path, deviceKey)
	query := url.Values{}
	query.Set("$select", "id")
	requestURL, err := provider.graphURLForPath(basePath, query)
	if err != nil {
		return nil, ErrUnavailable
	}
	groups := make([]string, 0)
	for page := 0; page < maxGroupPages; page++ {
		var response groupPage
		next, err := provider.getJSON(ctx, accessToken, requestURL, &response)
		if err != nil {
			return nil, err
		}
		for _, group := range response.Value {
			parsedGroup, parseErr := uuid.Parse(strings.TrimSpace(group.ID))
			if parseErr != nil {
				return nil, ErrInvalidInput
			}
			groups = append(groups, parsedGroup.String())
		}
		if next == "" {
			return normalizeGroupIDs(groups)
		}
		requestURL, err = provider.validatePaginationURL(next, basePath)
		if err != nil {
			return nil, err
		}
	}
	return nil, ErrUnavailable
}

func (provider *MicrosoftIntuneGraphProvider) getJSON(ctx context.Context, accessToken string, requestURL *url.URL, target any) (string, error) {
	if requestURL == nil || requestURL.Scheme != "https" || accessToken == "" {
		return "", ErrUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return "", ErrUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/json")
	response, err := provider.client.Do(request)
	if err != nil {
		return "", ErrUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return "", graphFailure(response.StatusCode, false)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponseBytes+1))
	if err != nil || len(body) > maxProviderResponseBytes {
		return "", ErrUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(target); err != nil {
		return "", ErrInvalidInput
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", ErrInvalidInput
	}
	return extractNextLink(target), nil
}

func extractNextLink(value any) string {
	switch page := value.(type) {
	case *managedDevicePage:
		return page.NextLink
	case *groupPage:
		return page.NextLink
	default:
		return ""
	}
}

func (provider *MicrosoftIntuneGraphProvider) graphURLForPath(requestPath string, query url.Values) (*url.URL, error) {
	if provider == nil || provider.graphURL == nil || requestPath == "" || !strings.HasPrefix(requestPath, provider.graphURL.Path) {
		return nil, ErrInvalidInput
	}
	result := *provider.graphURL
	result.Path = requestPath
	result.RawPath = ""
	result.RawQuery = query.Encode()
	result.Fragment = ""
	return &result, nil
}

func (provider *MicrosoftIntuneGraphProvider) validatePaginationURL(raw, expectedPath string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != provider.graphURL.Scheme || parsed.Host != provider.graphURL.Host || parsed.User != nil || parsed.Fragment != "" || parsed.RawPath != "" || parsed.Path != expectedPath || parsed.RawQuery == "" {
		return nil, ErrUnavailable
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(query["$skiptoken"]) != 1 || query.Get("$skiptoken") == "" {
		return nil, ErrUnavailable
	}
	managedDevicesPath := joinURLPath(provider.graphURL.Path, "deviceManagement", "managedDevices")
	for key, values := range query {
		valid := false
		switch key {
		case "$skiptoken":
			valid = len(values) == 1 && values[0] != ""
		case "$filter":
			valid = expectedPath == managedDevicesPath && len(values) == 1 && values[0] == managedDevicesFilter
		case "$select":
			valid = len(values) == 1 && ((expectedPath == managedDevicesPath && values[0] == managedDevicesSelect) || (strings.HasSuffix(expectedPath, "/transitiveMemberOf/microsoft.graph.group") && values[0] == "id"))
		case "$top":
			valid = expectedPath == managedDevicesPath && len(values) == 1 && values[0] == "100"
		}
		if !valid {
			return nil, ErrUnavailable
		}
	}
	return parsed, nil
}

func parseHTTPSURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, ErrInvalidInput
	}
	return parsed, nil
}

func joinURLPath(base string, pieces ...string) string {
	values := append([]string{base}, pieces...)
	joined := path.Join(values...)
	if !strings.HasPrefix(joined, "/") {
		joined = "/" + joined
	}
	return joined
}

// NewRuntimeProviderRegistry registers Intune/Graph as the first provider.
func NewRuntimeProviderRegistry(config IntuneGraphConfig, secret SecretResolver) (*Registry, error) {
	provider, err := NewMicrosoftIntuneGraphProvider(config, secret)
	if err != nil {
		return nil, err
	}
	return NewRegistry(provider)
}

var _ Provider = (*MicrosoftIntuneGraphProvider)(nil)
