package applebusiness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// ListOrgDevices reads one page, with zero cursor for the first page. It uses
// Apple's opaque meta.paging.nextCursor, never the URL in links.next.
func (c *Client) ListOrgDevices(ctx context.Context, cursor PageCursor) (OrgDevicePage, error) {
	if cursor != (PageCursor{}) && (cursor.owner != c || !validCursor(cursor.value) || cursor.version == "" || cursor.scope != "") {
		return OrgDevicePage{}, ErrUntrustedReference
	}
	// Apple's listing allowlist does not include the migration attributes.
	query := url.Values{
		"fields[orgDevices]": {"serialNumber,productFamily"},
		"limit":              {strconv.Itoa(limits.PageItems)},
	}
	if cursor.HasNext() {
		query.Set("cursor", cursor.value)
	}
	var response struct {
		Data []struct {
			Type       string
			ID         OrgDeviceID
			Attributes *struct {
				SerialNumber                 string
				ProductFamily                string
				IsMDMMigrationCapable        *bool
				MDMMigrationStatus           MigrationStatus
				MDMMigrationDeadlineDateTime *time.Time
			}
		}
		Links struct{ Next string }
		Meta  struct{ Paging struct{ NextCursor string } }
	}
	version, observedAt, err := c.read(ctx, cursor.version, orgDevicesPath+"?"+query.Encode(), &response)
	if err != nil {
		return OrgDevicePage{}, err
	}
	next := response.Meta.Paging.NextCursor
	if response.Data == nil || len(response.Data) > limits.PageItems ||
		(next != "" && (!validCursor(next) || next == cursor.value)) || (response.Links.Next != "" && next == "") {
		return OrgDevicePage{}, ErrInvalidResponse
	}
	out := OrgDevicePage{Devices: make([]OrgDevice, 0, len(response.Data))}
	seen := make(map[OrgDeviceID]struct{}, len(response.Data))
	for _, resource := range response.Data {
		a := resource.Attributes
		if resource.Type != "orgDevices" || !safeSegment(string(resource.ID)) || a == nil || !validMigrationStatus(a.MDMMigrationStatus) {
			return OrgDevicePage{}, ErrInvalidResponse
		}
		if _, duplicate := seen[resource.ID]; duplicate {
			return OrgDevicePage{}, ErrInvalidResponse
		}
		seen[resource.ID] = struct{}{}
		out.Devices = append(out.Devices, OrgDevice{
			Ref: DeviceRef{id: resource.ID, owner: c, version: version}, ObservedAt: observedAt,
			SerialNumber: a.SerialNumber, ProductFamily: a.ProductFamily, MigrationCapable: a.IsMDMMigrationCapable,
			MigrationStatus: a.MDMMigrationStatus, MigrationDeadline: a.MDMMigrationDeadlineDateTime,
		})
	}
	if next != "" {
		out.Next = PageCursor{value: next, owner: c, version: version}
	}
	return out, nil
}

// ReadActivationLock reads Apple's lock observation for a reference obtained
// from this client. Apple documents isLocked as optional; omission is unknown,
// never evidence of an unlocked device.
func (c *Client) ReadActivationLock(ctx context.Context, device DeviceRef) (ActivationLockObservation, error) {
	if !c.owns(device) {
		return ActivationLockObservation{}, ErrUntrustedReference
	}
	var response struct {
		Data struct {
			Type       string
			ID         OrgDeviceID
			Attributes struct {
				IsLocked *bool
				LockType ActivationLockType
			}
		}
	}
	_, observedAt, err := c.read(ctx, device.version, orgDevicesPath+"/"+string(device.id)+"/activationLockStatus", &response)
	if err != nil {
		return ActivationLockObservation{}, err
	}
	a := response.Data.Attributes
	if response.Data.Type != "activationLockStatus" || response.Data.ID != device.id || !validLockType(a.IsLocked, a.LockType) {
		return ActivationLockObservation{}, resourceError{ErrInvalidResponse}
	}
	return ActivationLockObservation{Device: device, Locked: a.IsLocked, LockType: a.LockType, ObservedAt: observedAt}, nil
}

// ReadAssignedServer reads linkage to the device management service. A zero ID
// means an explicit null linkage, not proof of absent enrolment.
func (c *Client) ReadAssignedServer(ctx context.Context, device DeviceRef) (MDMServerID, error) {
	if !c.owns(device) {
		return "", ErrUntrustedReference
	}
	var response struct{ Data json.RawMessage }
	_, _, err := c.read(ctx, device.version, orgDevicesPath+"/"+string(device.id)+"/relationships/assignedServer", &response)
	if err != nil {
		return "", err
	}
	if bytes.Equal(response.Data, []byte("null")) {
		return "", nil
	}
	var link struct {
		Type string
		ID   MDMServerID
	}
	if json.Unmarshal(response.Data, &link) != nil || link.Type != "mdmServers" || !safeSegment(string(link.ID)) {
		return "", ErrInvalidResponse
	}
	return link.ID, nil
}

func (c *Client) owns(device DeviceRef) bool {
	return device.owner == c && device.version != "" && safeSegment(string(device.id))
}

// resourceError marks a failure that a signed resource request itself
// produced, after the token stage: read wraps every failure of the resource
// request, and the single-device readers also wrap a response they refuse.
// Only such a failure can say anything about a device. It still matches the
// error it carries for callers.
type resourceError struct{ err error }

func (e resourceError) Error() string { return e.err.Error() }
func (e resourceError) Unwrap() error { return e.err }

func (c *Client) read(ctx context.Context, version, pathAndQuery string, dest any) (string, time.Time, error) {
	token, err := c.token(ctx, version)
	if err != nil {
		return "", time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, businessOrigin+pathAndQuery, nil)
	if err != nil {
		return "", time.Time{}, ErrInvalidInput
	}
	req.Header.Set("Authorization", "Bearer "+token.value)
	if err := c.requestJSON(req, limits.DeviceResponseBytes, dest); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			// Mark only the token used for this request, not a newer exchange.
			token.rejected.Store(true)
		}
		return "", time.Time{}, resourceError{err}
	}
	observedAt := c.now().UTC()
	if err := c.checkCurrent(ctx, token.version); err != nil {
		return "", time.Time{}, err
	}
	return token.version, observedAt, nil
}

func safeSegment(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > limits.ResourceIDBytes {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !asciiAlnum(b) && b != '.' && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func asciiAlnum(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9')
}

func validCursor(s string) bool {
	if len(s) == 0 || len(s) > limits.CursorBytes {
		return false
	}
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func validMigrationStatus(status MigrationStatus) bool {
	switch status {
	case "", MigrationRequested, MigrationStarted, MigrationSuccess, MigrationFailed:
		return true
	default:
		return false
	}
}

func validLockType(locked *bool, typ ActivationLockType) bool {
	if typ == "" {
		return true
	}
	if locked == nil {
		return false
	}
	switch typ {
	case ActivationLockNone:
		return !*locked
	case ActivationLockMDM, ActivationLockUser:
		return *locked
	default:
		return false
	}
}
