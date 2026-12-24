package applebusiness

import (
	"context"
	"net/url"
	"strconv"
	"time"
)

const serverDevicesPathPrefix = "/v1/mdmServers/"

// ServerDevicePage is one bounded page of the org devices Apple links to one
// device management service. It is the instance's own device linkage, not a
// serial match.
type ServerDevicePage struct {
	Devices []DeviceRef
	Next    PageCursor
}

// ListServerDevices reads one page of the server's device relationship, with
// a zero cursor for the first page. A cursor from the organisation listing,
// another server or another client is refused.
func (c *Client) ListServerDevices(ctx context.Context, server MDMServerID, cursor PageCursor) (ServerDevicePage, error) {
	if !safeSegment(string(server)) {
		return ServerDevicePage{}, ErrInvalidInput
	}
	scope := "server:" + string(server)
	if cursor != (PageCursor{}) && (cursor.owner != c || !validCursor(cursor.value) || cursor.version == "" || cursor.scope != scope) {
		return ServerDevicePage{}, ErrUntrustedReference
	}
	query := url.Values{"limit": {strconv.Itoa(limits.ServerDevicePageItems)}}
	if cursor.HasNext() {
		query.Set("cursor", cursor.value)
	}
	var response struct {
		Data []struct {
			Type string
			ID   OrgDeviceID
		}
		Links struct{ Next string }
		Meta  struct{ Paging struct{ NextCursor string } }
	}
	version, _, err := c.read(ctx, cursor.version, serverDevicesPathPrefix+string(server)+"/relationships/devices?"+query.Encode(), &response)
	if err != nil {
		return ServerDevicePage{}, err
	}
	next := response.Meta.Paging.NextCursor
	if response.Data == nil || len(response.Data) > limits.ServerDevicePageItems ||
		(next != "" && (!validCursor(next) || next == cursor.value)) || (response.Links.Next != "" && next == "") {
		return ServerDevicePage{}, ErrInvalidResponse
	}
	out := ServerDevicePage{Devices: make([]DeviceRef, 0, len(response.Data))}
	seen := make(map[OrgDeviceID]struct{}, len(response.Data))
	for _, linkage := range response.Data {
		if linkage.Type != "orgDevices" || !safeSegment(string(linkage.ID)) {
			return ServerDevicePage{}, ErrInvalidResponse
		}
		if _, duplicate := seen[linkage.ID]; duplicate {
			return ServerDevicePage{}, ErrInvalidResponse
		}
		seen[linkage.ID] = struct{}{}
		out.Devices = append(out.Devices, DeviceRef{id: linkage.ID, owner: c, version: version})
	}
	if next != "" {
		out.Next = PageCursor{value: next, owner: c, version: version, scope: scope}
	}
	return out, nil
}

// ReadOrgDevice reads one device without a field allowlist, so the migration
// attributes Apple documents on the device resource arrive when Apple sends
// them. An omitted attribute stays unknown (nil or empty), never false.
func (c *Client) ReadOrgDevice(ctx context.Context, device DeviceRef) (OrgDevice, error) {
	if !c.owns(device) {
		return OrgDevice{}, ErrUntrustedReference
	}
	var response struct {
		Data struct {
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
	}
	_, observedAt, err := c.read(ctx, device.version, orgDevicesPath+"/"+string(device.id), &response)
	if err != nil {
		return OrgDevice{}, err
	}
	a := response.Data.Attributes
	if response.Data.Type != "orgDevices" || response.Data.ID != device.id || a == nil || !validMigrationStatus(a.MDMMigrationStatus) {
		return OrgDevice{}, resourceError{ErrInvalidResponse}
	}
	return OrgDevice{
		Ref: device, ObservedAt: observedAt, SerialNumber: a.SerialNumber, ProductFamily: a.ProductFamily,
		MigrationCapable: a.IsMDMMigrationCapable, MigrationStatus: a.MDMMigrationStatus, MigrationDeadline: a.MDMMigrationDeadlineDateTime,
	}, nil
}
