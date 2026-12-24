package ade

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"time"

	"golang.org/x/text/language"
)

func decodePage(raw []byte, incremental bool) (DevicePage, error) {
	obj, err := object(raw)
	if err != nil {
		return DevicePage{}, err
	}
	var p DevicePage
	if json.Unmarshal(obj["cursor"], &p.cursor) != nil || !cursorValid(p.cursor) || json.Unmarshal(obj["more_to_follow"], &p.moreToFollow) != nil || string(obj["more_to_follow"]) == "null" {
		return DevicePage{}, io.ErrUnexpectedEOF
	}
	var until string
	if json.Unmarshal(obj["fetched_until"], &until) != nil {
		return DevicePage{}, io.ErrUnexpectedEOF
	}
	p.fetchedUntil, err = timestamp(until)
	if err != nil {
		return DevicePage{}, err
	}
	var records []json.RawMessage
	if json.Unmarshal(obj["devices"], &records) != nil || string(obj["devices"]) == "null" || len(records) > 1000 {
		return DevicePage{}, io.ErrUnexpectedEOF
	}
	p.devices = make([]Device, 0, len(records))
	for _, record := range records {
		fields, err := object(record)
		if err != nil {
			return DevicePage{}, err
		}
		var d Device
		if json.Unmarshal(record, &d) != nil || !printable(d.SerialNumber, 127) {
			return DevicePage{}, io.ErrUnexpectedEOF
		}
		for key, limit := range map[string]int{"device_family": 32, "model": 255, "os": 64, "profile_uuid": 255} {
			if v, ok := fields[key]; ok && string(v) != "null" {
				var s string
				if json.Unmarshal(v, &s) != nil || !printable(s, limit) {
					return DevicePage{}, io.ErrUnexpectedEOF
				}
			}
		}
		for _, key := range []string{"device_assigned_date", "op_date", "profile_assign_time", "profile_push_time", "mdm_migration_deadline"} {
			if v, ok := fields[key]; ok && string(v) != "null" {
				var s string
				if json.Unmarshal(v, &s) != nil {
					return DevicePage{}, io.ErrUnexpectedEOF
				}
				if _, err := timestamp(s); err != nil {
					return DevicePage{}, err
				}
			}
		}
		if d.OpType != nil && *d.OpType != "added" && *d.OpType != "modified" && *d.OpType != "deleted" {
			return DevicePage{}, io.ErrUnexpectedEOF
		}
		if incremental && (d.OpType == nil || d.OpDate == nil) {
			return DevicePage{}, io.ErrUnexpectedEOF
		}
		if d.ProfileStatus != nil && *d.ProfileStatus != "empty" && *d.ProfileStatus != "assigned" && *d.ProfileStatus != "pushed" && *d.ProfileStatus != "removed" {
			return DevicePage{}, io.ErrUnexpectedEOF
		}
		// Normalize all consumed timestamps to UTC without inventing fetch chronology.
		for _, t := range []*time.Time{d.DeviceAssignedDate, d.OpDate, d.ProfileAssignTime, d.ProfilePushTime, d.MDMMigrationDeadline} {
			if t != nil {
				*t = t.UTC()
			}
		}
		p.devices = append(p.devices, d)
	}
	return p, nil
}

// validProfile checks only structural wire bounds. The adesync service owns
// semantic skip-key validation against the target platform/version and policy.
func validProfile(p ProfileDefinition) bool {
	if !printable(p.ProfileName, 125) || !printable(p.URL, 2000) || len(p.SkipSetupItems) > 64 || p.DoNotUseProfileFromBackup != nil || p.IsReturnToService != nil || p.IsMultiUser != nil {
		return false
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	for field, limit := range map[*string]int{p.Department: 125, p.SupportEmailAddress: 250, p.SupportPhoneNumber: 50} {
		if field != nil && !printable(*field, limit) {
			return false
		}
	}
	if !p.ValidSetupLocale() {
		return false
	}
	seen := map[string]bool{}
	for _, key := range p.SkipSetupItems {
		if !printable(key, 128) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// ValidSetupLocale checks the ISO language and country designators in Apple's ADE Profile schema.
func (p ProfileDefinition) ValidSetupLocale() bool {
	if v := p.Language; v != nil {
		if len(*v) != 2 && len(*v) != 3 || strings.ToLower(*v) != *v {
			return false
		}
		base, err := language.ParseBase(*v)
		if err != nil || base.String() == "und" {
			return false
		}
	}
	if v := p.Region; v != nil {
		if len(*v) != 2 || strings.ToUpper(*v) != *v || (*v)[0] < 'A' || (*v)[0] > 'Z' || (*v)[1] < 'A' || (*v)[1] > 'Z' {
			return false
		}
		region, err := language.ParseRegion(*v)
		if err != nil || region.IsPrivateUse() || !region.IsCountry() {
			return false
		}
	}
	return true
}

func decodeAssignment(raw []byte, id string, requested map[string]bool) (AssignmentResponse, error) {
	obj, err := object(raw)
	if err != nil {
		return AssignmentResponse{}, err
	}
	var out AssignmentResponse
	if json.Unmarshal(raw, &out) != nil || out.ProfileUUID != id || len(out.Devices) != len(requested) {
		return AssignmentResponse{}, io.ErrUnexpectedEOF
	}
	results, err := object(obj["devices"])
	if err != nil {
		return AssignmentResponse{}, err
	}
	if v, ok := obj["retry_after_seconds"]; ok && (string(v) == "null" || out.RetryAfterSeconds == nil || *out.RetryAfterSeconds < 0 || *out.RetryAfterSeconds > 31536000) {
		return AssignmentResponse{}, io.ErrUnexpectedEOF
	}
	for serial, v := range results {
		var result string
		if !requested[serial] || json.Unmarshal(v, &result) != nil || !printable(result, 255) {
			return AssignmentResponse{}, io.ErrUnexpectedEOF
		}
		switch result {
		case "SUCCESS", "THROTTLED", "NOT_ACCESSIBLE", "FAILED":
			out.Devices[serial] = result
		default:
			out.Devices[serial] = "upstream-rejected"
		}
	}
	return out, nil
}
