package inventory

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

// inventory-limits.v1.json is the only source of this package's inventory
// bounds; the OpenAPI document and console settings read the same values.
//
//go:embed inventory-limits.v1.json
var limitsJSON []byte

// Limits are the inventory collection and scheduling bounds.
type Limits struct {
	FormatVersion int `json:"formatVersion"`
	// No inventory list has an item or fact cap. ReplyBytes is the one guard
	// against abuse: a larger command reply is recorded as a failed command and
	// none of it is kept.
	ReplyBytes int `json:"replyBytes"`
	// ReplyReadBytes is how much of a reply is read, so that one over
	// ReplyBytes can still be authenticated and recorded. A larger one is
	// refused unread.
	ReplyReadBytes int `json:"replyReadBytes"`
	// DeviceReadBytes bounds the stored inventory one device read returns. It
	// holds several full replies.
	DeviceReadBytes int `json:"deviceReadBytes"`
	// InstalledApplicationsCadenceSeconds is how often a due device is asked.
	InstalledApplicationsCadenceSeconds int `json:"installedApplicationsCadenceSeconds"`
	// The Minimum and Maximum bound what an administrator may set for it.
	InstalledApplicationsCadenceMinimumSeconds int `json:"installedApplicationsCadenceMinimumSeconds"`
	InstalledApplicationsCadenceMaximumSeconds int `json:"installedApplicationsCadenceMaximumSeconds"`
	// SecurityInfoCadenceSeconds is how often a due iPhone or iPad is asked
	// for SecurityInfo, with its own bounds.
	SecurityInfoCadenceSeconds        int `json:"securityInfoCadenceSeconds"`
	SecurityInfoCadenceMinimumSeconds int `json:"securityInfoCadenceMinimumSeconds"`
	SecurityInfoCadenceMaximumSeconds int `json:"securityInfoCadenceMaximumSeconds"`
	// InstalledApplicationsCommandTTLSeconds keeps a scheduled request from
	// outliving its cadence.
	InstalledApplicationsCommandTTLSeconds int `json:"installedApplicationsCommandTTLSeconds"`
	// InstalledApplicationsSweepBatch bounds one maintenance sweep.
	InstalledApplicationsSweepBatch        int `json:"installedApplicationsSweepBatch"`
	DeviceInformationCadenceSeconds        int `json:"deviceInformationCadenceSeconds"`
	DeviceInformationCadenceMinimumSeconds int `json:"deviceInformationCadenceMinimumSeconds"`
	DeviceInformationCadenceMaximumSeconds int `json:"deviceInformationCadenceMaximumSeconds"`
	DeviceInformationSweepBatch            int `json:"deviceInformationSweepBatch"`
	ProfileListCadenceSeconds              int `json:"profileListCadenceSeconds"`
	ProfileListCadenceMinimumSeconds       int `json:"profileListCadenceMinimumSeconds"`
	ProfileListCadenceMaximumSeconds       int `json:"profileListCadenceMaximumSeconds"`
	ProfileListSweepBatch                  int `json:"profileListSweepBatch"`
	StorageMaximumAgeSeconds               int `json:"storageMaximumAgeSeconds"`
	// CertificateAlarmBatch is how many certificates one expiry alarm pass
	// takes; the rest follow on the next pass.
	CertificateAlarmBatch int `json:"certificateAlarmBatch"`
	// CertificateListCadenceSeconds is the shipped interval between scheduled
	// CertificateList queries of one enrolment.
	CertificateListCadenceSeconds int `json:"certificateListCadenceSeconds"`
	// CertificateListCommandTTLSeconds keeps a scheduled CertificateList from
	// outliving its cadence.
	CertificateListCommandTTLSeconds int `json:"certificateListCommandTTLSeconds"`
	// CertificateExpiryWarningSeconds is the shipped window before not-after in
	// which a certificate shows as expiring.
	CertificateExpiryWarningSeconds int `json:"certificateExpiryWarningSeconds"`
	// The fleet warning setting does not change the per-enrolment window.
	FleetCertificateExpiryThresholdDefaultDays int64 `json:"fleetCertificateExpiryThresholdDefaultDays"`
	FleetCertificateExpiryThresholdMinimumDays int64 `json:"fleetCertificateExpiryThresholdMinimumDays"`
	FleetCertificateExpiryThresholdMaximumDays int64 `json:"fleetCertificateExpiryThresholdMaximumDays"`
	// CertificateListSweepBatch bounds one CertificateList maintenance sweep.
	CertificateListSweepBatch int `json:"certificateListSweepBatch"`
	// CertificateItemKeyBytes, CertificateTextBytes and
	// CertificateSerialHexDigits bound what one stored certificate holds from
	// device data: its identifier, each text field and its serial in
	// hexadecimal digits. Device data over a bound is never stored as given;
	// none may exceed the CHECK constraints of mdm_device_certificates.
	CertificateItemKeyBytes    int `json:"certificateItemKeyBytes"`
	CertificateTextBytes       int `json:"certificateTextBytes"`
	CertificateSerialHexDigits int `json:"certificateSerialHexDigits"`
}

// ReplyBytes, ReplyReadBytes and DeviceReadBytes are the bounds above.
func ReplyBytes() int      { return limits.ReplyBytes }
func ReplyReadBytes() int  { return limits.ReplyReadBytes }
func DeviceReadBytes() int { return limits.DeviceReadBytes }

// ErrLimitsUnavailable means the embedded limits document is malformed.
var ErrLimitsUnavailable = errors.New("inventory limits unavailable")

// LimitsV1 decodes the embedded limits document strictly.
func LimitsV1() (Limits, error) { return decodeLimits(limitsJSON) }

func decodeLimits(raw []byte) (Limits, error) {
	var limits Limits
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&limits) != nil {
		return Limits{}, ErrLimitsUnavailable
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || limits.FormatVersion != 1 {
		return Limits{}, ErrLimitsUnavailable
	}
	for _, value := range []int{limits.ReplyBytes, limits.ReplyReadBytes, limits.DeviceReadBytes, limits.InstalledApplicationsCadenceSeconds, limits.InstalledApplicationsCadenceMinimumSeconds, limits.InstalledApplicationsCadenceMaximumSeconds, limits.SecurityInfoCadenceSeconds, limits.SecurityInfoCadenceMinimumSeconds, limits.SecurityInfoCadenceMaximumSeconds, limits.InstalledApplicationsCommandTTLSeconds, limits.InstalledApplicationsSweepBatch, limits.DeviceInformationSweepBatch, limits.ProfileListSweepBatch, limits.StorageMaximumAgeSeconds, limits.CertificateAlarmBatch, limits.CertificateListCadenceSeconds, limits.CertificateListCommandTTLSeconds, limits.CertificateExpiryWarningSeconds, limits.CertificateListSweepBatch, limits.CertificateItemKeyBytes, limits.CertificateTextBytes, limits.CertificateSerialHexDigits} {
		if value <= 0 {
			return Limits{}, ErrLimitsUnavailable
		}
	}
	if limits.ReplyReadBytes < limits.ReplyBytes {
		return Limits{}, ErrLimitsUnavailable
	}
	if limits.FleetCertificateExpiryThresholdMinimumDays <= 0 ||
		limits.FleetCertificateExpiryThresholdDefaultDays < limits.FleetCertificateExpiryThresholdMinimumDays ||
		limits.FleetCertificateExpiryThresholdDefaultDays > limits.FleetCertificateExpiryThresholdMaximumDays ||
		limits.FleetCertificateExpiryThresholdMaximumDays > math.MaxInt64/int64(24*time.Hour) {
		return Limits{}, ErrLimitsUnavailable
	}
	for _, c := range [][3]int{
		{limits.InstalledApplicationsCadenceMinimumSeconds, limits.InstalledApplicationsCadenceSeconds, limits.InstalledApplicationsCadenceMaximumSeconds},
		{limits.SecurityInfoCadenceMinimumSeconds, limits.SecurityInfoCadenceSeconds, limits.SecurityInfoCadenceMaximumSeconds},
		{limits.DeviceInformationCadenceMinimumSeconds, limits.DeviceInformationCadenceSeconds, limits.DeviceInformationCadenceMaximumSeconds},
		{limits.ProfileListCadenceMinimumSeconds, limits.ProfileListCadenceSeconds, limits.ProfileListCadenceMaximumSeconds},
	} {
		if c[0] <= 0 || c[0] > c[1] || c[1] > c[2] || int64(c[2]) > math.MaxInt64/int64(time.Second) {
			return Limits{}, ErrLimitsUnavailable
		}
	}
	return limits, nil
}

// limits is the decoded embedded document. A malformed file is a build
// defect, refused at package initialisation rather than defaulted.
var limits = func() Limits {
	decoded, err := LimitsV1()
	if err != nil {
		panic(err)
	}
	return decoded
}()

// StorageMaximumAge is how long a stored storage reading can decide a rule.
func StorageMaximumAge() time.Duration {
	return time.Duration(limits.StorageMaximumAgeSeconds) * time.Second
}

func (l Limits) cadence() time.Duration {
	return time.Duration(l.InstalledApplicationsCadenceSeconds) * time.Second
}

// securityInfoCadence is the shipped SecurityInfo interval.
func (l Limits) securityInfoCadence() time.Duration {
	return time.Duration(l.SecurityInfoCadenceSeconds) * time.Second
}

func (l Limits) commandTTL() time.Duration {
	return time.Duration(l.InstalledApplicationsCommandTTLSeconds) * time.Second
}
