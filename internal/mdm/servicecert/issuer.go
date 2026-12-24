package servicecert

import "github.com/micromdm/plist"

// scepErrorDomain is the error domain Apple devices report for a failed SCEP
// enrolment inside an InstallProfile ErrorChain.
const scepErrorDomain = "MCSCEPErrorDomain"

// issuerFaultCodes are the MCSCEPErrorDomain codes that mean the external CA could not be reached or gave no
// usable answer: 22002 invalid CA response, 22003 invalid RA response, 22005
// network error, 22006 insufficient CA capabilities, 22013 invalid
// PKIOperation response. Codes for a device-side fault (key generation,
// keychain storage, CSR creation) or a certificate the CA did issue are not
// issuer unavailability.
//
// Source: Apple, "MDM Protocol Reference", error codes table for
// MCSCEPErrorDomain (https://developer.apple.com/business/documentation/MDM-Protocol-Reference.pdf;
// Apple has since withdrawn the PDF, and its current device management
// documentation does not list domain codes). It lists 22006 "Insufficient
// CACaps" and 22013 "Invalid PKIOperation response" next to 22002, 22003 and
// 22005. Microsoft's Intune error-code reference reproduces the device
// strings for 22006 and 22013 ("Errors returned by iOS/iPadOS devices",
// learn.microsoft.com/troubleshoot/mem/intune/general/troubleshoot-company-resource-access-problems).
var issuerFaultCodes = map[int64]bool{22002: true, 22003: true, 22005: true, 22006: true, 22013: true}

type errorResult struct {
	ErrorChain []struct {
		ErrorDomain string `plist:"ErrorDomain"`
		ErrorCode   int64  `plist:"ErrorCode"`
	} `plist:"ErrorChain"`
}

// issuerUnavailable reports whether a device's stored Error result for a
// service-certificate InstallProfile names an issuer fault anywhere in its
// ErrorChain. It reads only the domain and code; nothing else of the result
// is kept or returned.
func issuerUnavailable(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	var result errorResult
	if plist.Unmarshal(raw, &result) != nil {
		return false
	}
	for _, entry := range result.ErrorChain {
		if entry.ErrorDomain == scepErrorDomain && issuerFaultCodes[entry.ErrorCode] {
			return true
		}
	}
	return false
}
