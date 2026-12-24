// Package devicepurchase validates operator-set purchasing values shared by
// device details, CSV import and dynamic group rules.
package devicepurchase

import (
	"regexp"
	"strings"
	"time"
)

var pricePattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// ValidDate accepts an ISO calendar date, without a time or time zone.
func ValidDate(value string) bool {
	date, err := time.Parse(time.DateOnly, value)
	return err == nil && date.Year() > 0 && date.Format(time.DateOnly) == value
}

// CanonicalPrice accepts an unsigned, plain decimal without a currency symbol.
// It removes redundant zeroes without rounding or converting to floating point.
func CanonicalPrice(value string) (string, bool) {
	if !pricePattern.MatchString(value) {
		return "", false
	}
	whole, fraction, _ := strings.Cut(value, ".")
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	if fraction = strings.TrimRight(fraction, "0"); fraction != "" {
		return whole + "." + fraction, true
	}
	return whole, true
}
