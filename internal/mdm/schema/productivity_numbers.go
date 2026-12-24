package schema

import (
	"encoding/json"
	"strconv"
	"strings"
)

// ValidateProductivityRawNumbers checks the ORIGINAL numeric tokens of any
// generically validated declaration type (it began with the productivity types)
// against the generated integer/real, enum and bound facts. It neither rewrites the payload
// nor changes the float64 maps consumed by unrelated dedicated validators.
// Call it before storing raw bytes and before assigning a retained revision.
func ValidateProductivityRawNumbers(kind string, payload []byte) error {
	shape, found, err := declarationShapeFor(kind)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	var object func(string, json.RawMessage) error
	var value func(BuilderField, json.RawMessage) error
	object = func(path string, raw json.RawMessage) error {
		var values map[string]json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil {
			return err
		}
		for _, field := range shape.below(path) {
			if field.WireKey == "ANY" {
				for _, entry := range values {
					if err := value(field, entry); err != nil {
						return err
					}
				}
				continue
			}
			if entry, ok := values[field.WireKey]; ok {
				if err := value(field, entry); err != nil {
					return err
				}
			}
		}
		return nil
	}
	value = func(field BuilderField, raw json.RawMessage) error {
		switch field.ValueType {
		case "dictionary":
			return object(field.Path, raw)
		case "array":
			var entries []json.RawMessage
			if err := json.Unmarshal(raw, &entries); err != nil {
				return err
			}
			if item, described := shape.item(field.Path); described {
				for _, entry := range entries {
					if err := value(item, entry); err != nil {
						return err
					}
				}
			}
		case "integer", "real":
			invalid := func() error {
				return &PayloadError{Path: field.Path, KeyPath: field.Path, Reason: PayloadValueRefused}
			}
			n, ok := parseProductivityDecimal(string(raw))
			if !ok {
				return invalid()
			}
			if field.ValueType == "integer" && !n.integer() {
				return invalid()
			}
			// The documented default is legal outside the bounds too (withinBounds).
			fallback, hasDefault := parseProductivityDecimal(field.Default)
			bounded := !hasDefault || n.compare(fallback) != 0
			if bounded && field.Minimum != "" {
				minimum, ok := parseProductivityDecimal(field.Minimum)
				if !ok || n.compare(minimum) < 0 {
					return invalid()
				}
			}
			if bounded && field.Maximum != "" {
				maximum, ok := parseProductivityDecimal(field.Maximum)
				if !ok || n.compare(maximum) > 0 {
					return invalid()
				}
			}
			if len(field.Range) > 0 {
				for _, allowed := range field.Range {
					candidate, ok := parseProductivityDecimal(allowed)
					if ok && n.compare(candidate) == 0 {
						return nil
					}
				}
				return invalid()
			}
		}
		return nil
	}
	return object("", payload)
}

// A nonzero decimal is sign * digits * 10^(order-len(digits)). Digits have no
// leading/trailing zeroes; order is a signed decimal INTEGER STRING, never an
// exponent expanded into a power, an allocated zero run or a machine integer.
// All work/storage is linear in token length, independent of exponent value.
// This permits exact values beyond browser-safe integers without a new bound.
type productivityDecimal struct {
	negative      bool
	digits, order string
}

func parseProductivityDecimal(token string) (productivityDecimal, bool) {
	token = strings.TrimSpace(token)
	if token == "" || (token[0] != '-' && (token[0] < '0' || token[0] > '9')) || !json.Valid([]byte(token)) {
		return productivityDecimal{}, false
	}
	n := productivityDecimal{order: "0"}
	if token[0] == '-' {
		n.negative = true
		token = token[1:]
	}
	exponent := "0"
	if i := strings.IndexAny(token, "eE"); i >= 0 {
		exponent = token[i+1:]
		token = token[:i]
	}
	integerDigits := len(token)
	if i := strings.IndexByte(token, '.'); i >= 0 {
		integerDigits = i
		token = token[:i] + token[i+1:]
	}
	significant := strings.TrimLeft(token, "0")
	if significant == "" {
		return productivityDecimal{order: "0"}, true
	}
	leadingZeroes := len(token) - len(significant)
	n.digits = strings.TrimRight(significant, "0")
	n.order = addProductivityOrder(exponent, integerDigits-leadingZeroes)
	return n, true
}
func (n productivityDecimal) integer() bool {
	return n.digits == "" || compareProductivityOrder(n.order, strconv.Itoa(len(n.digits))) >= 0
}
func (n productivityDecimal) sign() int {
	if n.digits == "" {
		return 0
	}
	if n.negative {
		return -1
	}
	return 1
}
func (n productivityDecimal) compare(other productivityDecimal) int {
	sign, otherSign := n.sign(), other.sign()
	if sign < otherSign {
		return -1
	}
	if sign > otherSign {
		return 1
	}
	if sign == 0 {
		return 0
	}
	comparison := compareProductivityOrder(n.order, other.order)
	if comparison == 0 {
		for i := 0; i < len(n.digits) || i < len(other.digits); i++ {
			left, right := byte('0'), byte('0')
			if i < len(n.digits) {
				left = n.digits[i]
			}
			if i < len(other.digits) {
				right = other.digits[i]
			}
			if left < right {
				comparison = -1
				break
			}
			if left > right {
				comparison = 1
				break
			}
		}
	}
	return sign * comparison
}
func orderParts(value string) (bool, string) {
	negative := value[0] == '-'
	if negative || value[0] == '+' {
		value = value[1:]
	}
	value = strings.TrimLeft(value, "0")
	if value == "" {
		return false, "0"
	}
	return negative, value
}
func compareOrderMagnitude(left, right string) int {
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}
func compareProductivityOrder(left, right string) int {
	ln, l := orderParts(left)
	rn, r := orderParts(right)
	if ln != rn {
		if ln {
			return -1
		}
		return 1
	}
	comparison := compareOrderMagnitude(l, r)
	if ln {
		return -comparison
	}
	return comparison
}
func addProductivityOrder(exponent string, offset int) string {
	negative, left := orderParts(exponent)
	offsetNegative, right := orderParts(strconv.Itoa(offset))
	var magnitude string
	if negative == offsetNegative {
		magnitude = addOrderMagnitude(left, right)
	} else {
		comparison := compareOrderMagnitude(left, right)
		if comparison == 0 {
			return "0"
		}
		if comparison < 0 {
			left, right = right, left
			negative = offsetNegative
		}
		magnitude = subtractOrderMagnitude(left, right)
	}
	if magnitude == "0" {
		return magnitude
	}
	if negative {
		return "-" + magnitude
	}
	return magnitude
}
func addOrderMagnitude(left, right string) string {
	size := max(len(left), len(right))
	out := make([]byte, size+1)
	carry := 0
	for i, j, k := len(left)-1, len(right)-1, size; k >= 0; i, j, k = i-1, j-1, k-1 {
		digit := carry
		if i >= 0 {
			digit += int(left[i] - '0')
		}
		if j >= 0 {
			digit += int(right[j] - '0')
		}
		out[k] = byte(digit%10) + '0'
		carry = digit / 10
	}
	if out[0] == '0' {
		out = out[1:]
	}
	return string(out)
}

// left > right, both unsigned canonical decimal integers.
func subtractOrderMagnitude(left, right string) string {
	out := make([]byte, len(left))
	borrow := 0
	for i, j := len(left)-1, len(right)-1; i >= 0; i, j = i-1, j-1 {
		digit := int(left[i]-'0') - borrow
		if j >= 0 {
			digit -= int(right[j] - '0')
		}
		borrow = 0
		if digit < 0 {
			digit += 10
			borrow = 1
		}
		out[i] = "0123456789"[digit]
	}
	return strings.TrimLeft(string(out), "0")
}
