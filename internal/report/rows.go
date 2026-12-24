package report

import (
	"fmt"
	"math"
)

// ValidateRows rejects values whose JSON representation cannot stay stable
// across JSON and CSV exports. Maps are permitted only as the Row envelope.
func ValidateRows(rows []Row) error {
	for index, row := range rows {
		if err := validateRow(index, row); err != nil {
			return err
		}
	}
	return nil
}

func validateRow(index int, row Row) error {
	if kind, ok := row["kind"].(string); !ok || kind == "" {
		return fmt.Errorf("%w: row %d has no kind", ErrInvalidInput, index)
	}
	for key, value := range row {
		if key == "" || !validJSONValue(value) {
			return fmt.Errorf("%w: row %d key %q is not a closed JSON value", ErrInvalidInput, index, key)
		}
	}
	return nil
}

func validJSONValue(value any) bool {
	switch typed := value.(type) {
	case nil, string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case float32:
		return !math.IsNaN(float64(typed)) && !math.IsInf(float64(typed), 0)
	case float64:
		return !math.IsNaN(typed) && !math.IsInf(typed, 0)
	case []string:
		return true
	case []any:
		for _, item := range typed {
			if !validJSONValue(item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
