package checkinlimits

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestOperationDurationAdmission(t *testing.T) {
	valid := func(seconds string) []byte {
		return []byte(fmt.Sprintf(`{"maximum_message_bytes":1048576,"maximum_warning_write_milliseconds":250,"maximum_operation_seconds":%s}`, seconds))
	}
	for _, seconds := range []string{"0", "-1", "null", "0.5", `"60"`, fmt.Sprint(math.MaxInt64/int64(time.Second) + 1), "9223372036854775808"} {
		if _, err := decode(valid(seconds)); err == nil {
			t.Errorf("unsafe duration accepted: %s", seconds)
		}
	}
	for _, raw := range []string{
		`{"maximum_message_bytes":1}`,
		`{"maximum_message_bytes":1,"maximum_warning_write_milliseconds":250,"maximum_operation_seconds":1,"maximum_operation_seconds":2}`,
		`{"maximum_message_bytes":1,"maximum_warning_write_milliseconds":250,"maximum_operation_seconds":1,"unknown":1}`,
		`{"maximum_message_bytes":1,"maximum_warning_write_milliseconds":250,"maximum_operation_seconds":1} {}`,
	} {
		if _, err := decode([]byte(raw)); err == nil {
			t.Errorf("invalid limits accepted: %s", raw)
		}
	}
	l, err := decode(valid(fmt.Sprint(math.MaxInt64 / int64(time.Second))))
	if err != nil || time.Duration(l.MaximumOperationSeconds)*time.Second <= 0 {
		t.Fatalf("largest safe duration refused: %v", err)
	}
}

func TestWarningWriteDurationAdmission(t *testing.T) {
	for _, value := range []string{"0", "-1", "null", "1.5", "1000", "9223372036854775807"} {
		raw := fmt.Sprintf(`{"maximum_message_bytes":1,"maximum_operation_seconds":1,"maximum_warning_write_milliseconds":%s}`, value)
		if _, err := decode([]byte(raw)); err == nil {
			t.Errorf("unsafe warning duration accepted: %s", value)
		}
	}
	if _, err := decode([]byte(`{"maximum_message_bytes":1,"maximum_operation_seconds":60}`)); err == nil {
		t.Error("missing warning deadline accepted")
	}
}
