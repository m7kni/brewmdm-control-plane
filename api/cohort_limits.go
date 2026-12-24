package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"time"
)

//go:embed cohort-limits.v1.json
var cohortLimitsJSON []byte

type CohortLimits struct {
	OperationTimeoutSeconds uint64 `json:"operationTimeoutSeconds"`
	LockTimeoutMilliseconds uint64 `json:"lockTimeoutMilliseconds"`
	CleanupItems            uint64 `json:"cleanupItems"`
	RequestBytes            uint64 `json:"requestBytes"`
	ResponseBytes           uint64 `json:"responseBytes"`
	PageItems               uint64 `json:"pageItems"`
	CursorUTF8Bytes         uint64 `json:"cursorUtf8Bytes"`
	Workloads               uint64 `json:"workloads"`
	Targets                 uint64 `json:"targets"`
	Rules                   uint64 `json:"rules"`
	Exceptions              uint64 `json:"exceptions"`
	PreviewTTLSeconds       uint64 `json:"previewTtlSeconds"`
	FactsMaxAgeSeconds      uint64 `json:"factsMaxAgeSeconds"`
	ReasonUTF8Bytes         uint64 `json:"reasonUtf8Bytes"`
}

func CohortLimitsV1() (CohortLimits, error) { return parseCohortLimits(cohortLimitsJSON) }

func parseCohortLimits(raw []byte) (CohortLimits, error) {
	invalid := errors.New("invalid cohort limits")
	var out CohortLimits
	value := reflect.ValueOf(&out).Elem()
	fields := map[string]int{}
	for i := 0; i < value.NumField(); i++ {
		fields[value.Type().Field(i).Tag.Get("json")] = i
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return out, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return CohortLimits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return CohortLimits{}, invalid
		}
		if key == "formatVersion" {
			if number != 1 {
				return CohortLimits{}, invalid
			}
			continue
		}
		index, ok := fields[key]
		if !ok || number == 0 || number > uint64(math.MaxInt64) || number >= uint64(^uint(0)>>1) {
			return CohortLimits{}, invalid
		}
		value.Field(index).SetUint(number)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["formatVersion"] || len(seen) != len(fields)+1 {
		return CohortLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return CohortLimits{}, invalid
	}
	for _, seconds := range []uint64{out.PreviewTTLSeconds, out.FactsMaxAgeSeconds, out.OperationTimeoutSeconds} {
		if seconds > uint64(math.MaxInt64)/uint64(time.Second) {
			return CohortLimits{}, invalid
		}
	}
	if out.LockTimeoutMilliseconds > uint64(math.MaxInt64)/uint64(time.Millisecond) {
		return CohortLimits{}, invalid
	}
	if out.PageItems > out.Targets || out.RequestBytes > out.ResponseBytes || out.Workloads > uint64(math.MaxInt64)/out.Targets {
		return CohortLimits{}, invalid
	}
	return out, nil
}
