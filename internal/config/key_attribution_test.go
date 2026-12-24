package config_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"strconv"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Reproduces the full-guard findings through Load and real recorder outputs,
// not a direct call with a preselected key. Missing members are independent
// fixture expectations; classification may not reread configuration to find one.
func TestLocalConfigurationKeyAttribution(t *testing.T) {
	const clientSeed = "synthetic-private-client-key-attribution-127fd"
	const ownerSeed = "synthetic-private-owner-key-attribution-d508c"
	ctx := context.Background()
	oldTrace, oldMeter, oldLog := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	traces := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(traces))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	logs := new(delegatedLogExporter)
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(logs)))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetLoggerProvider(lp)
	t.Cleanup(func() {
		_ = tp.Shutdown(ctx)
		_ = mp.Shutdown(ctx)
		_ = lp.Shutdown(ctx)
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	})
	recorderContext := obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
	type refusal struct {
		name, key, message string
		rule               obs.Cause
		readKeys           []string
		prepare            func(map[string]string)
	}
	var cases []refusal
	const clientKey = "BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID"
	const ownerKey = "BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"
	for _, tc := range []struct{ name, client, owner, key string }{
		{"owner-only-padding", clientSeed, " " + ownerSeed, ownerKey},
		{"owner-only-control", clientSeed, ownerSeed + "\tinner", ownerKey},
		{"client-only-padding", " " + clientSeed, ownerSeed, clientKey},
		{"client-only-control", clientSeed + "\ninner", ownerSeed, clientKey},
		{"both-padding-client-first", " " + clientSeed, " " + ownerSeed, clientKey},
		{"client-control-owner-padding-client-first", clientSeed + "\tinner", " " + ownerSeed, clientKey},
		{"client-padding-owner-control-client-first", " " + clientSeed, ownerSeed + "\ninner", clientKey},
	} {
		cases = append(cases, refusal{name: tc.name, key: tc.key, rule: obs.CauseConfigExact, message: "non-production OIDC seed client ID and Owner subject must be exact named values", readKeys: []string{clientKey, ownerKey}, prepare: func(v map[string]string) {
			v["BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"] = "true"
			v["BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER"] = "https://issuer.example.test"
			v["BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI"] = "https://control.example.test/callback"
			v[clientKey], v[ownerKey] = tc.client, tc.owner
		}})
	}
	currentMaterial := bytes.Repeat([]byte{0x31}, sha256.Size)
	previousMaterial := bytes.Repeat([]byte{0x32}, sha256.Size)
	currentEncoded := base64.RawURLEncoding.EncodeToString(currentMaterial)
	previousEncoded := base64.RawURLEncoding.EncodeToString(previousMaterial)
	for _, group := range []struct {
		name, message string
		keys          [4]string
	}{
		{"lookup", "preauthorized enrollment lookup key configuration must use complete custody pairs", [4]string{"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION", "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION", "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY"}},
	} {
		complete := func(v map[string]string) {
			v[group.keys[0]] = "2"
			v[group.keys[1]] = currentEncoded
			v[group.keys[2]] = "1"
			v[group.keys[3]] = previousEncoded
		}
		// Complete current custody plus each missing previous member are the F2
		// regression. Missing current members with complete previous custody also
		// pin the existing current-before-previous presence-guard ordering.
		for index, missing := range group.keys {
			cases = append(cases, refusal{name: group.name + "-missing-" + strconv.Itoa(index), key: missing, rule: obs.CauseConfigTogether, message: group.message, readKeys: group.keys[:], prepare: func(v map[string]string) { complete(v); delete(v, missing) }})
		}
		for _, presentIndex := range []int{0, 1} {
			missing := group.keys[1-presentIndex]
			cases = append(cases, refusal{name: group.name + "-current-only-" + strconv.Itoa(presentIndex), key: missing, rule: obs.CauseConfigTogether, message: group.message, readKeys: group.keys[:], prepare: func(v map[string]string) {
				complete(v)
				for index, key := range group.keys {
					if index != presentIndex {
						delete(v, key)
					}
				}
			}})
		}
		cases = append(cases, refusal{name: group.name + "-previous-only-current-version-first", key: group.keys[0], rule: obs.CauseConfigTogether, message: group.message, readKeys: group.keys[:], prepare: func(v map[string]string) { complete(v); delete(v, group.keys[0]); delete(v, group.keys[1]) }})
		cases = append(cases, refusal{name: group.name + "-presence-before-current-value", key: group.keys[3], rule: obs.CauseConfigTogether, message: group.message, readKeys: group.keys[:], prepare: func(v map[string]string) { complete(v); v[group.keys[0]] = ""; delete(v, group.keys[3]) }})
	}
	dekKeys := []string{"BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION", "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"}
	for _, tc := range []struct {
		name  string
		index int
		empty bool
	}{
		{"DEK-version-absent", 0, false}, {"DEK-material-absent", 1, false}, {"DEK-version-empty", 0, true}, {"DEK-material-empty", 1, true},
	} {
		cases = append(cases, refusal{name: tc.name, key: dekKeys[tc.index], rule: obs.CauseConfigTogether, message: "previous DEK wrapping key version and material must be provided together", readKeys: dekKeys, prepare: func(v map[string]string) {
			v["BREWMDM_DEK_WRAPPING_KEY_VERSION"] = "3"
			v[dekKeys[0]] = "2"
			v[dekKeys[1]] = previousEncoded
			if tc.empty {
				v[dekKeys[tc.index]] = ""
			} else {
				delete(v, dekKeys[tc.index])
			}
		}})
	}
	oidcKeys := []string{"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE", "BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR", "BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE", "BREWMDM_OIDC_CLIENT_SECRET_MATERIAL", "BREWMDM_OIDC_ATTEMPT_KEY"}
	for _, missing := range oidcKeys {
		cases = append(cases, refusal{name: "oidc-tuple-missing-" + missing, key: missing, rule: obs.CauseConfigTogether, message: "OIDC custody configuration must provide all five variables together", readKeys: oidcKeys, prepare: func(v map[string]string) { delete(v, missing) }})
	}
	cases = append(cases, refusal{name: "oidc-tuple-first-missing-order", key: oidcKeys[1], rule: obs.CauseConfigTogether, message: "OIDC custody configuration must provide all five variables together", readKeys: oidcKeys, prepare: func(v map[string]string) { delete(v, oidcKeys[1]); delete(v, oidcKeys[4]) }})
	counts := map[obs.Cause]int64{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := validConfiguration()
			tc.prepare(values)
			reads := map[string]int{}
			_, err := config.Load(func(key string) (string, bool) { reads[key]++; value, ok := values[key]; return value, ok })
			if err == nil {
				t.Fatal("invalid configuration accepted")
			}
			key, rule, ok := config.FailureDetails(err)
			if !ok || string(key) != tc.key || rule != tc.rule {
				t.Fatalf("actual key=%q rule=%q typed=%t, want key=%q rule=%q", key, rule, ok, tc.key, tc.rule)
			}
			if err.Error() != tc.message {
				t.Fatal("original refusal message or first-error branch changed")
			}
			inner := errors.Unwrap(err)
			if inner == nil || !errors.Is(err, inner) || inner.Error() != tc.message {
				t.Fatal("original error chain was not retained")
			}
			for _, readKey := range tc.readKeys {
				if reads[readKey] != 1 {
					t.Fatalf("configuration member %s read %d times, want one", readKey, reads[readKey])
				}
			}
			beforeSpans, beforeLogs := len(traces.GetSpans()), len(logs.records)
			if !obs.RecordConfigurationRefusal(recorderContext, key, rule) {
				t.Fatal("actual configuration metadata rejected by recorder")
			}
			spans := traces.GetSpans()
			if len(spans) != beforeSpans+1 || len(logs.records) != beforeLogs+1 {
				t.Fatal("refusal span/log not emitted")
			}
			var exported bytes.Buffer
			writeAttrs := func(attrs []attribute.KeyValue) {
				for _, attr := range attrs {
					exported.WriteString(string(attr.Key))
					exported.WriteString(attr.Value.String())
				}
			}
			span := spans[len(spans)-1]
			exported.WriteString(span.Name)
			exported.WriteString(span.Status.Description)
			writeAttrs(span.Resource.Attributes())
			writeAttrs(span.Attributes)
			spanCause := ""
			for _, attr := range span.Attributes {
				if attr.Key == "error.type" {
					spanCause = attr.Value.AsString()
				}
			}
			if span.Status.Code != codes.Error || spanCause != string(tc.rule) {
				t.Fatal("span lost the closed failure rule")
			}
			for _, event := range span.Events {
				exported.WriteString(event.Name)
				writeAttrs(event.Attributes)
			}
			for _, link := range span.Links {
				writeAttrs(link.Attributes)
			}
			record := logs.records[len(logs.records)-1]
			exported.WriteString(record.Body().String())
			exported.WriteString(record.SeverityText())
			writeAttrs(record.Resource().Attributes())
			fields := map[string]string{}
			record.WalkAttributes(func(attr attribute.KeyValue) bool {
				fields[string(attr.Key)] = attr.Value.AsString()
				writeAttrs([]attribute.KeyValue{attr})
				return true
			})
			if fields["config.key"] != tc.key || fields["error.type"] != string(tc.rule) {
				t.Fatal("recorded key/rule differs from actual Load refusal")
			}
			counts[tc.rule]++
			var metrics metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &metrics); err != nil {
				t.Fatal(err)
			}
			writeAttrs(metrics.Resource.Attributes())
			counted := false
			for _, scope := range metrics.ScopeMetrics {
				for _, metric := range scope.Metrics {
					if metric.Name == "brewmdm.refusals" {
						if sum, ok := metric.Data.(metricdata.Sum[int64]); ok {
							for _, point := range sum.DataPoints {
								if point.Attributes.Len() != 3 {
									t.Error("config key entered metric labels")
								}
								writeAttrs(point.Attributes.ToSlice())
								for _, attr := range point.Attributes.ToSlice() {
									if attr.Key == "cause" && attr.Value.AsString() == string(tc.rule) && point.Value == counts[tc.rule] {
										counted = true
									}
								}
							}
						}
					}
				}
			}
			if !counted {
				t.Fatal("actual refusal not counted")
			}
			obstest.AssertNoLeaks(t, exported.Bytes(), []byte(clientSeed), []byte(ownerSeed), currentMaterial, previousMaterial)
		})
	}
	// Both strict custody groups and the OIDC tuple remain optional when wholly
	// absent. DEK's existing present-but-both-empty inactive case also stays off.
	for _, emptyDEK := range []bool{false, true} {
		values := validConfiguration()
		for _, key := range oidcKeys {
			delete(values, key)
		}
		if emptyDEK {
			for _, key := range dekKeys {
				values[key] = ""
			}
		}
		loaded, err := config.Load(mapLookup(values))
		if err != nil {
			t.Fatal("all-absent optional custody stopped loading")
		}
		if loaded.PreauthorizedEnrollmentConfigured() || loaded.OIDCCustodyConfigured() {
			t.Fatal("absent optional custody became enabled")
		}
		if _, _, present := loaded.PreviousDEKWrappingKey(); present {
			t.Fatal("inactive previous DEK custody became enabled")
		}
	}
}
