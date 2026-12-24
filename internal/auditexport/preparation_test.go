package auditexport

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func BenchmarkMaterializeWindow(b *testing.B) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 123000, time.UTC)
	actor := "00000000-0000-4000-8000-000000000001"
	for _, scenario := range []struct {
		name string
		data json.RawMessage
	}{
		{"empty-payload", json.RawMessage(`{}`)}, // The synthetic database window uses this payload.
		{"nested-payload", json.RawMessage(`{"message":"safe <text> & unicode \u2028", "details":[{"access_token":"synthetic secret","count":1.20},{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"synthetic certificate"}]}`)},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			events := make([]Event, TimelineWindowSize)
			for i := range events {
				events[i] = Event{
					ID: fmt.Sprintf("00000000-0000-4000-8001-%012d", i), EventType: "user.authenticated",
					ActorUserID: &actor, SubjectID: &actor, OccurredAt: now.Add(-time.Duration(i) * time.Microsecond), Data: scenario.data,
				}
			}
			scope := Scope{
				EventTypes: []string{}, WindowToken: "synthetic.window",
				WindowUpper:     &windowBoundary{At: events[0].OccurredAt, ID: events[0].ID},
				WindowLower:     &windowBoundary{At: events[len(events)-1].OccurredAt, ID: events[len(events)-1].ID},
				WindowTruncated: true,
			}
			for _, format := range []Format{JSON, CSV} {
				b.Run(string(format), func(b *testing.B) {
					b.ReportAllocs()
					var artifact Artifact
					var err error
					for b.Loop() {
						artifact, _, err = materialize(events, scope, format, MaximumRows, false, now, now.Add(ArtifactRetention))
						if err != nil {
							b.Fatal(err)
						}
					}
					if artifact.RowCount != len(events) || len(artifact.Content) == 0 {
						b.Fatal("materialize did not produce the full synthetic window")
					}
					b.SetBytes(int64(len(artifact.Content)))
				})
			}
		})
	}
}
