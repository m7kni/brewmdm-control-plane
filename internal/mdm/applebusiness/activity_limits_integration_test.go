package applebusiness

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func newActivityCeilingFixture(t *testing.T) (*orgFixture, []OrgDeviceID) {
	t.Helper()
	f := newOrgFixture(t)
	devices := make([]OrgDeviceID, 0, 101)
	f.set(func(f *orgFixture) {
		for i := range 101 {
			id := fmt.Sprintf("dev-%03d", i)
			devices = append(devices, OrgDeviceID(id))
			f.org = append(f.org, orgDevice(id, "SER-"+id))
		}
		f.post = func(w http.ResponseWriter, r *http.Request) {
			// The client closes each connection. Do not send 201 and close
			// while it may still be writing the POST body.
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"type":"orgDeviceActivities","id":"activity-large","attributes":{"status":"IN_PROGRESS"}}}`))
		}
	})
	return f, devices
}

// The activity ceiling lives only in apple-business-limits.v1.json: raising
// it there must be enough for a larger activity to be admitted, recorded,
// audited and sent. A second copy of the bound (in the audit constructor or
// a schema CHECK) would refuse the activity after admission.
func TestActivityServiceFollowsTheLimitsFileCeiling(t *testing.T) {
	raiseActivityCeiling(t, 150)
	ctx := t.Context()
	d := startOrgDatabase(t)
	f, devices := newActivityCeilingFixture(t)
	c := f.client(t)
	s, err := NewSync(c, d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := s.Run(ctx); err != nil || !result.ListingComplete || !result.LinkageComplete || result.Listed != 101 {
		t.Fatalf("listing %+v %v", result, err)
	}
	service, err := NewActivityService(c, d.pool, audit.NewPostgresAppender(), fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := service.Submit(ctx, d.session(t, "owner"), ActivityInput{Type: ActivityAssignDevices, Devices: devices, ConfirmedServer: fixtureServerID})
	posts := f.count("POST " + orgDeviceActivitiesPath)
	if err != nil || record.Outcome != ActivitySubmitted || posts != 1 {
		t.Fatalf("a 101-device activity under a 150 ceiling: outcome=%s cause=%s service_class=%q token_posts=%d activity_posts=%d", record.Outcome, record.Cause, FailureClass(err), f.count("POST /auth/oauth2/token"), posts)
	}
	if events := d.audits(t, record.ID); len(events) != 2 || events[0].data["deviceCount"] != float64(101) {
		t.Fatalf("audit %+v", events)
	}
}

// Hold back the body until the fixture starts reading it. This makes a final
// response to the headers alone observable without relying on packet timing.
func TestActivityCeilingFixtureWaitsForPostBody(t *testing.T) {
	raiseActivityCeiling(t, 150)
	f, devices := newActivityCeilingFixture(t)
	body, err := json.Marshal(ActivityRequest{Type: ActivityAssignDevices, Server: fixtureServerID, Devices: devices})
	if err != nil {
		t.Fatal("could not encode synthetic activity")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	dialer := tls.Dialer{Config: f.server.Client().Transport.(*http.Transport).TLSClientConfig}
	conn, err := dialer.DialContext(ctx, "tcp", f.server.Listener.Addr().String())
	if err != nil {
		t.Fatal("could not connect to the loopback fixture")
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal("could not bound loopback I/O")
	}

	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nExpect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", orgDeviceActivitiesPath, len(body)); err != nil {
		t.Fatal("could not write synthetic activity headers")
	}
	reader := bufio.NewReader(conn)
	readStatus := func(phase string) int {
		t.Helper()
		resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatalf("activity fixture phase=%s: could not read response (received=%d)", phase, f.count("POST "+orgDeviceActivitiesPath))
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}
	if status := readStatus("headers"); status != http.StatusContinue {
		t.Fatalf("activity fixture phase=headers: status=%d before sending body, want 100 (received=%d)", status, f.count("POST "+orgDeviceActivitiesPath))
	}
	if _, err := conn.Write(body); err != nil {
		t.Fatal("could not write synthetic activity body")
	}
	if status, posts := readStatus("body"), f.count("POST "+orgDeviceActivitiesPath); status != http.StatusCreated || posts != 1 {
		t.Fatalf("activity fixture phase=body: status=%d received=%d, want 201 and one POST", status, posts)
	}
}
