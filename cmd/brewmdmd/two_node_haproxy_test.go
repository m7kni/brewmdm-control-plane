//go:build two_node_proof

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
)

const (
	twoNodeHAProxyImage = "haproxy:3.5.1-alpine@sha256:528c432f2e74769cb1cff02e8fbe71af562c34ab32ad5a5d9cdb3ec47c3533aa"
	// twoNodeServerHeader names the node whose answer HAProxy passed on. An
	// answer HAProxy made itself has none.
	twoNodeServerHeader = "X-Fixture-Server"
)

// TestTwoNodesBehindHAProxy runs proveTwoNodes on shared directories with
// HAProxy choosing the node: its own health checks, retries and redispatch
// stand between the clients and the nodes.
func TestTwoNodesBehindHAProxy(t *testing.T) { proveTwoNodes(t, false, true) }

// startHAProxy puts HAProxy between the fixture's front, which keeps TLS and
// the record of who answered, and the running nodes. The package transfers name
// their node; a pinned front bypasses HAProxy, so that the control run cannot
// leave the dead node.
func (fixture *twoNodeFixture) startHAProxy(ctx context.Context, t *testing.T, addresses []string) {
	t.Helper()
	listen := twoNodeAddress(t)
	var rules, servers strings.Builder
	for index, address := range addresses {
		fmt.Fprintf(&rules, "    use-server node%d if { req.hdr(%s) -m str %d }\n", index, twoNodeTargetHeader, index)
		fmt.Fprintf(&servers, "    server node%d %s\n", index, address)
	}
	configuration := `global
    log stdout format raw local0
    # One thread, so that consecutive requests go to different nodes. A large
    # host gets several thread groups by default, and each takes its own turn
    # at the servers: all of one enrolment's requests could reach one node.
    nbthread 1

defaults
    mode http
    log global
    option httplog
    timeout connect 2s
    timeout http-request 10s
    timeout client 1h
    timeout server 1h
    retries 2
    option redispatch 1

frontend edge
    bind ` + listen + `
    default_backend nodes

backend nodes
    balance roundrobin
    option httpchk
    http-check send meth GET uri /readyz ver HTTP/1.1 hdr Host control-plane-front
    http-check expect status 200
    # A stopping node refuses /readyz at once and goes on serving everything else
    # until the check has taken it out.
    http-request disable-l7-retry unless { method GET } { path /readyz }
    retry-on conn-failure 503
    http-response set-header ` + twoNodeServerHeader + ` %s
` + rules.String() + `    default-server check inter 1s fastinter 500ms fall 2 rise 1
` + servers.String()

	container := "two-node-haproxy-" + uuid.NewString()
	if _, err := twoNodeDocker(ctx, nil, nil, "create", "--name", container, "--network", fixture.namespace,
		"--label", twoNodeSessionLabel+"="+testcontainers.SessionID(), "--user", "65532:65532", "--cap-drop", "ALL",
		twoNodeHAProxyImage, "haproxy", "-f", twoNodeSecrets+"/haproxy.cfg"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		step, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if t.Failed() {
			logs := exec.CommandContext(step, "docker", "logs", "--tail", "200", container) // #nosec G204 -- this test's own container.
			output, _ := logs.CombinedOutput()
			t.Logf("HAProxy, synthetic data only:\n%s", output)
		}
		if _, err := twoNodeDocker(step, nil, nil, "rm", "--force", "--volumes", container); err != nil {
			t.Errorf("remove HAProxy: %v", err)
		}
	})
	archive := twoNodeSecretArchive(t, map[string][]byte{"haproxy.cfg": []byte(configuration)})
	if _, err := twoNodeDocker(ctx, bytes.NewReader(archive), nil, "cp", "-", container+":/"); err != nil {
		t.Fatal(err)
	}
	if _, err := twoNodeDocker(ctx, nil, nil, "start", container); err != nil {
		t.Fatal(err)
	}
	starting, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
	if err := twoNodeAwait(starting, func() (bool, error) {
		request, err := http.NewRequestWithContext(starting, http.MethodGet, "http://"+listen+"/readyz", nil)
		if err != nil {
			return false, err
		}
		response, err := client.Do(request)
		if err != nil {
			return false, nil // Not listening yet.
		}
		_ = response.Body.Close()
		return response.StatusCode == http.StatusOK, nil
	}); err != nil {
		t.Fatalf("HAProxy did not serve a node: %v", err)
	}
	fixture.front.balanceThrough(&url.URL{Scheme: "http", Host: listen})
	t.Log("evidence: HAProxy chooses the node in this run")
}
