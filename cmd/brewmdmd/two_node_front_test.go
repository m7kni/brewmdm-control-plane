//go:build two_node_proof

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The front removes both request headers before a node sees the request. The
// first names the enrolment a request belongs to. The second picks one node
// outside the rotation, which only the package transfers use.
const (
	twoNodeFlowHeader   = "X-Fixture-Flow"
	twoNodeTargetHeader = "X-Fixture-Node"
	// twoNodeRefusalHeader marks an answer the front made itself, so a node's
	// own 503 is never mistaken for one.
	twoNodeRefusalHeader = "X-Fixture-Front"

	twoNodeHealthInterval = 2 * time.Second
	twoNodeRetryInterval  = 250 * time.Millisecond
)

type twoNodeRoute struct {
	node     int
	flow     string
	balanced bool // HAProxy chooses the node and names it in the answer
	upstream *url.URL
}

type twoNodeRouteKey struct{}

// twoNodeFront is the load balancer: strict round robin over the nodes whose
// /readyz answers 200, no affinity, and a new connection for every request on
// both sides. It answers 502 when a node cannot be reached and 503 when no node
// is in rotation, as an ordinary load balancer does. After balanceThrough,
// HAProxy makes that choice and the front only records it.
type twoNodeFront struct {
	server *httptest.Server
	nodes  []*url.URL

	mu       sync.Mutex
	inUse    []bool
	next     int
	pinned   int // -1 unless every request goes to one node, healthy or not
	served   map[string]map[int]int
	refusals map[int]int
	balancer *url.URL // HAProxy, when it chooses the node
}

func startTwoNodeFront(t *testing.T, addresses []string) *twoNodeFront {
	t.Helper()
	front := &twoNodeFront{inUse: make([]bool, len(addresses)), pinned: -1, served: map[string]map[int]int{}, refusals: map[int]int{}}
	for _, address := range addresses {
		front.nodes = append(front.nodes, &url.URL{Scheme: "http", Host: address})
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			route, _ := request.In.Context().Value(twoNodeRouteKey{}).(twoNodeRoute)
			request.SetURL(route.upstream)
			request.Out.Host = request.In.Host
		},
		Transport: &http.Transport{DisableKeepAlives: true},
		ModifyResponse: func(response *http.Response) error {
			route, ok := response.Request.Context().Value(twoNodeRouteKey{}).(twoNodeRoute)
			if !ok {
				return nil
			}
			if route.balanced {
				name := response.Header.Get(twoNodeServerHeader)
				response.Header.Del(twoNodeServerHeader)
				if name == "" {
					if response.StatusCode == http.StatusBadGateway || response.StatusCode == http.StatusServiceUnavailable {
						front.countRefusal(response.StatusCode)
						response.Header.Set(twoNodeRefusalHeader, "refused")
					}
					return nil
				}
				node, err := strconv.Atoi(strings.TrimPrefix(name, "node"))
				if err != nil {
					return fmt.Errorf("unknown HAProxy server %q", name)
				}
				route.node = node
			}
			front.record(route)
			return nil
		},
		ErrorHandler: func(writer http.ResponseWriter, _ *http.Request, _ error) {
			front.refuse(writer, http.StatusBadGateway)
		},
	}
	front.server = httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		flow, target := request.Header.Get(twoNodeFlowHeader), request.Header.Get(twoNodeTargetHeader)
		request.Header.Del(twoNodeFlowHeader)
		request.Header.Del(twoNodeTargetHeader)
		route := twoNodeRoute{flow: flow}
		if balancer := front.unpinnedBalancer(); balancer != nil {
			route.balanced, route.upstream = true, balancer
			if target != "" {
				request.Header.Set(twoNodeTargetHeader, target)
			}
		} else {
			node, ok := front.choose(target)
			if !ok {
				front.refuse(writer, http.StatusServiceUnavailable)
				return
			}
			route.node, route.upstream = node, front.nodes[node]
		}
		proxy.ServeHTTP(writer, request.WithContext(context.WithValue(request.Context(), twoNodeRouteKey{}, route)))
	}))
	front.server.Config.SetKeepAlivesEnabled(false)
	front.server.StartTLS()
	t.Cleanup(front.server.Close)
	return front
}

// origin is the deployment's public origin. The identity provider is on the
// numeric loopback address, so the two are different sites.
func (front *twoNodeFront) origin() string {
	return strings.Replace(front.server.URL, "127.0.0.1", "localhost", 1)
}

func (front *twoNodeFront) choose(target string) (int, bool) {
	front.mu.Lock()
	defer front.mu.Unlock()
	if front.pinned >= 0 {
		return front.pinned, true
	}
	if target != "" {
		node, err := strconv.Atoi(target)
		return node, err == nil && node >= 0 && node < len(front.nodes)
	}
	for range front.nodes {
		candidate := front.next
		front.next = (front.next + 1) % len(front.nodes)
		if front.inUse[candidate] {
			return candidate, true
		}
	}
	return 0, false
}

func (front *twoNodeFront) record(route twoNodeRoute) {
	front.mu.Lock()
	defer front.mu.Unlock()
	if front.served[route.flow] == nil {
		front.served[route.flow] = map[int]int{}
	}
	front.served[route.flow][route.node]++
}

// balanceThrough hands the choice of node to the load balancer at upstream.
func (front *twoNodeFront) balanceThrough(upstream *url.URL) {
	front.mu.Lock()
	defer front.mu.Unlock()
	front.balancer = upstream
}

func (front *twoNodeFront) unpinnedBalancer() *url.URL {
	front.mu.Lock()
	defer front.mu.Unlock()
	if front.pinned >= 0 {
		return nil
	}
	return front.balancer
}

func (front *twoNodeFront) countRefusal(status int) {
	front.mu.Lock()
	defer front.mu.Unlock()
	front.refusals[status]++
}

func (front *twoNodeFront) refuse(writer http.ResponseWriter, status int) {
	front.countRefusal(status)
	writer.Header().Set(twoNodeRefusalHeader, "refused")
	writer.WriteHeader(status)
}

// servedBy counts the requests of one flow that each node answered.
func (front *twoNodeFront) servedBy(flow string) map[int]int {
	front.mu.Lock()
	defer front.mu.Unlock()
	return maps.Clone(front.served[flow])
}

// refused counts the answers the front made itself, by status.
func (front *twoNodeFront) refused() map[int]int {
	front.mu.Lock()
	defer front.mu.Unlock()
	return maps.Clone(front.refusals)
}

// pin sends every request to one node whatever its health; -1 ends that.
func (front *twoNodeFront) pin(node int) {
	front.mu.Lock()
	defer front.mu.Unlock()
	front.pinned = node
}

// probe asks one node's /readyz and puts the node in or out of rotation.
func (front *twoNodeFront) probe(ctx context.Context, node int) bool {
	step, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	healthy := false
	request, err := http.NewRequestWithContext(step, http.MethodGet, front.nodes[node].String()+"/readyz", nil)
	if err == nil {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		if response, err := client.Do(request); err == nil {
			_ = response.Body.Close()
			healthy = response.StatusCode == http.StatusOK
		}
	}
	front.mu.Lock()
	defer front.mu.Unlock()
	front.inUse[node] = healthy
	return healthy
}

// watch repeats the health check until ctx ends.
func (front *twoNodeFront) watch(ctx context.Context) {
	ticker := time.NewTicker(twoNodeHealthInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for node := range front.nodes {
			front.probe(ctx, node)
		}
	}
}

// twoNodeRefusal is the front's own answer, still standing at the deadline.
type twoNodeRefusal struct{ status int }

func (refusal twoNodeRefusal) Error() string {
	return fmt.Sprintf("the front still answered %d at the deadline", refusal.status)
}

// twoNodeTransport labels a client's requests for the front and, like a device,
// tries again after the front's 502 or 503 until the request's context ends. A
// refused request never reached a node, so repeating it is safe. A node's own
// answer is returned as it is.
type twoNodeTransport struct {
	base         http.RoundTripper
	flow, target string
}

func (transport twoNodeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	var body []byte
	if request.Body != nil {
		var err error
		body, err = io.ReadAll(request.Body)
		_ = request.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	ctx := request.Context()
	var refused error
	for {
		attempt := request.Clone(ctx)
		attempt.Header.Set(twoNodeFlowHeader, transport.flow)
		if transport.target != "" {
			attempt.Header.Set(twoNodeTargetHeader, transport.target)
		}
		attempt.Body, attempt.ContentLength = http.NoBody, int64(len(body))
		if len(body) > 0 {
			attempt.Body = io.NopCloser(bytes.NewReader(body))
		}
		response, err := transport.base.RoundTrip(attempt)
		if err != nil {
			return nil, errors.Join(refused, err)
		}
		if response.Header.Get(twoNodeRefusalHeader) == "" {
			return response, nil
		}
		_ = response.Body.Close()
		refused = twoNodeRefusal{response.StatusCode}
		select {
		case <-ctx.Done():
			return nil, errors.Join(refused, ctx.Err())
		case <-time.After(twoNodeRetryInterval):
		}
	}
}

// client returns a client of the front that opens a connection per request and
// follows no redirect. An empty target leaves the choice of node to the front.
func (front *twoNodeFront) client(flow, target string) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(front.server.Certificate())
	return &http.Client{
		Transport: twoNodeTransport{flow: flow, target: target, base: &http.Transport{
			DisableKeepAlives: true,
			// The httptest certificate names example.com, not localhost.
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12},
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
