// Package buckettest is an in-memory S3-compatible server for tests. It answers
// only the requests internal/packagebucket makes. The two-node proof uses a real
// server, because this one can only show what the client asks for.
package buckettest

import (
	"crypto/md5" // #nosec G501 -- an ETag is an MD5 by the protocol's definition; nothing relies on it.
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
)

const accessKey = "synthetic-access-key"

// Server holds the objects of every bucket, by "bucket/key".
type Server struct {
	url, secret string

	mu       sync.Mutex
	refused  bool
	readOnly bool
	held     chan struct{} // closed when held requests may go on
	waiting  chan struct{} // one value for each held request
	objects  map[string][]byte
	parts    map[string]map[int][]byte
	stored   int
	read     int
}

// Start serves until the test ends.
func Start(t *testing.T) *Server {
	t.Helper()
	server := &Server{secret: uuid.NewString(), objects: map[string][]byte{}, parts: map[string]map[int][]byte{}}
	listener := httptest.NewServer(server)
	t.Cleanup(listener.Close)
	server.url = listener.URL
	return server
}

// Connection is a usable connection to one bucket.
func (server *Server) Connection(bucket string) packagebucket.Connection {
	return packagebucket.Connection{Endpoint: server.url, Region: "test-1", Bucket: bucket, Prefix: "brewmdm/packages", AccessKeyID: accessKey, SecretAccessKey: server.secret}
}

// Refuse makes every later request fail as unauthorised, or ends that.
func (server *Server) Refuse(refused bool) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.refused = refused
}

// ReadOnly allows existing objects to be read but refuses changes.
func (server *Server) ReadOnly(on bool) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.readOnly = on
}

// Hold makes requests wait until release, or the end of the test. A value
// arrives on asked for each request that waits.
func (server *Server) Hold(t *testing.T) (asked <-chan struct{}, release func()) {
	t.Helper()
	held, waiting := make(chan struct{}), make(chan struct{}, 100)
	server.mu.Lock()
	defer server.mu.Unlock()
	server.held, server.waiting = held, waiting
	release = sync.OnceFunc(func() {
		server.mu.Lock()
		defer server.mu.Unlock()
		server.held, server.waiting = nil, nil
		close(held)
	})
	t.Cleanup(release)
	return waiting, release
}

// Names lists the stored objects.
func (server *Server) Names() []string {
	server.mu.Lock()
	defer server.mu.Unlock()
	return slices.Sorted(maps.Keys(server.objects))
}

// Replace overwrites every object whose name ends in suffix.
func (server *Server) Replace(suffix string, content []byte) {
	server.mu.Lock()
	defer server.mu.Unlock()
	for name := range server.objects {
		if strings.HasSuffix(name, suffix) {
			server.objects[name] = content
		}
	}
}

// Stored counts the objects written, a multipart upload once.
func (server *Server) Stored() int {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.stored
}

// Read counts the objects served.
func (server *Server) Read() int {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.read
}

func refuse(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Content-Type", "application/xml")
	writer.WriteHeader(status)
	_, _ = fmt.Fprintf(writer, "<Error><Code>%s</Code><Message>synthetic refusal</Message></Error>", code)
}

func etag(content []byte) string {
	sum := md5.Sum(content) // #nosec G401 -- see the import.
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (server *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	content, err := io.ReadAll(request.Body)
	if err != nil {
		refuse(writer, http.StatusBadRequest, "IncompleteBody")
		return
	}
	server.mu.Lock()
	held, waiting := server.held, server.waiting
	server.mu.Unlock()
	if held != nil {
		waiting <- struct{}{}
		<-held
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.refused || (server.readOnly && request.Method != http.MethodGet && request.Method != http.MethodHead) || !strings.Contains(request.Header.Get("Authorization"), "Credential="+accessKey+"/") {
		refuse(writer, http.StatusForbidden, "AccessDenied")
		return
	}
	name, query := strings.TrimPrefix(request.URL.Path, "/"), request.URL.Query()
	upload := query.Get("uploadId")
	switch {
	case request.Method == http.MethodPost && query.Has("uploads"):
		upload = uuid.NewString()
		server.parts[upload] = map[int][]byte{}
		_, _ = fmt.Fprintf(writer, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", upload)
	case request.Method == http.MethodPut && upload != "":
		number, err := strconv.Atoi(query.Get("partNumber"))
		if err != nil || server.parts[upload] == nil {
			refuse(writer, http.StatusNotFound, "NoSuchUpload")
			return
		}
		server.parts[upload][number] = content
		writer.Header().Set("ETag", etag(content))
	case request.Method == http.MethodPost && upload != "":
		var completed struct {
			Parts []struct {
				PartNumber int
				ETag       string
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(content, &completed); err != nil || server.parts[upload] == nil {
			refuse(writer, http.StatusBadRequest, "MalformedXML")
			return
		}
		var whole []byte
		for _, part := range completed.Parts {
			stored, ok := server.parts[upload][part.PartNumber]
			if !ok || etag(stored) != part.ETag {
				refuse(writer, http.StatusBadRequest, "InvalidPart")
				return
			}
			whole = append(whole, stored...)
		}
		delete(server.parts, upload)
		server.objects[name], server.stored = whole, server.stored+1
		_, _ = fmt.Fprintf(writer, "<CompleteMultipartUploadResult><ETag>%s</ETag></CompleteMultipartUploadResult>", "synthetic")
	case request.Method == http.MethodPut:
		server.objects[name], server.stored = content, server.stored+1
		writer.Header().Set("ETag", etag(content))
	case request.Method == http.MethodGet:
		stored, ok := server.objects[name]
		if !ok {
			refuse(writer, http.StatusNotFound, "NoSuchKey")
			return
		}
		server.read++
		writer.Header().Set("Content-Length", strconv.Itoa(len(stored)))
		_, _ = writer.Write(stored)
	case request.Method == http.MethodDelete:
		delete(server.objects, name)
		writer.WriteHeader(http.StatusNoContent)
	default:
		refuse(writer, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}
