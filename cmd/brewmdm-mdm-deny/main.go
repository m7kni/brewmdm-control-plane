// brewmdm-mdm-deny is the dependency-free refusal endpoint for the ordinary
// MDM host's asset subtree.
package main

import (
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/serverlimits"
)

func main() {
	if err := run(); err != nil {
		_, _ = os.Stderr.WriteString("brewmdm-mdm-deny: " + err.Error() + "\n")
		os.Exit(1)
	}
}

func run() error {
	address, err := listenAddress(os.Getenv("BREWMDM_MDM_DENY_ADDR"))
	if err != nil {
		return err
	}
	server := &http.Server{Addr: address, Handler: denyHandler{}, MaxHeaderBytes: serverlimits.HeaderBytes, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return errors.New("serve asset refusals")
	}
	return nil
}

type denyHandler struct{}

func (denyHandler) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Length", "0")
	writer.WriteHeader(http.StatusBadRequest)
}

func listenAddress(value string) (string, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || net.ParseIP(host) == nil {
		return "", errors.New("BREWMDM_MDM_DENY_ADDR must be an explicit IP address and port")
	}
	parsedPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || parsedPort == 0 {
		return "", errors.New("BREWMDM_MDM_DENY_ADDR must be an explicit host and port")
	}
	return value, nil
}
