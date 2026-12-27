// Package packagebucket keeps package bytes in an S3-compatible bucket, so that
// the nodes of one deployment need no shared directory (#4371). Objects are
// named by their SHA-256 and never change. A node reads one back into its own
// directory and checks it there before anything is served.
package packagebucket

import (
	"log/slog"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// Connection is a whole bucket connection as Settings saves it. The secret is
// write-only: no view returns it, and no format verb or log handler prints it.
type Connection struct {
	Endpoint        string `json:"endpoint"`
	Region          string `json:"region"`
	Bucket          string `json:"bucket"`
	Prefix          string `json:"prefix"`
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
}

func (Connection) String() string       { return "package bucket connection" }
func (Connection) GoString() string     { return "package bucket connection" }
func (Connection) LogValue() slog.Value { return slog.StringValue("package bucket connection") }

var (
	regionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
	// Printable ASCII without a space: a key is sent in a header.
	accessKeyPattern = regexp.MustCompile(`^[!-~]{1,128}$`)
	secretKeyPattern = regexp.MustCompile(`^[!-~]{1,256}$`)
)

// Valid reports whether every part has a usable shape. It contacts nothing.
func (connection Connection) Valid() bool {
	return validEndpoint(connection.Endpoint) && regionPattern.MatchString(connection.Region) &&
		bucketPattern.MatchString(connection.Bucket) && !strings.Contains(connection.Bucket, "..") &&
		(connection.Prefix == "" || len(connection.Prefix) <= 128 && prefixPattern.MatchString(connection.Prefix)) &&
		accessKeyPattern.MatchString(connection.AccessKeyID) && secretKeyPattern.MatchString(connection.SecretAccessKey)
}

var thisNetwork = netip.MustParsePrefix("0.0.0.0/8")

// disallowedAddress reports addresses a bucket connection may not target:
// invalid, unspecified, this-network, link-local and multicast ranges. Private
// and loopback ranges remain allowed for self-hosted storage.
func disallowedAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return true
	}
	address = address.Unmap()
	return address.IsUnspecified() ||
		address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() ||
		address.IsInterfaceLocalMulticast() ||
		address.IsMulticast() ||
		thisNetwork.Contains(address)
}

// validEndpoint accepts an HTTPS origin, public or private, excluding
// disallowed address literals. Plain HTTP is only for a server on the node's
// own loopback interface.
func validEndpoint(value string) bool {
	endpoint, err := url.Parse(value)
	if err != nil || len(value) > 255 || endpoint.Host == "" || endpoint.Hostname() == "" || endpoint.Scheme+"://"+endpoint.Host != value {
		return false
	}
	host := endpoint.Hostname()
	switch endpoint.Scheme {
	case "https":
		if address, err := netip.ParseAddr(host); err == nil {
			return address.Zone() == "" && !disallowedAddress(address)
		}
		return true
	case "http":
		address, err := netip.ParseAddr(host)
		return err == nil && address.Zone() == "" && address.Unmap().IsLoopback()
	default:
		return false
	}
}
