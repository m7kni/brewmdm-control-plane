package ade

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- Apple ADE GET /session mandates OAuth 1.0a HMAC-SHA1; no algorithm substitution is interoperable.
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

func percent(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
func (c *Client) authorization() (string, error) {
	nonce := make([]byte, 24)
	if _, err := io.ReadFull(c.random, nonce); err != nil {
		return "", failure("session", "upstream-unavailable", 0)
	}
	defer clear(nonce)
	t := c.cache.token
	p := map[string]string{
		"oauth_consumer_key": string(t.consumerKey), "oauth_token": string(t.accessToken),
		"oauth_nonce": hex.EncodeToString(nonce), "oauth_timestamp": strconv.FormatInt(c.now().Unix(), 10),
		"oauth_signature_method": "HMAC-SHA1", "oauth_version": "1.0",
	}
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(p))
	for _, k := range keys {
		pairs = append(pairs, percent(k)+"="+percent(p[k]))
	}
	base := "GET&" + percent(appleOrigin+"/session") + "&" + percent(strings.Join(pairs, "&"))
	key := percent(string(t.consumerSecret)) + "&" + percent(string(t.accessSecret))
	mac := hmac.New(sha1.New, []byte(key))
	_, _ = mac.Write([]byte(base))
	p["oauth_signature"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	keys = append(keys, "oauth_signature")
	sort.Strings(keys)
	pairs = pairs[:0]
	for _, k := range keys {
		pairs = append(pairs, percent(k)+"=\""+percent(p[k])+"\"")
	}
	return "OAuth " + strings.Join(pairs, ", "), nil
}
