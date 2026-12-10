package fetch

import (
	"net/http"
	"strings"

	"github.com/alpkeskin/rota/core/internal/apikey"
)

const CredentialHeader = "Z-Authorization"

// stripConnection removes hop headers, including fields that the sender names.
func stripConnection(h http.Header) {
	for _, value := range h.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"TE", "Trailer", "Transfer-Encoding", "Upgrade", "HTTP2-Settings",
	} {
		h.Del(name)
	}
}

// targetCredentialError checks the two headers that carry target credentials.
func (s *Service) targetCredentialError(scheme string, in http.Header) string {
	for _, name := range []string{"Authorization", "X-API-Key"} {
		for _, value := range in.Values(name) {
			if scheme != "https" {
				return "insecure-target-credentials"
			}
			for _, token := range strings.FieldsFunc(value, credentialSeparator) {
				if strings.HasPrefix(token, apikey.Prefix) || s.isDashboardToken(token) {
					return "invalid-target-credentials"
				}
			}
		}
	}
	return ""
}

func credentialSeparator(r rune) bool {
	return r == ' ' || r == '\t' || r == ',' || r == '=' || r == '"'
}

func requestHeaders(in http.Header) http.Header {
	h := in.Clone()
	stripConnection(h)
	for _, name := range []string{
		"Host", "Content-Length", CredentialHeader, "Cookie", "X-CSRF-Token", "X-Request-ID",
		"Origin", "Referer", "Forwarded", "Via", "X-Real-IP", "X-Client-IP", "True-Client-IP",
		"CF-Connecting-IP", "CF-Connecting-IPv6", "X-Original-URL", "X-Rewrite-URL",
	} {
		h.Del(name)
	}
	for name := range h {
		key := strings.ToLower(name)
		if key == "x-forwarded" || strings.HasPrefix(key, "x-forwarded-") || strings.HasPrefix(key, "x-original-forwarded-") {
			h.Del(name)
		}
	}
	return h
}
