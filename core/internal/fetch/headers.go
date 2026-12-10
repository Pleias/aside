package fetch

import (
	"net/http"
	"strings"
)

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

func requestHeaders(in http.Header) http.Header {
	h := in.Clone()
	stripConnection(h)
	for _, name := range []string{
		"Host", "Content-Length", "Authorization", "Cookie", "X-CSRF-Token", "X-Request-ID",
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
