package fetch

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/http/httpguts"
)

const (
	documentLimit  = 16 << 20
	challengeLimit = 64 << 10
)

func inspect(resp *http.Response, method string, accept http.Header) Result {
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	status := resp.StatusCode
	headers := resp.Header.Clone()
	stripConnection(headers)
	if status < 200 {
		return failure(502, "unexpected-status")
	}
	noBody := method == http.MethodHead || status == 204 || status == 205 || status == 304
	if status >= 400 {
		return inspectError(resp, headers, noBody)
	}
	if status >= 300 && status != 304 {
		return failure(502, "unexpected-redirect")
	}
	h := safeResponseHeader(headers)
	if noBody {
		if class := challengeClass(nil, headers); class != "" {
			return failure(502, class)
		}
		return Result{Status: status, Header: h, Class: "complete"}
	}
	if resp.Uncompressed || len(headers.Values("Content-Encoding")) != len(resp.Header.Values("Content-Encoding")) {
		return failure(502, "unsupported-encoding")
	}
	var wire []byte
	var err error
	if resp.Body != nil {
		wire, err = io.ReadAll(io.LimitReader(resp.Body, documentLimit+1))
	}
	class := ""
	switch {
	case len(wire) > documentLimit:
		class = "response-too-large"
	case err != nil || !completeLength(resp, len(wire)):
		class = "interrupted"
	}
	limit := documentLimit
	if class != "" {
		limit = challengeLimit
	}
	decoded, decodeClass := decodeDocument(wire, h, limit)
	if c := challengeClass(decoded, headers); c != "" {
		return failure(502, c)
	}
	if class != "" {
		return failure(502, class)
	}
	if decodeClass != "" {
		return failure(502, decodeClass)
	}
	class = "complete"
	switch want := expectedType(accept); want {
	case "":
	case "application/pdf":
		if status == 206 || !bytes.HasPrefix(decoded, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimRight(decoded, "\x00\t\n\f\r "), []byte("%%EOF")) {
			return failure(502, "wrong-content")
		}
		class = "verified"
	default:
		if responseType(h) != want {
			return failure(502, "wrong-content")
		}
		class = "content-type-match"
	}
	return Result{Status: status, Header: h, Body: wire, Class: class}
}

func completeLength(resp *http.Response, n int) bool {
	if resp.ContentLength >= 0 && resp.ContentLength != int64(n) {
		return false
	}
	for _, v := range resp.Header.Values("Content-Length") {
		length, err := strconv.ParseUint(strings.TrimSpace(v), 10, 63)
		if err != nil || length != uint64(n) {
			return false
		}
	}
	return true
}

// Keep the decoded prefix if the stream ends with an error.
func decodeDocument(wire []byte, h http.Header, limit int) ([]byte, string) {
	switch strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ","))) {
	case "", "identity":
		if len(wire) > limit {
			return wire[:limit], "response-too-large"
		}
		return wire, ""
	case "gzip":
		z, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			return nil, "wrong-content"
		}
		defer z.Close()
		b, err := io.ReadAll(io.LimitReader(z, int64(limit)+1))
		if len(b) > limit {
			return b[:limit], "response-too-large"
		}
		if err != nil {
			return b, "wrong-content"
		}
		return b, ""
	default:
		return nil, "unsupported-encoding"
	}
}

func expectedType(h http.Header) string {
	values := h.Values("Accept")
	if len(values) != 1 {
		return ""
	}
	t, p, err := mime.ParseMediaType(values[0])
	if err != nil || !strings.Contains(t, "/") || strings.Contains(t, "*") {
		return ""
	}
	if v, ok := p["q"]; ok {
		q, err := strconv.ParseFloat(v, 64)
		if err != nil || !(q > 0 && q <= 1) {
			return ""
		}
	}
	return t
}

func responseType(h http.Header) string {
	if len(h.Values("Content-Type")) != 1 {
		return ""
	}
	t, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return t
}

func safeResponseHeader(h http.Header) http.Header {
	out := make(http.Header)
	for _, key := range []string{"Content-Type", "Content-Encoding", "Content-Language", "Content-Length", "Last-Modified", "ETag", "Content-Range", "Accept-Ranges"} {
		for _, v := range h.Values(key) {
			if httpguts.ValidHeaderFieldValue(v) {
				out.Add(key, v)
			}
		}
	}
	return out
}

func inspectError(resp *http.Response, h http.Header, noBody bool) Result {
	var prefix []byte
	if !noBody && resp.Body != nil && !resp.Uncompressed {
		wire, _ := io.ReadAll(io.LimitReader(resp.Body, challengeLimit))
		prefix, _ = decodeDocument(wire, resp.Header, challengeLimit)
	}
	class := challengeClass(prefix, h)
	if class == "" {
		switch resp.StatusCode {
		case 401:
			class = "login"
		case 403:
			class = "access-denied"
		case 404, 410:
			class = "missing-document"
		case 429:
			class = "rate-limited"
		case 503:
			class = "temporary-upstream"
		default:
			class = "upstream-error"
		}
	}
	r := failure(resp.StatusCode, class)
	if resp.StatusCode == 429 || resp.StatusCode == 503 {
		if v := validRetryAfter(h); v != "" {
			r.Header = http.Header{"Retry-After": {v}}
		}
	}
	return r
}

func validRetryAfter(h http.Header) string {
	if len(h.Values("Retry-After")) != 1 {
		return ""
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v != "" && strings.Trim(v, "0123456789") == "" {
		return v
	}
	if _, err := http.ParseTime(v); err == nil {
		return v
	}
	return ""
}

// Check page elements, not words in document text.
func challengeClass(body []byte, h http.Header) string {
	verdict := ""
	if strings.EqualFold(h.Get("Cf-Mitigated"), "challenge") {
		verdict = "bot-wall"
	}
	if len(body) > challengeLimit {
		body = body[:challengeLimit]
	}
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(body) == 0 || body[0] != '<' {
		return verdict
	}
	if responseType(h) != "text/html" && !strings.HasPrefix(http.DetectContentType(body), "text/html") && !bytes.HasPrefix(bytes.ToLower(body[:min(len(body), 6)]), []byte("<form")) {
		return verdict
	}
	z := html.NewTokenizer(bytes.NewReader(body))
	heading := ""
	for {
		switch z.Next() {
		case html.ErrorToken:
			return verdict
		case html.EndTagToken:
			name, _ := z.TagName()
			if string(name) == heading {
				heading = ""
			}
		case html.TextToken:
			if heading == "" {
				continue
			}
			text := strings.ToLower(strings.Join(strings.Fields(string(z.Text())), " "))
			switch text {
			case "captcha", "complete the captcha":
				return "captcha"
			case "just a moment...", "checking your browser", "verify you are human", "attention required! | cloudflare":
				verdict = "bot-wall"
			case "access denied", "request blocked", "forbidden":
				verdict = "access-denied"
			case "login", "log in", "sign in", "login required":
				verdict = "login"
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data == "title" || t.Data == "h1" {
				heading = t.Data
			}
			for _, a := range t.Attr {
				v := strings.ToLower(a.Val)
				switch a.Key {
				case "type":
					if t.Data == "input" && v == "password" {
						verdict = "login"
					}
				case "class":
					for _, c := range strings.Fields(v) {
						switch c {
						case "g-recaptcha", "h-captcha", "cf-turnstile":
							return "captcha"
						}
					}
				case "id":
					if t.Data == "form" && v == "challenge-form" {
						verdict = "bot-wall"
					}
				case "src":
					if t.Data == "script" || t.Data == "iframe" {
						switch {
						case strings.Contains(v, "/recaptcha/"), strings.Contains(v, "hcaptcha.com/"), strings.Contains(v, "challenges.cloudflare.com/turnstile/"):
							return "captcha"
						case strings.Contains(v, "/cdn-cgi/challenge-platform/"):
							verdict = "bot-wall"
						}
					}
				}
			}
		}
	}
}
