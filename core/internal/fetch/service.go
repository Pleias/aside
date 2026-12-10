// Package fetch forwards approved requests and checks the response before release.
package fetch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alpkeskin/rota/core/internal/database"
	"github.com/alpkeskin/rota/core/internal/models"
	"github.com/alpkeskin/rota/core/internal/repository"
	"github.com/alpkeskin/rota/core/pkg/logger"
)

const CallTimeout = 30 * time.Second
const maxAttempts = 3

type Result struct {
	Status  int
	Header  http.Header
	Body    []byte
	Class   string
	retryAt time.Time
}

func failure(status int, class string) Result {
	return Result{Status: status, Class: class}
}

type Service struct {
	dest             *Destinations
	pool             pool
	cooldowns        cooldowns
	isDashboardToken func(string) bool
	log              *logger.Logger
}

func NewService(db *database.DB, poolID int, dest *Destinations, isDashboardToken func(string) bool, log *logger.Logger) *Service {
	return &Service{
		dest:             dest,
		pool:             pool{db: db, repo: repository.NewPoolRepository(db), id: poolID},
		cooldowns:        cooldowns{until: make(map[string]time.Time)},
		isDashboardToken: isDashboardToken,
		log:              log,
	}
}

// Fetch uses the caller's deadline for pool selection, sends, redirects, and waits.
func (s *Service) Fetch(ctx context.Context, id, method string, target *url.URL, in http.Header, body []byte) Result {
	budget := maxAttempts
	switch method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		budget = 1
	default:
		return failure(http.StatusMethodNotAllowed, "method-not-allowed")
	}
	if err := s.dest.Check(target); err != nil {
		return failure(http.StatusForbidden, "destination-denied")
	}
	if class := s.targetCredentialError(target.Scheme, in); class != "" {
		return failure(http.StatusBadRequest, class)
	}

	headers := requestHeaders(in)
	accept := headers
	var selected *models.Proxy
	var exclude []int
	for attempt := 1; ; attempt++ {
		start := time.Now()
		if selected == nil {
			var err error
			selected, err = s.pool.selectProxy(ctx, exclude)
			if err != nil {
				r := failure(http.StatusServiceUnavailable, "no-proxy")
				if ctx.Err() != nil {
					r = contextFailure(ctx)
				}
				s.record(id, 0, attempt, r.Class, "stop", start)
				return r
			}
		}
		key := origin(target)
		if pending := s.cooldowns.wait(ctx, key); pending != nil {
			s.record(id, selected.ID, attempt, pending.Class, "stop", start)
			return *pending
		}

		r, next := s.send(ctx, method, target, headers, accept, body, selected)
		delay := 100 * time.Millisecond << (attempt - 1)
		if r.Class == "temporary-upstream" {
			delay = max(delay, retryDelay(r.Header.Get("Retry-After"), delay))
		}
		if next != nil && attempt == budget && method != http.MethodPost {
			r = failure(http.StatusBadGateway, "redirect-limit")
		}

		action := r.nextAction(ctx, attempt < budget, delay)
		s.record(id, selected.ID, attempt, r.Class, action, start)

		switch action {
		case "redirect":
			if origin(next) != key {
				// Custom headers can contain credentials. Do not copy them to a new origin.
				headers = make(http.Header)
			}
			target = next
		case "retry-other":
			exclude = append(exclude, selected.ID)
			selected = nil
		case "retry-same":
			if !waitFor(ctx, delay) {
				return contextFailure(ctx)
			}
		case "cooldown":
			// The next attempt checks the shared cooldown before the send.
		default:
			return r
		}
	}
}

func (s *Service) send(ctx context.Context, method string, target *url.URL, headers, accept http.Header, body []byte, p *models.Proxy) (Result, *url.URL) {
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return failure(http.StatusBadRequest, "invalid-target"), nil
	}
	req.Header = headers.Clone()
	resp, err := s.dest.Send(req, p)
	if err != nil {
		return sendFailure(ctx, err), nil
	}
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		defer resp.Body.Close()
		headers := resp.Header.Clone()
		stripConnection(headers)
		if class := challengeClass(nil, headers); class != "" {
			return failure(http.StatusBadGateway, class), nil
		}
		locations := headers.Values("Location")
		if len(locations) != 1 || locations[0] == "" || strings.Contains(locations[0], "#") {
			return failure(http.StatusBadGateway, "invalid-redirect"), nil
		}
		next, err := target.Parse(locations[0])
		if err != nil || s.dest.Check(next) != nil || (target.Scheme == "https" && next.Scheme == "http") {
			return failure(http.StatusForbidden, "destination-denied"), nil
		}
		if method != http.MethodPost && len(body) != 0 && origin(target) != origin(next) {
			return failure(http.StatusBadGateway, "redirect-with-body"), nil
		}
		return Result{Status: resp.StatusCode, Class: "redirect"}, next
	}
	var until time.Time
	if resp.StatusCode == http.StatusTooManyRequests {
		// Publish the cooldown before waiting for a possible challenge body.
		h := resp.Header.Clone()
		stripConnection(h)
		until = s.cooldowns.extend(origin(target), retryDelay(validRetryAfter(h), time.Second))
	}
	r := inspect(resp, method, accept)
	if ctx.Err() != nil && resp.StatusCode < 400 {
		return contextFailure(ctx), nil
	}
	r.retryAt = until
	return r, nil
}

func sendFailure(ctx context.Context, err error) Result {
	var dns *net.DNSError
	var network net.Error
	var op *net.OpError
	switch {
	case ctx.Err() != nil:
		return contextFailure(ctx)
	case errors.Is(err, errDestination):
		return failure(http.StatusForbidden, "destination-denied")
	case errors.Is(err, errProxyConnect):
		return failure(http.StatusServiceUnavailable, "proxy-connect")
	case errors.Is(err, errProxyRejected):
		return failure(http.StatusBadGateway, "proxy-rejected")
	case errors.Is(err, errTLS):
		return failure(http.StatusBadGateway, "tls-failure")
	case errors.As(err, &dns):
		return failure(http.StatusBadGateway, "dns-failure")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.ErrClosedPipe),
		errors.As(err, &network) && network.Timeout(), errors.As(err, &op) && (op.Op == "read" || op.Op == "write"):
		return failure(http.StatusBadGateway, "interrupted")
	default:
		// A malformed response is not evidence of a temporary network failure.
		return failure(http.StatusBadGateway, "upstream-error")
	}
}

func contextFailure(ctx context.Context) Result {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return failure(http.StatusGatewayTimeout, "deadline")
	}
	return failure(http.StatusRequestTimeout, "canceled")
}

func (s *Service) record(id string, proxyID, attempt int, class, action string, start time.Time) {
	s.log.Info("fetch attempt", "request_id", id, "proxy_id", proxyID, "attempt", attempt,
		"class", class, "action", action, "duration_ms", time.Since(start).Milliseconds())
}

func (r Result) nextAction(ctx context.Context, more bool, delay time.Duration) string {
	if ctx.Err() != nil {
		return "stop"
	}
	switch r.Class {
	case "complete", "verified", "content-type-match":
		return "return"
	}
	if !more {
		return "stop"
	}
	switch r.Class {
	case "redirect":
		return "redirect"
	case "proxy-connect":
		return "retry-other"
	case "rate-limited":
		if fitsDeadline(ctx, r.retryAt) {
			return "cooldown"
		}
	case "interrupted", "temporary-upstream":
		if fitsDeadline(ctx, time.Now().Add(delay)) {
			return "retry-same"
		}
	}
	return "stop"
}
