//go:build e2e

package fetch_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func (s *suite) cancelRequest(t *testing.T) {
	arrived, canceled := make(chan struct{}), make(chan struct{})
	p := s.target.plan(reply{status: 200, arrived: arrived, canceled: canceled})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", s.base+"/api/v0/fetch?z="+url.QueryEscape(origin+p), nil)
	check(t, err)
	req.Header = s.headers("")
	done := make(chan error, 1)
	go func() {
		r, err := s.client.Do(req)
		if r != nil {
			r.Body.Close()
		}
		done <- err
	}()
	select {
	case <-arrived:
	case err := <-done:
		t.Fatalf("request did not reach target: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("target did not receive request")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected client error: %v", err)
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("target connection stayed open after cancellation")
	}
	s.count(t, p, 1)
}

func (s *suite) deadline(t *testing.T) {
	// Each wait fits a fresh deadline. Both waits cannot fit one 30-second deadline.
	p := s.target.plan(reply{status: 429, after: "16"}, reply{status: 429, after: "16"}, valid)
	start := time.Now()
	r := s.fetch(t, "GET", origin+p, "")
	r.expect(t, 429, "rate-limited")
	elapsed := time.Since(start)
	if elapsed < 16*time.Second || elapsed >= 30*time.Second {
		t.Errorf("expected one wait before the deadline, got %v", elapsed)
	}
	s.trace(t, r, "rate-limited/cooldown", "rate-limited/stop")
	s.count(t, p, 2)
}
