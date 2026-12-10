package fetch

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Each origin has at most one cooldown time in this process.
type cooldowns struct {
	mu        sync.Mutex
	until     map[string]time.Time
	nextSweep time.Time
}

func retryDelay(value string, fallback time.Duration) time.Duration {
	value = strings.TrimSpace(value)
	if value != "" && strings.Trim(value, "0123456789") == "" {
		seconds, err := strconv.ParseUint(value, 10, 64)
		if err != nil || seconds > math.MaxInt64/uint64(time.Second) {
			return time.Duration(math.MaxInt64)
		}
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(date))
	}
	return fallback
}

func (c *cooldowns) extend(key string, delay time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if !now.Before(c.nextSweep) {
		// With unrestricted public origins, callers might never visit a rate-limited site again.
		for origin, until := range c.until {
			if !until.After(now) {
				delete(c.until, origin)
			}
		}
		c.nextSweep = now.Add(time.Minute)
	}
	until := now.Add(delay)
	if until.After(c.until[key]) {
		c.until[key] = until
	}
	return c.until[key]
}

// wait checks again after each timer. Another request can extend the cooldown.
func (c *cooldowns) wait(ctx context.Context, key string) *Result {
	for {
		if ctx.Err() != nil {
			r := contextFailure(ctx)
			return &r
		}
		c.mu.Lock()
		until := c.until[key]
		delay := time.Until(until)
		if delay <= 0 {
			delete(c.until, key)
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()

		if !fitsDeadline(ctx, until) {
			r := failure(http.StatusTooManyRequests, "rate-limited")
			seconds := int64(delay / time.Second)
			if delay%time.Second != 0 {
				seconds++
			}
			r.Header = http.Header{"Retry-After": {strconv.FormatInt(seconds, 10)}}
			return &r
		}
		if !waitFor(ctx, delay) {
			r := contextFailure(ctx)
			return &r
		}
	}
}

func fitsDeadline(ctx context.Context, until time.Time) bool {
	deadline, ok := ctx.Deadline()
	return !ok || until.Before(deadline)
}

func waitFor(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
