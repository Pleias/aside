package fetch

import (
	"context"
	"errors"
	"sync"

	"github.com/alpkeskin/rota/core/internal/database"
	"github.com/alpkeskin/rota/core/internal/models"
	"github.com/alpkeskin/rota/core/internal/proxy"
	"github.com/alpkeskin/rota/core/internal/repository"
)

type pool struct {
	db   *database.DB
	repo *repository.PoolRepository
	id   int

	mu       sync.Mutex
	selector *proxy.PoolSelector
	method   string
	stick    int
}

func (p *pool) selectProxy(ctx context.Context, exclude []int) (*models.Proxy, error) {
	cfg, err := p.repo.GetByID(ctx, p.id)
	if err != nil {
		return nil, err
	}
	if cfg == nil || !cfg.Enabled {
		return nil, errors.New("fetch pool is not available")
	}

	// Use a separate selector for retries. Exclusions apply only to this request.
	var selector *proxy.PoolSelector
	if len(exclude) > 0 {
		selector = proxy.NewPoolSelector(p.db, *cfg)
	} else {
		selector = p.firstSelector(*cfg)
	}
	if err := selector.Refresh(ctx); err != nil {
		return nil, err
	}
	for _, id := range exclude {
		selector.RemoveProxy(id)
	}
	return selector.Select(ctx)
}

func (p *pool) firstSelector(cfg models.ProxyPool) *proxy.PoolSelector {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.selector == nil || cfg.RotationMethod != p.method || cfg.StickCount != p.stick {
		p.selector = proxy.NewPoolSelector(p.db, cfg)
		p.method = cfg.RotationMethod
		p.stick = cfg.StickCount
	}
	return p.selector
}
