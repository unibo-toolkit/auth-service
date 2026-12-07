package clients

import (
	"context"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/unibo-toolkit/auth-service/internal/storage/db"
	"golang.org/x/crypto/bcrypt"
	"sync"
	"time"
)

type clientStore interface {
	// GetClientByClientID retrieves a client by its client ID from the underlying store.
	GetClientByClientID(ctx context.Context, clientID string) (db.GetClientByClientIDRow, error)
}

// Registry is a client registry that caches clients in memory for a specified TTL.
type Registry struct {
	store clientStore   // underlying store for clients
	ttl   time.Duration // cache TTL
	mu    sync.RWMutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	client    *Client
	expiresAt time.Time
}

// NewRegistry creates a new client registry with the given store and cache TTL.
func NewRegistry(store clientStore, ttl time.Duration) *Registry {
	return &Registry{
		store: store,
		ttl:   ttl,
		cache: make(map[string]cacheEntry),
	}
}

// ByClientID retrieves a client by its client ID, using the cache if possible.
func (r *Registry) ByClientID(ctx context.Context, clientID string) (*Client, error) {
	r.mu.RLock()
	entry, ok := r.cache[clientID]
	r.mu.RUnlock()

	if !ok || time.Now().After(entry.expiresAt) {
		row, err := r.store.GetClientByClientID(ctx, clientID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrClientNotFound // Do not cache not found clients
			}
			return nil, fmt.Errorf("load client %q: %w", clientID, err)
		}
		entry = cacheEntry{client: fromRow(&row), expiresAt: time.Now().Add(r.ttl)}
		r.mu.Lock()
		r.cache[clientID] = entry
		r.mu.Unlock()
	}
	if entry.client.Disabled {
		return nil, ErrClientDisabled
	}
	return entry.client, nil
}

// Invalidate removes a client from the cache, forcing the next retrieval to fetch from the store.
func (r *Registry) Invalidate(clientID string) {
	r.mu.Lock()
	delete(r.cache, clientID)
	r.mu.Unlock()
}

// Authenticate checks the provided client ID and secret against the stored client information.
func (r *Registry) Authenticate(ctx context.Context, clientID, secret string) (*Client, error) {
	client, err := r.ByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, ErrClientNotFound) || errors.Is(err, ErrClientDisabled) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidClient, err)
		}
		return nil, err
	}

	// Client does not require a secret if it is public.
	if client.IsPublic {
		if secret != "" {
			return nil, fmt.Errorf("%w: public client sent a secret", ErrInvalidClient)
		}
		return client, nil
	}

	if secret == "" || client.SecretHash == "" {
		return nil, fmt.Errorf("%w: missing secret", ErrInvalidClient)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(secret)); err != nil {
		return nil, fmt.Errorf("%w: secret mismatch", ErrInvalidClient)
	}
	return client, nil
}
