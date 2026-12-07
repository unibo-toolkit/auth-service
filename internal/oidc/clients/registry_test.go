package clients

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/unibo-toolkit/auth-service/internal/storage/db"
	"golang.org/x/crypto/bcrypt"
)

type fakeStore struct {
	mu    sync.Mutex
	row   db.GetClientByClientIDRow
	err   error
	calls int
}

func (f *fakeStore) GetClientByClientID(ctx context.Context, clientID string) (db.GetClientByClientIDRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return db.GetClientByClientIDRow{}, f.err
	}
	return f.row, nil
}

func (f *fakeStore) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func storeRow() db.GetClientByClientIDRow {
	return db.GetClientByClientIDRow{
		ID:                uuid.New(),
		ClientID:          "grafana",
		Name:              "Grafana",
		RedirectUris:      []string{"https://grafana.uniplanner.it/login/generic_oauth"},
		GrantTypes:        []string{"authorization_code"},
		Scopes:            []string{"openid", "profile", "email"},
		Audiences:         []string{},
		RolesClaim:        "roles",
		AccessTtlSeconds:  900,
		RefreshTtlSeconds: 2592000,
	}
}

func secretHash(t *testing.T, secret string) pgtype.Text {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return pgtype.Text{String: string(hash), Valid: true}
}

func TestByClientIDUsesCache(t *testing.T) {
	store := &fakeStore{row: storeRow()}
	registry := NewRegistry(store, time.Minute)

	first, err := registry.ByClientID(context.Background(), "grafana")
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.ByClientID(context.Background(), "grafana")
	if err != nil {
		t.Fatal(err)
	}

	if store.callCount() != 1 {
		t.Fatalf("store called %d times, want 1", store.callCount())
	}
	if first != second {
		t.Fatal("the cached call returned a different client instance")
	}
	if first.ClientID != "grafana" || first.AccessTTL != 15*time.Minute {
		t.Fatalf("unexpected client: %+v", first)
	}
}

func TestByClientIDRefetchesAfterTTL(t *testing.T) {
	store := &fakeStore{row: storeRow()}
	registry := NewRegistry(store, time.Nanosecond)

	if _, err := registry.ByClientID(context.Background(), "grafana"); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ByClientID(context.Background(), "grafana"); err != nil {
		t.Fatal(err)
	}

	if store.callCount() != 2 {
		t.Fatalf("store called %d times, want 2 after the entry expired", store.callCount())
	}
}

func TestByClientIDNotFoundIsNotCached(t *testing.T) {
	store := &fakeStore{err: pgx.ErrNoRows}
	registry := NewRegistry(store, time.Minute)

	for i := range 2 {
		_, err := registry.ByClientID(context.Background(), "ghost")
		if !errors.Is(err, ErrClientNotFound) {
			t.Fatalf("attempt %d error = %v, want %v", i, err, ErrClientNotFound)
		}
	}

	if store.callCount() != 2 {
		t.Fatalf("store called %d times, want 2: a missing client must not be cached", store.callCount())
	}
}

func TestByClientIDStoreFailureIsNotClientNotFound(t *testing.T) {
	failure := errors.New("connection refused")
	store := &fakeStore{err: failure}
	registry := NewRegistry(store, time.Minute)

	_, err := registry.ByClientID(context.Background(), "grafana")
	if err == nil {
		t.Fatal("a store failure must return an error")
	}
	if errors.Is(err, ErrClientNotFound) {
		t.Fatal("a store failure must not look like a missing client")
	}
	if !errors.Is(err, failure) {
		t.Fatalf("error = %v, want it to wrap %v", err, failure)
	}
}

func TestByClientIDDisabled(t *testing.T) {
	row := storeRow()
	row.DisabledAt = pgtype.Timestamptz{Time: time.Now(), Valid: true}
	store := &fakeStore{row: row}
	registry := NewRegistry(store, time.Minute)

	if _, err := registry.ByClientID(context.Background(), "grafana"); !errors.Is(err, ErrClientDisabled) {
		t.Fatalf("error = %v, want %v", err, ErrClientDisabled)
	}
}

func TestInvalidateForcesRefetch(t *testing.T) {
	store := &fakeStore{row: storeRow()}
	registry := NewRegistry(store, time.Minute)

	if _, err := registry.ByClientID(context.Background(), "grafana"); err != nil {
		t.Fatal(err)
	}
	registry.Invalidate("grafana")
	if _, err := registry.ByClientID(context.Background(), "grafana"); err != nil {
		t.Fatal(err)
	}

	if store.callCount() != 2 {
		t.Fatalf("store called %d times, want 2 after Invalidate", store.callCount())
	}
}

func TestAuthenticateConfidentialClient(t *testing.T) {
	row := storeRow()
	row.SecretHash = secretHash(t, "s3cret")
	store := &fakeStore{row: row}
	registry := NewRegistry(store, time.Minute)

	client, err := registry.Authenticate(context.Background(), "grafana", "s3cret")
	if err != nil {
		t.Fatalf("the correct secret was rejected: %v", err)
	}
	if client.ClientID != "grafana" {
		t.Fatalf("ClientID = %q, want %q", client.ClientID, "grafana")
	}

	tests := []struct {
		name   string
		secret string
	}{
		{name: "wrong secret", secret: "wrong"},
		{name: "empty secret", secret: ""},
		{name: "secret with the hash itself", secret: row.SecretHash.String},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := registry.Authenticate(context.Background(), "grafana", test.secret); !errors.Is(err, ErrInvalidClient) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidClient)
			}
		})
	}
}

func TestAuthenticateConfidentialClientWithoutStoredSecret(t *testing.T) {
	store := &fakeStore{row: storeRow()}
	registry := NewRegistry(store, time.Minute)

	if _, err := registry.Authenticate(context.Background(), "grafana", "anything"); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidClient)
	}
}

func TestAuthenticatePublicClient(t *testing.T) {
	row := storeRow()
	row.IsPublic = true
	store := &fakeStore{row: row}
	registry := NewRegistry(store, time.Minute)

	if _, err := registry.Authenticate(context.Background(), "grafana", ""); err != nil {
		t.Fatalf("a public client without a secret was rejected: %v", err)
	}
	if _, err := registry.Authenticate(context.Background(), "grafana", "unexpected"); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidClient)
	}
}

func TestAuthenticateHidesWhyItFailed(t *testing.T) {
	tests := []struct {
		name  string
		store *fakeStore
	}{
		{name: "unknown client", store: &fakeStore{err: pgx.ErrNoRows}},
		{name: "disabled client", store: func() *fakeStore {
			row := storeRow()
			row.DisabledAt = pgtype.Timestamptz{Time: time.Now(), Valid: true}
			return &fakeStore{row: row}
		}()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			registry := NewRegistry(test.store, time.Minute)
			_, err := registry.Authenticate(context.Background(), "grafana", "s3cret")
			if !errors.Is(err, ErrInvalidClient) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidClient)
			}
			if errors.Is(err, ErrClientNotFound) || errors.Is(err, ErrClientDisabled) {
				t.Fatal("the reason must not reach the caller: it lets an attacker enumerate client ids")
			}
		})
	}
}

func TestAuthenticateStoreFailureIsNotInvalidClient(t *testing.T) {
	failure := errors.New("connection refused")
	store := &fakeStore{err: failure}
	registry := NewRegistry(store, time.Minute)

	_, err := registry.Authenticate(context.Background(), "grafana", "s3cret")
	if errors.Is(err, ErrInvalidClient) {
		t.Fatal("a store failure must not be reported as invalid credentials")
	}
	if !errors.Is(err, failure) {
		t.Fatalf("error = %v, want it to wrap %v", err, failure)
	}
}

func TestRegistryIsSafeForConcurrentUse(t *testing.T) {
	store := &fakeStore{row: storeRow()}
	registry := NewRegistry(store, time.Millisecond)

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := registry.ByClientID(context.Background(), "grafana"); err != nil {
				t.Error(err)
			}
			if i%10 == 0 {
				registry.Invalidate("grafana")
			}
		}(i)
	}
	wg.Wait()
}
