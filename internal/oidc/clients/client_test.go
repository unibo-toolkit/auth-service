package clients

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/unibo-toolkit/auth-service/internal/storage/db"
)

func testClient() *Client {
	return &Client{
		ClientID: "grafana",
		RedirectURIs: []string{
			"https://grafana.uniplanner.it/login/generic_oauth",
			"http://127.0.0.1:3000/callback",
			"http://grafana.local/callback",
			"https://grafana.uniplanner.it/\x7f",
		},
		PostLogoutRedirectURIs: []string{"https://grafana.uniplanner.it/"},
		GrantTypes:             []string{"authorization_code", "refresh_token"},
		Scopes:                 []string{"openid", "profile", "email"},
		Audiences:              []string{"uniplanner-api"},
	}
}

func TestValidateRedirectURI(t *testing.T) {
	client := testClient()

	tests := []struct {
		name               string
		uri                string
		allowLocalhostHTTP bool
		wantErr            error
	}{
		{name: "registered https uri", uri: "https://grafana.uniplanner.it/login/generic_oauth"},
		{name: "trailing slash", uri: "https://grafana.uniplanner.it/login/generic_oauth/", wantErr: ErrInvalidRedirectURI},
		{name: "appended query", uri: "https://grafana.uniplanner.it/login/generic_oauth?next=/x", wantErr: ErrInvalidRedirectURI},
		{name: "different host", uri: "https://evil.example/login/generic_oauth", wantErr: ErrInvalidRedirectURI},
		{name: "different case host", uri: "https://GRAFANA.uniplanner.it/login/generic_oauth", wantErr: ErrInvalidRedirectURI},
		{name: "empty uri", uri: "", wantErr: ErrInvalidRedirectURI},
		{name: "loopback http with port allowed", uri: "http://127.0.0.1:3000/callback", allowLocalhostHTTP: true},
		{name: "loopback http with port rejected in prod", uri: "http://127.0.0.1:3000/callback", wantErr: ErrInvalidRedirectURI},
		{name: "registered plain http is not loopback", uri: "http://grafana.local/callback", allowLocalhostHTTP: true, wantErr: ErrInvalidRedirectURI},
		{name: "registered but unparsable uri", uri: "https://grafana.uniplanner.it/\x7f", wantErr: ErrInvalidRedirectURI},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := client.ValidateRedirectURI(test.uri, test.allowLocalhostHTTP)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("ValidateRedirectURI(%q, %v) error = %v, want %v", test.uri, test.allowLocalhostHTTP, err, test.wantErr)
			}
		})
	}
}

func TestValidatePostLogoutRedirectURI(t *testing.T) {
	client := testClient()

	if err := client.ValidatePostLogoutRedirectURI("https://grafana.uniplanner.it/"); err != nil {
		t.Fatalf("registered post-logout uri rejected: %v", err)
	}
	if err := client.ValidatePostLogoutRedirectURI("https://evil.example/"); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Fatalf("unregistered post-logout uri error = %v, want %v", err, ErrInvalidRedirectURI)
	}
}

func TestFilterScopes(t *testing.T) {
	client := testClient()

	tests := []struct {
		name      string
		requested []string
		want      []string
		wantErr   error
	}{
		{name: "openid only", requested: []string{"openid"}, want: []string{"openid"}},
		{name: "subset keeps order", requested: []string{"openid", "email"}, want: []string{"openid", "email"}},
		{name: "all allowed scopes", requested: []string{"openid", "profile", "email"}, want: []string{"openid", "profile", "email"}},
		{name: "duplicates collapse", requested: []string{"openid", "email", "openid"}, want: []string{"openid", "email"}},
		{name: "nil request", requested: nil, wantErr: ErrInvalidScope},
		{name: "empty request", requested: []string{}, wantErr: ErrInvalidScope},
		{name: "missing openid", requested: []string{"email"}, wantErr: ErrInvalidScope},
		{name: "scope not allowed for client", requested: []string{"openid", "groups"}, wantErr: ErrInvalidScope},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := client.FilterScopes(test.requested)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("FilterScopes(%v) error = %v, want %v", test.requested, err, test.wantErr)
			}
			if test.wantErr != nil {
				return
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("FilterScopes(%v) = %q, want %q", test.requested, got, test.want)
			}
		})
	}
}

func TestAllowGrant(t *testing.T) {
	client := testClient()

	if !client.AllowGrant("authorization_code") {
		t.Fatal("authorization_code must be allowed")
	}
	if !client.AllowGrant("refresh_token") {
		t.Fatal("refresh_token must be allowed")
	}
	if client.AllowGrant("client_credentials") {
		t.Fatal("client_credentials must not be allowed")
	}
	if client.AllowGrant("") {
		t.Fatal("an empty grant must not be allowed")
	}
}

func TestFromRow(t *testing.T) {
	owner := uuid.New()
	row := db.GetClientByClientIDRow{
		ID:                     uuid.New(),
		ClientID:               "web",
		SecretHash:             pgtype.Text{String: "hash", Valid: true},
		Name:                   "Uniplanner Web",
		LogoUrl:                pgtype.Text{},
		IsPublic:               false,
		IsFirstParty:           true,
		RedirectUris:           []string{"https://uniplanner.it/api/auth/callback"},
		PostLogoutRedirectUris: []string{"https://uniplanner.it/"},
		GrantTypes:             []string{"authorization_code", "refresh_token"},
		Scopes:                 []string{"openid", "profile", "email", "offline_access"},
		Audiences:              []string{"uniplanner-api"},
		RolesClaim:             "roles",
		OwnerID:                pgtype.UUID{Bytes: owner, Valid: true},
		DisabledAt:             pgtype.Timestamptz{},
		AccessTtlSeconds:       900,
		RefreshTtlSeconds:      2592000,
		MaxAgeSeconds:          0,
	}

	client := fromRow(&row)

	if client.AccessTTL != 15*time.Minute {
		t.Fatalf("AccessTTL = %v, want 15m", client.AccessTTL)
	}
	if client.RefreshTTL != 30*24*time.Hour {
		t.Fatalf("RefreshTTL = %v, want 720h", client.RefreshTTL)
	}
	if client.MaxAge != 0 {
		t.Fatalf("MaxAge = %v, want 0", client.MaxAge)
	}
	if client.LogoUrl != "" {
		t.Fatalf("LogoUrl = %q, want an empty string for NULL", client.LogoUrl)
	}
	if client.SecretHash != "hash" {
		t.Fatalf("SecretHash = %q, want %q", client.SecretHash, "hash")
	}
	if client.Disabled {
		t.Fatal("Disabled must be false while disabled_at is NULL")
	}
	if client.OwnerID == nil || *client.OwnerID != owner {
		t.Fatalf("OwnerID = %v, want %v", client.OwnerID, owner)
	}

	row.DisabledAt = pgtype.Timestamptz{Time: time.Now(), Valid: true}
	row.OwnerID = pgtype.UUID{}
	row.MaxAgeSeconds = 14400

	client = fromRow(&row)

	if !client.Disabled {
		t.Fatal("Disabled must be true once disabled_at is set")
	}
	if client.OwnerID != nil {
		t.Fatalf("OwnerID = %v, want nil for NULL", client.OwnerID)
	}
	if client.MaxAge != 4*time.Hour {
		t.Fatalf("MaxAge = %v, want 4h", client.MaxAge)
	}
}
