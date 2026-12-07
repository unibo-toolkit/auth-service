package clients

import (
	"github.com/google/uuid"
	"github.com/unibo-toolkit/auth-service/internal/storage/db"
	"net/url"
	"slices"
	"time"
)

type Client struct {
	ID                     uuid.UUID
	ClientID               string
	SecretHash             string
	Name                   string
	LogoUrl                string
	IsPublic               bool
	IsFirstParty           bool
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	GrantTypes             []string
	Scopes                 []string
	Audiences              []string
	RolesClaim             string
	AccessTTL              time.Duration
	RefreshTTL             time.Duration
	MaxAge                 time.Duration
	OwnerID                *uuid.UUID
	Disabled               bool
}

// fromRow converts a sqlc row to a Client struct.
func fromRow(row *db.GetClientByClientIDRow) *Client {
	c := &Client{
		ID:                     row.ID,
		ClientID:               row.ClientID,
		SecretHash:             row.SecretHash.String,
		Name:                   row.Name,
		LogoUrl:                row.LogoUrl.String,
		IsPublic:               row.IsPublic,
		IsFirstParty:           row.IsFirstParty,
		RedirectURIs:           row.RedirectUris,
		PostLogoutRedirectURIs: row.PostLogoutRedirectUris,
		GrantTypes:             row.GrantTypes,
		Scopes:                 row.Scopes,
		Audiences:              row.Audiences,
		RolesClaim:             row.RolesClaim,
		AccessTTL:              time.Duration(row.AccessTtlSeconds) * time.Second,
		RefreshTTL:             time.Duration(row.RefreshTtlSeconds) * time.Second,
		MaxAge:                 time.Duration(row.MaxAgeSeconds) * time.Second,
		Disabled:               row.DisabledAt.Valid,
	}
	if row.OwnerID.Valid {
		owner := uuid.UUID(row.OwnerID.Bytes)
		c.OwnerID = &owner
	}
	return c
}

// ValidateRedirectURI checks if the provided URI is a valid redirect URI for the client.
func (c *Client) ValidateRedirectURI(uri string, allowLocalhostHTTP bool) error {
	if !slices.Contains(c.RedirectURIs, uri) {
		return ErrInvalidRedirectURI
	}

	parsedURL, err := url.Parse(uri)
	if err != nil {
		return ErrInvalidRedirectURI
	}

	if parsedURL.Scheme == "https" {
		return nil
	}
	if (parsedURL.Scheme == "http") && allowLocalhostHTTP && isLoopBack(parsedURL.Host) {
		return nil
	}
	return ErrInvalidRedirectURI
}

// ValidatePostLogoutRedirectURI checks if the provided URI is a valid post-logout redirect URI for the client.
func (c *Client) ValidatePostLogoutRedirectURI(uri string) error {
	if !slices.Contains(c.PostLogoutRedirectURIs, uri) {
		return ErrInvalidRedirectURI
	}
	return nil
}

// FilterScopes filters the requested scopes against the client's
// allowed scopes and ensures that the "openid" scope is always included for OIDC compliance.
func (c *Client) FilterScopes(requestedScopes []string) ([]string, error) {
	if len(requestedScopes) == 0 {
		return nil, ErrInvalidScope
	}

	grated := make([]string, len(requestedScopes))
	for _, scope := range requestedScopes {
		if !slices.Contains(c.Scopes, scope) {
			return nil, ErrInvalidScope
		}
		if !slices.Contains(grated, scope) {
			grated = append(grated, scope)
		}
	}
	// Ensure that the "openid" scope is always included for OIDC compliance.
	if !slices.Contains(grated, "openid") {
		return nil, ErrInvalidScope
	}
	return grated, nil
}

func (c *Client) AllowGrant(grant string) bool {
	return slices.Contains(c.GrantTypes, grant)
}

func isLoopBack(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}
