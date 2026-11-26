package clients

import "errors"

var (
	ErrClientNotFound      = errors.New("client not found")
	ErrClientDisabled      = errors.New("client is disabled")
	ErrInvalidClient       = errors.New("invalid client")
	ErrInvalidClientSecret = errors.New("invalid client secret")
	ErrInvalidRedirectURI  = errors.New("invalid redirect URI")
	ErrInvalidScope        = errors.New("invalid scope")
)
