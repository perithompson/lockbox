// Package provider defines the secret-backend interface. No real provider
// exists yet (slice three); tests use fakes.
package provider

import "context"

// Account is the resolved identity a secret is fetched under.
type Account struct {
	Alias, Kind, ID string
}

// Provider resolves a secret reference to a value.
type Provider interface {
	Get(ctx context.Context, acct Account, ref string) ([]byte, error)
}

// Registry maps provider names to implementations.
type Registry map[string]Provider
