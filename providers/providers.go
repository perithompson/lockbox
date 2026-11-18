// Package providers defines the secret-backend interface and registry. Each
// backend lives in its own sub-package: onepassword, keychain, command.
package providers

import (
	"context"
	"errors"
)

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

// Storer is the optional capability of a Provider that can also write and
// delete values (the Keychain provider). Values are never passed on a command
// line.
type Storer interface {
	Provider
	Set(ctx context.Context, acct Account, ref string, value []byte) error
	Delete(ctx context.Context, acct Account, ref string) error
}

// ErrNotFound is returned by Delete when there is nothing to delete.
var ErrNotFound = errors.New("not found")
