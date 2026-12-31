// Package social asks Google and Facebook who a sign-in belongs to. The apps send the token that the provider gave
// them; nothing in it is trusted before the provider's own check passes.
package social

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// Identity is the person that the provider vouches for.
type Identity struct {
	Subject     string // the provider's permanent ID for the person
	Name        string
	Email       string // "" when the person has none or didn't share it
	EmailProven bool   // the provider runs this mailbox, so the person controls it today
}

// ErrInvalid means that the token is not a valid sign-in to this app. Any other error is the provider's or ours.
var ErrInvalid = errors.New("not a valid sign-in to this app")

// Verifier checks one provider's tokens.
type Verifier interface {
	Verify(ctx context.Context, token string) (Identity, error)
}

func client() *http.Client { return &http.Client{Timeout: 8 * time.Second} }

// withoutURL drops the URL from a failed request's error: it can hold tokens and the app secret.
func withoutURL(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}
