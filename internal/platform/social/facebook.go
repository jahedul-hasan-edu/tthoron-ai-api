package social

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// FacebookVersion is the Graph API version, for this server and for the SDK in the web app. Versions expire after
// about two years: https://developers.facebook.com/docs/graph-api/changelog/versions/
const FacebookVersion = "v27.0"

// Facebook checks Facebook user access tokens.
// https://developers.facebook.com/docs/facebook-login/guides/advanced/manual-flow/#checktoken
type Facebook struct {
	appID, secret string
	base          string
	hc            *http.Client
}

func NewFacebook(appID, secret string) *Facebook {
	return &Facebook{appID: appID, secret: secret, base: "https://graph.facebook.com/" + FacebookVersion, hc: client()}
}

func (f *Facebook) Verify(ctx context.Context, token string) (Identity, error) {
	// Was this token issued to our app? One from another app would let that app's owner sign in as the person.
	var d struct {
		Data struct {
			AppID   any    `json:"app_id"` // text or a number
			Type    string `json:"type"`
			IsValid bool   `json:"is_valid"`
			UserID  any    `json:"user_id"`
		} `json:"data"`
	}
	if err := f.get(ctx, "/debug_token", url.Values{"input_token": {token}, "access_token": {f.appID + "|" + f.secret}}, &d); err != nil {
		if e := (*graphError)(nil); errors.As(err, &e) && e.Code == "100" { // the token belongs to another app
			return Identity{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return Identity{}, err
	}
	switch user := fmt.Sprint(d.Data.UserID); {
	case !d.Data.IsValid:
		return Identity{}, fmt.Errorf("%w: facebook says so", ErrInvalid)
	case fmt.Sprint(d.Data.AppID) != f.appID:
		return Identity{}, fmt.Errorf("%w: issued to another app", ErrInvalid)
	case d.Data.Type != "USER" || d.Data.UserID == nil || user == "" || user == "0":
		return Identity{}, fmt.Errorf("%w: not a person's token", ErrInvalid)
	}
	var me struct{ ID, Name, Email string }
	proof := hmac.New(sha256.New, []byte(f.secret))
	proof.Write([]byte(token))
	if err := f.get(ctx, "/me", url.Values{"fields": {"id,name,email"}, "access_token": {token},
		"appsecret_proof": {hex.EncodeToString(proof.Sum(nil))}}, &me); err != nil {
		return Identity{}, err
	}
	if me.ID != fmt.Sprint(d.Data.UserID) {
		return Identity{}, fmt.Errorf("%w: the two answers name different people", ErrInvalid)
	}
	// Facebook doesn't say that the address is verified, so EmailProven stays false.
	return Identity{Subject: me.ID, Name: me.Name, Email: me.Email}, nil
}

type graphError struct {
	path, Type    string
	status        int
	Code, Subcode json.Number
}

func (e *graphError) Error() string {
	return fmt.Sprintf("facebook %s: HTTP %d, %s code %s subcode %s", e.path, e.status, e.Type, e.Code, e.Subcode)
}

// get never puts the URL or Facebook's message in an error: both can hold a token or the app secret.
func (f *Facebook) get(ctx context.Context, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return fmt.Errorf("facebook %s: %w", path, withoutURL(err))
	}
	resp, err := f.hc.Do(req)
	if err != nil {
		return fmt.Errorf("facebook %s: %w", path, withoutURL(err))
	}
	defer resp.Body.Close()
	body := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	body.UseNumber() // IDs are too long for a float
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Type    string      `json:"type"`
				Code    json.Number `json:"code"`
				Subcode json.Number `json:"error_subcode"`
			} `json:"error"`
		}
		_ = body.Decode(&e)
		return &graphError{path, e.Error.Type, resp.StatusCode, e.Error.Code, e.Error.Subcode}
	}
	if err := body.Decode(out); err != nil {
		return fmt.Errorf("facebook %s: unreadable answer", path)
	}
	return nil
}
