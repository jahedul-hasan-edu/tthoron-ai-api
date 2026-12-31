// Command keygen prints fresh secrets as the APP_CONFIG fields that hold them (backend-api/.env):
// user JWT seed, OTP pepper, the admin key ring (separate JWT seed + TOTP encryption key) and the
// provider API key encryption key. Paste each value into the matching field.
//
// `keygen rotate` prints only a new user JWT seed, with the public key of the current one, so that
// changing the seed doesn't sign anyone out.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"

	"tthoron/backend/internal/config"
)

func key() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

var std = base64.StdEncoding.EncodeToString

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "rotate" {
			log.Fatal("usage: keygen [rotate]")
		}
		e, err := config.ReadEnv()
		if err != nil {
			log.Fatal(err)
		}
		out, err := rotate(e.JWTSeed)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(out)
		return
	}
	fmt.Printf(`"auth": { "jwt_ed25519_seed": %q, "otp_pepper": %q }
"admin": { "jwt_ed25519_seed": %q, "totp_key": %q }
"providers": { "keys_key": %q }
`, std(key()), base64.RawURLEncoding.EncodeToString(key()), std(key()), std(key()), std(key()))
}

// rotate returns the two auth fields to replace when changing the user JWT seed.
func rotate(current string) (string, error) {
	seed, err := base64.StdEncoding.DecodeString(current)
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("auth.jwt_ed25519_seed in %s is missing or not base64 of 32 bytes", config.ConfigVar)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return fmt.Sprintf(`"jwt_ed25519_seed": %q,
"jwt_previous_public_keys": [%q]
`, std(key()), std(pub)), nil
}
