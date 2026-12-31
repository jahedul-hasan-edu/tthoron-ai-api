package main

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestRotateKeepsTheCurrentKey(t *testing.T) {
	seed := key()
	out, err := rotate(std(seed))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Seed string   `json:"jwt_ed25519_seed"`
		Prev []string `json:"jwt_previous_public_keys"`
	}
	if err := json.Unmarshal([]byte("{"+out+"}"), &got); err != nil {
		t.Fatal(err)
	}
	want := std(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if got.Seed == "" || got.Seed == std(seed) || len(got.Prev) != 1 || got.Prev[0] != want {
		t.Fatalf("got a repeated seed or the wrong public key: %v, want %s", got.Prev, want)
	}
	if _, err := rotate(""); err == nil {
		t.Fatal("rotate accepted a missing seed")
	}
}
