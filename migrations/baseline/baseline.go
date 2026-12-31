// Package baseline holds the current schema and starting data as two repeatable scripts, generated from
// the migrations by generate.py. cmd/migrate uses them for "create" and "seed".
package baseline

import _ "embed"

//go:embed schema.sql
var Schema string

//go:embed seed.sql
var Seed string
