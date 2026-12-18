// Package storage owns the adapter's paired state.json and installation.json
// files across two separate owner-only (0700) directories protected by flock.
// It caches verified snapshots in memory, decodes persisted data strictly with
// encoding/json/v2, allows ordinary crashes to restart cleanly from the last
// atomic commit, and uses a two-phase "revoking" marker so interrupted
// revocations, torn commits, and state-only rollbacks fail closed until
// offline recovery completes.
package storage
