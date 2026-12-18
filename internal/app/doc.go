// Package app composes the running adapter, coordinates startup restoration,
// monitors the Home Assistant stream and unit verification, serves private
// operator readiness (/healthz) over an os.Root-anchored Unix domain socket,
// and drains listeners, workers, logs, and storage within a shared shutdown
// deadline.
package app
