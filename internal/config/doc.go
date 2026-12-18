// Package config validates local adapter inputs offline without touching
// storage or opening network connections. It enforces strict YAML decoding,
// distinct credential files with restrictive permissions (0600 or 0640),
// validated TLS server chains and private keys, separate non-nested storage
// directories, and automatic redaction of sensitive structs and secrets.
package config
