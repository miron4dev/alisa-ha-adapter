// Package homeassistant provides scoped HTTPS REST and WebSocket access to the
// configured Home Assistant origin. It maintains an entity-filtered live
// snapshot stream, enforces zero redirects and dedicated TLS roots, suspends
// rejected credentials on 401/auth_invalid, and executes confirmed thermostat
// target writes within a shared 1.5-second budget.
package homeassistant
