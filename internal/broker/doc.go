// Package broker implements the private Home Assistant capability broker
// (alisa-ha-broker) specified in ADR-0006 and ADR-0007.
//
// The broker holds the Home Assistant credential, authoritative entity
// mappings, monotonic thermostat approvals, independent rate limits, and SPKI
// client admission state. It exposes only sanitized logical device snapshots
// and bounded thermostat actions over TLS 1.3 mutual authentication without
// ever receiving Yandex OAuth credentials.
package broker
