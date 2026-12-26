package app

import (
	"context"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

type report struct {
	BrokerReloadFailed bool       `json:"broker_tls_reload_failed,omitempty"`
	Live               bool       `json:"live"`
	Ready              bool       `json:"ready"`
	Connected          bool       `json:"ha_connected"`
	Snapshot           bool       `json:"snapshot_ready"`
	Credential         string     `json:"ha_credential"`
	Linked             bool       `json:"linked"`
	Expiry             time.Time  `json:"certificate_expiry"`
	ReloadFailed       bool       `json:"certificate_reload_failed"`
	Backlog            int        `json:"callback_backlog"`
	NotifyCredential   string     `json:"callback_credential"`
	LastSuccess        *time.Time `json:"last_success"`
	LastFault          string     `json:"last_fault"`
	Fault              string     `json:"fault"`
	Sources            []source   `json:"sources"`
}

type source struct {
	Device    string          `json:"device"`
	Property  device.Property `json:"property"`
	Role      string          `json:"role"`
	Entity    string          `json:"entity"`
	Attribute string          `json:"attribute,omitempty"`
	Selected  bool            `json:"selected"`
	Fault     string          `json:"fault,omitempty"`
}

type observation struct {
	generation int64
	report
}

func (a *adapter) health(ctx context.Context) report {
	// Read storage first. Verification can wait behind a durable commit,
	// so sample volatile connection and source status afterwards.
	v, err := a.store.Read(ctx)
	var h report
	if obs := a.status.Load(); obs != nil {
		h = obs.report
		if a.broker != nil {
			snap, confirmed := a.brokerSnapshot()
			h.Snapshot = confirmed && snap != nil && snap.Ready && obs.generation != 0 && obs.generation == snap.Generation
			h.Sources = nil
		} else {
			h.Snapshot = obs.generation != 0 && obs.generation == a.ha.Snapshot().Generation()
			if !h.Snapshot {
				h.Sources = nil
			}
		}
	}
	h.Live = true
	h.NotifyCredential = "unknown"
	if a.broker != nil {
		h.Connected, h.Credential = a.broker.StreamStatus()
		h.BrokerReloadFailed = a.brokerReloadFailed.Load()
		if h.Credential == "rejected" {
			h.Fault = "broker_unauthorized"
			h.Snapshot = false
		}
	} else {
		h.Connected, h.Credential = a.ha.StreamStatus()
		if h.Credential == "rejected" {
			h.Fault = "ha_unauthorized"
			h.Snapshot = false
			h.Sources = nil
		}
	}
	if !h.Snapshot && h.Fault == "" {
		h.Fault = "snapshot_pending"
	}

	h.Expiry, h.ReloadFailed = a.public.CertificateStatus()
	if h.ReloadFailed {
		h.Fault = "tls_reload_failed"
	}
	if !time.Now().Before(h.Expiry) {
		h.Fault = "tls_expired"
	}
	if err != nil {
		h.Fault = "storage_failure"
	} else {
		h.Linked = v.Data.Grant != nil && v.Data.Grant.RefreshExpires > time.Now().Unix()
		h.Backlog = len(v.Data.Notifications.Queue)
	}
	h.Ready = h.Connected && h.Snapshot && h.Fault == ""
	if !h.Ready && h.Fault != "" && h.Fault != "unit_pending" {
		h.LastFault = h.Fault
	}
	return h
}
