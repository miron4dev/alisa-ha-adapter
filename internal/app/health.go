package app

import (
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

type report struct {
	Live             bool       `json:"live"`
	Ready            bool       `json:"ready"`
	Connected        bool       `json:"ha_connected"`
	Snapshot         bool       `json:"snapshot_ready"`
	Credential       string     `json:"ha_credential"`
	Linked           bool       `json:"linked"`
	Expiry           time.Time  `json:"certificate_expiry"`
	ReloadFailed     bool       `json:"certificate_reload_failed"`
	Backlog          int        `json:"callback_backlog"`
	NotifyCredential string     `json:"callback_credential"`
	LastSuccess      *time.Time `json:"last_success"`
	LastFault        string     `json:"last_fault"`
	Fault            string     `json:"fault"`
	Sources          []source   `json:"sources"`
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
