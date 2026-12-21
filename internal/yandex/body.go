package yandex

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const maxBody = 64 << 10

func validBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength > maxBody || len(r.Trailer) > 0 || len(r.Header.Values("Content-Encoding")) > 0 {
		return false
	}
	// Context cancellation alone does not interrupt an upload. Interrupt
	// only a pending read, without extending the server's ReadTimeout.
	if r.Body != http.NoBody {
		done := make(chan struct{})
		stop := context.AfterFunc(r.Context(), func() {
			defer close(done)
			_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		})
		defer func() {
			if !stop() {
				<-done
			}
		}()
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil || len(r.Trailer) > 0 || r.Context().Err() != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	switch r.URL.Path {
	case "/v1.0/user/unlink":
		return len(data) == 0 && r.URL.RawQuery == "" && !r.URL.ForceQuery
	case queryPath, actionPath:
		return mediaType(r, "application/json") && validEnvelope(data, r.URL.Path == actionPath)
	case "/oauth/authorize", "/oauth/token":
		if r.Method == http.MethodPost {
			return r.URL.RawQuery == "" && !r.URL.ForceQuery && mediaType(r, "application/x-www-form-urlencoded")
		}
	}
	return len(data) == 0
}

func mediaType(r *http.Request, want string) bool {
	if len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	name, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || name != want {
		return false
	}
	if len(params) == 0 {
		return true
	}
	charset, ok := params["charset"]
	return len(params) == 1 && ok && strings.EqualFold(charset, "utf-8")
}

type device struct {
	ID     string         `json:"id"`
	Custom jsontext.Value `json:"custom_data"`
}

// ActionDevice retains lossless values from a validated action envelope.
type ActionDevice struct {
	device
	Capabilities []struct {
		Type  string `json:"type"`
		State struct {
			Instance string         `json:"instance"`
			Value    jsontext.Value `json:"value"`
			Relative jsontext.Value `json:"relative"`
		} `json:"state"`
	} `json:"capabilities"`
}

// JSON v2 checks duplicate names (including escaped equivalents), UTF-8,
// exact field spelling and the end of the document. Keep action values
// lossless for the mapping layer, which owns per-device value errors.
func validEnvelope(data []byte, action bool) bool {
	strict := json.RejectUnknownMembers(true)
	if !action {
		var q struct {
			Devices []device `json:"devices"`
		}
		if json.Unmarshal(data, &q, strict) != nil || len(q.Devices) == 0 {
			return false
		}
		for _, d := range q.Devices {
			if strings.TrimSpace(d.ID) == "" {
				return false
			}
		}
		return true
	}
	return DecodeActions(data) != nil
}

// DecodeActions returns nil for structurally ambiguous or invalid batches.
func DecodeActions(data []byte) []ActionDevice {
	strict := json.RejectUnknownMembers(true)
	var a struct {
		Payload struct {
			Devices []ActionDevice `json:"devices"`
		} `json:"payload"`
	}
	if json.Unmarshal(data, &a, strict) != nil || len(a.Payload.Devices) == 0 {
		return nil
	}
	type target struct{ kind, instance string }
	seenDevices := make(map[string]bool, len(a.Payload.Devices))
	for _, d := range a.Payload.Devices {
		if strings.TrimSpace(d.ID) == "" || seenDevices[d.ID] || len(d.Capabilities) == 0 {
			return nil
		}
		seenDevices[d.ID] = true
		seen := make(map[target]bool, len(d.Capabilities))
		for _, c := range d.Capabilities {
			key := target{c.Type, c.State.Instance}
			if strings.TrimSpace(c.Type) == "" || strings.TrimSpace(c.State.Instance) == "" || len(c.State.Value) == 0 || seen[key] {
				return nil
			}
			seen[key] = true
		}
	}
	return a.Payload.Devices
}
