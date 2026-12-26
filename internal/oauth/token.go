package oauth

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Type    string `json:"token_type"`
	Expires int    `json:"expires_in"`
}

func (tokens) String() string       { return "[redacted]" }
func (tokens) GoString() string     { return "[redacted]" }
func (tokens) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func (s *Service) authenticate(r *http.Request) bool {
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if len(r.Header.Values("Authorization")) != 0 {
		// RFC 6749 section 2.3.1 encodes each component before Basic.
		user, pass, ok := r.BasicAuth()
		if !ok {
			return false
		}
		var e1, e2 error
		id, e1 = url.QueryUnescape(user)
		secret, e2 = url.QueryUnescape(pass)
		if e1 != nil || e2 != nil {
			return false
		}
	}
	return id == s.pairing.clientID && secret != "" && equal(sha256.Sum256([]byte(secret)), s.secret)
}

func formMediaType(r *http.Request) bool {
	if len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	name, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || name != "application/x-www-form-urlencoded" {
		return false
	}
	if len(params) == 0 {
		return true
	}
	charset, ok := params["charset"]
	return len(params) == 1 && ok && strings.EqualFold(charset, "utf-8")
}

func (s *Service) validate(r *http.Request) string {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || !formMediaType(r) || r.ParseForm() != nil || r.PostForm == nil {
		return "invalid_request"
	}
	v := r.PostForm
	auth := r.Header.Values("Authorization")
	if len(auth) > 1 || len(auth) == 1 && (v.Has("client_id") || v.Has("client_secret")) {
		return "invalid_request"
	}
	for name, values := range v {
		if len(values) != 1 {
			return "invalid_request"
		}
		switch name {
		case "grant_type", "client_id", "client_secret", "redirect_uri", "code", "code_verifier", "refresh_token":
		default:
			return "invalid_request"
		}
	}
	if !s.authenticate(r) {
		return "invalid_client"
	}
	switch v.Get("grant_type") {
	case "authorization_code":
		if v.Get("code") == "" || v.Get("redirect_uri") == "" || v.Has("refresh_token") {
			return "invalid_request"
		}
	case "refresh_token":
		if v.Get("refresh_token") == "" || v.Has("code") || v.Has("redirect_uri") || v.Has("code_verifier") {
			return "invalid_request"
		}
	case "":
		return "invalid_request"
	default:
		return "unsupported_grant_type"
	}
	return ""
}

// Token runs behind the public server's form-only body and metadata limits.
// The response has fixed fields and two 43-character base64url strings.
func (s *Service) Token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	failure := s.validate(r)
	status := http.StatusBadRequest
	if failure == "" {
		issued, err := s.exchange(r.Context(), r.PostForm)
		switch {
		case errors.Is(err, errTemporarilyUnavailable):
			status, failure = http.StatusServiceUnavailable, "temporarily_unavailable"
		case err != nil:
			status, failure = http.StatusInternalServerError, "server_error"
		case issued.Access == "":
			failure = "invalid_grant"
		default:
			_ = json.MarshalWrite(w, issued)
			return
		}
	} else if failure == "invalid_client" && len(r.Header.Values("Authorization")) != 0 {
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
	}
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, map[string]string{"error": failure})
}
