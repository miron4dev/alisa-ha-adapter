package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"math"
	"net/http"
	"net/url"

	"github.com/miron4dev/alisa-ha-adapter/internal/peeraddr"
)

const cookieName = "__Host-alisa-pairing"

var form = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Link this household to Alisa</title></head>
<body><main>
<h1>Link this household to Alisa</h1>
<p>Yandex Smart Home will be able to read the shared climate sensors and thermostat settings,
receive updates and change thermostat targets within the approved limits.</p>
<p>Only continue if you started linking this household. Enter the eight digits shown by
<code>alisa-ha-adapter link</code>. Never enter your Home Assistant password or token.</p>
{{if .Retry}}<p role="alert">Incorrect code. Check the digits and try again.</p>{{end}}
<form method="post" action="/oauth/authorize">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Pairing code <input name="code" type="text" inputmode="numeric" pattern="[0-9]{8}" maxlength="8" autocomplete="one-time-code" required></label>
<button type="submit">Allow household access</button>
</form></main></body></html>`))

func render(w http.ResponseWriter, csrf string, retry bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if retry {
		w.WriteHeader(http.StatusForbidden)
	}
	_ = form.Execute(w, struct {
		CSRF  string
		Retry bool
	}{csrf, retry})
}

func validAuthorization(v url.Values, clientID string) bool {
	for k := range v {
		switch k {
		case "client_id", "response_type", "redirect_uri", "state", "code_challenge", "code_challenge_method":
		default:
			return false
		}
	}
	if v.Get("client_id") != clientID || v.Get("response_type") != "code" || v.Get("redirect_uri") != redirectURI {
		return false
	}
	if !v.Has("code_challenge") {
		return !v.Has("code_challenge_method")
	}
	challenge := v.Get("code_challenge")
	if v.Get("code_challenge_method") != "S256" || len(challenge) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	return err == nil && len(raw) == sha256.Size
}

// Authorize runs behind the public server's method, body, header and rate
// limits. ParseForm rejects malformed escapes. Never merge POST and query.
func (p *Pairing) Authorize(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Authorization")) != 0 || (r.Method == http.MethodPost && (r.URL.RawQuery != "" || r.URL.ForceQuery)) || r.ParseForm() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for _, values := range r.Form {
		if len(values) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		p.show(w, r)
	case http.MethodPost:
		p.submit(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func pairingCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (p *Pairing) show(w http.ResponseWriter, r *http.Request) {
	v := r.Form
	peer, err := peeraddr.Key(r.RemoteAddr)
	cookies := r.CookiesNamed(cookieName)
	if err != nil || len(cookies) > 1 || !validAuthorization(v, p.clientID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var previous [32]byte
	if len(cookies) == 1 {
		previous = sha256.Sum256([]byte(cookies[0].Value))
	}
	cookie, csrf := opaque(), opaque()
	remaining, full := p.begin(transaction{
		peer:   peer,
		cookie: sha256.Sum256([]byte(cookie)), csrf: sha256.Sum256([]byte(csrf)),
		state: v.Get("state"), hasState: v.Has("state"), challenge: v.Get("code_challenge"),
	}, previous)
	if full {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if remaining <= 0 {
		http.Error(w, "Pairing is closed.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, pairingCookie(cookie, int(math.Ceil(remaining.Seconds()))))
	render(w, csrf, false)
}

func (p *Pairing) submit(w http.ResponseWriter, r *http.Request) {
	v := r.PostForm
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) != 1 || len(v) != 2 || !v.Has("csrf") || !v.Has("code") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	csrf := v.Get("csrf")
	code, tx, retry := p.approve(cookies[0].Value, csrf, v.Get("code"))
	if retry {
		render(w, csrf, true)
		return
	}
	if code == "" {
		http.Error(w, "Pairing failed. Start linking again.", http.StatusForbidden)
		return
	}
	params := url.Values{"code": {code}}
	if tx.hasState {
		params.Set("state", tx.state)
	}
	http.SetCookie(w, pairingCookie("", -1))
	w.Header().Set("Location", redirectURI+"?"+params.Encode())
	w.WriteHeader(http.StatusSeeOther)
}
