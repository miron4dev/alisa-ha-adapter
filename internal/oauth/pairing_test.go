package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	endpoint = "/oauth/authorize"
	callback = "https://social.yandex.net/broker/redirect"
	query    = "?client_id=test&response_type=code&redirect_uri=" + callback
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	pkce     = "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

var csrfField = regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]{43})"`)

func fixture(t *testing.T) (*Pairing, *time.Time) {
	t.Helper()
	now := time.Now()
	p := NewPairing("test", [32]byte{1})
	p.now = func() time.Time { return now }
	t.Cleanup(p.Stop)
	return p, &now
}

func getForm(t *testing.T, p *Pairing, params string, want int) (*http.Cookie, string) {
	t.Helper()
	return formFrom(t, p, params, "192.0.2.1:1234", nil, want)
}

func formFrom(t *testing.T, p *Pairing, params, remote string, previous *http.Cookie, want int) (*http.Cookie, string) {
	t.Helper()
	r := httptest.NewRequest("GET", endpoint+params, nil)
	r.RemoteAddr = remote
	r.Header.Set("X-Forwarded-For", "192.0.2.222")
	if previous != nil {
		r.AddCookie(previous)
	}
	w := httptest.NewRecorder()
	p.Authorize(w, r)
	res := w.Result()
	defer res.Body.Close()
	if w.Code != want || w.Header().Get("Location") != "" {
		t.Fatalf("GET status %d, want %d without redirect", w.Code, want)
	}
	cookies := res.Cookies()
	if want != 200 {
		if len(cookies) != 0 {
			t.Fatal("failed request created transaction")
		}
		return nil, ""
	}
	m := csrfField.FindStringSubmatch(w.Body.String())
	if len(m) != 2 || len(cookies) != 1 {
		t.Fatal("missing transaction credentials")
	}
	return cookies[0], m[1]
}

func post(p *Pairing, c *http.Cookie, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", endpoint, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	p.Authorize(w, r)
	return w
}

func denied(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code < 400 || w.Code >= 500 || w.Header().Get("Location") != "" {
		t.Fatalf("expected denial without redirect, got %d", w.Code)
	}
}

func TestBrowser(t *testing.T) {
	for _, tc := range []struct {
		name, extra, state string
		present            bool
	}{
		{"encoded", pkce + "&state=%2B+%25%23%26code%3D%3F%2F%C3%A9", "+ %#&code=?/é", true},
		{"empty", "&state=", "", true}, {"absent", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, now := fixture(t)
			pin := p.Open()
			if !regexp.MustCompile(`^[0-9]{8}$`).MatchString(pin) || fmt.Sprint(p) != "[redacted]" ||
				fmt.Sprintf("%#v", p) != "[redacted]" || !p.LogValue().Equal(slog.StringValue("[redacted]")) {
				t.Fatal("bad challenge or redaction")
			}
			s := httptest.NewTLSServer(http.HandlerFunc(p.Authorize))
			defer s.Close()
			client := s.Client()
			client.Jar, _ = cookiejar.New(nil)
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			*now = now.Add(9 * time.Minute)
			res, err := client.Get(s.URL + endpoint + query + tc.extra)
			if err != nil {
				t.Fatal("GET failed")
			}
			b, err := io.ReadAll(res.Body)
			res.Body.Close()
			m := csrfField.FindSubmatch(b)
			if err != nil || res.StatusCode != 200 || len(m) != 2 || len(res.Cookies()) != 1 ||
				!strings.Contains(string(b), "thermostat") || strings.Contains(string(b), pin) {
				t.Fatal("bad form")
			}
			c := res.Cookies()[0]
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 60 || c.Path != "/" || c.Domain != "" {
				t.Fatal("bad cookie scope")
			}
			res, err = client.PostForm(s.URL+endpoint, url.Values{"code": {pin}, "csrf": {string(m[1])}})
			if err != nil {
				t.Fatal("POST failed")
			}
			defer res.Body.Close()
			u, err := res.Location()
			if err != nil || res.StatusCode != 303 || !strings.HasPrefix(u.String(), callback+"?") ||
				u.Query().Has("state") != tc.present || u.Query().Get("state") != tc.state ||
				len(u.Query()["code"]) != 1 || len(client.Jar.Cookies(res.Request.URL)) != 0 {
				t.Fatal("invalid redirect or cookie survived")
			}
			code := u.Query().Get("code")
			if raw, err := base64.RawURLEncoding.Strict().DecodeString(code); err != nil || len(raw) != 32 {
				t.Fatal("bad code")
			}
			digest := sha256.Sum256([]byte(code))
			good, bad, empty := verifier, strings.Repeat("x", 43), ""
			var proof *string
			if tc.name == "encoded" {
				proof = &good
			}
			for _, v := range []*string{nil, &good, &bad, &empty} {
				if v == proof {
					continue
				}
				if _, ok := p.Consume(digest, "test", callback, v); ok {
					t.Fatal("PKCE mismatch accepted")
				}
			}
			if _, ok := p.Consume(digest, "other", callback, proof); ok {
				t.Fatal("wrong client")
			}
			if _, ok := p.Consume(digest, "test", callback+"/", proof); ok {
				t.Fatal("wrong redirect")
			}
			if _, ok := p.Consume([32]byte{}, "test", callback, proof); ok {
				t.Fatal("wrong code")
			}
			*now = now.Add(time.Minute - time.Nanosecond)
			grant, ok := p.Consume(digest, "test", callback, proof)
			if !ok || grant.Binding != ([32]byte{1}) || grant.Generation == ([32]byte{}) || grant.Digest != digest {
				t.Fatal("missing exchange binding")
			}
			if _, ok := p.Consume(digest, "test", callback, proof); ok {
				t.Fatal("code replay")
			}
		})
	}
}

func TestWindow(t *testing.T) {
	p, now := fixture(t)
	getForm(t, p, query, 403)
	pin := p.Open()
	c, csrf := getForm(t, p, query, 200)
	for i := range 7 {
		formFrom(t, p, query, fmt.Sprintf("192.0.2.%d:443", i+2), nil, 200)
	}
	formFrom(t, p, query, "192.0.2.9:443", nil, 429)
	*now = now.Add(10 * time.Minute)
	denied(t, post(p, c, "csrf="+csrf+"&code="+pin))
	getForm(t, p, query, 403)
	for _, failures := range []int{4, 5} {
		p.Open()
		previous, old := getForm(t, p, query, 200)
		pin = p.Open()
		denied(t, post(p, previous, "csrf="+old+"&code="+pin))
		c, csrf = getForm(t, p, query, 200)
		wrong := "0" + pin[1:]
		if wrong == pin {
			wrong = "1" + pin[1:]
		}
		for i := range failures {
			// Each browser shares the same failure counter.
			attempt, token := formFrom(t, p, query, fmt.Sprintf("192.0.2.%d:443", i+2), nil, 200)
			denied(t, post(p, attempt, "csrf="+token+"&code="+wrong))
		}
		w := post(p, c, "csrf="+csrf+"&code="+pin)
		if failures == 5 {
			denied(t, w)
		} else if w.Code != 303 {
			t.Fatal("closed early")
		}
		getForm(t, p, query, 403)
	}
}

func TestInvalidInputs(t *testing.T) {
	p, _ := fixture(t)
	pin := p.Open()
	for _, params := range []string{"", strings.Replace(query, "test", "other", 1), strings.Replace(query, "=code", "=token", 1),
		query + "/", query + "%3Fx=1", strings.Replace(query, ".net/", ".net.invalid/", 1), query + "&%63lient_id=test",
		query + "&state=x&st%61te=x", query + "&state=%",
		query + "&code_challenge_method=S256", query + "&code_challenge=", query + "&code_verifier=x", query + "&client_secret=x",
		query + strings.Replace(pkce, "S256", "plain", 1), query + pkce + "=", query + pkce[:len(pkce)-1] + "N"} {
		getForm(t, p, params, 400)
	}
	c, csrf := getForm(t, p, query, 200)
	other, otherCSRF := getForm(t, p, query, 200)
	body := "code=" + pin + "&csrf=" + csrf
	for _, form := range []string{
		"code=" + pin, "csrf=" + csrf, body + "&%63ode=" + pin, body + "&csrf=" + csrf, body + "&state=x",
		body + "&client_secret=x", body + "&code_challenge=x", body + "&x=%", "code=" + pin + "&csrf=" + otherCSRF,
	} {
		denied(t, post(p, c, form))
	}
	denied(t, post(p, nil, body))
	denied(t, post(p, other, body))
	for _, header := range []string{"Cookie", "Authorization"} {
		r := httptest.NewRequest("POST", endpoint, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		r.Header.Add(header, c.String())
		w := httptest.NewRecorder()
		p.Authorize(w, r)
		denied(t, w)
	}
	if post(p, c, body).Code != 303 {
		t.Fatal("invalid request consumed window")
	}
}

func TestConcurrentApproval(t *testing.T) {
	p, now := fixture(t)
	pin := p.Open()
	responses := make(chan *httptest.ResponseRecorder, 8)
	start := make(chan struct{})
	for i := range 8 {
		c, csrf := formFrom(t, p, query, fmt.Sprintf("192.0.2.%d:443", i+1), nil, 200)
		go func() { <-start; responses <- post(p, c, "csrf="+csrf+"&code="+pin) }()
	}
	close(start)
	var winner string
	for range 8 {
		w := <-responses
		if w.Code != 303 {
			denied(t, w)
			continue
		}
		if winner != "" {
			t.Fatal("multiple winners")
		}
		winner = w.Header().Get("Location")
	}
	if winner == "" {
		t.Fatal("no winner")
	}
	u, _ := url.Parse(winner)
	*now = now.Add(time.Minute)
	if _, ok := p.Consume(sha256.Sum256([]byte(u.Query().Get("code"))), "test", callback, nil); ok {
		t.Fatal("expired code accepted")
	}
}

func TestConcurrentConsumption(t *testing.T) {
	p, _ := fixture(t)
	pin := p.Open()
	c, csrf := getForm(t, p, query, 200)
	w := post(p, c, "csrf="+csrf+"&code="+pin)
	u, _ := url.Parse(w.Header().Get("Location"))
	digest := sha256.Sum256([]byte(u.Query().Get("code")))
	var wg sync.WaitGroup
	wins := make(chan bool, 8)
	for range 8 {
		wg.Go(func() { _, ok := p.Consume(digest, "test", callback, nil); wins <- ok })
	}
	wg.Wait()
	close(wins)
	n := 0
	for ok := range wins {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d successful exchanges", n)
	}
	p.Stop()
	if p.Open() != "" {
		t.Fatal("opened while stopping")
	}
}

func TestPendingCodeInvalidation(t *testing.T) {
	for _, name := range []string{"replacement", "shutdown", "restart"} {
		t.Run(name, func(t *testing.T) {
			p, _ := fixture(t)
			pin := p.Open()
			c, csrf := getForm(t, p, query, 200)
			w := post(p, c, "csrf="+csrf+"&code="+pin)
			u, err := url.Parse(w.Header().Get("Location"))
			if w.Code != 303 || err != nil || u.Query().Get("code") == "" {
				t.Fatal("missing authorization code")
			}
			digest := sha256.Sum256([]byte(u.Query().Get("code")))
			switch name {
			case "replacement":
				p.Open()
			case "shutdown":
				p.Stop()
			case "restart":
				p, _ = fixture(t)
			}
			if _, ok := p.Consume(digest, "test", callback, nil); ok {
				t.Fatal("obsolete code accepted")
			}
			denied(t, post(p, c, "csrf="+csrf+"&code="+pin))
		})
	}
}

func TestPKCESyntax(t *testing.T) {
	for _, value := range []string{strings.Repeat("x", 42), strings.Repeat("x", 129), verifier + "+", verifier + "\n"} {
		digest := sha256.Sum256([]byte(value))
		if matchesPKCE(base64.RawURLEncoding.EncodeToString(digest[:]), &value) {
			t.Fatal("accepted invalid verifier syntax")
		}
	}
}

// Advance the runtime clock with no incoming traffic. Cleanup must discard
// the old window without shortening a replacement's lifetime.
func TestIdleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPairing("test", [32]byte{1})
		defer p.Stop()
		checkState := func(windowOpen, hasCode bool) {
			t.Helper()
			synctest.Wait()
			p.mu.Lock()
			defer p.mu.Unlock()
			if (p.window != nil) != windowOpen || (p.pending != nil) != hasCode {
				t.Fatal("unexpected pairing state after timer cleanup")
			}
		}
		p.Open()
		<-time.After(9 * time.Minute)
		p.Open()
		<-time.After(time.Minute)
		checkState(true, false)
		<-time.After(9*time.Minute + time.Nanosecond)
		checkState(false, false)
		pin := p.Open()
		c, csrf := getForm(t, p, query, 200)
		if post(p, c, "csrf="+csrf+"&code="+pin).Code != 303 {
			t.Fatal("approval failed")
		}
		checkState(false, true)
		<-time.After(time.Minute + time.Nanosecond)
		checkState(false, false)
	})
}

func TestPeerCapacity(t *testing.T) {
	for _, peers := range [][4]string{
		{"192.0.2.1:80", "[::ffff:192.0.2.1]:443", "192.0.2.1:81", "192.0.2.2:80"},
		{"[2001:db8::1]:80", "[2001:db8::2]:443", "[2001:db8::3]:81", "[2001:db8:0:1::1]:80"},
	} {
		p, _ := fixture(t)
		pin := p.Open()
		formFrom(t, p, query, peers[0], nil, 200)
		formFrom(t, p, query, peers[1], nil, 200)
		formFrom(t, p, query, peers[2], nil, 429)
		c, csrf := formFrom(t, p, query, peers[3], nil, 200)
		if post(p, c, "csrf="+csrf+"&code="+pin).Code != 303 {
			t.Fatal("second peer could not complete consent")
		}
	}
}

func TestBrowserReplacementAtCapacity(t *testing.T) {
	p, _ := fixture(t)
	pin := p.Open()
	c, csrf := getForm(t, p, query+"&state=old", 200)
	getForm(t, p, query, 200)
	for i := range 6 {
		formFrom(t, p, query, fmt.Sprintf("192.0.2.%d:443", i+2), nil, 200)
	}
	forged := *c
	forged.Value = "unknown"
	formFrom(t, p, query, "192.0.2.1:42", &forged, 429)
	fresh, token := formFrom(t, p, query+pkce+"&state=new", "192.0.2.1:42", c, 200)
	if c.Value == fresh.Value || csrf == token {
		t.Fatal("browser credentials were reused")
	}
	denied(t, post(p, c, "csrf="+csrf+"&code="+pin))
	denied(t, post(p, fresh, "csrf="+csrf+"&code="+pin))
	w := post(p, fresh, "csrf="+token+"&code="+pin)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != 303 || loc.Query().Get("state") != "new" {
		t.Fatal("replacement transaction failed")
	}
	digest := sha256.Sum256([]byte(loc.Query().Get("code")))
	if _, ok := p.Consume(digest, "test", callback, nil); ok {
		t.Fatal("replacement lost PKCE")
	}
}

func TestConcurrentPeerAdmission(t *testing.T) {
	p, _ := fixture(t)
	p.Open()
	start := make(chan struct{})
	results := make(chan int, 8)
	for i := range cap(results) {
		go func() {
			r := httptest.NewRequest("GET", endpoint+query, nil)
			r.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:443", i+1)
			r.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i+1))
			w := httptest.NewRecorder()
			<-start
			p.Authorize(w, r)
			results <- w.Code
		}()
	}
	close(start)
	var admitted int
	for range cap(results) {
		switch status := <-results; status {
		case 200:
			admitted++
		case 429:
		default:
			t.Fatalf("unexpected admission status %d", status)
		}
	}
	if admitted != 2 {
		t.Fatalf("admitted %d transactions from one peer", admitted)
	}
	formFrom(t, p, query, "[2001:db8:0:1::1]:443", nil, 200)
}

func TestBrowserMovePreservesOtherTransactions(t *testing.T) {
	p, _ := fixture(t)
	pin := p.Open()
	a, b := "192.0.2.1:42", "192.0.2.2:42"
	c, token := formFrom(t, p, query, a, nil, 200)
	formFrom(t, p, query, a, nil, 200)
	formFrom(t, p, query, b, nil, 200)
	moved, fresh := formFrom(t, p, query, b, c, 200)
	denied(t, post(p, c, "csrf="+token+"&code="+pin))
	// The old peer has a free slot, the new peer is full.
	other, _ := formFrom(t, p, query, a, nil, 200)
	formFrom(t, p, query, b, other, 429)
	if post(p, moved, "csrf="+fresh+"&code="+pin).Code != 303 {
		t.Fatal("failed move evicted an existing form")
	}
}
