package main

import (
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const authorizeURL = "https://adapter:8443/oauth/authorize"
const validQuery = "?response_type=code&client_id=integration&redirect_uri=" + redirect +
	"&state=mir38-state%2B+%25%26%3D%23&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
const baseQuery = "?response_type=code&client_id=integration&redirect_uri=" + redirect

type savedForm struct {
	Cookie string `json:"cookie"`
	CSRF   string `json:"csrf"`
	PIN    string `json:"pin"`
}

// All outcomes, including early transport rejections, must protect the browser.
func browserDo(client *http.Client, method, query, body, contentType, expectState string, authHeaders ...string) (int, string, string) {
	if method == "" {
		method = "GET"
		if body != "" {
			method = "POST"
		}
	}
	r, err := http.NewRequest(method, authorizeURL+query, strings.NewReader(body))
	if err != nil {
		return 0, "", ""
	}
	if method == "POST" {
		if contentType == "" {
			contentType = "application/x-www-form-urlencoded"
		}
		r.Header.Set("Content-Type", contentType)
	}
	for _, auth := range authHeaders {
		r.Header.Add("Authorization", auth)
	}
	res, err := client.Do(r)
	if err != nil {
		return 0, "", ""
	}
	defer func() { _ = res.Body.Close() }()
	h := res.Header
	data, err := io.ReadAll(io.LimitReader(res.Body, 16384))
	if err != nil || h.Get("Cache-Control") != "no-store" || h.Get("X-Frame-Options") != "DENY" ||
		h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Security-Policy") != "default-src 'none'; base-uri 'none'; frame-ancestors 'none'" {
		return 0, "", ""
	}
	if res.StatusCode == 303 {
		loc, err := res.Location()
		if method != "POST" || err != nil || len(h.Values("Location")) != 1 ||
			!strings.HasPrefix(loc.String(), redirect+"?") || loc.Fragment != "" || len(data) != 0 {
			return 0, "", ""
		}
		cookies := res.Cookies()
		if len(cookies) != 1 || cookies[0].Name != "__Host-alisa-pairing" || cookies[0].Value != "" ||
			cookies[0].Path != "/" || cookies[0].Domain != "" || !cookies[0].Secure || !cookies[0].HttpOnly ||
			cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].MaxAge >= 0 {
			return 0, "", ""
		}
		q, err := url.ParseQuery(loc.RawQuery)
		if err != nil || len(q["code"]) != 1 {
			return 0, "", ""
		}
		switch expectState {
		case "", "encoded":
			if len(q) != 2 || len(q["state"]) != 1 || q.Get("state") != "mir38-state+ %&=#" {
				return 0, "", ""
			}
		case "empty":
			if len(q) != 2 || len(q["state"]) != 1 || q.Get("state") != "" {
				return 0, "", ""
			}
		case "absent":
			if len(q) != 1 || q.Has("state") {
				return 0, "", ""
			}
		default:
			return 0, "", ""
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(q.Get("code"))
		if err != nil || len(raw) != 32 {
			return 0, "", ""
		}
		return 303, q.Get("code"), ""
	}
	if len(h.Values("Location")) != 0 {
		return 0, "", ""
	}
	if res.StatusCode == 405 {
		if h.Get("Allow") != "GET, POST" || len(res.Cookies()) != 0 {
			return 0, "", ""
		}
		return 405, "", string(data)
	}
	if res.StatusCode != 200 {
		if len(res.Cookies()) != 0 {
			return 0, "", ""
		}
		return res.StatusCode, "", string(data)
	}
	cookies := res.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-alisa-pairing" || cookies[0].Path != "/" || cookies[0].Domain != "" ||
		!cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode ||
		cookies[0].MaxAge <= 0 || cookies[0].MaxAge > 600 {
		return 0, "", ""
	}
	m := regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]{43})"`).FindSubmatch(data)
	if len(m) != 2 || !strings.Contains(string(data), "thermostat") {
		return 0, "", ""
	}
	return 200, string(m[1]), string(data)
}

func browserRequest(client *http.Client, query, body string, headers ...string) (int, string) {
	status, val, _ := browserDo(client, "", query, body, "", "encoded", headers...)
	return status, val
}

func readPIN() (string, error) {
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 10))
	if err != nil || len(input) != 9 {
		return "", errAssertion
	}
	return string(input[:8]), nil
}

func saveFormFile(path string, client *http.Client, csrf, pin string) error {
	u, _ := url.Parse(authorizeURL)
	cookies := client.Jar.Cookies(u)
	if len(cookies) != 1 {
		return errAssertion
	}
	raw, err := jsonv2.Marshal(savedForm{Cookie: cookies[0].Value, CSRF: csrf, PIN: pin})
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func loadFormFile(path string) (savedForm, *http.Cookie, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return savedForm{}, nil, err
	}
	var f savedForm
	if err := jsonv2.Unmarshal(raw, &f, jsonv2.RejectUnknownMembers(true)); err != nil {
		return savedForm{}, nil, err
	}
	c := &http.Cookie{Name: "__Host-alisa-pairing", Value: f.Cookie, Path: "/", Secure: true, HttpOnly: true}
	return f, c, nil
}

func pairing(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	client.Jar, _ = cookiejar.New(nil)
	switch step {
	case "closed":
		if status, _ := browserRequest(client, validQuery, ""); status != 403 {
			return errAssertion
		}
		return nil
	case "replace-approve":
		f, c, err := loadFormFile("/tokens/unchanged-form")
		if err != nil {
			return err
		}
		u, _ := url.Parse(authorizeURL)
		client.Jar.SetCookies(u, []*http.Cookie{c})
		status, code := browserRequest(client, "", "csrf="+f.CSRF+"&code="+f.PIN)
		if status != 303 {
			return errAssertion
		}
		return os.WriteFile("/tokens/discarded-code", []byte(code), 0o600)
	case "discarded-code":
		code, err := os.ReadFile("/tokens/discarded-code")
		if err != nil {
			return err
		}
		body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + string(code) + "&code_verifier=" + pkceVerifier
		if _, failure := tokenPost(client, body, "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "post-restart":
		if status, _ := browserRequest(client, validQuery, ""); status != 403 {
			return errAssertion
		}
		f, c, err := loadFormFile("/tokens/pre-restart-form")
		if err != nil {
			return err
		}
		u, _ := url.Parse(authorizeURL)
		client.Jar.SetCookies(u, []*http.Cookie{c})
		if status, _ := browserRequest(client, "", "csrf="+f.CSRF+"&code="+f.PIN); status != 403 {
			return errAssertion
		}
		return nil
	case "pending-lost":
		code, err := os.ReadFile("/tokens/pending-code")
		if err != nil {
			return err
		}
		body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + string(code)
		if _, failure := tokenPost(client, body, "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	}

	pin, err := readPIN()
	if err != nil {
		return err
	}
	switch step {
	case "fill":
		status, csrf, html := browserDo(client, "GET", validQuery, "", "", "encoded")
		if status != 200 || strings.Contains(html, pin) {
			return errAssertion
		}
		// One browser can refresh its slot, rotating both cookie and CSRF together.
		// A second jar uses the last slot for this peer, and a third must be refused.
		u, _ := url.Parse(authorizeURL)
		prevCookie := client.Jar.Cookies(u)[0].Value
		for range 2 {
			status, fresh := browserRequest(client, validQuery, "")
			nextCookie := client.Jar.Cookies(u)[0].Value
			if status != 200 || fresh == csrf || nextCookie == prevCookie {
				return errAssertion
			}
			csrf, prevCookie = fresh, nextCookie
		}
		if err := saveFormFile("/tokens/replaced-form", client, csrf, pin); err != nil {
			return err
		}
		client.Jar, _ = cookiejar.New(nil)
		if status, _ := browserRequest(client, validQuery, ""); status != 200 {
			return errAssertion
		}
		client.Jar, _ = cookiejar.New(nil)
		if status, _ := browserRequest(client, validQuery, ""); status != 429 {
			return errAssertion
		}
	case "replace-open":
		// Window 1 was replaced by window 2. Old form fails with both old and new PINs.
		f, c, err := loadFormFile("/tokens/replaced-form")
		if err != nil {
			return err
		}
		u, _ := url.Parse(authorizeURL)
		oldClient := *client
		oldClient.Jar, _ = cookiejar.New(nil)
		oldClient.Jar.SetCookies(u, []*http.Cookie{c})
		if status, _ := browserRequest(&oldClient, "", "csrf="+f.CSRF+"&code="+f.PIN); status != 403 {
			return errAssertion
		}
		if status, _ := browserRequest(&oldClient, "", "csrf="+f.CSRF+"&code="+pin); status != 403 {
			return errAssertion
		}
		// Open a fresh form in window 2 and save it; redirected `link` runs next and
		// must leave this window, transaction, and PIN completely unchanged.
		status, csrf := browserRequest(client, validQuery, "")
		if status != 200 {
			return errAssertion
		}
		return saveFormFile("/tokens/unchanged-form", client, csrf, pin)
	case "invalid-get":
		// Wrong method (405) must still carry all browser security headers.
		if status, _, _ := browserDo(client, "PUT", validQuery, "", "", "encoded"); status != 405 {
			return errAssertion
		}
		for _, q := range []string{
			strings.Replace(validQuery, "integration", "wrong", 1),
			strings.Replace(validQuery, "response_type=code", "response_type=token", 1),
			strings.Replace(validQuery, redirect, redirect+".invalid", 1),
			strings.Replace(validQuery, redirect, redirect+"/extra", 1),
			strings.Replace(validQuery, redirect, redirect+"?x=1", 1),
			strings.Replace(validQuery, ".net/", ".net.invalid/", 1),
			strings.Replace(validQuery, "https://social.", "http://social.", 1),
			validQuery + "&%63lient_id=integration",
			validQuery + "&%73tate=x",
			validQuery + "&client_secret=mir38-secret",
			strings.Replace(validQuery, "S256", "plain", 1),
			baseQuery + "&code_challenge_method=S256",
			baseQuery + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
			baseQuery + "&code_challenge_method=S256&code_challenge=not-valid-b64",
		} {
			if status, _ := browserRequest(client, q, ""); status != 400 {
				return errAssertion
			}
		}
		if status, _ := browserRequest(client, validQuery, "", "Basic mir38-secret"); status != 400 {
			return errAssertion
		}
		if status, _ := browserRequest(client, validQuery, "", "Bearer a, Bearer b"); status != 400 {
			return errAssertion
		}
		status, csrf := browserRequest(client, validQuery, "")
		if status != 200 {
			return errAssertion
		}
		return saveFormFile("/tokens/pre-restart-form", client, csrf, pin)
	case "failures":
		status, csrfA := browserRequest(client, validQuery, "")
		if status != 200 {
			return errAssertion
		}
		other := *client
		other.Jar, _ = cookiejar.New(nil)
		status, csrfB := browserRequest(&other, validQuery, "")
		if status != 200 {
			return errAssertion
		}
		// Submissions without a valid cookie or with swapped CSRF must NOT consume the 5 attempts.
		noCookie := *client
		noCookie.Jar, _ = cookiejar.New(nil)
		if status, _ := browserRequest(&noCookie, "", "csrf="+csrfA+"&code="+pin); status != 400 {
			return errAssertion
		}
		if status, _ := browserRequest(client, "", "csrf="+csrfB+"&code="+pin); status != 403 {
			return errAssertion
		}
		wrong := "0" + pin[1:]
		if wrong == pin {
			wrong = "1" + pin[1:]
		}
		// Wrong PIN attempts are counted across all live browser transactions in the window.
		for i := range 5 {
			target, csrf := client, csrfA
			if i >= 3 {
				target, csrf = &other, csrfB
			}
			status, _, html := browserDo(target, "POST", "", "csrf="+csrf+"&code="+wrong, "", "encoded")
			if status != 403 {
				return errAssertion
			}
			if i < 4 && !strings.Contains(html, `role="alert"`) {
				return errAssertion
			}
			if i == 4 && strings.Contains(html, `role="alert"`) {
				return errAssertion
			}
		}
		if status, _ := browserRequest(client, "", "csrf="+csrfA+"&code="+pin); status != 403 {
			return errAssertion
		}
		if status, _ := browserRequest(&other, "", "csrf="+csrfB+"&code="+pin); status != 403 {
			return errAssertion
		}
	case "approve":
		status, csrf := browserRequest(client, validQuery, "")
		if status != 200 {
			return errAssertion
		}
		other := *client
		other.Jar, _ = cookiejar.New(nil)
		status, csrfB := browserRequest(&other, validQuery, "")
		if status != 200 {
			return errAssertion
		}
		body := "csrf=" + csrf + "&code=" + pin
		for _, form := range []string{"code=" + pin, body + "&%63ode=" + pin, body + "&%63srf=" + csrf, body + "&client_secret=mir38-secret"} {
			if status, _ := browserRequest(client, "", form); status != 400 {
				return errAssertion
			}
		}
		if status, _ := browserRequest(client, "?code="+pin, body); status != 400 {
			return errAssertion
		}
		if status, _, _ := browserDo(client, "POST", "", body, "application/json", "encoded"); status != 400 {
			return errAssertion
		}
		if status, _ := browserRequest(client, "", body, "Basic mir38-secret", "Basic mir38-secret"); status != 400 {
			return errAssertion
		}
		// Race two distinct live browser transactions in the same window: exactly one succeeds.
		results := make(chan int, 2)
		go func() { status, _ := browserRequest(client, "", body); results <- status }()
		go func() { status, _ := browserRequest(&other, "", "csrf="+csrfB+"&code="+pin); results <- status }()
		a, b := <-results, <-results
		if min(a, b) != 303 || max(a, b) != 403 {
			return errAssertion
		}
	case "state-empty":
		status, csrf, _ := browserDo(client, "GET", baseQuery+"&state=", "", "", "empty")
		if status != 200 {
			return errAssertion
		}
		if status, _, _ := browserDo(client, "POST", "", "csrf="+csrf+"&code="+pin, "", "empty"); status != 303 {
			return errAssertion
		}
	case "state-absent":
		status, csrf, _ := browserDo(client, "GET", baseQuery, "", "", "absent")
		if status != 200 {
			return errAssertion
		}
		status, code, _ := browserDo(client, "POST", "", "csrf="+csrf+"&code="+pin, "", "absent")
		if status != 303 {
			return errAssertion
		}
		return os.WriteFile("/tokens/pending-code", []byte(code), 0o600)
	default:
		return errAssertion
	}
	return nil
}
