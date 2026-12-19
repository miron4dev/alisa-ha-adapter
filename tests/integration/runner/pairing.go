package main

import (
	"encoding/base64"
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

// All outcomes, including early transport rejections, must protect the browser.
func browserRequest(client *http.Client, query, body string, headers ...string) (int, string) {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r, err := http.NewRequest(method, authorizeURL+query, strings.NewReader(body))
	if err != nil {
		return 0, ""
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, auth := range headers {
		r.Header.Add("Authorization", auth)
	}
	res, err := client.Do(r)
	if err != nil {
		return 0, ""
	}
	defer func() { _ = res.Body.Close() }()
	h := res.Header
	data, err := io.ReadAll(io.LimitReader(res.Body, 16384))
	if err != nil || h.Get("Cache-Control") != "no-store" || h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "no-referrer" ||
		h.Get("Content-Security-Policy") != "default-src 'none'; base-uri 'none'; frame-ancestors 'none'" {
		return 0, ""
	}
	if res.StatusCode == 303 {
		loc, err := res.Location()
		if method != "POST" || err != nil || len(h.Values("Location")) != 1 ||
			!strings.HasPrefix(loc.String(), redirect+"?") || loc.Fragment != "" || len(data) != 0 {
			return 0, ""
		}
		q, err := url.ParseQuery(loc.RawQuery)
		if err != nil || len(q) != 2 || len(q["state"]) != 1 || q.Get("state") != "mir38-state+ %&=#" || len(q["code"]) != 1 {
			return 0, ""
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(q.Get("code"))
		if err != nil || len(raw) != 32 {
			return 0, ""
		}
		return 303, q.Get("code")
	} else if len(h.Values("Location")) != 0 {
		return 0, ""
	}
	if res.StatusCode != 200 {
		return res.StatusCode, ""
	}
	cookies := res.Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode ||
		cookies[0].MaxAge <= 0 || cookies[0].MaxAge > 600 {
		return 0, ""
	}
	m := regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]{43})"`).FindSubmatch(data)
	if len(m) != 2 || !strings.Contains(string(data), "thermostat") {
		return 0, ""
	}
	return 200, string(m[1])
}

func pairing(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	client.Jar, _ = cookiejar.New(nil)
	if step == "closed" {
		if status, _ := browserRequest(client, validQuery, ""); status != 403 {
			return errAssertion
		}
		return nil
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 10))
	if err != nil || len(input) != 9 {
		return errAssertion
	}
	pin := string(input[:8])
	if step == "restart" {
		for _, q := range []string{
			strings.Replace(validQuery, "integration", "wrong", 1), strings.Replace(validQuery, redirect, redirect+".invalid", 1),
			strings.Replace(validQuery, ".net/", ".net.invalid/", 1), validQuery + "&%63lient_id=integration",
			validQuery + "&client_secret=mir38-secret", strings.Replace(validQuery, "S256", "plain", 1),
		} {
			if status, _ := browserRequest(client, q, ""); status != 400 {
				return errAssertion
			}
		}
	}
	status, csrf := browserRequest(client, validQuery, "")
	if status != 200 {
		return errAssertion
	}
	body := "csrf=" + csrf + "&code=" + pin
	switch step {
	case "fill":
		// One browser can refresh its slot. A second jar uses the last
		// slot for this peer, and a third must be refused.
		for range 2 {
			status, fresh := browserRequest(client, validQuery, "")
			if status != 200 || fresh == csrf {
				return errAssertion
			}
			csrf = fresh
		}
		client.Jar, _ = cookiejar.New(nil)
		if status, _ := browserRequest(client, validQuery, ""); status != 200 {
			return errAssertion
		}
		client.Jar, _ = cookiejar.New(nil)
		if status, _ := browserRequest(client, validQuery, ""); status != 429 {
			return errAssertion
		}
	case "restart":
		return nil // Leave a live transaction before process replacement.
	case "failures":
		wrong := "0" + pin[1:]
		if wrong == pin {
			wrong = "1" + pin[1:]
		}
		for range 5 {
			if status, _ := browserRequest(client, "", "csrf="+csrf+"&code="+wrong); status != 403 {
				return errAssertion
			}
		}
		if status, _ := browserRequest(client, "", body); status != 403 {
			return errAssertion
		}
	case "approve":
		for _, form := range []string{"code=" + pin, body + "&%63ode=" + pin, body + "&client_secret=mir38-secret"} {
			if status, _ := browserRequest(client, "", form); status != 400 {
				return errAssertion
			}
		}
		if status, _ := browserRequest(client, "?code="+pin, body); status != 400 {
			return errAssertion
		}
		if status, _ := browserRequest(client, "", body, "Basic mir38-secret", "Basic mir38-secret"); status != 400 {
			return errAssertion
		}
		// Freeze the same cookie on both requests even if the winning response clears it.
		u, _ := url.Parse(authorizeURL)
		cookies := client.Jar.Cookies(u)
		results := make(chan int, 2)
		for range 2 {
			copyClient := *client
			copyClient.Jar, _ = cookiejar.New(nil)
			copyClient.Jar.SetCookies(u, cookies)
			go func() { status, _ := browserRequest(&copyClient, "", body); results <- status }()
		}
		a, b := <-results, <-results
		if min(a, b) != 303 || max(a, b) != 403 {
			return errAssertion
		}
	default:
		return errAssertion
	}
	return nil
}
