package main

import (
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
)

type tokenResponse struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Type    string `json:"token_type"`
	Expires int    `json:"expires_in"`
}

func (tokenResponse) String() string       { return "[redacted]" }
func (tokenResponse) GoString() string     { return "[redacted]" }
func (tokenResponse) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func tokenPost(client *http.Client, body, auth string) (tokenResponse, string) {
	var out tokenResponse
	secret, err := os.ReadFile("/tokens/client")
	if err != nil {
		return out, "failed"
	}
	if auth == "form" {
		body += "&client_id=integration&client_secret=" + url.QueryEscape(string(secret))
	}
	req, err := http.NewRequest("POST", "https://adapter:8443/oauth/token", strings.NewReader(body))
	if err != nil {
		return out, "failed"
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if auth != "form" {
		req.SetBasicAuth("integration", url.QueryEscape(string(secret)))
	}
	if auth == "duplicate" {
		req.Header.Add("Authorization", req.Header.Get("Authorization"))
	}
	res, err := client.Do(req)
	if err != nil {
		return out, "failed"
	}
	defer func() { _ = res.Body.Close() }()
	h := res.Header
	data, err := io.ReadAll(io.LimitReader(res.Body, 5001))
	if err != nil || len(data) > 5000 || h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" || h.Get("Content-Type") != "application/json" || h.Get("Location") != "" {
		return out, "failed"
	}
	if res.StatusCode == 400 {
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &failure, json.RejectUnknownMembers(true)) == nil && failure.Error != "" {
			return out, failure.Error
		}
	}
	if res.StatusCode != 200 || json.Unmarshal(data, &out, json.RejectUnknownMembers(true)) != nil || out.Expires != 86400 || out.Type != "Bearer" || out.Refresh == out.Access {
		return out, "failed"
	}
	for _, token := range []string{out.Access, out.Refresh} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(raw) != 32 || len(token) != 43 {
			return out, "failed"
		}
	}
	return out, ""
}

func tokenScenario(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	if step == "restart" {
		return replayAfterRestart(client)
	}
	client.Jar, _ = cookiejar.New(nil)
	pin, err := io.ReadAll(io.LimitReader(os.Stdin, 10))
	if err != nil || len(pin) != 9 {
		return errAssertion
	}
	query := validQuery
	if step == "form" {
		query, _, _ = strings.Cut(query, "&code_challenge_method")
	}
	status, csrf := browserRequest(client, query, "")
	if status != 200 {
		return errAssertion
	}
	status, code := browserRequest(client, "", "csrf="+csrf+"&code="+string(pin[:8]))
	if status != 303 {
		return errAssertion
	}
	body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + code
	proof := "&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	invalid := body + proof
	if step == "basic" {
		invalid, body = body, body+proof
	}
	if _, failure := tokenPost(client, invalid, step); failure != "invalid_grant" {
		return errAssertion
	}
	for _, tc := range []struct{ extra, auth string }{{"&%63ode=" + code, step}, {"&client_id=integration", "basic"}, {"", "duplicate"}} {
		if _, failure := tokenPost(client, body+tc.extra, tc.auth); failure != "invalid_request" {
			return errAssertion
		}
	}
	issued, failure := tokenPost(client, body, step)
	if failure != "" {
		return errAssertion
	}
	if step == "form" {
		return os.WriteFile("/tokens/obsolete", []byte(issued.Refresh), 0600)
	}
	rotated, failure := tokenPost(client, "grant_type=refresh_token&refresh_token="+issued.Refresh, "form")
	if failure != "" || issued.Refresh == rotated.Refresh || issued.Access == rotated.Access {
		return errAssertion
	}
	return os.WriteFile("/tokens/active", []byte(rotated.Refresh), 0600)
}

func replayAfterRestart(client *http.Client) error {
	old, err := os.ReadFile("/tokens/obsolete")
	if err != nil {
		return err
	}
	current, err := os.ReadFile("/tokens/active")
	if err != nil {
		return err
	}
	const prefix = "grant_type=refresh_token&refresh_token="
	if _, failure := tokenPost(client, prefix+string(old), "form"); failure != "invalid_grant" {
		return errAssertion
	}
	type result struct {
		tokens  tokenResponse
		failure string
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			issued, failure := tokenPost(client, prefix+string(current), "basic")
			results <- result{issued, failure}
		}()
	}
	a, b := <-results, <-results
	if b.failure == "" {
		a, b = b, a
	}
	if a.failure != "" || b.failure != "invalid_grant" {
		return errAssertion
	}
	if _, failure := tokenPost(client, prefix+a.tokens.Refresh, "form"); failure != "invalid_grant" {
		return errAssertion
	}
	return nil
}
