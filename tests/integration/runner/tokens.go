package main

import (
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
)

const pkceVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

type tokenResponse struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Type    string `json:"token_type"`
	Expires int    `json:"expires_in"`
}

func (tokenResponse) String() string       { return "[redacted]" }
func (tokenResponse) GoString() string     { return "[redacted]" }
func (tokenResponse) LogValue() slog.Value { return slog.StringValue("[redacted]") }

type savedGrant struct {
	Code    string `json:"code"`
	Access  string `json:"access"`
	Refresh string `json:"refresh"`
}

func (savedGrant) String() string       { return "[redacted]" }
func (savedGrant) GoString() string     { return "[redacted]" }
func (savedGrant) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func saveGrant(name string, g savedGrant) error {
	raw, err := jsonv2.Marshal(g)
	if err != nil {
		return err
	}
	return os.WriteFile("/tokens/"+name+".json", raw, 0o600)
}

func loadGrant(name string) (savedGrant, error) {
	raw, err := os.ReadFile("/tokens/" + name + ".json")
	if err != nil {
		return savedGrant{}, err
	}
	var g savedGrant
	if err := jsonv2.Unmarshal(raw, &g, jsonv2.RejectUnknownMembers(true)); err != nil {
		return savedGrant{}, err
	}
	return g, nil
}

func clientSecretFrom(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func tokenPostCustom(client *http.Client, query, body, contentType, clientID, secretPath, auth string) (int, tokenResponse, string, string) {
	var out tokenResponse
	if clientID == "" {
		clientID = "integration"
	}
	if secretPath == "" {
		secretPath = "/tokens/client"
	}
	secret, err := clientSecretFrom(secretPath)
	if err != nil {
		return 0, out, "failed", ""
	}
	if auth == "bad-secret-basic" || auth == "bad-secret-form" {
		secret = "mir38-wrong-client-secret"
	}
	if auth == "form" || auth == "bad-secret-form" {
		body += "&client_id=" + url.QueryEscape(clientID) + "&client_secret=" + url.QueryEscape(secret)
	}
	req, err := http.NewRequest("POST", "https://adapter:8443/oauth/token"+query, strings.NewReader(body))
	if err != nil {
		return 0, out, "failed", ""
	}
	if contentType == "" {
		contentType = "application/x-www-form-urlencoded"
	}
	req.Header.Set("Content-Type", contentType)
	if auth == "basic" || auth == "duplicate" || auth == "bad-secret-basic" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	if auth == "duplicate" {
		req.Header.Add("Authorization", req.Header.Get("Authorization"))
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, out, "failed", ""
	}
	defer func() { _ = res.Body.Close() }()
	h := res.Header
	data, err := io.ReadAll(io.LimitReader(res.Body, 5001))
	if err != nil || len(data) > 5000 || h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Type") != "application/json" || h.Get("Location") != "" {
		return 0, out, "failed", ""
	}
	wwwAuth := h.Get("WWW-Authenticate")
	if res.StatusCode == 400 || res.StatusCode == 401 {
		var failure struct {
			Error string `json:"error"`
		}
		if jsonv2.Unmarshal(data, &failure, jsonv2.RejectUnknownMembers(true)) == nil && failure.Error != "" {
			return res.StatusCode, out, failure.Error, wwwAuth
		}
		return 0, out, "failed", wwwAuth
	}
	if res.StatusCode != 200 || jsonv2.Unmarshal(data, &out, jsonv2.RejectUnknownMembers(true)) != nil ||
		out.Expires != 86400 || out.Type != "Bearer" || out.Refresh == out.Access {
		return 0, out, "failed", wwwAuth
	}
	for _, token := range []string{out.Access, out.Refresh} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(raw) != 32 || len(token) != 43 {
			return 0, out, "failed", wwwAuth
		}
	}
	return 200, out, "", wwwAuth
}

func tokenPost(client *http.Client, body, auth string) (tokenResponse, string) {
	status, out, failure, wwwAuth := tokenPostCustom(client, "", body, "", "integration", "/tokens/client", auth)
	if status == 200 {
		return out, ""
	}
	if status == 400 && wwwAuth == "" {
		return out, failure
	}
	return out, "failed"
}

func bearerCheck(client *http.Client, access string, wantStatus int) error {
	return bearerCheckRequest(client, "", wantStatus, "Bearer "+access)
}

func bearerCheckRequest(client *http.Client, query string, wantStatus int, authHeaders ...string) error {
	req, err := http.NewRequest("GET", "https://adapter:8443/v1.0/user/devices"+query, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Request-Id", "mir38-bearer-probe")
	for _, h := range authHeaders {
		if h != "" && h != "Bearer " {
			req.Header.Add("Authorization", h)
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 5001))
	if err != nil || len(body) > 5000 || res.StatusCode != wantStatus || res.Header.Get("Cache-Control") != "no-store" ||
		res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("Location") != "" {
		return errAssertion
	}
	if wantStatus == 401 && res.Header.Get("WWW-Authenticate") != "Bearer" {
		return errAssertion
	}
	if wantStatus == 200 {
		if res.Header.Get("WWW-Authenticate") != "" || res.Header.Get("Content-Type") != "application/json" {
			return errAssertion
		}
		var disc struct {
			RequestID string `json:"request_id"`
			Payload   struct {
				UserID  string `json:"user_id"`
				Devices []any  `json:"devices"`
			} `json:"payload"`
		}
		if jsonv2.Unmarshal(body, &disc, jsonv2.RejectUnknownMembers(true)) != nil ||
			disc.RequestID != "mir38-bearer-probe" || disc.Payload.UserID != "owner" || len(disc.Payload.Devices) == 0 {
			return errAssertion
		}
	}
	return nil
}

// Exercise bearer query and header protections directly against a route whose
// query string is not already rejected by yandex.validBody.
func bearerQueryChecks(client *http.Client, access string) error {
	for _, q := range []string{"?foo=1&%66oo=2", "?access_token=other", "?ACCESS_TOKEN=other", "?%61ccess_token=other"} {
		if err := bearerCheckRequest(client, q, 400, "Bearer "+access); err != nil {
			return err
		}
	}
	if err := bearerCheckRequest(client, "", 400, "Bearer "+access, "Bearer "+access); err != nil {
		return err
	}
	if err := bearerCheckRequest(client, "", 400, "Bearer a, Bearer b"); err != nil {
		return err
	}
	if err := bearerCheckRequest(client, "?code=noncredential", 401, "Bearer invalid"); err != nil {
		return err
	}
	return bearerCheck(client, access, 200)
}

func approveCode(client *http.Client, withPKCE bool) (string, error) {
	pin, err := readPIN()
	if err != nil {
		return "", err
	}
	browser := *client
	browser.Jar, _ = cookiejar.New(nil)
	query := validQuery
	if !withPKCE {
		query, _, _ = strings.Cut(query, "&code_challenge_method")
	}
	status, csrf := browserRequest(&browser, query, "")
	if status != 200 {
		return "", errAssertion
	}
	status, code := browserRequest(&browser, "", "csrf="+csrf+"&code="+pin)
	if status != 303 {
		return "", errAssertion
	}
	return code, nil
}

func linkGrant(client *http.Client, withPKCE bool, auth string) (savedGrant, error) {
	code, err := approveCode(client, withPKCE)
	if err != nil {
		return savedGrant{}, err
	}
	body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + code
	if withPKCE {
		body += "&code_verifier=" + pkceVerifier
	}
	issued, failure := tokenPost(client, body, auth)
	if failure != "" {
		return savedGrant{}, errAssertion
	}
	return savedGrant{Code: code, Access: issued.Access, Refresh: issued.Refresh}, nil
}

func tokenScenario(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	switch step {
	case "restart":
		return replayAfterRestart(client)
	case "disconnect", "revoked":
		return checkRevocation(client, step)
	case "form-plain":
		code, err := approveCode(client, false)
		if err != nil {
			return err
		}
		body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + code
		// Verifier without bound challenge and mismatched redirect must fail without consuming the code.
		if _, failure := tokenPost(client, body+"&code_verifier="+pkceVerifier, "form"); failure != "invalid_grant" {
			return errAssertion
		}
		if _, failure := tokenPost(client, strings.Replace(body, url.QueryEscape(redirect), url.QueryEscape(redirect+"/"), 1), "form"); failure != "invalid_grant" {
			return errAssertion
		}
		// Conflicting credentials, encoded duplicate keys, query params, duplicate Authorization, bad Content-Type, unsupported grant.
		for _, tc := range []struct{ query, body, ct, auth, want string }{
			{"", body + "&client_id=integration", "", "basic", "invalid_request"},
			{"", body + "&client_secret=mir38-secret", "", "basic", "invalid_request"},
			{"", body + "&%63ode=" + code, "", "form", "invalid_request"},
			{"", body + "&%67rant_type=authorization_code", "", "form", "invalid_request"},
			{"?code=" + code, body, "", "basic", "invalid_request"},
			{"", body, "", "duplicate", "invalid_request"},
			{"", body, "application/json", "basic", "invalid_request"},
			{"", "grant_type=password", "", "basic", "unsupported_grant_type"},
		} {
			status, _, failure, _ := tokenPostCustom(client, tc.query, tc.body, tc.ct, "integration", "/tokens/client", tc.auth)
			if status != 400 || failure != tc.want {
				return errAssertion
			}
		}
		// Bad client secret via Basic returns 401 with Basic challenge; via form returns 400 invalid_client.
		if status, _, failure, www := tokenPostCustom(client, "", body, "", "integration", "/tokens/client", "bad-secret-basic"); status != 401 || failure != "invalid_client" || !strings.HasPrefix(www, "Basic ") {
			return errAssertion
		}
		if status, _, failure, www := tokenPostCustom(client, "", body, "", "integration", "/tokens/client", "bad-secret-form"); status != 400 || failure != "invalid_client" || www != "" {
			return errAssertion
		}
		issued, failure := tokenPost(client, body, "form")
		if failure != "" {
			return errAssertion
		}
		if err := bearerQueryChecks(client, issued.Access); err != nil {
			return err
		}
		if err := bearerCheck(client, issued.Refresh, 401); err != nil {
			return err
		}
		return saveGrant("g1", savedGrant{Code: code, Access: issued.Access, Refresh: issued.Refresh})
	case "basic-plain":
		g1, err := loadGrant("g1")
		if err != nil {
			return err
		}
		g2, err := linkGrant(client, false, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g1.Access, 401); err != nil {
			return err
		}
		if err := bearerCheck(client, g2.Access, 200); err != nil {
			return err
		}
		return saveGrant("g2", g2)
	case "form-pkce":
		g2, err := loadGrant("g2")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g2.Access, 200); err != nil {
			return err
		}
		code, err := approveCode(client, true)
		if err != nil {
			return err
		}
		body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + code
		for _, bad := range []string{body, body + "&code_verifier=" + strings.Repeat("x", 43), body + "&code_verifier=short"} {
			if _, failure := tokenPost(client, bad, "form"); failure != "invalid_grant" {
				return errAssertion
			}
		}
		issued, failure := tokenPost(client, body+"&code_verifier="+pkceVerifier, "form")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, g2.Access, 401); err != nil {
			return err
		}
		if err := bearerCheck(client, issued.Access, 200); err != nil {
			return err
		}
		return saveGrant("g3", savedGrant{Code: code, Access: issued.Access, Refresh: issued.Refresh})
	case "basic-pkce":
		g4, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		const prefix = "grant_type=refresh_token&refresh_token="
		if _, failure := tokenPost(client, prefix+g4.Refresh+"&code_verifier="+pkceVerifier, "basic"); failure != "invalid_request" {
			return errAssertion
		}
		if _, failure := tokenPost(client, prefix+g4.Refresh+"&%72efresh_token="+g4.Refresh, "basic"); failure != "invalid_request" {
			return errAssertion
		}
		if _, failure := tokenPost(client, prefix+randomToken(), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if status, _, failure, www := tokenPostCustom(client, "", prefix+g4.Refresh, "", "integration", "/tokens/client", "bad-secret-basic"); status != 401 || failure != "invalid_client" || !strings.HasPrefix(www, "Basic ") {
			return errAssertion
		}
		rotated, failure := tokenPost(client, prefix+g4.Refresh, "form")
		if failure != "" || g4.Refresh == rotated.Refresh || g4.Access == rotated.Access {
			return errAssertion
		}
		if err := bearerCheck(client, g4.Access, 401); err != nil {
			return err
		}
		if err := bearerCheck(client, rotated.Access, 200); err != nil {
			return err
		}
		return saveGrant("active", savedGrant{Code: g4.Code, Access: rotated.Access, Refresh: rotated.Refresh})
	case "race-code":
		code, err := approveCode(client, true)
		if err != nil {
			return err
		}
		body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + code + "&code_verifier=" + pkceVerifier
		type result struct {
			tokens  tokenResponse
			failure string
		}
		results := make(chan result, 2)
		for range 2 {
			go func() {
				issued, failure := tokenPost(client, body, "basic")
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
		if err := bearerCheck(client, a.tokens.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, "grant_type=refresh_token&refresh_token="+a.tokens.Refresh, "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "unlink", "local":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		return saveGrant("rev", g)
	default:
		return errAssertion
	}
}

func replayAfterRestart(client *http.Client) error {
	old, err := loadGrant("g1")
	if err != nil {
		return err
	}
	current, err := loadGrant("active")
	if err != nil {
		return err
	}
	if err := bearerCheck(client, current.Access, 200); err != nil {
		return err
	}
	const prefix = "grant_type=refresh_token&refresh_token="
	// Obsolete refresh token and consumed code from an earlier link must not revoke the current family.
	if _, failure := tokenPost(client, prefix+old.Refresh, "form"); failure != "invalid_grant" {
		return errAssertion
	}
	if _, failure := tokenPost(client, "grant_type=authorization_code&redirect_uri="+url.QueryEscape(redirect)+"&code="+old.Code, "form"); failure != "invalid_grant" {
		return errAssertion
	}
	if err := bearerCheck(client, current.Access, 200); err != nil {
		return err
	}
	type result struct {
		tokens  tokenResponse
		failure string
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			issued, failure := tokenPost(client, prefix+current.Refresh, "basic")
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
	if err := bearerCheck(client, a.tokens.Access, 401); err != nil {
		return err
	}
	if _, failure := tokenPost(client, prefix+a.tokens.Refresh, "form"); failure != "invalid_grant" {
		return errAssertion
	}
	return nil
}

func checkRevocation(client *http.Client, step string) error {
	rev, err := loadGrant("rev")
	if err != nil {
		return err
	}
	request := func(path string, status int, extraAuth ...string) error {
		req, err := http.NewRequest("POST", "https://adapter:8443"+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+rev.Access)
		for _, h := range extraAuth {
			req.Header.Add("Authorization", h)
		}
		req.Header.Set("X-Request-Id", "unlink-42")
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(res.Body, 5001))
		if err != nil || res.StatusCode != status {
			return errAssertion
		}
		if status == 200 && (string(body) != `{"request_id":"unlink-42"}` || res.Header.Get("Cache-Control") != "no-store") {
			return errAssertion
		}
		if status == 401 && res.Header.Get("WWW-Authenticate") != "Bearer" {
			return errAssertion
		}
		return nil
	}
	if err := request("/revoke", 404); err != nil {
		return err
	}
	if step == "disconnect" {
		for _, suffix := range []string{"?foo=bar", "?", "?foo=1&%66oo=2", "?ACCESS_TOKEN=other", "?access_token=other"} {
			if err := request("/v1.0/user/unlink"+suffix, 400); err != nil {
				return err
			}
		}
		if err := request("/v1.0/user/unlink", 400, "Bearer "+rev.Access); err != nil {
			return err
		}
		return request("/v1.0/user/unlink", 200)
	}
	if err := request("/v1.0/user/unlink", 401); err != nil {
		return err
	}
	if err := bearerCheck(client, rev.Access, 401); err != nil {
		return err
	}
	if _, failure := tokenPost(client, "grant_type=refresh_token&refresh_token="+rev.Refresh, "basic"); failure != "invalid_grant" {
		return errAssertion
	}
	return nil
}
