package main

import (
	"io"
	"net/http"
	"strings"
)

type routeCase struct{ method, path, body string }

func userRoutes() []routeCase {
	return []routeCase{
		{"GET", devicesPath, ""},
		{"POST", queryPath, `{"devices":[{"id":"living-heat"}]}`},
		{"POST", actionPath, batch(item(heatID, increase))},
		{"POST", "/v1.0/user/unlink", ""},
	}
}

// Check the entire response, including the absence of an upstream diagnostic.
func (a heating) emptyReply(r routeCase, status int, headers http.Header) error {
	req, err := http.NewRequest(r.method, "https://adapter:8443"+r.path, strings.NewReader(r.body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.Access)
	req.Header.Set("X-Request-Id", "rejected")
	if r.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	return a.expectEmpty(req, status)
}

func (a heating) expectEmpty(req *http.Request, status int) error {
	res, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1))
	if err != nil || len(body) != 0 || res.StatusCode != status || res.Header.Get("Location") != "" {
		return errAssertion
	}
	if status == 401 && res.Header.Get("WWW-Authenticate") != "Bearer" {
		return errAssertion
	}
	return nil
}

func (a heating) expiredAndRevoked() error {
	for _, r := range userRoutes() {
		if err := a.emptyReply(r, 401, nil); err != nil {
			return err
		}
	}
	rot, failure := tokenPost(a.client, refreshExchangeBody(a.Refresh), "basic")
	if failure != "" {
		return errAssertion
	}
	a.Access = rot.Access
	if err := unlinkBearer(a.client, a.Access); err != nil {
		return err
	}
	for _, r := range userRoutes() {
		if err := a.emptyReply(r, 401, nil); err != nil {
			return err
		}
	}
	return a.verifyJournal()
}

func (a heating) requests() error {
	for _, path := range []string{"/v1.0", "/v1.0/"} {
		status, h, b, err := yandexReq(a.client, "HEAD", path, "", "", "")
		if err != nil || status != 200 || len(b) != 0 || h.Get("Location") != "" || h.Get("Content-Type") != "" {
			return errAssertion
		}
		if err := a.emptyReply(routeCase{"GET", path, ""}, 405, nil); err != nil {
			return err
		}
	}
	if err := a.emptyReply(routeCase{"GET", "/healthz", ""}, 404, nil); err != nil {
		return err
	}
	auth := "Bearer " + a.Access
	for _, r := range userRoutes() {
		if err := a.emptyReply(routeCase{"PUT", r.path, ""}, 405, nil); err != nil {
			return err
		}
		for _, v := range [][]string{nil, {"Bearer"}, {"Basic malformed"}, {"Bearer " + randomToken()}} {
			if err := a.emptyReply(r, 401, http.Header{"Authorization": v}); err != nil {
				return err
			}
		}
		for _, h := range []http.Header{
			{"Authorization": {auth, auth}}, {"Authorization": {auth + "," + auth}}, {"Authorization": {auth + " " + auth}},
			{"X-Request-Id": nil}, {"X-Request-Id": {""}}, {"X-Request-Id": {"a", "b"}},
			{"X-Request-Id": {"a,b"}}, {"X-Request-Id": {"bad\tid"}}, {"X-Request-Id": {strings.Repeat("x", 129)}},
		} {
			if err := a.emptyReply(r, 400, h); err != nil {
				return err
			}
		}
		for _, q := range []string{"?Access_ToKeN=x", "?a=1&%61=2"} {
			if err := a.emptyReply(routeCase{r.method, r.path + q, r.body}, 400, nil); err != nil {
				return err
			}
		}
		if r.body != "" {
			if err := a.badEnvelopes(r); err != nil {
				return err
			}
		}
	}
	for _, suffix := range []string{"?", "?foo=bar"} {
		if err := a.emptyReply(routeCase{"POST", "/v1.0/user/unlink" + suffix, ""}, 400, nil); err != nil {
			return err
		}
	}
	if err := a.verifyJournal(); err != nil {
		return errJournal
	}
	// Reuse the rejected request ID with a real write at exactly 64 KiB.
	r := userRoutes()[1]
	limitID := strings.Repeat("x", 128)
	status, _, data, err := yandexReq(a.client, r.method, r.path, padded(r.body), limitID, a.Access)
	if err != nil || status != 200 || string(data) != `{"request_id":"`+limitID+`",`+batch(item(heatID, `"value":21`))[1:] {
		return errAssertion
	}
	if err := a.accepted(living, "23", 0); err != nil {
		return err
	}
	if err := a.send("rejected", padded(userRoutes()[2].body), batch(result(heatID, "DONE"))); err != nil {
		return err
	}
	return a.checked(post(living, "23"))
}

func padded(body string) string { return body + strings.Repeat(" ", (64<<10)-len(body)) }

func (a heating) badEnvelopes(r routeCase) error {
	for _, h := range []http.Header{
		{"Content-Type": nil}, {"Content-Type": {"text/plain"}}, {"Content-Type": {"application/json; charset=utf-16"}}, {"Content-Type": {"application/json; foo=bar"}},
		{"Content-Type": {"application/json", "application/json"}}, {"Content-Encoding": {"gzip"}},
	} {
		if err := a.emptyReply(r, 400, h); err != nil {
			return err
		}
	}
	// Unknown length exercises the streaming limit after the early
	// Content-Length check. Keep the payload valid up to the extra byte.
	req, err := http.NewRequest(r.method, "https://adapter:8443"+r.path, strings.NewReader(padded(r.body)+" "))
	if err != nil {
		return err
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+a.Access)
	req.Header.Set("X-Request-Id", "rejected")
	req.Header.Set("Content-Type", "application/json")
	if err := a.expectEmpty(req, 400); err != nil {
		return err
	}
	change := func(old, newValue string) string { return strings.Replace(r.body, old, newValue, 1) }
	invalid := []string{"", "{", "null", "[]", "{}", r.body + "{}", r.body + "x", change(`"id"`, `"custom_data":{"a":1,"a":2},"id"`), padded(r.body) + " ", `{"devices":[]}`,
		change(`"id"`, `"id":"x","\u0069d"`), change(`"id"`, `"ID"`), change(`"id"`, `"extra":1,"id"`),
		change(`"living-heat"`, `" "`), change(`"living-heat"`, "123"), change("living-heat", "\xff"),
		change(`"devices":[`, `"devices":[null,`), change(`"devices"`, `"Devices"`), change(`"devices"`, `"devices":[],"devices"`)}
	if r.path == actionPath {
		good := item(heatID, increase)
		invalid = append(invalid, userRoutes()[1].body, batch(), batch(good, good), batch(good, strings.Replace(good, "temperature", "humidity", 1)),
			batch(good, `{"id":"bad","capabilities":[]}`), batch(good, `{"id":"bad"}`),
			batch(good, `{"id":"bad","capabilities":[null]}`),
			`{"payload":null}`, `{"payload":{"devices":null}}`, `{"payload":{"devices":{}}}`,
			change(`"type"`, `"missing"`), change(`"type":"devices.capabilities.range"`, `"type":""`),
			change(`"instance":"temperature",`, ""), change(`"state"`, `"State"`),
			change(`"temperature"`, `""`), change(`"state"`, `"state":null,"state"`),
			change(`"value":2`, `"value":2,"value":3`), change(`,"value":2`, ""),
			change(`"state":{`, `"state":{"extra":0,`), change("]}",
				","+capability(increase)+"]}"))
	} else {
		invalid = append(invalid, `{"devices":null}`, `{"devices":{}}`, userRoutes()[2].body, `{"devices":[{"id":"living-heat"},{}]}`)
	}
	for _, body := range invalid {
		if body == r.body {
			return errAssertion
		}
		if err := a.emptyReply(routeCase{r.method, r.path, body}, 400, http.Header{"Content-Type": {"application/json"}}); err != nil {
			return err
		}
	}
	return nil
}
