package main

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func codeExchangeBody(code string, withPKCE bool) string {
	body := "grant_type=authorization_code&redirect_uri=" + url.QueryEscape(redirect) + "&code=" + code
	if withPKCE {
		body += "&code_verifier=" + pkceVerifier
	}
	return body
}

func refreshExchangeBody(token string) string {
	return "grant_type=refresh_token&refresh_token=" + token
}

func unlinkBearer(client *http.Client, access string) error {
	req, err := http.NewRequest("POST", "https://adapter:8443/v1.0/user/unlink", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("X-Request-Id", "unlink-42")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 5001))
	if err != nil || res.StatusCode != 200 || string(body) != `{"request_id":"unlink-42"}` || res.Header.Get("Cache-Control") != "no-store" {
		return errAssertion
	}
	return nil
}

func replayScenario(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	switch step {
	case "link-rotate":
		gA, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := saveGrant("gA", gA); err != nil {
			return err
		}
		rot, failure := tokenPost(client, refreshExchangeBody(gA.Refresh), "form")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, rot.Access, 200); err != nil {
			return err
		}
		return saveGrant("gA2", savedGrant{Code: gA.Code, Access: rot.Access, Refresh: rot.Refresh})
	case "expired-access":
		gA2, err := loadGrant("gA2")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gA2.Access, 401); err != nil {
			return err
		}
		rot, failure := tokenPost(client, refreshExchangeBody(gA2.Refresh), "basic")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, rot.Access, 200); err != nil {
			return err
		}
		return saveGrant("gA3", savedGrant{Code: gA2.Code, Access: rot.Access, Refresh: rot.Refresh})
	case "old-refresh":
		gA, err := loadGrant("gA")
		if err != nil {
			return err
		}
		gA3, err := loadGrant("gA3")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gA3.Access, 200); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gA.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gA3.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gA3.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-b":
		gB, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := saveGrant("gB", gB); err != nil {
			return err
		}
		rot, failure := tokenPost(client, refreshExchangeBody(gB.Refresh), "form")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, rot.Access, 200); err != nil {
			return err
		}
		return saveGrant("gB2", savedGrant{Code: gB.Code, Access: rot.Access, Refresh: rot.Refresh})
	case "approve-unredeemed":
		code, err := approveCode(client, true)
		if err != nil {
			return err
		}
		return os.WriteFile("/tokens/unredeemed", []byte(code), 0o600)
	case "after-code-expiry":
		unredeemed, err := os.ReadFile("/tokens/unredeemed")
		if err != nil {
			return err
		}
		gB, err := loadGrant("gB")
		if err != nil {
			return err
		}
		gB2, err := loadGrant("gB2")
		if err != nil {
			return err
		}
		// Unredeemed code expired after 60s and must not revoke the active link.
		if _, failure := tokenPost(client, codeExchangeBody(string(unredeemed), true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gB2.Access, 200); err != nil {
			return err
		}
		// Consumed code replayed past its 60s lifetime must still revoke the active family.
		if _, failure := tokenPost(client, codeExchangeBody(gB.Code, true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gB2.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gB2.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-c":
		gC, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gC.Access, 200); err != nil {
			return err
		}
		return saveGrant("gC", gC)
	case "rotate-4095":
		gC, err := loadGrant("gC")
		if err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(randomToken()), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gC.Access, 200); err != nil {
			return err
		}
		rot, failure := tokenPost(client, refreshExchangeBody(gC.Refresh), "basic")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, rot.Access, 200); err != nil {
			return err
		}
		return saveGrant("gC2", savedGrant{Code: gC.Code, Access: rot.Access, Refresh: rot.Refresh})
	case "oldest-4096":
		gC2, err := loadGrant("gC2")
		if err != nil {
			return err
		}
		oldest, err := os.ReadFile("/tokens/oldest")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gC2.Access, 200); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(string(oldest)), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gC2.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gC2.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-d":
		gD, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gD.Access, 200); err != nil {
			return err
		}
		return saveGrant("gD", gD)
	case "overflow-4096":
		gD, err := loadGrant("gD")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gD.Access, 200); err != nil {
			return err
		}
		// Unknown token at capacity must not revoke the family.
		if _, failure := tokenPost(client, refreshExchangeBody(randomToken()), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gD.Access, 200); err != nil {
			return err
		}
		// Valid rotation at 4,096 must return invalid_grant and durably revoke the family.
		if _, failure := tokenPost(client, refreshExchangeBody(gD.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gD.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gD.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-e":
		gE, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		return saveGrant("gE", gE)
	case "check-e-expired":
		gE, err := loadGrant("gE")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gE.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gE.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-f":
		gE, err := loadGrant("gE")
		if err != nil {
			return err
		}
		gF, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		// Obsolete credentials from expired Grant E cannot revoke fresh Grant F.
		if _, failure := tokenPost(client, codeExchangeBody(gE.Code, true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gE.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gE.Access, 401); err != nil {
			return err
		}
		if err := bearerCheck(client, gF.Access, 200); err != nil {
			return err
		}
		rot, failure := tokenPost(client, refreshExchangeBody(gF.Refresh), "form")
		if failure != "" {
			return errAssertion
		}
		return saveGrant("gF2", savedGrant{Code: gF.Code, Access: rot.Access, Refresh: rot.Refresh})
	case "check-f2-expired":
		gF2, err := loadGrant("gF2")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, gF2.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gF2.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-g":
		gG, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := saveGrant("gG", gG); err != nil {
			return err
		}
		return unlinkBearer(client, gG.Access)
	case "link-h":
		gG, err := loadGrant("gG")
		if err != nil {
			return err
		}
		gH, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		// Obsolete credentials from unlinked Grant G cannot revoke fresh Grant H.
		if _, failure := tokenPost(client, codeExchangeBody(gG.Code, true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gG.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if err := bearerCheck(client, gG.Access, 401); err != nil {
			return err
		}
		if err := bearerCheck(client, gH.Access, 200); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(gH.Refresh), "basic"); failure != "" {
			return errAssertion
		}
		return nil
	default:
		return errAssertion
	}
}

func restoreScenario(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	switch step {
	case "link1":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 200); err != nil {
			return err
		}
		return saveGrant("r1", g)
	case "check1":
		g, err := loadGrant("r1")
		if err != nil {
			return err
		}
		return bearerCheck(client, g.Access, 200)
	case "unlink1":
		g, err := loadGrant("r1")
		if err != nil {
			return err
		}
		if err := unlinkBearer(client, g.Access); err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "rejected1":
		g, err := loadGrant("r1")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if _, failure := tokenPost(client, codeExchangeBody(g.Code, true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link2":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 200); err != nil {
			return err
		}
		return saveGrant("r2", g)
	case "check2":
		g, err := loadGrant("r2")
		if err != nil {
			return err
		}
		return bearerCheck(client, g.Access, 200)
	case "rotate2":
		g, err := loadGrant("r2")
		if err != nil {
			return err
		}
		rot, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, g.Access, 401); err != nil {
			return err
		}
		if err := bearerCheck(client, rot.Access, 200); err != nil {
			return err
		}
		return saveGrant("r3", savedGrant{Code: g.Code, Access: rot.Access, Refresh: rot.Refresh})
	case "rejected23":
		g2, err := loadGrant("r2")
		if err != nil {
			return err
		}
		g3, err := loadGrant("r3")
		if err != nil {
			return err
		}
		for _, access := range []string{g2.Access, g3.Access} {
			if err := bearerCheck(client, access, 401); err != nil {
				return err
			}
		}
		for _, refresh := range []string{g2.Refresh, g3.Refresh} {
			if _, failure := tokenPost(client, refreshExchangeBody(refresh), "basic"); failure != "invalid_grant" {
				return errAssertion
			}
		}
		if _, failure := tokenPost(client, codeExchangeBody(g2.Code, true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link4":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 200); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic"); failure != "" {
			return errAssertion
		}
		return nil
	default:
		return errAssertion
	}
}

func identityScenario(step string) error {
	m, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	client := m.client
	switch step {
	case "link":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 200); err != nil {
			return err
		}
		return saveGrant("id-cur", g)
	case "check-rotated":
		g, err := loadGrant("id-cur")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 200); err != nil {
			return err
		}
		// Old client secret must fail without revoking the preserved link.
		if status, _, failure, www := tokenPostCustom(client, "", refreshExchangeBody(g.Refresh), "", "integration", "/tokens/old-client", "basic"); status != 401 || failure != "invalid_client" || !strings.HasPrefix(www, "Basic ") {
			return errAssertion
		}
		if status, _, failure, www := tokenPostCustom(client, "", refreshExchangeBody(g.Refresh), "", "integration", "/tokens/old-client", "form"); status != 400 || failure != "invalid_client" || www != "" {
			return errAssertion
		}
		rot, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic")
		if failure != "" {
			return errAssertion
		}
		if err := bearerCheck(client, rot.Access, 200); err != nil {
			return err
		}
		g.Access, g.Refresh = rot.Access, rot.Refresh
		return saveGrant("id-cur", g)
	case "check-revoked":
		g, err := loadGrant("id-cur")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 401); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		if _, failure := tokenPost(client, codeExchangeBody(g.Code, true), "basic"); failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "check-revoked-client":
		g, err := loadGrant("id-cur")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 401); err != nil {
			return err
		}
		if status, _, failure, www := tokenPostCustom(client, "", refreshExchangeBody(g.Refresh), "", "integration", "/tokens/client", "basic"); status != 401 || failure != "invalid_client" || !strings.HasPrefix(www, "Basic ") {
			return errAssertion
		}
		if status, _, failure, _ := tokenPostCustom(client, "", refreshExchangeBody(g.Refresh), "", "integration-other", "/tokens/client", "basic"); status != 400 || failure != "invalid_grant" {
			return errAssertion
		}
		if status, _, failure, _ := tokenPostCustom(client, "", codeExchangeBody(g.Code, true), "", "integration-other", "/tokens/client", "basic"); status != 400 || failure != "invalid_grant" {
			return errAssertion
		}
		return nil
	case "link-rotate":
		g, err := linkGrant(client, true, "basic")
		if err != nil {
			return err
		}
		if err := bearerCheck(client, g.Access, 200); err != nil {
			return err
		}
		if _, failure := tokenPost(client, refreshExchangeBody(g.Refresh), "basic"); failure != "" {
			return errAssertion
		}
		return nil
	default:
		return errAssertion
	}
}
