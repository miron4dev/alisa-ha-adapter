package integration

import (
	"context"
	"regexp"
	"strings"
	"time"
)

func rotation(ctx context.Context, p *project) error {
	if err := p.init(ctx); err != nil {
		return err
	}
	for _, peer := range []string{"wrong", "untrusted"} {
		edit := "s/ha.test/wrong.test/"
		if peer == "untrusted" {
			edit = "s/ha-ca.pem/dialogs-ca.pem/"
		}
		if err := p.offline(ctx, nil, "sed '"+edit+"' /config/adapter.yaml > /config/"+peer+".yaml"); err != nil {
			return err
		}
		if err := p.configCLI(ctx, "check", peer, 1, "HA certificate verification failed"); err != nil {
			return err
		}
		if err := p.serve(ctx, peer); err != nil {
			return err
		}
		if err := p.await(ctx, peer, 10*time.Second, func(h health) bool { return !h.Snapshot && h.Fault == "ha_tls" }); err != nil {
			return err
		}
		if _, err := p.stop(ctx, false); err != nil {
			return err
		}
		if err := p.runner(ctx, "verify"); err != nil {
			return err
		}
	}
	if err := p.runner(ctx, "begin-adapter"); err != nil {
		return err
	}
	if err := p.serve(ctx, "adapter"); err != nil {
		return err
	}
	var initial time.Time
	if err := p.await(ctx, "initial", 15*time.Second, func(h health) bool { initial = h.Expiry; return h.Ready }); err != nil {
		return err
	}
	if err := p.runner(ctx, "public-private"); err != nil {
		return err
	}
	for _, bad := range []struct{ name, files, reason string }{
		{"mismatch", "cp /offline/rotated.key /tls/privkey.pem", "matching PEM pair"},
		{"expired", "cp /offline/expired.key /tls/privkey.pem && cp /offline/expired.pem /tls/fullchain.pem", "currently valid server certificate"},
	} {
		if err := p.offline(ctx, nil, bad.files); err != nil {
			return err
		}
		p.stage = "reload-" + bad.name
		deadline := time.Now().Add(75 * time.Second)
		for {
			logs, err := p.logs(ctx)
			if err != nil || time.Now().After(deadline) {
				return errMismatch
			}
			if strings.Contains(logs, bad.reason) {
				break
			}
			time.Sleep(time.Second)
		}
		if err := p.await(ctx, bad.name, 5*time.Second, func(h health) bool {
			return h.ReloadFailed && h.Fault == "tls_reload_failed" && h.Expiry.Equal(initial)
		}); err != nil {
			return err
		}
		if err := p.runner(ctx, "public-original"); err != nil {
			return err
		}
	}
	if err := p.offline(ctx, nil, "cp /offline/rotated.key /tls/privkey.pem && cp /offline/rotated.pem /tls/fullchain.pem"); err != nil {
		return err
	}
	if err := p.runner(ctx, "public-rotate"); err != nil {
		return err
	}
	if err := p.await(ctx, "rotated", 5*time.Second, func(h health) bool { return h.Ready && !h.ReloadFailed && h.Expiry.Before(initial) }); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`"route":"/v1.0/user/devices","request_id":"hmac-sha256:[0-9a-f]{64}","status":401`).MatchString(logs) {
		return errMismatch
	}
	return p.runner(ctx, "end-adapter")
}
