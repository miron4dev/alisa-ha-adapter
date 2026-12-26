package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestRevokedLedgerOperations(t *testing.T) {
	for _, stage := range []string{"reserve", "dispatch", "finish"} {
		t.Run(stage, func(t *testing.T) {
			withActionIdentity(t, func(a *adapter, ctx context.Context, id oauth.Identity) {
				record := newReservation(a)
				budget, cancel := homeassistant.WithBudget(ctx)
				defer cancel()
				if stage != "reserve" {
					if err := a.reserveAction(ctx, id, &record); err != nil {
						t.Fatal(err)
					}
				}
				if err := a.grants.RevokeLocal(t.Context()); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				switch stage {
				case "reserve":
					r := httptest.NewRequestWithContext(ctx, "POST", actionPath, strings.NewReader(delta))
					r.Header.Set("X-Request-Id", "test")
					a.action(w, r, id)
				case "dispatch":
					err := a.executeReserved(ctx, budget, id, nil, &record)
					if !errors.Is(err, oauth.ErrDenied) {
						t.Errorf("lost revocation after reservation: %v", err)
					}
					writeAuthError(ctx, w, err)
				case "finish":
					writeAuthError(ctx, w, a.finishAction(ctx, id, record))
				}
				if w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Bearer" || w.Body.Len() != 0 {
					t.Errorf("status %d challenge %q", w.Code, w.Header().Get("WWW-Authenticate"))
				}
				v, err := a.store.Read(t.Context())
				if err != nil || v.Data.Grant != nil || len(v.Data.Requests) != 0 {
					t.Fatal("revoked work survived", err)
				}
			})
		})
	}
}

func TestActionCancellationStatus(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, storage.ErrInvalid} {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		for _, err := range []error{ctx.Err(), oauth.ErrDenied} {
			w := httptest.NewRecorder()
			writeAuthError(ctx, w, err)
			if w.Code != 503 || w.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("cause %v err %v returned %d", cause, err, w.Code)
			}
		}
	}
}

// The confirmed POST changes the descriptor. Hold the discovery signal
// between worker completion and the ledger commit, after HA has returned.
func TestActionCancellationAfterConfirmation(t *testing.T) {
	for _, stage := range []string{"disconnect", "public-disconnect", "revoke"} {
		t.Run(stage, func(t *testing.T) {
			token := randomAccessToken()
			h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
			h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
			h.waitReady()
			if status, _, _ := h.do("GET", "/v1.0/user/devices", "", "baseline", token); status != 200 {
				t.Fatal(status)
			}
			before := h.restCalls.Load()
			service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" {
					t.Error("unexpected readback")
				}
				io.WriteString(w, `[{"entity_id":"climate.living_room","state":"heat","attributes":{"max_temp":23,"temperature":23}}]`)
			})
			h.service.Store(&service)
			confirmed := make(chan string, 1)
			release := make(chan struct{})
			h.a.discoveryMu.Lock()
			h.a.onDiscoveryChange = func(storage.Digest) { confirmed <- "confirmed"; <-release }
			h.a.discoveryMu.Unlock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := h.request("POST", actionPath, delta, "confirmed", token).WithContext(ctx)
			first := httptest.NewRecorder()
			done := make(chan struct{})
			if stage == "public-disconnect" {
				go func() {
					defer close(done)
					resp, err := h.pubClient.Do(req)
					if err == nil {
						_ = resp.Body.Close()
						t.Errorf("expected client disconnect error, got %d", resp.StatusCode)
					}
				}()
			} else {
				go func() { defer close(done); h.a.grants.User(h.a.action)(first, req) }()
			}
			awaitAction(t, confirmed)
			retry := postAsync(h, delta, "confirmed", token)
			if stage == "revoke" {
				if err := h.a.grants.RevokeLocal(t.Context()); err != nil {
					t.Error(err)
				}
			} else {
				cancel()
			}
			close(release)
			<-done
			got := awaitAction(t, retry)
			if h.restCalls.Load() != before+1 {
				t.Error("duplicate write")
			}
			if stage == "public-disconnect" {
				if !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "DONE") {
					t.Fatalf("public disconnected retry %s", got)
				}
				return
			}
			if first.Body.Len() != 0 {
				t.Error("stale reply")
			}
			if stage == "revoke" {
				if first.Code != 401 || first.Header().Get("WWW-Authenticate") != "Bearer" || got != "401 " {
					t.Fatalf("revoked owner %d retry %s", first.Code, got)
				}
			} else if first.Code != 503 || !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "DONE") {
				t.Fatalf("disconnected owner %d retry %s", first.Code, got)
			}
		})
	}
}

func TestActionWorkerPanic(t *testing.T) {
	withActionIdentity(t, func(a *adapter, ctx context.Context, id oauth.Identity) {
		var logs bytes.Buffer
		a.log = slog.New(slog.NewJSONHandler(&logs, nil))
		a.grants = nil // panic at the worker's first authorization check
		data := strings.Replace(delta, "living-heat", "heat", 1)
		_, commands, record := a.prepareActions("private-id", yandex.DecodeActions([]byte(data)))
		record.Payload = storage.Digest{1}
		if err := a.runAction(ctx, id, commands, &record); !errors.Is(err, storage.ErrInvalid) {
			t.Fatal(err)
		}
		v, err := a.store.Read(t.Context())
		if err != nil || len(v.Data.Requests) != 1 || !v.Data.Requests[0].Pending {
			t.Fatal("lost reservation", err)
		}
		if !strings.Contains(logs.String(), `"msg":"action_worker_panic"`) || strings.Contains(logs.String(), "private-id") || strings.Contains(logs.String(), "runtime error") {
			t.Fatalf("unexpected worker log %q", logs.String())
		}
	})
}

func TestMixedActionInterruptedHandoff(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, oauth.ErrDenied, storage.ErrInvalid} {
		t.Run(cause.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				withActionIdentity(t, func(a *adapter, ctx context.Context, id oauth.Identity) {
					record := newReservation(a)
					first, second := deviceKey("living-heat"), deviceKey("other-heat")
					record.Results[second] = uncertain
					record.Mapping = a.actionMapping(record.Results)
					release, err := a.acquireAction(ctx, actionKey{id.Generation, record.ID})
					if err != nil {
						t.Fatal(err)
					}
					if err := a.reserveAction(ctx, id, &record); err != nil {
						t.Fatal(err)
					}
					owner, cancel := context.WithCancelCause(ctx)
					budget, stop := homeassistant.WithBudget(owner)
					defer stop()
					cancel(cause)
					// One room has confirmed its POST. The other room reaches Dispatch
					// as cancellation wins the race for the next handoff.
					err = a.grants.Dispatch(budget, id, func() error { t.Fatal("canceled dispatch"); return nil })
					if !errors.Is(err, oauth.ErrDenied) {
						t.Fatal(err)
					}
					commands := []command{
						{key: first, result: homeassistant.ActionResult{Outcome: homeassistant.OutcomeDone}},
						{key: second, result: homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Err: err}},
					}
					// Let a second delivery block on the owner before completion.
					retry := newReservation(a)
					retry.Results[second] = uncertain
					retry.Mapping = record.Mapping
					waited := make(chan error, 1)
					go func() { waited <- a.runAction(ctx, id, nil, &retry) }()
					synctest.Wait()
					if len(waited) != 0 {
						t.Error("duplicate did not wait for owner")
					}
					finishErr := a.completeReserved(owner, budget, id, commands, &record)
					release()
					if err := <-waited; err != nil {
						t.Fatal(err)
					}
					v, err := a.store.Read(ctx)
					if err != nil || len(v.Data.Requests) != 1 {
						t.Fatal("missing reservation", err)
					}
					got := v.Data.Requests[0]
					if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
						if finishErr != nil || got.Pending || got.Results[first] != "DONE" || got.Results[second] != uncertain || retry.Results[first] != "DONE" || retry.Results[second] != uncertain {
							t.Fatal("lost mixed outcome", finishErr, got.Results)
						}
					} else if !errors.Is(finishErr, cause) || !got.Pending {
						t.Fatal("terminal cancellation lost", finishErr)
					}
				})
			})
		})
	}
}

func TestReserveActionRejectsRotatedBearer(t *testing.T) {
	withActionIdentity(t, func(a *adapter, ctx context.Context, id oauth.Identity) {
		// Simulate refresh-token rotation: access digest changes in storage
		// without canceling ctx (direct mode keeps ctx live until AllowsUser check).
		if err := a.store.UpdateGrant(t.Context(), func(tx *storage.GrantTransaction) error {
			tx.Grant.Access = sha256.Sum256([]byte("rotated-access-token"))
			tx.Grant.Refresh = sha256.Sum256([]byte("rotated-refresh-token"))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		record := newReservation(a)
		err := a.reserveAction(ctx, id, &record)
		if !errors.Is(err, oauth.ErrDenied) {
			t.Fatalf("reserveAction after bearer rotation: got %v, want oauth.ErrDenied", err)
		}
		v, err := a.store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Data.Requests) != 0 {
			t.Fatalf("rotated bearer reserved durable request: %+v", v.Data.Requests)
		}
	})
}

func TestBrokerRestoreRevokesStaleOrExpiredGrant(t *testing.T) {
	for _, tc := range []struct {
		name           string
		wrongBinding   bool
		expiredRefresh bool
	}{
		{name: "mismatched_binding", wrongBinding: true},
		{name: "expired_refresh", expiredRefresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			brokerCfg := &config.Config{
				Broker: config.Broker{URL: "https://broker.local:8443"},
				Yandex: config.Yandex{SkillID: "skill-1", OAuthClientID: "client-1"},
			}
			dir := t.TempDir()
			stateDir := dir + "/state"
			instDir := dir + "/inst"
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(instDir, 0o700); err != nil {
				t.Fatal(err)
			}
			c := &config.Config{
				StateDir:        stateDir,
				InstallationDir: instDir,
				Broker:          brokerCfg.Broker,
				Yandex:          brokerCfg.Yandex,
			}
			if err := storage.Init(c); err != nil {
				t.Fatal(err)
			}
			store, err := storage.Open(c)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()

			snap, err := store.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			installFP := sha256.Sum256([]byte("broker-install-1"))
			expectedBind := brokerBinding(c, snap.InstallationID, installFP)
			grantBind := expectedBind
			if tc.wrongBinding {
				grantBind = sha256.Sum256([]byte("wrong-binding"))
			}
			refreshExp := time.Now().Add(time.Hour).Unix()
			if tc.expiredRefresh {
				refreshExp = time.Now().Add(-time.Minute).Unix()
			}
			if err := store.Update(t.Context(), func(d *storage.Data) error {
				d.BrokerInstallationFP = installFP
				d.Grant = &storage.Grant{
					Binding:        grantBind,
					Generation:     sha256.Sum256([]byte("gen-1")),
					Access:         sha256.Sum256([]byte("acc-1")),
					Refresh:        sha256.Sum256([]byte("ref-1")),
					ConsumedCode:   sha256.Sum256([]byte("code-1")),
					AccessExpires:  time.Now().Add(time.Hour).Unix(),
					RefreshExpires: refreshExp,
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			a := &adapter{store: store}
			a.initBackend()
			if err := a.restore(t.Context(), c); err != nil {
				t.Fatalf("restore: %v", err)
			}
			after, err := store.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if after.Data.Grant != nil {
				t.Fatalf("broker restore kept %s grant on disk", tc.name)
			}
		})
	}
}
