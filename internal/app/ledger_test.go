package app

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func fillActions(n int) []storage.Request {
	records := make([]storage.Request, n)
	for i := range records {
		records[i] = storage.Request{ID: sha256.Sum256(fmt.Appendf(nil, "filler-%d", i)), Payload: storage.Digest{1}, Mapping: storage.Digest{2}, Expires: time.Now().Unix() + 3600}
	}
	return records
}

func TestActionCountLimit(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	if err := h.a.store.Update(t.Context(), func(d *storage.Data) error { d.Requests = fillActions(1023); return nil }); err != nil {
		t.Fatal(err)
	}
	before := h.restCalls.Load()
	for _, tc := range []struct {
		id     string
		status int
	}{{"last", 200}, {"over", 503}, {"last", 200}} {
		if status, _, _ := h.do("POST", actionPath, delta, tc.id, token); status != tc.status || h.restCalls.Load() != before+1 {
			t.Fatal(tc, status)
		}
	}
	v, err := h.a.store.Read(t.Context())
	if err != nil || len(v.Data.Requests) != 1024 || v.Data.Requests[0].ID != sha256.Sum256([]byte("filler-0")) {
		t.Fatal("eviction at capacity", err)
	}
}

func withActionIdentity(t *testing.T, test func(*adapter, context.Context, oauth.Identity)) {
	t.Helper()
	a, c := newTestAdapter(t)
	token := randomAccessToken()
	seedGrant(t, a.store, c, token)
	if err := a.restore(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	a.grants = oauth.NewService(oauth.NewPairing(c.Yandex.OAuthClientID, a.identity), c.Yandex, a.store)
	req := httptest.NewRequestWithContext(t.Context(), "POST", actionPath, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	called := false
	a.grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
		called = true
		test(a, r.Context(), id)
	})(httptest.NewRecorder(), req)
	if !called {
		t.Fatal("admission failed")
	}
}

func newReservation(a *adapter) storage.Request {
	_, _, record := a.prepareActions("test", yandex.DecodeActions([]byte(delta)))
	record.Payload = sha256.Sum256([]byte(delta))
	return record
}

func TestActionExpiryAndWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withActionIdentity(t, func(a *adapter, ctx context.Context, id oauth.Identity) {
			req := newReservation(a)
			release, err := a.acquireAction(ctx, actionKey{id.Generation, req.ID})
			if err != nil {
				t.Fatal(err)
			}
			if err := a.reserveAction(ctx, id, &req); err != nil {
				t.Fatal(err)
			}
			// An interrupted owner leaves an uncertain reservation before HA.
			dup := newReservation(a)
			if err := a.runAction(ctx, id, nil, &dup); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			release()
			if err := a.restoreActions(ctx); err != nil {
				t.Fatal(err)
			}
			deadline := time.Unix(req.Expires, int64(req.ExpiresNanos))
			if time.Until(deadline) != 10*time.Minute-1500*time.Millisecond {
				t.Fatal("incorrect window")
			}
			<-time.After(time.Until(deadline) - time.Nanosecond)
			if err := a.reserveAction(ctx, id, &dup); !errors.Is(err, errReplay) || dup.Results[deviceKey("living-heat")] != uncertain {
				t.Fatal(err)
			}
			<-time.After(time.Nanosecond)
			if err := a.reserveAction(ctx, id, &dup); err != nil {
				t.Fatal(err)
			}
			if err := a.finishAction(ctx, id, req); !errors.Is(err, storage.ErrInvalid) {
				t.Fatal("late completion replaced new reservation", err)
			}
			if err := a.grants.RevokeLocal(ctx); err != nil {
				t.Fatal(err)
			}
			v, err := a.store.Read(t.Context())
			if err != nil || len(v.Data.Requests) != 0 {
				t.Fatal("revoke retained actions", err)
			}
		})
	})
}

func TestActionByteLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withActionIdentity(t, func(a *adapter, ctx context.Context, id oauth.Identity) {
			req := newReservation(a)
			req.Expires = time.Now().Add(10 * time.Minute).Unix()
			req.Pending = true
			fillers := fillActions(920)
			// Use the store's actual JSON encoding, including array delimiters.
			size := func(requests []storage.Request) int {
				data, err := json.Marshal(requests)
				if err != nil {
					t.Fatal(err)
				}
				return len(data)
			}
			for i := range fillers {
				fillers[i].Results = map[string]storage.Outcome{strings.Repeat("x", 4500): "DONE", strings.Repeat("y", 4500): "DONE"}
			}
			const limit = 8 << 20
			over := size(append(fillers, req)) - limit
			for i := 0; over > 0; i++ {
				cut := min(4499, over)
				delete(fillers[i].Results, strings.Repeat("x", 4500))
				fillers[i].Results[strings.Repeat("x", 4500-cut)] = "DONE"
				over -= cut
			}
			if size(append(fillers, req)) != limit {
				t.Fatal("bad fixture")
			}
			for _, extra := range []int{1, 0} {
				if err := a.store.Update(ctx, func(d *storage.Data) error {
					d.Requests = fillers
					delete(fillers[0].Results, strings.Repeat("x", 2-extra))
					fillers[0].Results[strings.Repeat("x", 1+extra)] = "DONE"
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				err := a.reserveAction(ctx, id, &req)
				if extra == 1 {
					if !errors.Is(err, storage.ErrData) {
						t.Fatal("accepted one byte over", err)
					}
					continue
				}
				if err != nil {
					t.Fatal("exact fit rejected", err)
				}
				if err := a.finishAction(ctx, id, req); err != nil {
					t.Fatal("reserved outcome did not fit", err)
				}
			}
		})
	})
}
