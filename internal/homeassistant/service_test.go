package homeassistant

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

// Seed the REST-only tests with the exact entity used for planning.
func planned(t *testing.T, c *Client) (thermostat.Plan, Snapshot) {
	t.Helper()
	d, err := c.registry.Lookup("heater")
	if err != nil {
		t.Fatal(err)
	}
	s := thermostat.Snapshot{Current: true, Confirmed: true, Unit: "°C", State: "heat", Attributes: map[string]json.RawMessage{
		"min_temp": []byte("17"), "max_temp": []byte("23"), "target_temp_step": []byte("0.5"),
		"temperature": []byte("19"), "supported_features": []byte("1"),
		"hvac_modes": []byte(`["heat"]`),
	}}
	p, err := thermostat.Prepare(d, thermostat.Approval{}, s, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20.25"),
	})
	if err != nil || p.Write == nil {
		t.Fatalf("plan failed: %v", err)
	}
	basis := Snapshot{generation: 1, entities: map[string]*climate.Entity{
		heater: {State: s.State, Attributes: s.Attributes},
	}}
	c.stream.publish(&liveSnapshot{Snapshot: basis})
	return p, basis
}

func TestServiceInvalidatedBeforeHTTPWrite(t *testing.T) {
	for name, patch := range map[string]string{
		"off":        `{"s":"off"}`,
		"narrowed":   `{"a":{"max_temp":20}}`,
		"disconnect": "",
	} {
		t.Run(name, func(t *testing.T) {
			var posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				io.WriteString(w, "[]")
			})
			plan, basis := planned(t, c)
			var next *liveSnapshot
			if patch != "" {
				data := `{"c":{"climate.heater":{"+":` + patch + `}}}`
				updated, _, err := apply(c.registry, &basis, basis.Generation(), []byte(data))
				if err != nil {
					t.Fatal(err)
				}
				next = &liveSnapshot{Snapshot: *updated}
			}
			// Pause after TLS setup, before net/http writes the request.
			trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
				c.stream.publish(next)
			}}
			ctx := httptrace.WithClientTrace(t.Context(), trace)
			_, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil)
			if c.Current(basis, heater) || !errors.Is(err, thermostat.ErrUnavailable) || posts.Load() != 0 {
				t.Fatalf("current=%v error=%v posts=%d", c.Current(basis, heater), err, posts.Load())
			}
		})
	}
	t.Run("preWire_rejects_after_TLS", func(t *testing.T) {
		var posts atomic.Int32
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
			io.WriteString(w, "[]")
		})
		plan, basis := planned(t, c)
		var reject atomic.Bool
		trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
			reject.Store(true)
		}}
		ctx := httptrace.WithClientTrace(t.Context(), trace)
		_, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, func() error {
			if reject.Load() {
				return thermostat.ErrMetadata
			}
			return nil
		})
		if !errors.Is(err, thermostat.ErrMetadata) || posts.Load() != 0 {
			t.Fatalf("error=%v posts=%d", err, posts.Load())
		}
	})
}

// Delay only the delivery of a refused write to net/http. Its read loop must
// report a real socket error and close the connection first.
type readErrorFirstConn struct {
	net.Conn
	t      *testing.T
	closed chan struct{}
}

func (c *readErrorFirstConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		if deadlineErr := c.SetReadDeadline(time.Unix(1, 0)); deadlineErr != nil {
			c.t.Errorf("set read deadline: %v", deadlineErr)
			return n, err
		}
		select {
		case <-c.closed:
		case <-time.After(2 * time.Second):
			c.t.Error("read loop did not close the connection")
		}
	}
	return n, err
}

func (c *readErrorFirstConn) Close() error {
	close(c.closed)
	return c.Conn.Close()
}

func TestServiceRefusalSurvivesConcurrentReadError(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) {
		t.Error("refused POST reached HA")
	})
	plan, basis := planned(t, c)
	transport := c.actionTransport
	c.actionTransport = func(g *actionGuard, req *http.Request) http.RoundTripper {
		tr := transport(g, req).(*http.Transport)
		dial := tr.DialTLSContext
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &readErrorFirstConn{Conn: conn, t: t, closed: make(chan struct{})}, nil
		}
		return tr
	}
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		c.stream.publish(nil)
	}}
	ctx := httptrace.WithClientTrace(t.Context(), trace)
	result, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil)
	if result.handedOff || !errors.Is(err, thermostat.ErrUnavailable) {
		t.Fatalf("handedOff=%v error=%v", result.handedOff, err)
	}
}

func TestServiceCanceledDuringFinalCheck(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("canceled POST reached HA")
	})
	plan, basis := planned(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var connected atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		connected.Store(true)
	}}
	result, err := c.setTemperature(httptrace.WithClientTrace(ctx, trace), "heater", plan, basis, allowWrite, func() error {
		if connected.Load() {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || result.handedOff {
		t.Fatalf("error=%v handedOff=%v", err, result.handedOff)
	}
}

func TestService(t *testing.T) {
	const changed = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.50}}`
	const other = `{"entity_id":"light.other","state":"on","attributes":{}}`
	for _, tc := range []struct {
		name, body string
		matched    bool
		want       error
	}{
		{"change", "[" + other + "," + changed + "]", true, nil},
		{"no change", "[]", false, nil},
		{"unrelated", "[" + other + "]", false, nil},
		{"duplicate", "[" + changed + "," + changed + "]", false, ErrResponse},
		{"malformed", "[" + changed + ",{}]", false, ErrResponse},
		{"wrong shape", changed, false, ErrResponse},
		{"null", "null", false, ErrResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				data, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || r.RequestURI != "/api/services/climate/set_temperature" ||
					r.Header.Get("Content-Type") != "application/json" || string(data) != `{"entity_id":"climate.heater","temperature":20.5}` {
					t.Error("unexpected service request")
				}
				io.WriteString(w, tc.body)
			})
			p, basis := planned(t, c)
			got, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil)
			if calls.Load() != 1 || !errors.Is(err, tc.want) || (got.Changed != nil) != tc.matched {
				t.Fatalf("%d requests, result %+v, error %v", calls.Load(), got, err)
			}
			if tc.matched && string(got.Changed.Attributes["temperature"]) != "20.50" {
				t.Error("wrong target")
			}
		})
	}
}

func TestServiceBindings(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected network call") })
	for _, id := range []string{"room", "unknown"} {
		p, basis := planned(t, c)
		if _, err := c.setTemperature(t.Context(), id, p, basis, allowWrite, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", id, err)
		}
	}
	for name, edit := range map[string]func(*thermostat.Plan){
		"no-op":        func(p *thermostat.Plan) { p.Write = nil },
		"rejected":     func(p *thermostat.Plan) { *p = thermostat.Plan{} },
		"read only":    func(p *thermostat.Plan) { p.Write.EntityID = backup },
		"unknown":      func(p *thermostat.Plan) { p.Write.EntityID = "climate.other" },
		"operation":    func(p *thermostat.Plan) { p.Write.Operation = "climate.turn_off" },
		"wrong target": func(p *thermostat.Plan) { p.Write.Temperature = "19" },
		"limits":       func(p *thermostat.Plan) { p.Approval.Limits.Min = "15" },
		"grid":         func(p *thermostat.Plan) { p.Approval.Range.Precision = "0" },
	} {
		p, basis := planned(t, c)
		edit(&p)
		if _, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, n := range []json.Number{"", "NaN", "1e999", "20.25", "16", "24", "10000000000000000"} {
		p, basis := planned(t, c)
		p.Target, p.Write.Temperature = n, n
		if _, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func allowWrite(_ context.Context, check func() error) error { return check() }

func actionGrant(t *testing.T, change string) (*oauth.Service, *http.Request, func()) {
	t.Helper()
	cfg := &config.Config{StateDir: t.TempDir(), InstallationDir: t.TempDir()}
	for _, dir := range []string{cfg.StateDir, cfg.InstallationDir} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.Init(cfg); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	cfg.Yandex.OAuthClientSecret = "synthetic"
	refresh := strings.Repeat("y", 43)
	access := strings.Repeat("x", 43)
	binding := storage.Digest{1}
	if err := store.Update(t.Context(), func(d *storage.Data) error {
		d.Grant = &storage.Grant{Binding: binding, Generation: storage.Digest{2}, Access: sha256.Sum256([]byte(access)),
			Refresh: sha256.Sum256([]byte(refresh)), ConsumedCode: storage.Digest{4},
			AccessExpires: time.Now().Unix() + 1, RefreshExpires: time.Now().Unix() + 200}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	grants := oauth.NewService(oauth.NewPairing("test", binding), cfg.Yandex, store)
	r := httptest.NewRequest("POST", "/v1.0/user/devices/action", nil)
	r.Header.Set("Authorization", "Bearer "+access)
	return grants, r, func() {
		switch change {
		case "rotate":
			req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader("grant_type=refresh_token&refresh_token="+refresh))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("test", "synthetic")
			w := httptest.NewRecorder()
			grants.Token(w, req)
			if w.Code != 200 {
				t.Errorf("rotation failed with %d", w.Code)
			}
		case "expire":
			// Advance virtual time only while the action is waiting on execLock.
			<-time.After(time.Second)
		case "expireAtTLS":
			// A real socket prevents virtual time advancing. Move the deadline instead.
			if err := store.Update(t.Context(), func(d *storage.Data) error {
				d.Grant.AccessExpires = time.Now().Unix()
				return nil
			}); err != nil {
				t.Error(err)
			}
		case "store":
			if err := os.Rename(cfg.StateDir+"/state.json", cfg.StateDir+"/held"); err != nil {
				t.Error(err)
			}
		case "revoke":
			if err := grants.RevokeLocal(t.Context()); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestActionAuthorization(t *testing.T) {
	for _, tc := range []struct {
		stage, change string
		want          error
	}{
		{"queuedPreRead", "rotate", oauth.ErrDenied},
		{"queuedPreRead", "expire", oauth.ErrDenied},
		{"queuedWrite", "rotate", oauth.ErrDenied},
		{"queuedWrite", "expire", oauth.ErrDenied},
		{"beforeDial", "rotate", oauth.ErrDenied},
		{"preReadTLS", "rotate", oauth.ErrDenied},
		{"preReadTLS", "store", storage.ErrInvalid},
		{"queuedWrite", "store", storage.ErrInvalid},
		{"queuedWrite", "revoke", oauth.ErrDenied},
		{"writeTLS", "rotate", oauth.ErrDenied},
		{"writeTLS", "expireAtTLS", oauth.ErrDenied},
		{"writeTLS", "store", storage.ErrInvalid},
		{"writeTLS", "revoke", oauth.ErrDenied},
		{"noop", "rotate", oauth.ErrDenied},
		{"noop", "expire", oauth.ErrDenied},
		{"noop", "store", storage.ErrInvalid},
	} {
		t.Run(tc.stage+"/"+tc.change, func(t *testing.T) {
			var dials, gets, posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					gets.Add(1)
				} else {
					posts.Add(1)
				}
				io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":19,"max_temp":20,"min_temp":17,"target_temp_step":0.5,"supported_features":1,"hvac_modes":["heat"]}}`)
			})
			synctest.Test(t, func(t *testing.T) {
				grants, req, change := actionGrant(t, tc.change)
				plan, basis := planned(t, c)
				ts := c.stream.thermostats[heater]
				ts.verifiedGen = basis.generation
				ts.approved = plan.Approval
				ts.targetAmbiguous = tc.stage == "preReadTLS"
				ts.execLock = make(chan struct{}, 1)
				ran := false
				grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
					ran = true
					afterTLS := strings.HasSuffix(tc.stage, "TLS")
					var connections atomic.Int32
					trace := &httptrace.ClientTrace{
						GetConn: func(string) {
							if tc.stage == "beforeDial" {
								change()
							}
						},
						ConnectStart: func(string, string) { dials.Add(1) },
						GotConn: func(httptrace.GotConnInfo) {
							if connections.Add(1) == 1 && afterTLS {
								change()
							}
						},
					}
					ctx := httptrace.WithClientTrace(r.Context(), trace)
					authorize := func(ctx context.Context, check func() error) error { return grants.Dispatch(ctx, id, check) }
					action := thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20")}
					if tc.stage == "noop" {
						action.Value = []byte("19")
					}
					// Hold the previous action at retirement until the next is queued.
					ts.execLock <- struct{}{}
					done := make(chan ActionResult, 1)
					go func() { done <- c.ExecuteThermostatAction(ctx, authorize, "heater", action) }()
					synctest.Wait()
					if !afterTLS && tc.stage != "beforeDial" {
						change()
					}
					if tc.stage == "queuedPreRead" {
						ts.targetAmbiguous = true
					}
					<-ts.execLock
					out := <-done
					var wantDials int32
					if afterTLS {
						wantDials = 1
					}
					if dials.Load() != wantDials || connections.Load() != wantDials || gets.Load() != 0 || posts.Load() != 0 {
						t.Errorf("dials=%d TLS=%d GET=%d POST=%d", dials.Load(), connections.Load(), gets.Load(), posts.Load())
					}
					if out.Outcome != OutcomeNotSent || !errors.Is(out.Err, tc.want) || out.Code != "INTERNAL_ERROR" || out.Approval != plan.Approval || ts.currentApproval() != plan.Approval {
						t.Errorf("outcome=%v error=%v code=%s approval=%v", out.Outcome, out.Err, out.Code, out.Approval)
					}
				})(httptest.NewRecorder(), req)
				if !ran {
					t.Fatal("request was never admitted")
				}
			})
		})
	}
}

func TestMissingAuthorization(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unauthorized HA request") })
	plan, basis := planned(t, c)
	ts := c.stream.thermostats[heater]
	ts.approved = plan.Approval
	result := c.ExecuteThermostatAction(t.Context(), nil, "heater", thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20")})
	if !errors.Is(result.Err, ErrDenied) || result.Code != "INTERNAL_ERROR" || result.Approval != plan.Approval || result.Outcome != OutcomeNotSent {
		t.Fatalf("missing authorization: %+v", result)
	}
	if r, err := c.setTemperature(t.Context(), "heater", plan, basis, nil, nil); !errors.Is(err, ErrDenied) || r.handedOff {
		t.Fatalf("invalid handoff: %v", err)
	}
}

func TestConfirmationAuthorization(t *testing.T) {
	for _, stage := range []string{"active", "beforeDial", "afterTLS"} {
		t.Run(stage, func(t *testing.T) {
			var gets, posts atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					io.WriteString(w, "[]")
					return
				}
				gets.Add(1)
				io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20}}`)
			})
			synctest.Test(t, func(t *testing.T) {
				grants, req, rotate := actionGrant(t, "rotate")
				plan, basis := planned(t, c)
				ts := c.stream.thermostats[heater]
				ts.verifiedGen = basis.generation
				ts.approved = plan.Approval
				var connections atomic.Int32
				trace := &httptrace.ClientTrace{
					GotFirstResponseByte: func() {
						if stage == "beforeDial" {
							rotate()
						}
					},
					GotConn: func(httptrace.GotConnInfo) {
						if connections.Add(1) == 2 && stage == "afterTLS" {
							rotate()
						}
					},
				}
				grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
					ctx := httptrace.WithClientTrace(r.Context(), trace)
					authorize := func(ctx context.Context, check func() error) error { return grants.Dispatch(ctx, id, check) }
					result := c.ExecuteThermostatAction(ctx, authorize, "heater", thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20")})
					if stage == "active" {
						if result.Outcome != OutcomeDone || result.Err != nil || result.Target != "20" {
							t.Errorf("valid confirmation: %+v", result)
						}
						return
					}
					if result.Outcome != OutcomeUncertain || !errors.Is(result.Err, oauth.ErrDenied) || !ts.targetAmbiguous {
						t.Errorf("unexpected confirmation: %+v", result)
					}
				})(httptest.NewRecorder(), req)
				var wantGets int32
				if stage == "active" {
					wantGets = 1
				}
				wantConnections := int32(2)
				if stage == "beforeDial" {
					wantConnections = 1
				}
				if connections.Load() != wantConnections || gets.Load() != wantGets || posts.Load() != 1 {
					t.Errorf("connections=%d GET=%d POST=%d", connections.Load(), gets.Load(), posts.Load())
				}
			})
		})
	}
}

func TestAuthorizeFailsClosed(t *testing.T) {
	for _, authorize := range []Authorize{
		func(context.Context, func() error) error { return nil },
		func(context.Context, func() error) error { return errors.New("untrusted detail") },
		func(_ context.Context, check func() error) error { _ = check(); return errors.New("untrusted detail") },
	} {
		if err := authorize.check(t.Context(), func() error { return nil }); !errors.Is(err, ErrDenied) || err.Error() != ErrDenied.Error() {
			t.Fatalf("expected sanitized denial, got %v", err)
		}
	}
}

func TestActionSlotsAndRoomQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var devices []config.Device
		for i := range 9 {
			key := fmt.Sprintf("room%d", i)
			devices = append(devices, config.Device{ID: key, Name: key, Room: key, Entity: "climate." + key, Type: config.Thermostat, Min: "16", Max: "24"})
		}
		reg, err := device.Compile(devices)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(config.HomeAssistant{URL: "https://ha.example", Token: "fake"}, reg)
		if err != nil {
			t.Fatal(err)
		}
		// Hold each room at the post-wait authorization check. This fixture
		// has no subscription, so release cannot reach the network.
		entered := make(chan string, 20)
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		start := func(key string) <-chan ActionResult {
			done := make(chan ActionResult, 1)
			go func() {
				done <- c.ExecuteThermostatAction(t.Context(), func(_ context.Context, check func() error) error {
					entered <- key
					<-release
					return check()
				}, key, thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20")})
			}()
			return done
		}
		first := start("room0")
		synctest.Wait()
		for range 8 {
			start("room0")
		}
		synctest.Wait()
		for i := 1; i < 8; i++ {
			start(devices[i].ID)
		}
		synctest.Wait()
		ninth := start("room8")
		synctest.Wait()
		if len(entered) != 8 || len(c.actionSlots) != 8 {
			t.Fatalf("admitted %d, slots %d", len(entered), len(c.actionSlots))
		}
		seen := map[string]bool{}
		for range 8 {
			key := <-entered
			if seen[key] || key == "room8" {
				t.Fatalf("unexpected room %s", key)
			}
			seen[key] = true
		}
		if r := <-ninth; r.Code != "DEVICE_BUSY" || r.Outcome != OutcomeNotSent {
			t.Fatalf("ninth result %+v", r)
		}
		unblock()
		<-first
		synctest.Wait()
		if len(c.actionSlots) != 0 {
			t.Fatal("leaked slot")
		}
	})
}

func TestActionCancellationAfterReadback(t *testing.T) {
	for _, cause := range []error{oauth.ErrDenied, storage.ErrInvalid, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			var posts, gets atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					io.WriteString(w, "[]")
					return
				}
				gets.Add(1)
				io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":19,"max_temp":22}}`)
			})
			synctest.Test(t, func(t *testing.T) {
				plan, basis := planned(t, c)
				ts := c.stream.thermostats[heater]
				ts.verifiedGen = basis.generation
				ts.approved = plan.Approval
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				done := make(chan ActionResult, 1)
				go func() {
					done <- c.ExecuteThermostatAction(ctx, allowWrite, "heater", thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("20")})
				}()
				synctest.Wait()
				if ts.currentApproval().Range.Max != "22" || posts.Load() != 1 || gets.Load() != 1 {
					t.Fatal("did not process mismatched readback")
				}
				cancel(cause)
				got := <-done
				if got.Outcome != OutcomeUncertain || !errors.Is(got.Err, cause) || !ts.targetAmbiguous {
					t.Fatalf("lost cancellation %v: %+v", cause, got)
				}
			})
		})
	}
}

func TestActionGuardDeniesAfterAuthRejection(t *testing.T) {
	var posts atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		io.WriteString(w, "[]")
	})
	plan, basis := planned(t, c)
	// Trigger rejection after requestJSON's entry check and TLS setup, so
	// actionGuard.check inside serviceConn.Write must abort before socket I/O.
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		c.reject()
	}}
	ctx := httptrace.WithClientTrace(t.Context(), trace)
	_, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil)
	if !errors.Is(err, ErrUnauthorized) || posts.Load() != 0 {
		t.Fatalf("rejected HA client dispatched action: err=%v posts=%d", err, posts.Load())
	}
}
