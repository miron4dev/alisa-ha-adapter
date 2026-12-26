package app

import (
	"context"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
)

type actionResult struct {
	Status string `json:"status"`
	Code   string `json:"error_code,omitempty"`
}

type capabilityReply struct {
	Type  string `json:"type"`
	State struct {
		Instance string       `json:"instance"`
		Result   actionResult `json:"action_result"`
	} `json:"state"`
}

type deviceReply struct {
	ID           string            `json:"id"`
	Result       *actionResult     `json:"action_result,omitempty"`
	Capabilities []capabilityReply `json:"capabilities,omitempty"`
}

type actionReply struct {
	RequestID string `json:"request_id"`
	Payload   struct {
		Devices []deviceReply `json:"devices"`
	} `json:"payload"`
}

type command struct {
	deviceID, key        string
	installFP, mappingFP storage.Digest
	req                  thermostat.Request
	reply                *actionResult
	started              bool
	result               homeassistant.ActionResult
}

// observed is the outcome known to this process even if the ledger never
// recorded it. NOT_STARTED is for logs only and never reaches Yandex.
func (c command) observed() storage.Outcome {
	switch {
	case !c.started:
		return "NOT_STARTED"
	case c.result.Outcome == homeassistant.OutcomeDone:
		return "DONE"
	}
	return storage.Outcome(c.result.Code)
}

const uncertain storage.Outcome = "DEVICE_UNREACHABLE"
const actionSaveWindow = 500 * time.Millisecond

// The envelope excludes repeated targets. Only one capability per device
// can depend on HA. Static errors are reconstructed from the verified batch.
func (a *adapter) prepareActions(reqID string, devices []yandex.ActionDevice) (actionReply, []command, storage.Request) {
	reply := actionReply{RequestID: reqID}
	record := storage.Request{ID: sha256.Sum256([]byte(reqID)), Results: make(map[string]storage.Outcome)}
	installFP, bindings := a.actionBindings()
	var commands []command
	for _, item := range devices {
		key := deviceKey(item.ID)
		record.Results[key] = uncertain
		out := deviceReply{ID: item.ID}
		d, err := a.reg.Lookup(item.ID)
		if err != nil {
			out.Result = &actionResult{"ERROR", "DEVICE_NOT_FOUND"}
		} else {
			out.Capabilities = make([]capabilityReply, len(item.Capabilities))
			for i, c := range item.Capabilities {
				capReply := &out.Capabilities[i]
				capReply.Type = c.Type
				capReply.State.Instance = c.State.Instance
				result := &capReply.State.Result
				if _, err := d.Resolve(c.Type, c.State.Instance); err != nil {
					*result = actionResult{"ERROR", "INVALID_ACTION"}
					continue
				}
				req := thermostat.Request{
					Capability: c.Type, Instance: c.State.Instance, Value: c.State.Value, Relative: c.State.Relative,
				}
				// Value errors are deterministic even if a sibling's POST
				// was interrupted and the reservation is still pending.
				if err := thermostat.ValidateRequest(req); err != nil {
					*result = actionResult{"ERROR", thermostat.Code(err)}
					continue
				}
				*result = actionResult{"ERROR", string(uncertain)}
				commands = append(commands, command{deviceID: item.ID, key: key, reply: result, req: req, installFP: installFP, mappingFP: bindings[item.ID]})
			}
		}
		reply.Payload.Devices = append(reply.Payload.Devices, out)
	}
	record.Mapping = a.actionMappingWith(record.Results, bindings)
	return reply, commands, record
}

func (a *adapter) action(w http.ResponseWriter, r *http.Request, id oauth.Identity) {
	ctx := r.Context()
	reqID := r.Header.Get("X-Request-Id")
	data, err := io.ReadAll(io.LimitReader(r.Body, maxQueryBody+1))
	devices := yandex.DecodeActions(data)
	if err != nil || len(data) > maxQueryBody || reqID == "" || len(devices) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reply, commands, record := a.prepareActions(reqID, devices)
	unavailable, err := jsonv2.Marshal(reply)
	if err != nil || len(unavailable) > device.MaxResponse {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	record.Payload = sha256.Sum256(data)
	start := time.Now()
	// In Broker mode, fail closed with DEVICE_UNREACHABLE (including cached
	// action replays) while installation_fp is unconfirmed (ADR-0007 §4).
	if a.broker != nil {
		if _, confirmed := a.brokerConfirmed(); !confirmed {
			a.logAction(ctx, start, reply, false)
			a.writeAuthorizedJSON(ctx, w, id, unavailable)
			return
		}
	}
	err = a.runAction(ctx, id, commands, &record)
	if errors.Is(err, errUnconfirmedMapping) {
		a.logAction(ctx, start, reply, false)
		a.writeAuthorizedJSON(ctx, w, id, unavailable)
		return
	}
	for _, cmd := range commands {
		code := record.Results[cmd.key]
		if err != nil {
			code = cmd.observed()
		}
		if code == "DONE" {
			*cmd.reply = actionResult{Status: "DONE"}
		} else {
			cmd.reply.Code = string(code)
		}
	}
	a.logAction(ctx, start, reply, err == nil && !record.Pending)
	if err != nil {
		if errors.Is(err, errConflict) {
			w.WriteHeader(http.StatusBadRequest)
		} else {
			writeAuthError(ctx, w, err)
		}
		return
	}
	body, err := jsonv2.Marshal(reply)
	if err != nil || len(body) > device.MaxResponse {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if a.broker != nil {
		err = a.grants.Dispatch(ctx, id, func() error {
			return a.checkActionMapping(record)
		})
		if errors.Is(err, errUnconfirmedMapping) {
			// Dispatch verified the bearer. Suppress every dynamic result,
			// including cached successes, while the stream is unconfirmed.
			writeJSONBody(w, unavailable)
			return
		}
		if errors.Is(err, errConflict) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err != nil {
			writeAuthError(ctx, w, err)
			return
		}
		writeJSONBody(w, body)
		return
	}
	a.writeAuthorizedJSON(ctx, w, id, body)
}

type actionLog struct {
	Device  string `json:"device"`
	Outcome string `json:"outcome"`
}

// logAction reports what happened even when the public reply was dropped or
// the ledger save expired. Unknown IDs and capability names are caller input,
// so log only configured device IDs and fixed outcome codes.
func (a *adapter) logAction(ctx context.Context, start time.Time, reply actionReply, saved bool) {
	if a.log == nil {
		return
	}
	results := []actionLog{}
	for _, d := range reply.Payload.Devices {
		for _, c := range d.Capabilities {
			outcome := c.State.Result.Code
			if outcome == "" {
				outcome = c.State.Result.Status
			}
			results = append(results, actionLog{d.ID, outcome})
		}
	}
	level := slog.LevelInfo
	if !saved {
		level = slog.LevelWarn
	}
	a.log.Log(ctx, level, "action_status", "request_id", yandex.LogID(ctx), "results", results, "saved", saved, "duration", time.Since(start))
}

func (a *adapter) runAction(ctx context.Context, id oauth.Identity, commands []command, record *storage.Request) error {
	budget, cancel := homeassistant.WithBudget(ctx)
	defer cancel()
	// Upload, authentication and preflight consume the public deadline.
	// Leave room for both local commits and the final bearer check.
	if deadline, ok := ctx.Deadline(); ok {
		var stop context.CancelFunc
		budget, stop = context.WithDeadline(budget, deadline.Add(-actionSaveWindow))
		defer stop()
	}
	release, err := a.acquireAction(budget, actionKey{id.Generation, record.ID})
	if err != nil {
		return context.Cause(budget)
	}
	defer release()
	if err := a.reserveAction(budget, id, record); err != nil {
		if errors.Is(err, errReplay) {
			return nil
		}
		return err
	}
	return a.executeReserved(ctx, budget, id, commands, record)
}

func (a *adapter) executeReserved(ctx, budget context.Context, id oauth.Identity, commands []command, record *storage.Request) error {
	if err := context.Cause(budget); err != nil {
		return err
	}
	authorize := func(ctx context.Context, check func() error) error { return a.grants.Dispatch(ctx, id, check) }
	var group sync.WaitGroup
	for i := range commands {
		cmd := &commands[i]
		cmd.started = true
		group.Go(func() {
			// Public middleware recovery cannot catch a worker panic.
			defer func() {
				if recover() != nil {
					if a.log != nil {
						a.log.Error("action_worker_panic")
					}
					cmd.result = homeassistant.ActionResult{Outcome: homeassistant.OutcomeUncertain, Code: string(uncertain), Err: storage.ErrInvalid}
				}
			}()
			if a.broker != nil {
				installFP, bindings := a.actionBindings()
				if installFP != cmd.installFP || bindings[cmd.deviceID] != cmd.mappingFP {
					cmd.result = homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: string(uncertain)}
					return
				}
				cmd.result = a.broker.ExecuteThermostatAction(budget, id, authorize, cmd.deviceID, cmd.installFP, cmd.mappingFP, cmd.req)
			} else {
				cmd.result = a.ha.ExecuteThermostatAction(budget, authorize, cmd.deviceID, cmd.req)
			}
		})
	}
	group.Wait()
	return a.completeReserved(ctx, budget, id, commands, record)
}

func (a *adapter) completeReserved(ctx, budget context.Context, id oauth.Identity, commands []command, record *storage.Request) error {
	// An accepted POST can narrow the installation's safety limits even
	// when the user disconnects or revokes the grant during readback.
	// The public response can time out while a writer is busy. Keep the
	// installation save under the server drain, independent of both the
	// HTTP deadline and grant lifetime. Give the ledger at least the
	// remaining public deadline or a bounded local window.
	local := context.WithoutCancel(ctx)
	saveUntil := time.Now().Add(actionSaveWindow)
	if deadline, ok := ctx.Deadline(); ok && deadline.After(saveUntil) {
		saveUntil = deadline
	}
	saveCtx, stopSave := context.WithDeadline(local, saveUntil)
	defer stopSave()
	if err := a.persistLimits(local); err != nil {
		return err
	}
	// Dispatch also denies a canceled handoff. Preserve confirmed siblings
	// when only the client or deadline interrupted another room. An actual
	// revocation or terminal store failure must still stop the entire batch.
	cause := context.Cause(budget)
	if errors.Is(cause, storage.ErrInvalid) {
		return storage.ErrInvalid
	}
	interrupted := errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded)
	for _, cmd := range commands {
		result := cmd.result
		if errors.Is(result.Err, oauth.ErrDenied) && interrupted {
			record.Results[cmd.key] = uncertain
			continue
		}
		if errors.Is(result.Err, oauth.ErrDenied) || errors.Is(result.Err, storage.ErrInvalid) {
			return result.Err
		}
		if result.Outcome == homeassistant.OutcomeDone {
			record.Results[cmd.key] = "DONE"
		} else {
			record.Results[cmd.key] = storage.Outcome(result.Code)
		}
	}
	// A lost HTTP client cannot undo an already confirmed write. Denial
	// and terminal failure still win, and finishAction checks the original
	// bearer under the writer lock even if rotation races this check.
	if cause := context.Cause(ctx); errors.Is(cause, oauth.ErrDenied) || errors.Is(cause, storage.ErrInvalid) {
		return cause
	}
	if err := a.finishAction(saveCtx, id, *record); err != nil {
		return err
	}
	record.Pending = false
	return nil
}
