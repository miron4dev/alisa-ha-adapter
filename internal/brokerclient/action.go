//go:build unix

package brokerclient

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func isHATouchingStage(s homeassistant.DispatchStage) bool {
	switch s {
	case homeassistant.StageG0Dial, homeassistant.StageG0Write,
		homeassistant.StagePostDial, homeassistant.StagePostWrite,
		homeassistant.StageGDial, homeassistant.StageGWrite:
		return true
	case homeassistant.StageQueued, homeassistant.StageNoOp:
		return false
	default:
		return false
	}
}

// ExecuteThermostatAction runs one interactive /v1/actions WebSocket handoff
// with Broker, registering HA-touching permits strictly inside authorize's
// oauth.Service.Dispatch callback and preserving early action_id on drops.
func (c *Client) ExecuteThermostatAction(
	ctx context.Context,
	id oauth.Identity,
	authorize homeassistant.Authorize,
	deviceID string,
	installationFP, mappingFP storage.Digest,
	req thermostat.Request,
) homeassistant.ActionResult {
	call := &actionCall{
		client:         c,
		id:             id,
		authorize:      authorize,
		deviceID:       deviceID,
		installationFP: installationFP,
		mappingFP:      mappingFP,
		req:            req,
	}
	return call.run(ctx)
}

type actionCall struct {
	client         *Client
	id             oauth.Identity
	authorize      homeassistant.Authorize
	deviceID       string
	installationFP storage.Digest
	mappingFP      storage.Digest
	req            thermostat.Request

	conn            *websocket.Conn
	writeMu         sync.Mutex
	cancelOnce      sync.Once
	act             *activeAction
	resolved        bool
	lastSeq         uint32
	localStorageErr bool
	localDenied     bool
}

func (a *actionCall) matches() bool {
	snap, confirmed := a.client.LiveSnapshot()
	return confirmed &&
		snap.InstallationFP == a.installationFP &&
		a.mappingFP != (storage.Digest{}) &&
		slices.ContainsFunc(snap.Devices, func(d brokerproto.SnapshotDevice) bool {
			return d.ID == a.deviceID && d.MappingFP == a.mappingFP
		})
}

func (a *actionCall) buildStartFrame(budgetMS int) ([]byte, error) {
	var relPtr *bool
	switch string(a.req.Relative) {
	case "true":
		t := true
		relPtr = &t
	case "false":
		f := false
		relPtr = &f
	}
	return jsonv2.Marshal(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion,
		Type:            "action_start",
		DeviceID:        a.deviceID,
		InstallationFP:  a.installationFP,
		MappingFP:       a.mappingFP,
		Capability:      a.req.Capability,
		Instance:        a.req.Instance,
		Value:           json.Number(strings.TrimSpace(string(a.req.Value))),
		Relative:        relPtr,
		BudgetMS:        budgetMS,
	})
}

func (a *actionCall) writeText(ctx context.Context, raw []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	return a.conn.Write(ctx, websocket.MessageText, raw)
}

func (a *actionCall) sendCancel(baseCtx context.Context) {
	a.cancelOnce.Do(func() {
		wctx, wcancel := context.WithTimeout(baseCtx, defaultCancelAckWait)
		_ = a.writeText(wctx, []byte(`{"type":"cancel"}`))
		wcancel()
	})
}

func (a *actionCall) unresolved() homeassistant.ActionResult {
	a.act.mu.Lock()
	defer a.act.mu.Unlock()
	res := homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	if a.act.hasHAPermit {
		res.Outcome = homeassistant.OutcomeUncertain
		res.HandedOff = a.act.postWriteGranted
	}
	if a.localStorageErr {
		res.Err = storage.ErrInvalid
	} else if a.localDenied && !a.act.hasHAPermit {
		res.Err = oauth.ErrDenied
	}
	return res
}

func (a *actionCall) run(ctx context.Context) homeassistant.ActionResult {
	if !a.matches() {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	}
	budget := time.Duration(brokerproto.MaxActionBudgetMS) * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < budget {
			budget = rem
		}
	}
	budgetMS := min(int(budget/time.Millisecond), brokerproto.MaxActionBudgetMS)
	if budgetMS < 1 {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE", Err: context.DeadlineExceeded}
	}

	startRaw, err := a.buildStartFrame(budgetMS)
	if err != nil {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "INVALID_VALUE"}
	}

	conn, closeTransport, status, err := a.dial(ctx, budget)
	if err != nil {
		if status == http.StatusTooManyRequests {
			return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_BUSY"}
		}
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	}
	defer closeTransport()
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(brokerproto.MaxActionFrameBytes)
	a.conn = conn

	if err := a.writeText(ctx, startRaw); err != nil {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	}

	budgetEnd := a.client.nowFn().Add(time.Duration(budgetMS) * time.Millisecond)
	baseCtx := context.WithoutCancel(ctx)
	cancelFn := func() { a.sendCancel(baseCtx) }
	a.act = a.client.tracker.register(a.id.Generation, a.id.AccessDigest(), budgetEnd, cancelFn)
	defer func() {
		if !a.resolved {
			a.client.tracker.orphan(a.act, a.client.nowFn())
		}
	}()

	stopWatch := context.AfterFunc(ctx, cancelFn)
	defer stopWatch()

	readCtx, cancelRead := context.WithTimeout(baseCtx, time.Duration(budgetMS)*time.Millisecond+500*time.Millisecond)
	defer cancelRead()
	return a.readLoop(ctx, readCtx, cancelFn)
}

func (a *actionCall) dial(ctx context.Context, budget time.Duration) (*websocket.Conn, func(), int, error) {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSClientConfig:     a.client.tlsConfig(),
		TLSHandshakeTimeout: min(budget, defaultClientDialWait),
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, budget)
	conn, resp, err := websocket.Dial(dialCtx, a.client.wsOrigin+"/v1/actions", &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	})
	cancelDial()
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		tr.CloseIdleConnections()
		return nil, nil, status, err
	}
	return conn, tr.CloseIdleConnections, status, nil
}

func (a *actionCall) readLoop(ctx, readCtx context.Context, cancelFn func()) homeassistant.ActionResult {
	for {
		mtype, data, rerr := a.conn.Read(readCtx)
		if rerr != nil || mtype != websocket.MessageText {
			return a.unresolved()
		}
		sf, perr := brokerproto.DecodeServerActionFrame(data)
		if perr != nil {
			cancelFn()
			return a.unresolved()
		}
		if sf.Result != nil {
			return a.handleResult(sf.Result, cancelFn)
		}
		if !a.handlePermit(ctx, readCtx, sf.Permit, cancelFn) {
			return a.unresolved()
		}
	}
}

func (a *actionCall) handleResult(r *brokerproto.ActionResultFrame, cancelFn func()) homeassistant.ActionResult {
	if !a.act.bindActionID(r.ActionID) || (a.lastSeq != 0 && (r.InstallationFP != a.installationFP || r.MappingFP != a.mappingFP)) {
		cancelFn()
		return a.unresolved()
	}
	a.resolved = true
	a.client.tracker.resolve(a.act, r.ActionID, r.HandedOff, a.client.nowFn())
	var appr thermostat.Approval
	if r.Approval != nil {
		if parsed, aerr := brokerproto.FromWireApproval(r.Approval); aerr == nil && parsed != (thermostat.Approval{}) {
			// Only reconciled stream frames may change cached approvals.
			appr = parsed
		}
	}
	res := homeassistant.ActionResult{
		Outcome:   brokerproto.WireToOutcome(r.Outcome),
		HandedOff: r.HandedOff,
		Code:      r.Code,
		Target:    r.Target,
		Approval:  appr,
	}
	switch {
	case r.ErrKind == brokerproto.ErrKindAdapterStorageInvalid || a.localStorageErr:
		res.Err = storage.ErrInvalid
	case r.ErrKind == brokerproto.ErrKindBrokerStorageInvalid:
		// Degrade Broker availability without bricking Adapter's healthy store.
		res.Outcome = homeassistant.OutcomeUncertain
		res.Code = "DEVICE_UNREACHABLE"
	case r.ErrKind == brokerproto.ErrKindDenied || (a.localDenied && !r.HandedOff && res.Outcome == homeassistant.OutcomeNotSent):
		res.Err = oauth.ErrDenied
	}
	if res.Outcome != homeassistant.OutcomeDone && res.Code == "" && res.Err == nil {
		res.Code = "DEVICE_UNREACHABLE"
	}
	return res
}

func (a *actionCall) handlePermit(ctx, readCtx context.Context, p *brokerproto.PermitRequest, cancelFn func()) bool {
	if p.Seq <= a.lastSeq || !a.act.bindActionID(p.ActionID) {
		cancelFn()
		return false
	}
	a.lastSeq = p.Seq

	permit := func() error {
		if !a.matches() {
			return thermostat.ErrUnavailable
		}
		if isHATouchingStage(p.Stage) {
			a.client.tracker.recordPermit(a.act, p.ActionID, p.Stage == homeassistant.StagePostWrite, time.Duration(p.TTLMS)*time.Millisecond)
		}
		return nil
	}
	var authErr error
	if a.authorize != nil {
		authErr = a.authorize(ctx, permit)
	} else {
		authErr = permit()
	}

	rep := brokerproto.PermitReply{Type: "permit_reply", Seq: p.Seq}
	switch {
	case authErr == nil:
		rep.Allow = true
	case errors.Is(authErr, storage.ErrInvalid):
		a.localStorageErr = true
		rep.Allow = false
		rep.Reason = brokerproto.PermitReasonAdapterStorageInvalid
	default:
		if errors.Is(authErr, oauth.ErrDenied) {
			a.localDenied = true
		}
		rep.Allow = false
		rep.Reason = brokerproto.PermitReasonDenied
	}
	rawRep, merr := jsonv2.Marshal(rep)
	if merr != nil {
		cancelFn()
		return false
	}
	wctx, wcancel := context.WithTimeout(readCtx, time.Duration(p.TTLMS)*time.Millisecond)
	werr := a.writeText(wctx, rawRep)
	wcancel()
	if werr != nil {
		cancelFn()
	}
	return true
}
