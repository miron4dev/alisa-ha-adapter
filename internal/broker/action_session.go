//go:build unix

package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func randomActionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (b *Broker) handleAction(w http.ResponseWriter, r *http.Request) {
	peer, _ := r.Context().Value(peerInfoKey{}).(PeerIdentity)
	if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
		b.audit.Refusal(reason)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	select {
	case b.actionSlots <- struct{}{}:
		defer func() { <-b.actionSlots }()
	default:
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	b.actionWG.Add(1)
	defer b.actionWG.Done()
	if !b.limits.AllowActionStart() {
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(brokerproto.MaxActionFrameBytes)

	connCtx, cancelConn := context.WithCancel(r.Context())
	defer cancelConn()

	sess := &actionSession{
		b:           b,
		peer:        peer,
		conn:        conn,
		cancelConn:  cancelConn,
		actionID:    randomActionID(),
		permitTTL:   time.Duration(b.cfg.Limits.PermitTTLMS) * time.Millisecond,
		replyCh:     make(chan brokerproto.PermitReply, 1),
		readerDone:  make(chan struct{}),
		stageSentAt: make(map[homeassistant.DispatchStage]time.Time),
		stageTTL:    make(map[homeassistant.DispatchStage]time.Duration),
	}
	sess.run(connCtx, r.Context())
}

type actionSession struct {
	b          *Broker
	peer       PeerIdentity
	conn       *websocket.Conn
	cancelConn context.CancelFunc
	actionID   string
	permitTTL  time.Duration

	start      brokerproto.ActionStart
	wantMapFP  storage.Digest
	replyCh    chan brokerproto.PermitReply
	readerDone chan struct{}
	cancelGW   context.CancelFunc

	seq             uint32
	stateMu         sync.Mutex
	errKind         string
	stageSentAt     map[homeassistant.DispatchStage]time.Time
	stageTTL        map[homeassistant.DispatchStage]time.Duration
	gReservation    *DialReservation
	reserved, spent int64
	handed          atomic.Bool
}

func (s *actionSession) setErrKind(k string) {
	s.stateMu.Lock()
	if s.errKind == "" {
		s.errKind = k
	}
	s.stateMu.Unlock()
}

func (s *actionSession) getErrKind() string {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.errKind
}

func (s *actionSession) writeResult(ctx context.Context, frame brokerproto.ActionResultFrame) {
	frame.Type = "action_result"
	frame.ActionID = s.actionID
	frame.InstallationFP = s.b.installationFP
	if fp, ok := s.b.mappingFPs[s.start.DeviceID]; ok {
		frame.MappingFP = fp
	}
	raw, merr := jsonv2.Marshal(frame)
	if merr != nil {
		return
	}
	wctx, wcancel := context.WithTimeout(ctx, actionResultWriteMax)
	_ = s.conn.Write(wctx, websocket.MessageText, raw)
	wcancel()
}

func (s *actionSession) run(connCtx, reqCtx context.Context) {
	if !s.readStart(connCtx) {
		return
	}
	req, ok := s.validateStart(connCtx)
	if !ok {
		return
	}

	s.b.audit.ActionEvent("action_start", s.actionID, s.start.DeviceID, s.peer.SPKI, false, "", "", "")

	budget := time.Duration(min(s.start.BudgetMS, brokerproto.MaxActionBudgetMS)) * time.Millisecond
	gwCtx, cancelGW := context.WithTimeout(context.WithoutCancel(connCtx), budget)
	defer cancelGW()
	s.cancelGW = cancelGW

	go s.readLoop(connCtx)
	defer s.releaseDialReservation()

	hooks := homeassistant.ActionHooks{
		AuthorizeStage: func(stageCtx context.Context, stage homeassistant.DispatchStage, check func() error) error {
			return s.authorizeStage(stageCtx, connCtx, stage, check)
		},
		PreWrite:  s.preWrite,
		OnHandoff: s.onHandoff,
	}

	res := func() homeassistant.ActionResult {
		defer s.b.trust.trackAction(s.peer.SPKI, &s.handed)()
		return s.b.ha.ExecuteThermostatActionWithHooks(gwCtx, nil, hooks, s.start.DeviceID, req)
	}()

	s.finalize(connCtx, reqCtx, res)
}

func (s *actionSession) readStart(ctx context.Context) bool {
	startCtx, cancelStart := context.WithTimeout(ctx, actionStartReadLimit)
	msgType, rawStart, err := s.conn.Read(startCtx)
	cancelStart()
	if err != nil {
		return false
	}
	if msgType != websocket.MessageText {
		s.b.audit.Refusal(ReasonInvalidFrame)
		return false
	}
	start, err := brokerproto.DecodeActionStart(rawStart)
	if err != nil {
		s.b.audit.Refusal(ReasonInvalidFrame)
		return false
	}
	s.start = start
	return true
}

func (s *actionSession) validateStart(ctx context.Context) (thermostat.Request, bool) {
	if s.start.InstallationFP != s.b.installationFP {
		s.b.audit.ActionEvent("rejected", s.actionID, "<unknown>", s.peer.SPKI, false, brokerproto.OutcomeNotSent, "DEVICE_UNREACHABLE", brokerproto.ErrKindInstallationChanged)
		s.writeResult(ctx, brokerproto.ActionResultFrame{Outcome: brokerproto.OutcomeNotSent, Code: "DEVICE_UNREACHABLE", ErrKind: brokerproto.ErrKindInstallationChanged})
		return thermostat.Request{}, false
	}
	d, err := s.b.reg.Lookup(s.start.DeviceID)
	if err != nil {
		s.b.audit.ActionEvent("rejected", s.actionID, "<unknown>", s.peer.SPKI, false, brokerproto.OutcomeNotSent, "DEVICE_NOT_FOUND", "")
		s.writeResult(ctx, brokerproto.ActionResultFrame{Outcome: brokerproto.OutcomeNotSent, Code: "DEVICE_NOT_FOUND"})
		return thermostat.Request{}, false
	}
	if _, _, isThermo := d.Thermostat(); !isThermo {
		s.b.audit.ActionEvent("rejected", s.actionID, s.start.DeviceID, s.peer.SPKI, false, brokerproto.OutcomeNotSent, "INVALID_ACTION", "")
		s.writeResult(ctx, brokerproto.ActionResultFrame{Outcome: brokerproto.OutcomeNotSent, Code: "INVALID_ACTION"})
		return thermostat.Request{}, false
	}
	wantMapFP, ok := s.b.mappingFPs[s.start.DeviceID]
	if !ok || s.start.MappingFP != wantMapFP {
		s.b.audit.ActionEvent("rejected", s.actionID, s.start.DeviceID, s.peer.SPKI, false, brokerproto.OutcomeNotSent, "DEVICE_UNREACHABLE", brokerproto.ErrKindStaleMapping)
		s.writeResult(ctx, brokerproto.ActionResultFrame{
			Outcome:  brokerproto.OutcomeNotSent,
			Code:     "DEVICE_UNREACHABLE",
			ErrKind:  brokerproto.ErrKindStaleMapping,
			Approval: brokerproto.ToWireApproval(s.b.currentApproval(s.start.DeviceID)),
		})
		return thermostat.Request{}, false
	}
	s.wantMapFP = wantMapFP

	if _, err := d.Resolve(s.start.Capability, s.start.Instance); err != nil {
		s.writeResult(ctx, brokerproto.ActionResultFrame{Outcome: brokerproto.OutcomeNotSent, Code: "INVALID_ACTION", Approval: brokerproto.ToWireApproval(s.b.currentApproval(s.start.DeviceID))})
		return thermostat.Request{}, false
	}
	var relRaw json.RawMessage
	if s.start.Relative != nil {
		if *s.start.Relative {
			relRaw = json.RawMessage("true")
		} else {
			relRaw = json.RawMessage("false")
		}
	}
	req := thermostat.Request{
		Capability: s.start.Capability,
		Instance:   s.start.Instance,
		Value:      json.RawMessage(s.start.Value),
		Relative:   relRaw,
	}
	if err := thermostat.ValidateRequest(req); err != nil {
		s.writeResult(ctx, brokerproto.ActionResultFrame{Outcome: brokerproto.OutcomeNotSent, Code: thermostat.Code(err), Approval: brokerproto.ToWireApproval(s.b.currentApproval(s.start.DeviceID))})
		return thermostat.Request{}, false
	}
	return req, true
}

func (s *actionSession) readLoop(ctx context.Context) {
	defer close(s.readerDone)
	defer func() {
		if recover() != nil {
			s.b.audit.ConnPanic("action_reader")
			s.cancelGW()
			s.cancelConn()
		}
	}()
	for {
		mtype, data, rerr := s.conn.Read(ctx)
		if rerr != nil {
			s.cancelGW()
			return
		}
		if mtype != websocket.MessageText {
			s.b.audit.Refusal(ReasonInvalidFrame)
			s.cancelGW()
			s.cancelConn()
			return
		}
		frame, perr := brokerproto.DecodeClientActionFrame(data)
		if perr != nil {
			s.b.audit.Refusal(ReasonInvalidFrame)
			s.cancelGW()
			s.cancelConn()
			return
		}
		if frame.Cancel {
			s.cancelGW()
			continue
		}
		if frame.Reply != nil {
			select {
			case s.replyCh <- *frame.Reply:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (s *actionSession) releaseDialReservation() {
	s.stateMu.Lock()
	resv := s.gReservation
	s.gReservation = nil
	s.stateMu.Unlock()
	resv.Release()
}

func (s *actionSession) prepareStageQuota(stageCtx context.Context, stage homeassistant.DispatchStage) error {
	switch stage {
	case homeassistant.StageG0Dial:
		if !s.b.limits.ConsumeDial(s.start.DeviceID) {
			s.b.audit.Refusal(ReasonRateLimited)
			s.setErrKind(brokerproto.ErrKindRateLimited)
			return thermostat.ErrUnavailable
		}
	case homeassistant.StagePostDial:
		if !s.b.isConfirmed(s.start.DeviceID) {
			s.setErrKind(brokerproto.ErrKindWritesLocked)
			return thermostat.ErrUnavailable
		}
		resv, ok := s.b.limits.ConsumePostDialAndReserveG(s.start.DeviceID)
		if !ok {
			s.b.audit.Refusal(ReasonRateLimited)
			s.setErrKind(brokerproto.ErrKindRateLimited)
			return thermostat.ErrUnavailable
		}
		s.stateMu.Lock()
		s.gReservation = resv
		s.stateMu.Unlock()
	case homeassistant.StageGDial:
		s.stateMu.Lock()
		resv := s.gReservation
		s.stateMu.Unlock()
		resv.Use()
	case homeassistant.StagePostWrite:
		stamp, err := s.b.reserveDailyWrite(stageCtx, s.start.DeviceID)
		if err != nil {
			if errors.Is(err, thermostat.ErrUnavailable) {
				s.b.audit.Refusal(ReasonRateLimited)
				s.setErrKind(brokerproto.ErrKindRateLimited)
			} else if errors.Is(err, ErrStoreInvalid) {
				s.setErrKind(brokerproto.ErrKindBrokerStorageInvalid)
			}
			return err
		}
		s.stateMu.Lock()
		s.reserved = stamp
		s.stateMu.Unlock()
	case homeassistant.StageQueued, homeassistant.StageG0Write, homeassistant.StageNoOp, homeassistant.StageGWrite:
	}
	return nil
}

func (s *actionSession) authorizeStage(stageCtx, connCtx context.Context, stage homeassistant.DispatchStage, check func() error) error {
	if reason := s.b.trust.CheckPeerAuthorized(s.peer); reason != ReasonOK {
		s.b.audit.Refusal(reason)
		s.setErrKind(brokerproto.ErrKindDenied)
		return oauth.ErrDenied
	}
	if err := stageCtx.Err(); err != nil {
		return err
	}
	if err := s.prepareStageQuota(stageCtx, stage); err != nil {
		return err
	}

	ttl := s.permitTTL
	if dl, ok := stageCtx.Deadline(); ok {
		if rem := time.Until(dl); rem < ttl {
			ttl = rem
		}
	}
	ms := int64(ttl / time.Millisecond)
	if ms <= 0 || ms > int64(brokerproto.MaxPermitTTL/time.Millisecond) {
		return context.DeadlineExceeded
	}
	s.seq++
	curSeq := s.seq
	rawReq, merr := jsonv2.Marshal(brokerproto.PermitRequest{
		Type:     "permit_request",
		ActionID: s.actionID,
		Seq:      curSeq,
		Stage:    stage,
		TTLMS:    uint32(ms),
	})
	if merr != nil {
		return oauth.ErrDenied
	}
	t0 := s.b.nowFn()
	wctx, wcancel := context.WithTimeout(connCtx, ttl)
	werr := s.conn.Write(wctx, websocket.MessageText, rawReq)
	wcancel()
	if werr != nil {
		return werr
	}

	timer := time.NewTimer(ttl)
	defer timer.Stop()
	var reply brokerproto.PermitReply
	select {
	case reply = <-s.replyCh:
	case <-stageCtx.Done():
		return stageCtx.Err()
	case <-s.b.fatalCh:
		s.setErrKind(brokerproto.ErrKindBrokerStorageInvalid)
		return thermostat.ErrUnavailable
	case <-timer.C:
		s.setErrKind(brokerproto.ErrKindDenied)
		return oauth.ErrDenied
	}
	if reply.Seq != curSeq {
		s.cancelConn()
		s.setErrKind(brokerproto.ErrKindDenied)
		return oauth.ErrDenied
	}
	if !reply.Allow {
		if reply.Reason == brokerproto.PermitReasonAdapterStorageInvalid {
			s.setErrKind(brokerproto.ErrKindAdapterStorageInvalid)
			return storage.ErrInvalid
		}
		s.setErrKind(brokerproto.ErrKindDenied)
		return oauth.ErrDenied
	}
	s.stateMu.Lock()
	s.stageSentAt[stage] = t0
	s.stageTTL[stage] = ttl
	s.stateMu.Unlock()
	return check()
}

func (s *actionSession) preWrite(stage homeassistant.DispatchStage) error {
	if reason := s.b.trust.CheckPeerAuthorized(s.peer); reason != ReasonOK {
		s.b.audit.Refusal(reason)
		s.setErrKind(brokerproto.ErrKindDenied)
		return oauth.ErrDenied
	}
	if stage == homeassistant.StagePostWrite {
		if !s.b.isConfirmed(s.start.DeviceID) {
			s.setErrKind(brokerproto.ErrKindWritesLocked)
			return thermostat.ErrUnavailable
		}
		if s.b.mappingFPs[s.start.DeviceID] != s.wantMapFP {
			s.setErrKind(brokerproto.ErrKindStaleMapping)
			return thermostat.ErrUnavailable
		}
	}
	s.stateMu.Lock()
	t0 := s.stageSentAt[stage]
	ttl := s.stageTTL[stage]
	s.stateMu.Unlock()
	if elapsed := s.b.nowFn().Sub(t0); t0.IsZero() || ttl <= 0 || elapsed < 0 || elapsed >= ttl {
		s.setErrKind(brokerproto.ErrKindDenied)
		return oauth.ErrDenied
	}
	if stage == homeassistant.StagePostWrite {
		win, ok := s.b.limits.ConsumeWrite(s.start.DeviceID)
		if !ok {
			s.b.audit.Refusal(ReasonRateLimited)
			s.setErrKind(brokerproto.ErrKindRateLimited)
			return thermostat.ErrUnavailable
		}
		s.stateMu.Lock()
		s.spent = win[len(win)-1]
		s.stateMu.Unlock()
	}
	return nil
}

func (s *actionSession) onHandoff() {
	s.handed.Store(true)
	// ActionEvent only enqueues in memory under the dispatch lock.
	s.b.audit.ActionEvent("handed_off", s.actionID, s.start.DeviceID, s.peer.SPKI, true, "", "", "")
}

func (s *actionSession) finalize(connCtx, reqCtx context.Context, res homeassistant.ActionResult) {
	saveCtx, stopSave := context.WithTimeout(context.WithoutCancel(reqCtx), 2*time.Second)
	s.stateMu.Lock()
	reservation, actual := s.reserved, s.spent
	s.stateMu.Unlock()
	storeErr := s.b.persistActionState(saveCtx, s.start.DeviceID, reservation, actual)
	stopSave()

	kind := s.getErrKind()
	outcome := brokerproto.OutcomeToWire(res.Outcome)
	code := res.Code
	switch {
	case kind == brokerproto.ErrKindRateLimited && !res.HandedOff:
		code = "DEVICE_BUSY"
	case (kind == brokerproto.ErrKindWritesLocked || kind == brokerproto.ErrKindStaleMapping) && !res.HandedOff:
		code = "DEVICE_UNREACHABLE"
	case kind == brokerproto.ErrKindBrokerStorageInvalid:
		outcome = brokerproto.OutcomeUncertain
		code = "DEVICE_UNREACHABLE"
	case outcome != brokerproto.OutcomeDone && code == "":
		code = "DEVICE_UNREACHABLE"
	}
	if storeErr != nil {
		kind = brokerproto.ErrKindBrokerStorageInvalid
		outcome = brokerproto.OutcomeUncertain
		code = "DEVICE_UNREACHABLE"
	}

	s.b.audit.ActionEvent("action_result", s.actionID, s.start.DeviceID, s.peer.SPKI, res.HandedOff, outcome, code, kind)
	s.writeResult(connCtx, brokerproto.ActionResultFrame{
		HandedOff: res.HandedOff,
		Outcome:   outcome,
		Code:      code,
		ErrKind:   kind,
		Target:    res.Target,
		Approval:  brokerproto.ToWireApproval(res.Approval),
	})
	s.cancelConn()
	_ = s.conn.Close(websocket.StatusNormalClosure, "")
	<-s.readerDone
	if storeErr != nil {
		s.b.triggerFatal("broker_store_failed")
	}
}
