package localapi

import (
	"net"
	"net/http"
	"strings"
	"time"
)

// The web dashboard has its own confirmation cards. Only originless local
// clients may request a native prompt. Neither path authorizes a write.
func nativeMCPPeer(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	return err == nil && net.ParseIP(host).IsLoopback() && r.Header.Get("Origin") == "" && r.Header.Get("Sec-Fetch-Site") == "" && r.Header.Get("Referer") == "" && loopbackHost(r.Host)
}

func loopbackHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host == "localhost" || net.ParseIP(strings.Trim(host, "[]")).IsLoopback()
}

// A claim transfers only the binding, never a confirmation or a nonce.
// Delivery is at most once, including when two Desktop instances race.
func (s *Server) claimDesktopUpgrade(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !nativeMCPPeer(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	hash, fail := s.verifyLocalAuth(r)
	if fail != "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	mgr := s.opManager()
	binding := s.takeUpgrade(hash)
	if binding == nil && r.URL.Query().Get("wait") == "1" {
		timer := time.NewTimer(20 * time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		case <-mgr.desktopWake:
		}
		if r.Context().Err() != nil {
			return
		}
		binding = s.takeUpgrade(hash)
	}
	if binding == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, binding)
}

func (s *Server) takeUpgrade(hash string) netArgs {
	mgr := s.opManager()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	now := s.now().UTC()
	mgr.desktopSeen = now
	mgr.prune(now)
	var next *AssistantOperation
	for _, op := range mgr.ops {
		if !op.desktopPending || op.desktopClaimed || op.ActionID != "remote.upgrade.run" || op.State != OpStateAwaitingConfirmation || !now.Before(op.ExpiresAt) || op.storedArgs["component"] != "agent" {
			continue
		}
		if s.checkActionAuthorizationLocked(ActionAuthContext{ActorID: op.ActorID, SessionID: op.SessionID, ActionID: op.ActionID, TargetDevice: op.TargetIdentity, Permission: "mynet.local.write", AuthTokenHash: hash}, mgr) != nil {
			continue
		}
		if next == nil || op.CreatedAt.Before(next.CreatedAt) {
			next = op
		}
	}
	if next == nil {
		return nil
	}
	next.desktopClaimed = true
	return netArgs{
		"operation_id": next.OperationID, "actor_id": next.ActorID, "session_id": next.SessionID,
		"target_device_id": next.TargetIdentity, "normalized_params_digest": next.NormalizedParamsDigest,
		"pre_state_version": next.PreStateVersion, "title": "远端升级",
	}
}

// Do not acquire the network operation for a readback while the same
// confirmation is being consumed. That could invalidate the pre-state check.
func (s *Server) pendingDesktopReadback(args netArgs) netArgs {
	mgr := s.opManager()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mgr.prune(s.now().UTC())
	for _, op := range mgr.ops {
		if !op.desktopPending || (op.TaskRef != strArg(args, "operation_id") && op.OperationID != strArg(args, "operation_id")) || op.owner != strArg(args, "_owner") {
			continue
		}
		args["operation_id"] = op.TaskRef
		switch op.State {
		case OpStateAwaitingConfirmation, OpStateCancelled, OpStateExpired, OpStateRunning, OpStateVerifying:
			return netArgs{"operation_id": op.TaskRef, "state": string(op.State), "completed": false}
		}
	}
	return nil
}
