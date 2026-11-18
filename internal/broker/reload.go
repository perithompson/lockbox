package broker

import (
	"fmt"
	"strings"
	"time"

	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/policy"
)

// ReloadTimeout is how long a widening reload waits for the human.
const ReloadTimeout = 2 * time.Minute

// ReloadResult reports what a reload did. Lines are display text built by
// lockbox from policy names (escaped), never secret values or references.
type ReloadResult struct {
	Applied  bool     `json:"applied"`
	OldHash  string   `json:"old_hash"`
	NewHash  string   `json:"new_hash"`
	Widened  []string `json:"widened,omitempty"`
	Narrowed []string `json:"narrowed,omitempty"`
}

func (s *Server) reload(pid int) Response {
	if s.PolicyPath == "" {
		return Response{V: 1, Code: "unavailable", Reason: "reload is not configured for this broker", NextStep: "restart the broker with unlock"}
	}
	s.reloadMu.Lock() // one reload and one approval prompt at a time
	defer s.reloadMu.Unlock()
	rev := func(outcome, reason, oldH, newH string, w, n int) {
		if s.Audit == nil {
			return
		}
		s.auditLog(audit.Event{Event: "reload", Outcome: outcome, Reason: reason, PID: pid, Chain: s.chain(pid),
			OldHash: oldH, PolicyHash: newH, Widened: w, Narrowed: n})
	}
	old := s.pcur()
	if old == nil {
		return Response{V: 1, Code: "unavailable", Reason: "broker has no policy loaded", NextStep: "restart the broker with unlock"}
	}
	next, err := policy.Load(s.PolicyPath)
	if err != nil {
		s.logf("reload pid=%d refused: policy invalid; old policy %s kept", pid, old.Hash)
		rev("invalid", "policy file invalid; previous policy kept", old.Hash, "", 0, 0)
		return Response{V: 1, Code: "invalid_policy", Reason: policy.SafeText(strings.ReplaceAll(err.Error(), "\n", " ")), NextStep: "fix the policy file and run reload again; the previous policy is still active"}
	}
	ch := policy.Diff(old, next)
	res := &ReloadResult{OldHash: old.Hash, NewHash: next.Hash, Widened: ch.Widened, Narrowed: ch.Narrowed}
	if ch.Empty() {
		// notes or unused definitions only: nothing to approve, still adopt
		s.apply(old, next)
		res.Applied = true
		s.logf("reload pid=%d hash=%s->%s no access changes", pid, old.Hash, next.Hash)
		rev("applied", "no access changes", old.Hash, next.Hash, 0, 0)
		return Response{V: 1, OK: true, Reload: res}
	}
	if len(ch.Widened) > 0 {
		ok, err := false, error(nil)
		if s.Approver != nil {
			ok, err = s.Approver(ch.Summary(fmt.Sprintf("policy reload %s -> %s requests WIDER access:", old.Hash, next.Hash)))
		} else {
			err = fmt.Errorf("no approval terminal")
		}
		if err != nil || !ok {
			why := "not approved"
			if err != nil {
				why = "could not ask for approval (" + policy.SafeText(err.Error()) + ")"
			}
			s.logf("reload pid=%d hash=%s->%s widened=%d denied: %s", pid, old.Hash, next.Hash, len(ch.Widened), why)
			rev("declined", why, old.Hash, next.Hash, len(ch.Widened), len(ch.Narrowed))
			return Response{V: 1, Code: "denied", Reload: res, Reason: "reload " + why + "; policy unchanged",
				NextStep: "approve the prompt on the terminal running `lockbox unlock`, then run reload again"}
		}
	}
	s.apply(old, next)
	res.Applied = true
	s.logf("reload pid=%d hash=%s->%s widened=%d narrowed=%d applied", pid, old.Hash, next.Hash, len(ch.Widened), len(ch.Narrowed))
	rev("applied", "", old.Hash, next.Hash, len(ch.Widened), len(ch.Narrowed))
	return Response{V: 1, OK: true, Reload: res}
}

// apply swaps in the new policy and drops cached values whose secret
// definition changed. Unchanged secrets keep their cache (no provider prompt).
func (s *Server) apply(old, next *policy.Policy) {
	s.pol.Store(next)
	s.Resolver.Update(next.Roots, next.RemoteAliases)
	if s.OnApplied != nil {
		s.OnApplied(next) // e.g. record it as the last approved policy
	}
	for _, name := range policy.ChangedSecrets(old, next) {
		s.cache().Delete(name)
	}
}
