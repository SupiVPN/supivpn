// Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"supivpn/internal/agentapi"
	"supivpn/internal/agentclient"
)

func TestLateRefusalWaitsForConfirmedDisconnect(t *testing.T) {
	for _, phase := range []string{"register", "fetch"} {
		t.Run(phase, func(t *testing.T) {
			now := time.Now()
			deadline := now.Add(30 * time.Second)
			cancels := 0
			a, commands := remoteFixture(t, remoteAPIFunc(func(_ context.Context, op string, _ agentclient.Request) (*agentapi.Decision, error) {
				if op == phase {
					now = deadline.Add(-time.Millisecond)
					if op == "fetch" {
						d := allowedRemoteDecision(coreGroup)
						d.ExpiresAt = now
						return d, nil
					}
				}
				if op == "cancel" {
					cancels++
				}
				return nil, nil
			}))
			a.config.PendingSeconds = 30
			a.now = func() time.Time { return now }
			if phase == "register" {
				a.handleEvent(clientEvent{kind: "CONNECT", cid: 7, kid: 2, sso: "webauth"})
			} else {
				connectRemote(t, a, commands)
			}
			remoteStepNow(a)
			now = deadline
			a.remoteStep(context.Background())
			if !a.readyLocked() || cancels != 0 || len(commands) != 1 || !strings.HasPrefix(<-commands, "client-deny 7 2 ") {
				t.Fatal("late refusal stopped management or cancelled an unconfirmed disconnect")
			}
			a.handleEvent(clientEvent{kind: "DISCONNECT", cid: 7})
			a.remoteStep(context.Background())
			if cancels != 1 || len(a.remote.jobs) != 0 {
				t.Fatal("confirmed disconnect did not release its registration")
			}
		})
	}
}

// A rejected profile has no controller login to cancel. It must not restart
// the listener and disconnect unrelated, already authorized clients.
func TestRejectedRegistrationDoesNotStopListener(t *testing.T) {
	for _, timing := range []string{"before-dispatch", "after-refusal", "during-refusal"} {
		t.Run(timing, func(t *testing.T) {
			var a *agent
			cancels := 0
			api := remoteAPIFunc(func(_ context.Context, op string, q agentclient.Request) (*agentapi.Decision, error) {
				if op == "register" {
					if timing == "during-refusal" {
						a.handleEvent(clientEvent{kind: "DISCONNECT", cid: 8})
					}
					return nil, &agentclient.Error{Status: 410}
				}
				if op == "cancel" {
					cancels++
					return nil, &agentclient.Error{Status: 410}
				}
				return nil, nil
			})
			a, _ = remoteFixture(t, api)
			a.handleEvent(clientEvent{kind: "CONNECT", cid: 8, kid: 1, sso: "webauth"})
			if timing != "before-dispatch" {
				remoteStepNow(a)
			}
			if timing != "during-refusal" {
				a.handleEvent(clientEvent{kind: "DISCONNECT", cid: 8})
			}
			remoteStepNow(a)
			if !a.readyLocked() || cancels != 0 || len(a.remote.jobs) != 0 {
				t.Fatal("unregistered/rejected connection disrupted the listener")
			}
		})
	}
}

func TestUncertainRegistrationStillRequiresCancellation(t *testing.T) {
	attempts, cancels := 0, 0
	a, _ := remoteFixture(t, remoteAPIFunc(func(_ context.Context, op string, _ agentclient.Request) (*agentapi.Decision, error) {
		if op == "register" {
			attempts++
			if attempts == 1 {
				return nil, &agentclient.Error{Status: 503}
			}
			return nil, &agentclient.Error{Status: 410}
		}
		if op == "cancel" {
			cancels++
			return nil, &agentclient.Error{Status: 410}
		}
		return nil, nil
	}))
	a.handleEvent(clientEvent{kind: "CONNECT", cid: 8, kid: 1, sso: "webauth"})
	remoteStepNow(a)
	remoteStepNow(a)
	a.handleEvent(clientEvent{kind: "DISCONNECT", cid: 8})
	remoteStepNow(a)
	if a.readyLocked() || cancels != 1 {
		t.Fatal("uncertain registration was silently forgotten")
	}
}
