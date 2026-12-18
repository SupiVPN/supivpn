// Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"supivpn/internal/agentapi"
	"supivpn/internal/agentclient"
	"supivpn/internal/profile"
)

func TestRejectedClientCommandIsolatedByTransport(t *testing.T) {
	for _, op := range []string{"client-pending-auth", "client-auth", "client-auth-nt", "client-deny"} {
		for _, offset := range []uint64{0, transportCIDBit} {
			t.Run(fmt.Sprintf("%s/transport-%d", op, offset/transportCIDBit), func(t *testing.T) {
				cid, other := offset+7, transportCIDBit-offset+7
				cancels := 0
				a, _ := remoteFixture(t, remoteAPIFunc(func(_ context.Context, phase string, q agentclient.Request) (*agentapi.Decision, error) {
					switch phase {
					case "register":
					case "fetch":
						d := allowedRemoteDecision(coreGroup)
						d.CID = int64(cid)
						if op == "client-deny" {
							d.GroupName, d.DenialReason = "", "no_vpn_group"
						}
						return d, nil
					case "ack":
						if op != "client-auth-nt" || q.Outcome != "applied" {
							t.Fatal("unexpected ACK for a rejected command")
						}
					case "cancel":
						if *q.CID != int64(cid) || *q.KID != 2 {
							t.Fatal("cancel targeted the wrong registration")
						}
						cancels++
					default:
						t.Fatalf("unexpected controller call %s", phase)
					}
					return nil, nil
				}))
				a.management.close()
				sibling, commands := fakeManagement(t)
				primary := statusManagement(t, func(cmd string) string {
					if cmd == "status 3" {
						return statusFixture()
					}
					if strings.HasPrefix(cmd, op+" 7 ") {
						return "ERROR: command failed\n"
					}
					return "SUCCESS: acknowledged\n"
				})
				udp, tcp := primary, sibling
				if offset != 0 {
					udp, tcp = tcp, udp
				}
				m := newTransportManagement(udp, tcp)
				t.Cleanup(m.close)
				a.attach(m)
				logs := captureAudit(t, a)
				a.config.ProfileBinding = "required"
				a.config.TCPManagementSocket = "/run/supivpn/management-tcp.sock"
				proof, err := profile.NewCredential()
				if err != nil {
					t.Fatal(err)
				}
				live := &connection{cid: other, active: true, expires: time.Now().Add(time.Hour)}
				live.address, err = a.pools.acquire(other, coreGroup)
				if err != nil {
					t.Fatal(err)
				}
				a.connections[other] = live
				a.handleEvent(clientEvent{kind: "CONNECT", cid: cid, kid: 2, sso: "webauth", proof: proof})
				c := a.connections[cid]
				remoteStepNow(a)
				if op != "client-pending-auth" {
					remoteStepNow(a)
				}
				if op == "client-auth-nt" {
					remoteStepNow(a)
					a.handleEvent(clientEvent{kind: "REAUTH", cid: cid, kid: 3, proof: proof})
				}
				// The controller worker may run before the queued snapshot.
				remoteStepNow(a)
				auditRow(t, logs, "vpn.client_gone", cid)
				if !a.readyLocked() || !c.closing || a.connections[cid] != c || a.tickets[c.ticket] != nil || len(commands) != 0 {
					t.Fatal("stale command stopped management, touched the sibling, or left the login usable")
				}
				if c.active != (op == "client-auth-nt") || cancels != 0 {
					t.Fatal("unexpected grant or early cancellation")
				}
				if (op == "client-auth-nt" || op == "client-auth") && len(a.pools.leases) != 2 {
					t.Fatal("address recycled ahead of the ordered snapshot")
				}
				e := transportEvent(t, m)
				if e.kind != "STATUS" || !e.scoped || e.transport != int(offset/transportCIDBit) {
					t.Fatal("missing status from the rejecting transport")
				}
				a.handleEvent(e)
				a.handleEvent(clientEvent{kind: "DISCONNECT", cid: cid})
				remoteStepNow(a)
				if cancels != 1 || len(a.remote.jobs) != 0 || !a.readyLocked() || len(a.connections) != 1 ||
					a.connections[other] != live || len(a.pools.leases) != 1 || live.closing {
					t.Fatal("stale CID affected another tunnel or leaked its slot")
				}
			})
		}
	}
}

func TestRejectedClientRequiresDefinitiveAbsence(t *testing.T) {
	for name, snapshot := range map[string]string{
		"present": statusFixture(7), "invalid": "ERROR: unavailable\n", "premature-end": "END\n",
		"unfinished-event": ">CLIENT:CONNECT,7,2\n" + statusFixture(),
	} {
		t.Run(name, func(t *testing.T) {
			m := statusManagement(t, func(cmd string) string {
				if cmd == "status 3" {
					return snapshot
				}
				return "ERROR: client-deny command failed\n"
			})
			a := newAgent(config{}, nil)
			a.attach(m)
			logs := captureAudit(t, a)
			a.handleEvent(clientEvent{kind: "CONNECT", cid: 7, kid: 2})
			auditRow(t, logs, "vpn.client_command_failed", 7)
			if a.readyLocked() {
				t.Fatal("kept management after an unconfirmed rejection")
			}
		})
	}
}
