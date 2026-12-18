// Copyright (c) 2026 Stanislav Kazachkov (SupiVPN).
// Licensed under AGPL-3.0-only. See LICENSE and COPYRIGHT.md.
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"supivpn/internal/profile"
	"sync"
	"sync/atomic"
	"time"
)

var errManagementRejected = errors.New("OpenVPN rejected command")

type clientEvent struct {
	transport int
	scoped    bool
	proof     profile.Credential
	kind      string
	cid       uint64
	kid       uint64
	sso       string
	peer      netip.AddrPort
	client    clientInfo
	metrics   disconnectMetrics
	clients   map[uint64]struct{}
}

type managementReply struct {
	success bool
	clients map[uint64]struct{} // Non-nil only after a complete status 3 response.
}

type management struct {
	children        []*management
	conn            net.Conn
	events          chan clientEvent
	replies         chan managementReply
	done            chan struct{}
	version         chan int
	closeOnce       sync.Once
	writeMu         sync.Mutex
	initialized     atomic.Bool
	probeMu         sync.Mutex
	healthUntil     atomic.Int64
	statusRequested atomic.Bool
}

func newManagement(conn net.Conn) *management {
	m := &management{conn: conn, events: make(chan clientEvent, 64),
		replies: make(chan managementReply, 1), done: make(chan struct{}), version: make(chan int, 1)}
	go m.read()
	return m
}

func (m *management) close() {
	m.closeOnce.Do(func() {
		close(m.done)
		if m.conn != nil {
			m.conn.Close()
		}
		for _, child := range m.children {
			child.close()
		}
	})
}

func (m *management) negotiate() error {
	if len(m.children) != 0 {
		for _, child := range m.children {
			if err := child.negotiate(); err != nil {
				m.close()
				return err
			}
		}
		return nil
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case version := <-m.version:
		if version < 5 {
			return errors.New("management version below 5")
		}
	case <-m.done:
		return errors.New("management disconnected")
	case <-timer.C:
		return errors.New("management greeting timed out")
	}
	// OpenVPN 2.7.7 acknowledges client version 5. Consume that ACK before
	// sending anything else, or it could satisfy the next command instead.
	return m.command("version 5")
}

// Only one command may be outstanding; its success must be acknowledged.
// A timeout closes the channel so a late ACK cannot satisfy another command.
func (m *management) command(cmd string) error {
	if strings.ContainsAny(cmd, "\r\n") {
		return errors.New("multiline management command refused")
	}
	if len(m.children) != 0 {
		return m.transportCommand(cmd)
	}
	return m.exchange(cmd)
}

func (m *management) authorizeIPv4(cid, kid uint64, address netip.Addr, netmask string) error {
	if len(m.children) != 0 {
		child, localCID, err := m.transportClient(cid)
		if err != nil {
			return err
		}
		return child.authorizeIPv4(localCID, kid, address, netmask)
	}
	mask, err := netip.ParseAddr(netmask)
	if !address.Is4() || err != nil || !mask.Is4() {
		return errors.New("invalid client IPv4 configuration")
	}
	// One multiline transaction, one ACK after END. All interpolated values are
	// typed server-side values; no SAML subject or client-supplied option is used.
	return m.exchange(fmt.Sprintf("client-auth %d %d\nifconfig-push %s %s\nEND", cid, kid, address, mask))
}

func (m *management) exchange(cmd string) error {
	_, err := m.roundTrip(cmd)
	return err
}

func (m *management) roundTrip(cmd string) (map[uint64]struct{}, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	select {
	case <-m.done:
		return nil, errors.New("management unavailable")
	default:
	}
	if cmd == "status 3" {
		m.statusRequested.Store(true)
		defer m.statusRequested.Store(false)
	}
	if err := m.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		m.close()
		return nil, errors.New("management write deadline failed")
	}
	if _, err := fmt.Fprintln(m.conn, cmd); err != nil {
		m.close()
		return nil, errors.New("management write failed")
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case reply := <-m.replies:
		if (cmd == "status 3") != (reply.clients != nil) {
			m.close()
			return nil, errors.New("unexpected management reply")
		}
		if !reply.success {
			return nil, errManagementRejected
		}
		return reply.clients, nil
	case <-m.done:
		return nil, errors.New("management disconnected")
	case <-timer.C:
		m.close()
		return nil, errors.New("management command timed out")
	}
}

func parseClientHeader(line string) (clientEvent, error) {
	var e clientEvent
	parts := strings.Split(strings.TrimPrefix(line, ">CLIENT:"), ",")
	if len(parts) < 2 {
		return e, errors.New("invalid client event")
	}
	e.kind = parts[0]
	var err error
	e.cid, err = strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return e, errors.New("invalid CID")
	}
	if e.kind == "CONNECT" || e.kind == "REAUTH" {
		if len(parts) != 3 {
			return e, errors.New("missing KID")
		}
		e.kid, err = strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			return e, errors.New("invalid KID")
		}
	}
	return e, nil
}

func (m *management) read() {
	defer m.close()
	defer close(m.events)
	scanner := bufio.NewScanner(m.conn)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	var pending *clientEvent
	var peer peerEnvironment
	var session sessionEnvironment
	var proof proofEnvironment
	seenHold := false
	var status managementStatus
	for scanner.Scan() {
		line := scanner.Text()
		if m.statusRequested.Load() && !strings.HasPrefix(line, ">") {
			done, err := status.line(line)
			if err != nil {
				return
			}
			if done {
				if pending != nil {
					return
				}
				// Preserve wire order relative to CONNECT/ESTABLISHED/DISCONNECT.
				// A snapshot cannot remove a connection whose event arrived later.
				select {
				case m.events <- clientEvent{kind: "STATUS", clients: status.clients}:
				default:
					return
				}
				select {
				case m.replies <- managementReply{success: true, clients: status.clients}:
				default:
					return
				}
				status = managementStatus{}
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, ">INFO:OpenVPN Management Interface Version "):
			fields := strings.Fields(strings.TrimPrefix(line, ">INFO:OpenVPN Management Interface Version "))
			if len(fields) == 0 {
				return
			}
			version, err := strconv.Atoi(fields[0])
			if err != nil {
				return
			}
			select {
			case m.version <- version:
			default:
				return
			}
		case strings.HasPrefix(line, ">STATE:"):
			fields := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
			m.initialized.Store(len(fields) >= 3 && fields[1] == "CONNECTED" && fields[2] == "SUCCESS")
		case strings.HasPrefix(line, ">HOLD:"):
			m.initialized.Store(false)
			// A new server generation must not reuse old CID authorizations.
			if seenHold {
				return
			}
			seenHold = true
		case strings.HasPrefix(line, "SUCCESS:"), strings.HasPrefix(line, "ERROR:"):
			select {
			case m.replies <- managementReply{success: strings.HasPrefix(line, "SUCCESS:")}:
			default:
				return
			}
		case line == ">CLIENT:ENV,END":
			if pending != nil {
				pending.proof = proof.credential()
				pending.peer = peer.endpoint()
				pending.client, pending.metrics = session.client, session.metrics
				select {
				case m.events <- *pending:
				default:
					return
				}
			}
			pending = nil
			proof = proofEnvironment{}
		case strings.HasPrefix(line, ">CLIENT:ENV,"):
			if pending != nil {
				if strings.HasPrefix(line, ">CLIENT:ENV,IV_SSO=") {
					pending.sso = strings.TrimPrefix(line, ">CLIENT:ENV,IV_SSO=")
				}
				peer.add(pending.kind, strings.TrimPrefix(line, ">CLIENT:ENV,"))
				session.add(pending.kind, strings.TrimPrefix(line, ">CLIENT:ENV,"))
				proof.add(pending.kind, strings.TrimPrefix(line, ">CLIENT:ENV,"))
			}
		case strings.HasPrefix(line, ">CLIENT:"):
			e, err := parseClientHeader(line)
			if err != nil {
				return
			}
			// OpenVPN emits ADDRESS on its own, without an ENV block.
			if e.kind == "ADDRESS" {
				continue
			}
			pending = &e
			peer = peerEnvironment{}
			session = sessionEnvironment{}
			proof = proofEnvironment{}
		}
	}
}

func supportsWebAuth(value string) bool {
	for _, item := range strings.Split(value, ",") {
		if strings.TrimSpace(item) == "webauth" {
			return true
		}
	}
	return false
}
