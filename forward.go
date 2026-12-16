package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Permissions extension set when the matching authorized_keys line has
// no-port-forwarding.
const extNoPortForwarding = "no-port-forwarding"

// RFC 4254 section 7 payloads.
type directTCPIPMsg struct {
	HostToConnect  string
	PortToConnect  uint32
	OriginatorIP   string
	OriginatorPort uint32
}

type tcpipForwardMsg struct {
	BindAddr string
	BindPort uint32
}

type forwardedTCPIPMsg struct {
	ConnectedAddr  string
	ConnectedPort  uint32
	OriginatorIP   string
	OriginatorPort uint32
}

// forwarder handles TCP port forwarding for one SSH connection.
type forwarder struct {
	sconn        *ssh.ServerConn
	allowLocal   bool
	allowRemote  bool
	gatewayPorts bool
	done         chan struct{}

	mu        sync.Mutex
	closed    bool
	listeners map[string]net.Listener // key: requested bind addr + allocated port
}

func newForwarder(sconn *ssh.ServerConn, cfg *config) *forwarder {
	denied := sconn.Permissions != nil && sconn.Permissions.Extensions[extNoPortForwarding] != ""
	return &forwarder{
		sconn:        sconn,
		allowLocal:   cfg.forwardLocal && !denied,
		allowRemote:  cfg.forwardRemote && !denied,
		gatewayPorts: cfg.gatewayPorts,
		done:         make(chan struct{}),
		listeners:    map[string]net.Listener{},
	}
}

// close stops all remote-forward listeners and tears down open forwarded connections.
func (f *forwarder) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	close(f.done)
	for _, ln := range f.listeners {
		ln.Close()
	}
	f.listeners = nil
}

func (f *forwarder) handleDirectTCPIP(nch ssh.NewChannel) {
	if !f.allowLocal {
		nch.Reject(ssh.Prohibited, "port forwarding is disabled")
		return
	}
	var m directTCPIPMsg
	if err := ssh.Unmarshal(nch.ExtraData(), &m); err != nil {
		nch.Reject(ssh.ConnectionFailed, "malformed direct-tcpip request")
		return
	}
	target := net.JoinHostPort(m.HostToConnect, strconv.Itoa(int(m.PortToConnect)))
	conn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		log.Printf("%s: direct-tcpip to %s failed: %v", f.sconn.RemoteAddr(), target, err)
		nch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	log.Printf("%s: direct-tcpip to %s", f.sconn.RemoteAddr(), target)
	f.pipe(ch, conn)
}

func (f *forwarder) handleGlobalRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			port, err := f.startRemoteForward(req.Payload)
			if err != nil {
				log.Printf("%s: tcpip-forward: %v", f.sconn.RemoteAddr(), err)
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, ssh.Marshal(struct{ Port uint32 }{port}))
		case "cancel-tcpip-forward":
			req.Reply(f.cancelRemoteForward(req.Payload), nil)
		default:
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

// listenAddr maps the client's requested bind address to the local address,
// following OpenSSH's GatewayPorts semantics.
func (f *forwarder) listenAddr(bindAddr string) string {
	if !f.gatewayPorts {
		return "127.0.0.1"
	}
	switch bindAddr {
	case "", "*", "0.0.0.0":
		return ""
	case "localhost":
		return "127.0.0.1"
	}
	return bindAddr
}

func forwardKey(bindAddr string, port uint32) string {
	return net.JoinHostPort(bindAddr, strconv.Itoa(int(port)))
}

func (f *forwarder) startRemoteForward(payload []byte) (uint32, error) {
	if !f.allowRemote {
		return 0, errors.New("remote port forwarding is disabled")
	}
	var m tcpipForwardMsg
	if err := ssh.Unmarshal(payload, &m); err != nil {
		return 0, err
	}
	if m.BindPort > 65535 {
		return 0, fmt.Errorf("invalid port %d", m.BindPort)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(f.listenAddr(m.BindAddr), strconv.Itoa(int(m.BindPort))))
	if err != nil {
		return 0, err
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	key := forwardKey(m.BindAddr, port)

	f.mu.Lock()
	if f.closed || f.listeners[key] != nil {
		f.mu.Unlock()
		ln.Close()
		return 0, errors.New("connection closed or forward already exists")
	}
	f.listeners[key] = ln
	f.mu.Unlock()

	log.Printf("%s: tcpip-forward listening on %s", f.sconn.RemoteAddr(), ln.Addr())
	go f.acceptRemote(ln, m.BindAddr, port)
	return port, nil
}

func (f *forwarder) cancelRemoteForward(payload []byte) bool {
	var m tcpipForwardMsg
	if err := ssh.Unmarshal(payload, &m); err != nil {
		return false
	}
	key := forwardKey(m.BindAddr, m.BindPort)
	f.mu.Lock()
	ln := f.listeners[key]
	delete(f.listeners, key)
	f.mu.Unlock()
	if ln == nil {
		return false
	}
	log.Printf("%s: cancel tcpip-forward on %s", f.sconn.RemoteAddr(), ln.Addr())
	ln.Close()
	return true
}

func (f *forwarder) acceptRemote(ln net.Listener, bindAddr string, port uint32) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("%s: tcpip-forward accept: %v", f.sconn.RemoteAddr(), err)
			}
			return
		}
		go func() {
			origin := conn.RemoteAddr().(*net.TCPAddr)
			payload := ssh.Marshal(&forwardedTCPIPMsg{
				ConnectedAddr:  bindAddr,
				ConnectedPort:  port,
				OriginatorIP:   origin.IP.String(),
				OriginatorPort: uint32(origin.Port),
			})
			ch, reqs, err := f.sconn.OpenChannel("forwarded-tcpip", payload)
			if err != nil {
				log.Printf("%s: open forwarded-tcpip: %v", f.sconn.RemoteAddr(), err)
				conn.Close()
				return
			}
			go ssh.DiscardRequests(reqs)
			f.pipe(ch, conn)
		}()
	}
}

// pipe copies data both ways, propagating half-closes, until both directions
// finish or the SSH connection goes away.
func (f *forwarder) pipe(ch ssh.Channel, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(ch, conn)
		ch.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		io.Copy(conn, ch)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		} else {
			conn.Close()
		}
	}()
	both := make(chan struct{})
	go func() {
		wg.Wait()
		close(both)
	}()
	select {
	case <-both:
	case <-f.done:
	}
	ch.Close()
	conn.Close()
}
