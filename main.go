package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type config struct {
	listen          string
	port            int
	user            string
	password        string
	authorizedKeys  string
	hostKeyPath     string
	shell           string
	allowNets       []*net.IPNet
	maxAuthTries    int
	disablePassword bool
	forwardLocal    bool
	forwardRemote   bool
	gatewayPorts    bool
}

func parseFlags() (*config, error) {
	cfg := &config{}
	var allowIP, passwordFile, tcpForwarding string
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1", "listen address")
	flag.IntVar(&cfg.port, "port", 2222, "listen port")
	flag.StringVar(&cfg.user, "user", "", "login user name (required)")
	flag.StringVar(&cfg.password, "password", "", "login password (or use -password-file / env GOSSH_PASSWORD)")
	flag.StringVar(&passwordFile, "password-file", "", "file containing the login password")
	flag.StringVar(&cfg.authorizedKeys, "authorized-keys", "", "path to authorized_keys file")
	flag.StringVar(&cfg.hostKeyPath, "host-key", "gossh_host_ed25519_key", "host private key path (generated if missing)")
	flag.StringVar(&cfg.shell, "shell", defaultShell(), "shell to launch for sessions")
	flag.StringVar(&allowIP, "allow-ip", "127.0.0.1,::1", "comma-separated client IPs/CIDRs allowed to connect")
	flag.IntVar(&cfg.maxAuthTries, "max-auth-tries", 3, "max authentication attempts per connection")
	flag.BoolVar(&cfg.disablePassword, "disable-password", false, "disable password authentication")
	flag.StringVar(&tcpForwarding, "tcp-forwarding", "yes", "allowed TCP port forwarding: yes, no, local (-L/-D) or remote (-R)")
	flag.BoolVar(&cfg.gatewayPorts, "gateway-ports", false, "let remote (-R) forwards bind to non-loopback addresses")
	flag.Parse()

	switch strings.ToLower(tcpForwarding) {
	case "yes", "all":
		cfg.forwardLocal, cfg.forwardRemote = true, true
	case "no":
	case "local":
		cfg.forwardLocal = true
	case "remote":
		cfg.forwardRemote = true
	default:
		return nil, fmt.Errorf("invalid -tcp-forwarding %q (want yes, no, local or remote)", tcpForwarding)
	}

	if cfg.user == "" {
		return nil, errors.New("-user is required")
	}
	if cfg.port < 1 || cfg.port > 65535 {
		return nil, fmt.Errorf("invalid port %d", cfg.port)
	}
	if cfg.password == "" && passwordFile != "" {
		b, err := os.ReadFile(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("read password file: %w", err)
		}
		cfg.password = strings.TrimRight(string(b), "\r\n")
	}
	if cfg.password == "" {
		cfg.password = os.Getenv("GOSSH_PASSWORD")
	}
	if cfg.disablePassword {
		cfg.password = ""
	}
	if cfg.password == "" && cfg.authorizedKeys == "" {
		return nil, errors.New("no authentication method: set a password and/or -authorized-keys")
	}
	if cfg.authorizedKeys != "" {
		if _, err := loadAuthorizedKeys(cfg.authorizedKeys); err != nil {
			return nil, err
		}
	}
	nets, err := parseAllowList(allowIP)
	if err != nil {
		return nil, err
	}
	cfg.allowNets = nets
	return cfg, nil
}

func parseAllowList(s string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		n, err := parseIPOrCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("invalid -allow-ip entry %q", item)
		}
		nets = append(nets, n)
	}
	if len(nets) == 0 {
		return nil, errors.New("-allow-ip is empty")
	}
	return nets, nil
}

func parseIPOrCIDR(s string) (*net.IPNet, error) {
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		return n, err
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, errors.New("invalid ip")
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

func remoteIP(addr net.Addr) net.IP {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	ip := net.ParseIP(host)
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func ipAllowed(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func newServerConfig(cfg *config, hostKey ssh.Signer) *ssh.ServerConfig {
	sc := &ssh.ServerConfig{
		MaxAuthTries:  cfg.maxAuthTries,
		ServerVersion: "SSH-2.0-GoSSH_1.0",
		AuthLogCallback: func(m ssh.ConnMetadata, method string, err error) {
			if method == "none" {
				return
			}
			if err != nil {
				log.Printf("auth failed: user=%q method=%s from=%s", m.User(), method, m.RemoteAddr())
			} else {
				log.Printf("auth ok: user=%q method=%s from=%s", m.User(), method, m.RemoteAddr())
			}
		},
	}
	if cfg.password != "" {
		sc.PasswordCallback = func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			userOK := subtle.ConstantTimeCompare([]byte(m.User()), []byte(cfg.user)) == 1
			pwOK := subtle.ConstantTimeCompare(pw, []byte(cfg.password)) == 1
			if userOK && pwOK {
				return nil, nil
			}
			time.Sleep(time.Second)
			return nil, errors.New("invalid credentials")
		}
	}
	if cfg.authorizedKeys != "" {
		sc.PublicKeyCallback = func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if m.User() != cfg.user {
				return nil, errors.New("unknown user")
			}
			// Re-read on every attempt so edits to authorized_keys apply without restart.
			keys, err := loadAuthorizedKeys(cfg.authorizedKeys)
			if err != nil {
				log.Printf("authorized_keys: %v", err)
				return nil, err
			}
			if ak := keys.match(key, remoteIP(m.RemoteAddr())); ak != nil {
				ext := map[string]string{"pubkey-fp": ssh.FingerprintSHA256(key)}
				if ak.noPortForwarding {
					ext[extNoPortForwarding] = "1"
				}
				return &ssh.Permissions{Extensions: ext}, nil
			}
			return nil, errors.New("key not authorized")
		}
	}
	sc.AddHostKey(hostKey)
	return sc
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	cfg, err := parseFlags()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		flag.Usage()
		os.Exit(2)
	}
	hostKey, err := loadOrCreateHostKey(cfg.hostKeyPath)
	if err != nil {
		log.Fatalf("host key: %v", err)
	}
	sc := newServerConfig(cfg, hostKey)

	addr := net.JoinHostPort(cfg.listen, strconv.Itoa(cfg.port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	var allowed []string
	for _, n := range cfg.allowNets {
		allowed = append(allowed, n.String())
	}
	log.Printf("listening on %s, user=%q, password-auth=%v, pubkey-auth=%v, shell=%q, allow=%s, forward-local=%v, forward-remote=%v, gateway-ports=%v",
		addr, cfg.user, cfg.password != "", cfg.authorizedKeys != "", cfg.shell, strings.Join(allowed, ","),
		cfg.forwardLocal, cfg.forwardRemote, cfg.gatewayPorts)
	log.Printf("host key fingerprint: %s", ssh.FingerprintSHA256(hostKey.PublicKey()))
	serve(ln, sc, cfg)
}

func serve(ln net.Listener, sc *ssh.ServerConfig, cfg *config) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !ipAllowed(remoteIP(nc.RemoteAddr()), cfg.allowNets) {
			log.Printf("rejected connection from %s (not in allow list)", nc.RemoteAddr())
			nc.Close()
			continue
		}
		go handleConn(nc, sc, cfg)
	}
}

func handleConn(nc net.Conn, sc *ssh.ServerConfig, cfg *config) {
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(30 * time.Second))
	sconn, chans, reqs, err := ssh.NewServerConn(nc, sc)
	if err != nil {
		log.Printf("handshake from %s failed: %v", nc.RemoteAddr(), err)
		return
	}
	nc.SetDeadline(time.Time{})
	log.Printf("session opened: user=%q from=%s client=%q", sconn.User(), sconn.RemoteAddr(), sconn.ClientVersion())
	defer log.Printf("session closed: user=%q from=%s", sconn.User(), sconn.RemoteAddr())

	fw := newForwarder(sconn, cfg)
	defer fw.close()
	go fw.handleGlobalRequests(reqs)
	for nch := range chans {
		switch nch.ChannelType() {
		case "session":
			ch, chReqs, err := nch.Accept()
			if err != nil {
				log.Printf("accept channel: %v", err)
				continue
			}
			go handleSession(ch, chReqs, sconn, cfg)
		case "direct-tcpip":
			go fw.handleDirectTCPIP(nch)
		default:
			nch.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}
