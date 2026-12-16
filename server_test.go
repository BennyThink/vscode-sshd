package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type testEnv struct {
	addr      string
	clientKey ssh.Signer
}

func startTestServer(t *testing.T, allow string, keyOpts string, mods ...func(*config)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	akPath := filepath.Join(dir, "authorized_keys")
	line := keyOpts + string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if err := os.WriteFile(akPath, []byte("# comment\n\n"+line), 0o600); err != nil {
		t.Fatal(err)
	}
	hostKey, err := loadOrCreateHostKey(filepath.Join(dir, "host_key"))
	if err != nil {
		t.Fatal(err)
	}
	nets, err := parseAllowList(allow)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config{
		user: "alice", password: "s3cret", authorizedKeys: akPath,
		shell: defaultShell(), allowNets: nets, maxAuthTries: 3,
	}
	for _, m := range mods {
		m(cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serve(ln, newServerConfig(cfg, hostKey), cfg)
	return &testEnv{addr: ln.Addr().String(), clientKey: signer}
}

func dial(env *testEnv, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", env.addr, &ssh.ClientConfig{
		User: user, Auth: auth, Timeout: 10 * time.Second,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
}

func TestPasswordAuthAndExitStatus(t *testing.T) {
	env := startTestServer(t, "127.0.0.1", "")
	if _, err := dial(env, "alice", ssh.Password("wrong")); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := dial(env, "bob", ssh.Password("s3cret")); err == nil {
		t.Fatal("wrong user accepted")
	}
	c, err := dial(env, "alice", ssh.Password("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	err = s.Run("exit 3")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 3 {
		t.Fatalf("want exit status 3, got %v", err)
	}
}

func TestPublicKeyAuthExec(t *testing.T) {
	env := startTestServer(t, "127.0.0.1", "")
	c, err := dial(env, "alice", ssh.PublicKeys(env.clientKey))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	out, err := s.CombinedOutput("echo hello")
	if err != nil || !strings.Contains(string(out), "hello") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestPublicKeyFromOptionRejects(t *testing.T) {
	env := startTestServer(t, "127.0.0.1", `from="10.0.0.0/8" `)
	if _, err := dial(env, "alice", ssh.PublicKeys(env.clientKey)); err == nil {
		t.Fatal("key restricted by from= was accepted")
	}
}

func TestClientIPNotAllowed(t *testing.T) {
	env := startTestServer(t, "10.0.0.0/8", "")
	if _, err := dial(env, "alice", ssh.Password("s3cret")); err == nil {
		t.Fatal("connection from non-allowed IP accepted")
	}
}

func TestInteractivePTYShell(t *testing.T) {
	env := startTestServer(t, "127.0.0.1", "")
	c, err := dial(env, "alice", ssh.Password("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	if err := s.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	stdin, _ := s.StdinPipe()
	var out bytes.Buffer
	s.Stdout = &out
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.WindowChange(50, 100); err != nil {
		t.Fatal(err)
	}
	calc := "echo $((6*7))"
	if runtime.GOOS == "windows" {
		calc = "echo (6*7)"
	}
	stdin.Write([]byte(calc + "\r"))
	stdin.Write([]byte("exit 5\r"))

	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("shell did not exit; output so far: %q", out.String())
	}
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 5 {
		t.Fatalf("want exit status 5, got %v (output %q)", err, out.String())
	}
	if !strings.Contains(out.String(), "42") {
		t.Fatalf("expected 42 in output: %q", out.String())
	}
}

func withForwarding(c *config) { c.forwardLocal, c.forwardRemote = true, true }

// startEcho runs a TCP echo server on ln.
func startEcho(t *testing.T, ln net.Listener) {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
}

func checkEcho(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo got %q err=%v", buf, err)
	}
}

func TestLocalForwarding(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startEcho(t, echo)
	env := startTestServer(t, "127.0.0.1", "", withForwarding)
	c, err := dial(env, "alice", ssh.Password("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, conn)
}

func TestRemoteForwarding(t *testing.T) {
	env := startTestServer(t, "127.0.0.1", "", withForwarding)
	c, err := dial(env, "alice", ssh.Password("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startEcho(t, ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, conn)

	// After cancelling, the server must stop listening on that port.
	addr := ln.Addr().String()
	ln.Close()
	if conn, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
		conn.Close()
		t.Fatal("remote forward still listening after cancel")
	}
}

func TestForwardingDenied(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startEcho(t, echo)
	check := func(t *testing.T, env *testEnv, auth ssh.AuthMethod) {
		c, err := dial(env, "alice", auth)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if conn, err := c.Dial("tcp", echo.Addr().String()); err == nil {
			conn.Close()
			t.Fatal("local forward allowed")
		}
		if ln, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
			ln.Close()
			t.Fatal("remote forward allowed")
		}
	}
	t.Run("disabled", func(t *testing.T) {
		env := startTestServer(t, "127.0.0.1", "")
		check(t, env, ssh.Password("s3cret"))
	})
	t.Run("no-port-forwarding key option", func(t *testing.T) {
		env := startTestServer(t, "127.0.0.1", "no-port-forwarding ", withForwarding)
		check(t, env, ssh.PublicKeys(env.clientKey))
	})
}
