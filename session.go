package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ptyProcess is a process attached to a pseudo terminal.
type ptyProcess interface {
	io.ReadWriter
	Resize(cols, rows int) error
	Wait() (int, error)
	Close() error
}

type ptyRequest struct {
	Term  string
	Cols  uint32
	Rows  uint32
	Width uint32
	Hgt   uint32
	Modes string
}

type windowChange struct {
	Cols  uint32
	Rows  uint32
	Width uint32
	Hgt   uint32
}

var envWhitelist = []string{"LANG", "LC_*", "TZ", "TERM", "COLORTERM"}

func envAllowed(name string) bool {
	for _, w := range envWhitelist {
		if p, ok := strings.CutSuffix(w, "*"); ok {
			if strings.HasPrefix(name, p) {
				return true
			}
		} else if name == w {
			return true
		}
	}
	return false
}

type session struct {
	ch    ssh.Channel
	sconn *ssh.ServerConn
	cfg   *config
	pty   *ptyRequest
	env   []string
	proc  ptyProcess
}

func handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, sconn *ssh.ServerConn, cfg *config) {
	s := &session{ch: ch, sconn: sconn, cfg: cfg}
	started := false
	for req := range reqs {
		ok := false
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if err := ssh.Unmarshal(req.Payload, &p); err == nil && !started {
				s.pty = &p
				ok = true
			}
		case "window-change":
			var w windowChange
			if err := ssh.Unmarshal(req.Payload, &w); err == nil {
				if s.proc != nil {
					s.proc.Resize(int(w.Cols), int(w.Rows))
				} else if s.pty != nil {
					s.pty.Cols, s.pty.Rows = w.Cols, w.Rows
				}
				ok = true
			}
		case "env":
			var kv struct{ Name, Value string }
			if err := ssh.Unmarshal(req.Payload, &kv); err == nil && envAllowed(kv.Name) {
				s.env = append(s.env, kv.Name+"="+kv.Value)
				ok = true
			}
		case "shell", "exec":
			if started {
				break
			}
			command := ""
			if req.Type == "exec" {
				var c struct{ Command string }
				if err := ssh.Unmarshal(req.Payload, &c); err != nil {
					break
				}
				command = c.Command
			}
			if err := s.start(command); err != nil {
				log.Printf("start %s for %s: %v", req.Type, sconn.RemoteAddr(), err)
				fmt.Fprintf(ch.Stderr(), "failed to start: %v\r\n", err)
				break
			}
			started = true
			ok = true
		}
		req.Reply(ok, nil)
	}
	// Client closed the channel; make sure the child does not outlive it.
	if s.proc != nil {
		s.proc.Close()
	}
}

func (s *session) environ() []string {
	env := os.Environ()
	env = append(env, s.env...)
	host, port, _ := net.SplitHostPort(s.sconn.RemoteAddr().String())
	env = append(env,
		fmt.Sprintf("SSH_CLIENT=%s %s %d", host, port, s.cfg.port),
		"SSH_USER="+s.sconn.User(),
	)
	if s.pty != nil && s.pty.Term != "" {
		env = append(env, "TERM="+s.pty.Term)
	}
	return env
}

func workDir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return ""
}

func (s *session) start(command string) error {
	log.Printf("%s: user=%q pty=%v command=%q", s.sconn.RemoteAddr(), s.sconn.User(), s.pty != nil, command)
	if s.pty != nil {
		return s.startPTY(command)
	}
	return s.startPipes(command)
}

func (s *session) startPTY(command string) error {
	cols, rows := int(s.pty.Cols), int(s.pty.Rows)
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	proc, err := startPTY(s.cfg.shell, command, s.environ(), workDir(), cols, rows)
	if err != nil {
		return err
	}
	s.proc = proc

	outDone := make(chan struct{})
	go func() {
		io.Copy(s.ch, proc)
		close(outDone)
	}()
	go io.Copy(proc, s.ch)

	go func() {
		code, err := proc.Wait()
		if err != nil {
			log.Printf("wait: %v", err)
		}
		finishPTY(proc, outDone)
		s.exit(code)
	}()
	return nil
}

func (s *session) startPipes(command string) error {
	cmd := newCommand(s.cfg.shell, command)
	cmd.Env = s.environ()
	cmd.Dir = workDir()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = s.ch
	cmd.Stderr = s.ch.Stderr()
	if err := cmd.Start(); err != nil {
		return err
	}
	s.proc = &pipeProc{cmd: cmd}
	go func() {
		io.Copy(stdin, s.ch)
		stdin.Close()
	}()
	go func() {
		code := 0
		if err := cmd.Wait(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				code = 255
			}
		}
		s.exit(code)
	}()
	return nil
}

func (s *session) exit(code int) {
	status := struct{ Status uint32 }{uint32(code)}
	s.ch.SendRequest("exit-status", false, ssh.Marshal(&status))
	s.ch.CloseWrite()
	s.ch.Close()
}

// pipeProc adapts a non-PTY command so the session can kill it on disconnect.
type pipeProc struct {
	cmd *exec.Cmd
}

func (p *pipeProc) Read([]byte) (int, error)    { return 0, io.EOF }
func (p *pipeProc) Write(b []byte) (int, error) { return len(b), nil }
func (p *pipeProc) Resize(int, int) error       { return nil }
func (p *pipeProc) Wait() (int, error)          { return 0, nil }
func (p *pipeProc) Close() error {
	// Errors when the process already exited are expected and ignored.
	p.cmd.Process.Kill()
	return nil
}
