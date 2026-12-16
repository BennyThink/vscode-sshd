//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"
)

func defaultShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

func newCommand(shell, command string) *exec.Cmd {
	if command == "" {
		return exec.Command(shell)
	}
	return exec.Command(shell, "-c", command)
}

type unixPTY struct {
	*os.File
	cmd       *exec.Cmd
	closeOnce sync.Once
}

func startPTY(shell, command string, env []string, dir string, cols, rows int) (ptyProcess, error) {
	cmd := newCommand(shell, command)
	cmd.Env = env
	cmd.Dir = dir
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	return &unixPTY{File: f, cmd: cmd}, nil
}

func (u *unixPTY) Resize(cols, rows int) error {
	return pty.Setsize(u.File, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

func (u *unixPTY) Wait() (int, error) {
	err := u.cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

func (u *unixPTY) Close() error {
	u.closeOnce.Do(func() {
		u.cmd.Process.Kill()
		u.File.Close()
	})
	return nil
}

func finishPTY(p ptyProcess, outDone <-chan struct{}) {
	select {
	case <-outDone:
	case <-time.After(3 * time.Second):
	}
	p.Close()
}
