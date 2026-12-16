//go:build windows

package main

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/UserExistsError/conpty"
)

func defaultShell() string {
	return "powershell.exe"
}

// commandLine builds a raw Windows command line. The client's command is
// passed through verbatim, as Windows OpenSSH does.
func commandLine(shell, command string) string {
	line := syscall.EscapeArg(shell)
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(shell)), ".exe")
	isPS := name == "powershell" || name == "pwsh"
	if command == "" {
		if isPS {
			line += " -NoLogo"
		}
		return line
	}
	switch {
	case name == "cmd":
		return line + " /c " + command
	case isPS:
		return line + " -NoProfile -Command " + command
	default:
		return line + " -c " + syscall.EscapeArg(command)
	}
}

func newCommand(shell, command string) *exec.Cmd {
	cmd := exec.Command(shell)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: commandLine(shell, command)}
	return cmd
}

type winPTY struct {
	*conpty.ConPty
	closeOnce sync.Once
}

func startPTY(shell, command string, env []string, dir string, cols, rows int) (ptyProcess, error) {
	if !conpty.IsConPtyAvailable() {
		return nil, errors.New("ConPTY is not available (requires Windows 10 1809+)")
	}
	opts := []conpty.ConPtyOption{conpty.ConPtyDimensions(cols, rows), conpty.ConPtyEnv(env)}
	if dir != "" {
		opts = append(opts, conpty.ConPtyWorkDir(dir))
	}
	c, err := conpty.Start(commandLine(shell, command), opts...)
	if err != nil {
		return nil, err
	}
	return &winPTY{ConPty: c}, nil
}

func (w *winPTY) Wait() (int, error) {
	code, err := w.ConPty.Wait(context.Background())
	return int(code), err
}

func (w *winPTY) Close() error {
	var err error
	w.closeOnce.Do(func() { err = w.ConPty.Close() })
	return err
}

// finishPTY releases the pseudo console after the child exits. The output
// pipe only reaches EOF once the console is closed, so close first and then
// wait (bounded) for the output copier to flush the remaining bytes.
func finishPTY(p ptyProcess, outDone <-chan struct{}) {
	go p.Close()
	select {
	case <-outDone:
	case <-time.After(3 * time.Second):
	}
}
