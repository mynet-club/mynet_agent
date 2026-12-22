package mynet

import (
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// A service must resolve Documents and connect SMB in the interactive session.
func desktopToken() (windows.Token, error) {
	if !strings.Contains(strings.ToLower(os.Getenv("USERPROFILE")), "systemprofile") {
		return 0, nil
	}
	var token windows.Token
	err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &token)
	return token, err
}

func windowsDesktop() (shareDesktopUser, error) {
	token, err := desktopToken()
	if err != nil {
		return shareDesktopUser{}, err
	}
	if token != 0 {
		defer token.Close()
	}
	home, err := token.KnownFolderPath(windows.FOLDERID_Profile, 0)
	if err != nil {
		return shareDesktopUser{}, err
	}
	docs, err := token.KnownFolderPath(windows.FOLDERID_Documents, 0)
	if err != nil {
		return shareDesktopUser{}, err
	}
	return shareDesktopUser{HomeDir: home, Documents: docs}, nil
}

func prepareDesktopCommand(cmd *exec.Cmd) (func(), error) {
	token, err := desktopToken()
	if err != nil {
		return nil, err
	}
	if token == 0 {
		return func() {}, nil
	}
	env, err := token.Environ(false)
	if err != nil {
		token.Close()
		return nil, err
	}
	cmd.Env = append(env, cmd.Env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token), HideWindow: true}
	return func() { token.Close() }, nil
}
