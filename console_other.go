//go:build !windows

package main

import (
	"os"
	"os/exec"
)

func enableConsole(*os.File) bool { return true }

func hideWindow(*exec.Cmd) {}
