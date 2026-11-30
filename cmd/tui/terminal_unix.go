//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func prepareOutput()(func(),error){return func(){},nil}
func configureProcess(cmd *exec.Cmd){cmd.SysProcAttr=&syscall.SysProcAttr{Setpgid:true}}
func killProcess(cmd *exec.Cmd){if cmd.Process!=nil{_ = syscall.Kill(-cmd.Process.Pid,syscall.SIGKILL)}}
func nativeCopy(string)error{return errors.New("use terminal clipboard")}
func watchSignals(ch chan os.Signal){signal.Notify(ch,os.Interrupt,syscall.SIGTERM)}
