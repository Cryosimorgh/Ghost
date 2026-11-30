//go:build windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func prepareOutput()(func(),error){
	h:=windows.Handle(os.Stdout.Fd())
	var old uint32
	if err:=windows.GetConsoleMode(h,&old);err!=nil{return nil,err}
	if err:=windows.SetConsoleMode(h,old|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING);err!=nil{return nil,err}
	return func(){_ = windows.SetConsoleMode(h,old)},nil
}
func configureProcess(cmd *exec.Cmd){
	cmd.SysProcAttr=&syscall.SysProcAttr{HideWindow:true,CreationFlags:0x08000000}
}
func killProcess(cmd *exec.Cmd){if cmd.Process!=nil{_ = cmd.Process.Kill()}}
func nativeCopy(s string)error{
	cmd:=exec.Command("clip.exe")
	cmd.Stdin=strings.NewReader(s)
	configureProcess(cmd)
	return cmd.Run()
}
func watchSignals(ch chan os.Signal){signal.Notify(ch,os.Interrupt)}
