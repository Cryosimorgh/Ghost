// Package worker starts an embedded chat subprocess using the current executable.
// Process isolation keeps existing cancellation behavior without companion files.
package worker

import (
 "fmt"
 "os"
 "os/exec"
 "github.com/Cryosimorgh/Ghost/internal/chat"
)

const flag = "--internal-chat-worker"

func Dispatch() {
 if len(os.Args) < 2 || os.Args[1] != flag { return }
 if err := chat.Run(os.Args[2:]); err != nil { fmt.Fprintln(os.Stderr,"error:",err); os.Exit(1) }
 os.Exit(0)
}

func Command(args ...string) (*exec.Cmd,error) {
 executable,err := os.Executable()
 if err != nil { return nil,err }
 return exec.Command(executable, append([]string{flag},args...)...),nil
}
