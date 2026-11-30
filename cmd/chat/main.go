package main

import (
 "fmt"
 "os"
 "github.com/Cryosimorgh/Ghost/internal/chat"
)

func main() {
 if err := chat.Run(os.Args[1:]); err != nil { fmt.Fprintln(os.Stderr, "error:", err); os.Exit(1) }
}
