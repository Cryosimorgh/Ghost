package main

import (
 "fmt"
 "os"
 "github.com/Cryosimorgh/Ghost/internal/discovery"
)

func main() {
 if err := discovery.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil { fmt.Fprintln(os.Stderr, "error:", err); os.Exit(1) }
}
