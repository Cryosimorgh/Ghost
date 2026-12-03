package main
import("fmt";"os";"github.com/Cryosimorgh/Ghost/internal/server")
func main(){if err:=server.Run(os.Args[1:]);err!=nil{fmt.Fprintln(os.Stderr,"error:",err);os.Exit(1)}}
