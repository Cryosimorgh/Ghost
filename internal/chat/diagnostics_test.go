package chat

import (
 "bytes"
 "strings"
 "testing"
)
func TestCandidateDiagnostics(t *testing.T){
 sdp:="a=ice-pwd:secret\r\na=candidate:1 1 udp 1 192.168.1.1 1234 typ host\r\na=candidate:2 1 udp 2 203.0.113.4 5678 typ srflx raddr 192.168.1.1 rport 1234\r\na=candidate:3 1 udp 1 abc.local 1234 typ host\r\n"
 var b bytes.Buffer
 c:=reportCandidates(&b,nil,"local",sdp)
 if c.Host!=2||c.Srflx!=1||c.MDNS!=1||c.IPv4!=2||c.UDP!=3{t.Fatalf("bad summary: %+v",c)}
 if strings.Contains(b.String(),"secret"){t.Fatal("credential logged")}
}
