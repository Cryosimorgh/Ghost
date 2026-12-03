package chat

import (
 "bytes"
 "net"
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

func TestDiagnosticConsole(t *testing.T){
 var b bytes.Buffer
 d:=&diagnosticLog{console:&b}
 d.printf("ICE check sent to peer")
 d.printf("password=secret")
 if !strings.Contains(b.String(),"ICE check sent to peer"){t.Fatal("diagnostic missing from console")}
 if strings.Contains(b.String(),"secret"){t.Fatal("sensitive field exposed")}
 d.close()
}

func TestUsableICEIP(t *testing.T){
 for _,s:=range []string{"169.254.247.183","fe80::1","0.0.0.0","224.0.0.1"}{if usableICEIP(net.ParseIP(s)){t.Fatalf("accepted unusable candidate %s",s)}}
 for _,s:=range []string{"192.168.1.101","172.18.0.1","93.118.107.233","2001:4860::1"}{if !usableICEIP(net.ParseIP(s)){t.Fatalf("rejected candidate %s",s)}}
}
