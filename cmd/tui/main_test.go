package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestDiscoveryArgs(t *testing.T){
	t.Setenv("GHOST_DISCOVERY_HOST","127.0.0.1")
	t.Setenv("GHOST_DISCOVERY_PORT","8098")
	t.Setenv("GHOST_DISCOVERY_PLAIN","true")
	want:=[]string{"-host","127.0.0.1","-port","8098","-timeout","10s","-wait","2m","-plain"}
	if got:=discoveryArgs();!reflect.DeepEqual(got,want){t.Fatalf("got %v want %v",got,want)}
	t.Setenv("GHOST_DISCOVERY_PLAIN","false")
	if got:=discoveryArgs();!reflect.DeepEqual(got,want[:len(want)-1]){t.Fatalf("unexpected plain mode: %v",got)}
}
func TestWebRTCRoomAndFocus(t *testing.T){
	a:=application{focus:fRoom}
	for _,r:=range "rtc-0123456789abcdef0123456789abcdef"{a.handleKey(r)}
	if len(a.room)!=36{t.Fatalf("room: %q",a.room)}
	a.handleKey(9)
	if a.focus!=fHost{t.Fatal("Tab did not focus Host")}
	a.handleKey(9)
	if a.focus!=fJoin{t.Fatal("Tab did not focus Join")}
	a.handleKey(keyPrev)
	if a.focus!=fHost{t.Fatal("Shift+Tab did not return to Host")}
	a.active=&session{outbox:make(chan string,1)}
	a.handleEvent(event{line:"Connected directly. WebRTC DataChannel encrypted."})
	if !a.connected||a.focus!=fInput{t.Fatal("channel open not reflected in TUI")}
	for _,r:=range "hello"{a.handleKey(r)}
	a.handleKey('\n')
	select{case value:=<-a.active.outbox:if value!="hello"{t.Fatal(value)};default:t.Fatal("message not queued")}
	a.handleEvent(event{line:"Peer: \"world\""})
	if a.log[len(a.log)-1]!="Peer: world"{t.Fatal(a.log)}
	a.handleEvent(event{done:true})
	if a.active!=nil||a.connected{t.Fatal("disconnect state not reset")}
}
func TestPeerTextCannotEmitTerminalControls(t *testing.T){
	a:=application{}
	a.handleEvent(event{line:"Peer: \"\\x1b]52;c;bad\\a\""})
	if strings.ContainsAny(strings.Join(a.log,""),"\x1b\a"){t.Fatal("unsafe terminal output")}
}
