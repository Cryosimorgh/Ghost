package chat

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"github.com/pion/webrtc/v4"
)

type memoryStore struct { values map[string]string; limit int }
func (s *memoryStore) set(k,v string) error {
	if len(v)>s.limit {return errors.New("value too long")}
	s.values[k]=v;return nil
}
func (s *memoryStore) get(k string)(string,bool,error){v,ok:=s.values[k];return v,ok,nil}
func (s *memoryStore) remove(k string)error{delete(s.values,k);return nil}

func TestSignalRoundTrip(t *testing.T){
	room,err:=makeRoom("");if err!=nil{t.Fatal(err)}
	for _,limit:=range []int{10000,128}{
		store:=&memoryStore{map[string]string{},limit}
		sdp:=strings.Repeat("v=0\r\na=candidate:123 udp 192.168.1.2\r\n",20)
		keys,err:=publishSignal(store,room,"o",sdp);if err!=nil{t.Fatal(err)}
		got,found,err:=readSignal(store,room,"o");if err!=nil||!found||got!=sdp{t.Fatalf("round trip failed: %v",err)}
		if limit==128 && len(keys)<2{t.Fatal("chunk fallback not exercised")}
		other,err:=makeRoom("");if err!=nil{t.Fatal(err)}
		sealed,err:=room.seal("o",sdp);if err!=nil{t.Fatal(err)}
		if _,err:=other.open("o",sealed);err==nil{t.Fatal("wrong secret accepted")}
		if _,err:=room.open("a",sealed);err==nil{t.Fatal("wrong role accepted")}
	}
}

func TestWebRTCDataChannel(t *testing.T){
	ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
	a,err:=newPeer("");if err!=nil{t.Fatal(err)};defer a.Close()
	b,err:=newPeer("");if err!=nil{t.Fatal(err)};defer b.Close()
	received:=make(chan string,2)
	b.OnDataChannel(func(dc *webrtc.DataChannel){
		dc.OnMessage(func(m webrtc.DataChannelMessage){received<-string(m.Data);_ = dc.SendText("pong")})
	})
	dc,err:=a.CreateDataChannel("ghost-chat-v1",nil);if err!=nil{t.Fatal(err)}
	dc.OnOpen(func(){_ = dc.SendText("ping")})
	dc.OnMessage(func(m webrtc.DataChannelMessage){received<-string(m.Data)})
	offer,err:=a.CreateOffer(nil);if err!=nil{t.Fatal(err)}
	sdp,err:=gather(ctx,a,offer);if err!=nil{t.Fatal(err)}
	if err=b.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeOffer,SDP:sdp});err!=nil{t.Fatal(err)}
	answer,err:=b.CreateAnswer(nil);if err!=nil{t.Fatal(err)}
	sdp,err=gather(ctx,b,answer);if err!=nil{t.Fatal(err)}
	if err=a.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeAnswer,SDP:sdp});err!=nil{t.Fatal(err)}
	for _,want:=range []string{"ping","pong"}{
		select{case got:=<-received:if got!=want{t.Fatalf("got %q want %q",got,want)}
		case <-ctx.Done():t.Fatal("WebRTC data transfer timeout")}
	}
}
