package chat

import (
	"context"
	"testing"
	"time"
	"github.com/pion/webrtc/v4"
)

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
