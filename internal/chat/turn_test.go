package chat
import(
 "context"
 "os"
 "testing"
 "time"
 "github.com/pion/webrtc/v4"
)
func TestHostCoturnRelay(t *testing.T){
 ip:=os.Getenv("GHOST_TEST_RELAY_IP");if ip==""{t.Skip("requires an installed coturn and reachable local IP")}
 t.Setenv("GHOST_TURN_MODE","native")
 t.Setenv("GHOST_TURN_PUBLIC_IP",ip)
 t.Setenv("GHOST_ICE_RELAY_ONLY","1")
 ctx,cancel:=context.WithTimeout(context.Background(),50*time.Second);defer cancel()
 relay,err:=startHostTURN(ctx,"");if err!=nil{t.Fatal(err)};defer relay.Close()
 a,err:=newPeer("",relay.local.ice());if err!=nil{t.Fatal(err)};defer a.Close()
 b,err:=newPeer("",relay.remote.ice());if err!=nil{t.Fatal(err)};defer b.Close()
 got:=make(chan string,2)
 b.OnDataChannel(func(dc *webrtc.DataChannel){
  dc.OnMessage(func(m webrtc.DataChannelMessage){got<-string(m.Data);_ = dc.SendText("pong")})
 })
 dc,err:=a.CreateDataChannel("ghost-chat-v1",nil);if err!=nil{t.Fatal(err)}
 dc.OnOpen(func(){_ = dc.SendText("ping")})
 dc.OnMessage(func(m webrtc.DataChannelMessage){got<-string(m.Data)})
 offer,err:=a.CreateOffer(nil);if err!=nil{t.Fatal(err)}
 sdp,err:=gather(ctx,a,offer);if err!=nil{t.Fatal(err)}
 if err=b.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeOffer,SDP:sdp});err!=nil{t.Fatal(err)}
 answer,err:=b.CreateAnswer(nil);if err!=nil{t.Fatal(err)}
 sdp,err=gather(ctx,b,answer);if err!=nil{t.Fatal(err)}
 if err=a.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeAnswer,SDP:sdp});err!=nil{t.Fatal(err)}
 for _,want:=range []string{"ping","pong"}{select{case v:=<-got:if v!=want{t.Fatalf("received %q, want %q",v,want)};case <-ctx.Done():t.Fatal("relay-only DataChannel timed out")}}
}
