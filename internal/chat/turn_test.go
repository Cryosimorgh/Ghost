package chat
import(
 "context"
 "net"
 "testing"
 "time"
 "github.com/pion/webrtc/v4"
)
func TestHostEmbeddedRelay(t *testing.T){
 conn,err:=net.Dial("udp4","192.0.2.1:3478")
 if err!=nil{t.Fatal(err)}
 ip:=conn.LocalAddr().(*net.UDPAddr).IP
 conn.Close()
 t.Setenv("GHOST_ICE_RELAY_ONLY","1")
 ctx,cancel:=context.WithTimeout(context.Background(),50*time.Second);defer cancel()
 relay,err:=listenHostTURN(ctx,ip,ip,0);if err!=nil{t.Fatal(err)};defer relay.Close()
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

func TestRelayPermission(t *testing.T){
 local,public:=net.ParseIP("192.168.1.20"),net.ParseIP("203.0.113.42")
 for _,tc:=range []struct{ip string;want bool}{
  {"192.168.1.20",true},{"203.0.113.42",true},{"8.8.8.8",true},
  {"127.0.0.1",false},{"192.168.1.1",false},{"169.254.169.254",false},
  {"100.64.1.1",false},{"198.18.0.1",false},{"::1",false},{"224.0.0.1",false},
 }{
  if got:=relayPermission(local,public,net.ParseIP(tc.ip));got!=tc.want{t.Errorf("permission %s: got %v",tc.ip,got)}
 }
}
func TestEmbeddedTURNClose(t *testing.T){
 ip:=net.ParseIP("127.0.0.1")
 relay,err:=listenHostTURN(context.Background(),ip,ip,0);if err!=nil{t.Fatal(err)}
 address:=relay.local.URLs[0][len("turn:"):]
 for i,c:=range address{if c=='?'{address=address[:i];break}}
 relay.Close()
 relay.Close()
 udp,err:=net.ListenPacket("udp4",address);if err!=nil{t.Fatal("UDP listener not released:",err)};defer udp.Close()
 tcp,err:=net.Listen("tcp4",address);if err!=nil{t.Fatal("TCP listener not released:",err)};defer tcp.Close()
}
