package chat

import (
 "context"
 "net"
 "testing"
 "time"
)
func TestCompactEndpoint(t *testing.T){
 room,err:=makeRoom("");if err!=nil{t.Fatal(err)}
 _,hash,err:=roomCertificate();if err!=nil{t.Fatal(err)}
 e:=endpoint{local:net.ParseIP("192.168.1.23"),public:net.ParseIP("203.0.113.20"),port:8788,fingerprint:hash}
 v,err:=encodeEndpoint(room,e);if err!=nil{t.Fatal(err)}
 if len(v)>128{t.Fatal("directory record too large",len(v))}
 got,err:=decodeEndpoint(room,v);if err!=nil{t.Fatal(err)}
 if !got.local.Equal(e.local)||!got.public.Equal(e.public)||got.port!=e.port||got.fingerprint!=hash{t.Fatalf("bad endpoint: %+v",got)}
 wrong,err:=makeRoom("");if err!=nil{t.Fatal(err)}
 if _,err=decodeEndpoint(wrong,v);err==nil{t.Fatal("wrong room decrypted endpoint")}
}
func TestDirectSignaling(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 room,err:=makeRoom("");if err!=nil{t.Fatal(err)}
 cert,hash,err:=roomCertificate();if err!=nil{t.Fatal(err)}
 ln,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)};defer ln.Close()
 ip:=net.ParseIP("127.0.0.1")
 e:=endpoint{local:ip,public:ip,port:ln.Addr().(*net.TCPAddr).Port,fingerprint:hash}
 result:=make(chan error,1)
 go func(){
  conn,err:=acceptPeer(ctx,ln,cert,room);if err!=nil{result<-err;return};defer conn.Close()
  err=writeFrame(conn,offerEnvelope{SDP:"offer"})
  if err==nil{var answer string;err=readFrame(conn,&answer);if err==nil&&answer!="answer"{t.Errorf("bad answer %q",answer)}}
  result<-err
 }()
 wrong,err:=makeRoom("");if err!=nil{t.Fatal(err)}
 if conn,err:=dialPeer(ctx,e,wrong);err==nil{conn.Close();t.Fatal("wrong room authenticated")}
 conn,err:=dialPeer(ctx,e,room);if err!=nil{t.Fatal(err)};defer conn.Close()
 var offer offerEnvelope
 if err=readFrame(conn,&offer);err!=nil||offer.SDP!="offer"{t.Fatalf("bad offer: %+v, %v",offer,err)}
 if err=writeFrame(conn,"answer");err!=nil{t.Fatal(err)}
 if err=<-result;err!=nil{t.Fatal(err)}
}
