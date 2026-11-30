package chat

import (
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "encoding/base64"
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math/big"
 "net"
 "os"
 "strconv"
 "time"
)

const signalPort=8788
const maxFrame=64*1024
const endpointVersion=2

// Only the host's IPv4 endpoints, TCP port and ephemeral TLS certificate hash
// go to the directory. The encrypted record fits the 128-byte value limit.
type endpoint struct {
 local,public net.IP
 port int
 fingerprint [32]byte
}

func encodeEndpoint(room roomSecret,e endpoint)(string,error){
 if e.local.To4()==nil||e.public.To4()==nil||e.port<1||e.port>65535{return "",errors.New("invalid bootstrap endpoint")}
 raw:=make([]byte,43)
 raw[0]=endpointVersion
 copy(raw[1:5],e.local.To4())
 copy(raw[5:9],e.public.To4())
 binary.BigEndian.PutUint16(raw[9:11],uint16(e.port))
 copy(raw[11:],e.fingerprint[:])
 a,err:=room.aead();if err!=nil{return "",err}
 nonce:=make([]byte,a.NonceSize())
 if _,err=rand.Read(nonce);err!=nil{return "",err}
 return base64.RawURLEncoding.EncodeToString(a.Seal(nonce,nonce,raw,[]byte("ghost-endpoint-v2"))),nil
}
func decodeEndpoint(room roomSecret,value string)(endpoint,error){
 var e endpoint
 if len(value)>128{return e,errors.New("incompatible room record")}
 b,err:=base64.RawURLEncoding.DecodeString(value);if err!=nil{return e,errors.New("incompatible room record")}
 a,err:=room.aead();if err!=nil{return e,err}
 if len(b)!=43+a.NonceSize()+a.Overhead(){return e,errors.New("incompatible room record; update both peers")}
 raw,err:=a.Open(nil,b[:a.NonceSize()],b[a.NonceSize():],[]byte("ghost-endpoint-v2"))
 if err!=nil{return e,errors.New("room endpoint authentication failed")}
 if raw[0]!=endpointVersion{return e,errors.New("incompatible room version")}
 e.local=net.IP(append([]byte(nil),raw[1:5]...))
 e.public=net.IP(append([]byte(nil),raw[5:9]...))
 e.port=int(binary.BigEndian.Uint16(raw[9:11]))
 copy(e.fingerprint[:],raw[11:])
 if e.port==0||e.local.IsUnspecified()||e.public.IsUnspecified(){return endpoint{},errors.New("invalid bootstrap endpoint")}
 return e,nil
}
func (e endpoint) addresses()[]string{
 a:=net.JoinHostPort(e.local.String(),strconv.Itoa(e.port))
 b:=net.JoinHostPort(e.public.String(),strconv.Itoa(e.port))
 if a==b{return []string{a}}
 return []string{a,b}
}

// Generate a room-scoped certificate, authenticated by its fingerprint in
// the encrypted endpoint record. No system trust-store changes are required.
func roomCertificate()(tls.Certificate,[32]byte,error){
 var fingerprint [32]byte
 key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{return tls.Certificate{},fingerprint,err}
 serial,err:=rand.Int(rand.Reader,new(big.Int).Lsh(big.NewInt(1),128));if err!=nil{return tls.Certificate{},fingerprint,err}
 template:=&x509.Certificate{SerialNumber:serial,NotBefore:time.Now().Add(-time.Minute),NotAfter:time.Now().Add(24*time.Hour),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
 der,err:=x509.CreateCertificate(rand.Reader,template,template,&key.PublicKey,key);if err!=nil{return tls.Certificate{},fingerprint,err}
 return tls.Certificate{Certificate:[][]byte{der},PrivateKey:key},sha256.Sum256(der),nil
}
func roomProof(conn *tls.Conn,room roomSecret)([]byte,error){
 state:=conn.ConnectionState()
 material,err:=state.ExportKeyingMaterial("EXPORTER-Ghost-Room-v2",nil,32);if err!=nil{return nil,err}
 mac:=hmac.New(sha256.New,room.key[:]);mac.Write(material)
 return mac.Sum(nil),nil
}
func writeAll(w io.Writer,p []byte)error{
 for len(p)>0{n,err:=w.Write(p);if err!=nil{return err};if n==0{return io.ErrShortWrite};p=p[n:]}
 return nil
}
func writeFrame(w io.Writer,v any)error{
 b,err:=json.Marshal(v);if err!=nil{return err}
 if len(b)>maxFrame{return errors.New("peer signaling frame too large")}
 var size [4]byte
 binary.BigEndian.PutUint32(size[:],uint32(len(b)))
 if err=writeAll(w,size[:]);err!=nil{return err}
 return writeAll(w,b)
}
func readFrame(r io.Reader,v any)error{
 var size [4]byte
 if _,err:=io.ReadFull(r,size[:]);err!=nil{return err}
 n:=binary.BigEndian.Uint32(size[:])
 if n==0||n>maxFrame{return errors.New("invalid peer signaling frame size")}
 b:=make([]byte,n)
 if _,err:=io.ReadFull(r,b);err!=nil{return err}
 return json.Unmarshal(b,v)
}
func signalListener()(net.Listener,error){
 p:=signalPort
 if v:=os.Getenv("GHOST_SIGNAL_PORT");v!=""{
  n,err:=strconv.Atoi(v);if err!=nil||n<0||n>65535{return nil,errors.New("invalid GHOST_SIGNAL_PORT")}
  p=n
 }
 return net.Listen("tcp4",net.JoinHostPort("0.0.0.0",strconv.Itoa(p)))
}
func acceptPeer(ctx context.Context,ln net.Listener,cert tls.Certificate,room roomSecret)(*tls.Conn,error){
 stop:=context.AfterFunc(ctx,func(){_ = ln.Close()});defer stop()
 cfg:=&tls.Config{Certificates:[]tls.Certificate{cert},MinVersion:tls.VersionTLS13}
 for{
  raw,err:=ln.Accept();if err!=nil{return nil,err}
  conn:=tls.Server(raw,cfg)
  auth,cancel:=context.WithTimeout(ctx,5*time.Second)
  deadline,_:=auth.Deadline();_ = conn.SetDeadline(deadline)
  stopConn:=context.AfterFunc(auth,func(){_ = conn.Close()})
  err=conn.HandshakeContext(auth)
  if err==nil{
   want,e:=roomProof(conn,room)
   got:=make([]byte,sha256.Size)
   if e==nil{_,e=io.ReadFull(conn,got)}
   if e!=nil||!hmac.Equal(want,got){err=errors.New("invalid peer room proof")}
   if err==nil{err=writeAll(conn,[]byte{1})}
  }
  stopped:=stopConn();cancel()
  if err==nil&&stopped{
   deadline,_=ctx.Deadline();_ = conn.SetDeadline(deadline)
   return conn,nil
  }
  _=conn.Close()
  if ctx.Err()!=nil{return nil,ctx.Err()}
 }
}
func dialPeer(ctx context.Context,e endpoint,room roomSecret)(*tls.Conn,error){
 cfg:=&tls.Config{MinVersion:tls.VersionTLS13,
  // Verify the pinned certificate instead of trusting a public CA.
  InsecureSkipVerify:true,
  VerifyConnection:func(state tls.ConnectionState)error{
   if len(state.PeerCertificates)!=1{return errors.New("invalid peer certificate")}
   if sha256.Sum256(state.PeerCertificates[0].Raw)!=e.fingerprint{return errors.New("peer certificate fingerprint mismatch")}
   return nil
  },
 }
 var last error
 for _,address:=range e.addresses(){
  if ctx.Err()!=nil{return nil,ctx.Err()}
  attempt,cancel:=context.WithTimeout(ctx,5*time.Second)
  raw,err:=(&net.Dialer{}).DialContext(attempt,"tcp4",address)
  if err!=nil{last=err;cancel();continue}
  conn:=tls.Client(raw,cfg)
  deadline,_:=attempt.Deadline();_ = conn.SetDeadline(deadline)
  err=conn.HandshakeContext(attempt)
  if err==nil{
   var proof []byte
   proof,err=roomProof(conn,room)
   if err==nil{err=writeAll(conn,proof)}
   if err==nil{var ack [1]byte;_,err=io.ReadFull(conn,ack[:]);if err==nil&&ack[0]!=1{err=errors.New("peer rejected room proof")}}
  }
  cancel()
  if err==nil{
   deadline,_=ctx.Deadline();_ = conn.SetDeadline(deadline)
   return conn,nil
  }
  last=err;_ = conn.Close()
 }
 return nil,fmt.Errorf("direct host signaling TCP %d unreachable: %w (check host firewall and router forwarding)",e.port,last)
}

func localIPv4()net.IP{
 // Prefer the route-selected source, then an active non-loopback interface.
 if conn,err:=net.Dial("udp4","192.0.2.1:9");err==nil{
  ip:=conn.LocalAddr().(*net.UDPAddr).IP;conn.Close()
  if ip.To4()!=nil&&!ip.IsUnspecified(){return ip}
 }
 if interfaces,err:=net.Interfaces();err==nil{
  for _,iface:=range interfaces{
   if iface.Flags&net.FlagUp==0||iface.Flags&net.FlagLoopback!=0{continue}
   addrs,_:=iface.Addrs()
   for _,addr:=range addrs{ip,_,err:=net.ParseCIDR(addr.String());if err==nil&&ip.To4()!=nil&&!ip.IsLoopback()&&!ip.IsLinkLocalUnicast(){return ip}}
  }
 }
 return net.IPv4(127,0,0,1)
}
func bootstrapIPs(ctx context.Context,stun string)(net.IP,net.IP){
 lookup,cancel:=context.WithTimeout(ctx,6*time.Second);defer cancel()
 local,public,err:=publicAddress(lookup,stun)
 if err==nil{return local,public}
 local=localIPv4()
 fmt.Fprintln(os.Stdout,"Public IP discovery unavailable; using local IPv4 only.")
 return local,local
}
