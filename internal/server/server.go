package server

import (
 "context"
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "crypto/subtle"
 "crypto/tls"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/netip"
 "os"
 "os/signal"
 "strconv"
 "strings"
 "sync"
 "time"

 "github.com/Cryosimorgh/Ghost/internal/discovery"
 turn "github.com/pion/turn/v5"
)

const realm="ghost"
const recordTTL=5*time.Minute
const credentialTTL=2*time.Hour
const maxValue=16*1024
const maxRecords=2048

type record struct{value string; expires time.Time}
type service struct{
 mu sync.Mutex
 records map[string]record
 token string
 secret []byte
 stun,turn []string
}
func(s *service)password(user string)string{
 mac:=hmac.New(sha256.New,s.secret);mac.Write([]byte(user));return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func(s *service)auth(r *turn.RequestAttributes)(string,[]byte,bool){
 if r.Realm!=realm{return "",nil,false}
 parts:=strings.Split(r.Username,":");if len(parts)!=2||len(parts[1])!=32{return "",nil,false}
 expires,err:=strconv.ParseInt(parts[0],10,64);now:=time.Now()
 if err!=nil||expires<=now.Unix()||expires>now.Add(credentialTTL+time.Minute).Unix(){return "",nil,false}
 if _,err=hex.DecodeString(parts[1]);err!=nil{return "",nil,false}
 return r.Username,turn.GenerateAuthKey(r.Username,realm,s.password(r.Username)),true
}
func(s *service)credentials()(discovery.ICEConfig,error){
 var nonce [16]byte;if _,err:=rand.Read(nonce[:]);err!=nil{return discovery.ICEConfig{},err}
 expiry:=time.Now().Add(credentialTTL).Unix()
 user:=fmt.Sprintf("%d:%x",expiry,nonce)
 return discovery.ICEConfig{STUN:s.stun,TURN:s.turn,Username:user,Password:s.password(user),Expires:expiry},nil
}
func(s *service)operate(req discovery.Request)discovery.Reply{
 yes,no:=true,false
 fail:=func(e string)discovery.Reply{return discovery.Reply{OK:&no,Error:e}}
 if len(req.Key)<1||len(req.Key)>128{return fail("invalid key")}
 for _,r:=range req.Key{if !(r>='a'&&r<='z'||r>='A'&&r<='Z'||r>='0'&&r<='9'||r=='-'||r=='_'){return fail("invalid key")}}
 s.mu.Lock();defer s.mu.Unlock()
 now:=time.Now()
 for k,v:=range s.records{if !now.Before(v.expires){delete(s.records,k)}}
 switch req.Op{
 case "set":
  if req.Value==nil||len(*req.Value)>maxValue{return fail("value too large")}
  if _,ok:=s.records[req.Key];!ok&&len(s.records)>=maxRecords{return fail("directory capacity reached")}
  expiry:=now.Add(recordTTL);s.records[req.Key]=record{*req.Value,expiry}
  return discovery.Reply{OK:&yes,Expires:float64(expiry.Unix())}
 case "get":
  v,ok:=s.records[req.Key];if !ok{return fail("not found")}
  return discovery.Reply{OK:&yes,Value:v.value,Expires:float64(v.expires.Unix())}
 case "delete":
  _,ok:=s.records[req.Key];delete(s.records,req.Key)
  return discovery.Reply{OK:&yes,Deleted:ok}
 default:return fail("unsupported operation")
 }
}
func(s *service)handler()http.Handler{
 mux:=http.NewServeMux()
 mux.HandleFunc("GET /healthz",func(w http.ResponseWriter,r *http.Request){w.Header().Set("Content-Type","text/plain");_,_=io.WriteString(w,"ok\n")})
 mux.HandleFunc("GET /v1/ice",func(w http.ResponseWriter,r *http.Request){
  cfg,err:=s.credentials();if err!=nil{http.Error(w,"credential generation failed",500);return}
  _=json.NewEncoder(w).Encode(cfg)
 })
 mux.HandleFunc("POST /v1/discovery",func(w http.ResponseWriter,r *http.Request){
  r.Body=http.MaxBytesReader(w,r.Body,32*1024)
  dec:=json.NewDecoder(r.Body);dec.DisallowUnknownFields()
  var req discovery.Request
  if err:=dec.Decode(&req);err!=nil{http.Error(w,"invalid request",400);return}
  var extra any;if dec.Decode(&extra)!=io.EOF{http.Error(w,"invalid trailing data",400);return}
  _=json.NewEncoder(w).Encode(s.operate(req))
 })
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  w.Header().Set("Content-Type","application/json")
  if r.URL.Path!="/healthz"&&subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),[]byte("Bearer "+s.token))!=1{http.Error(w,"unauthorized",401);return}
  mux.ServeHTTP(w,r)
 })
}

// UDP relay ports are bounded. TURN client connections may be UDP, TCP, or
// TLS; relaying arbitrary TCP connections and private-network peers is denied.
type relay struct{*turn.RelayAddressGeneratorPortRange; min,max int}
func(r *relay)AllocatePacketConn(c turn.AllocateListenerConfig)(net.PacketConn,net.Addr,error){
 if c.RequestedPort!=0&&(int(c.RequestedPort)<r.min||int(c.RequestedPort)>r.max){return nil,nil,errors.New("relay port outside range")}
 return r.RelayAddressGeneratorPortRange.AllocatePacketConn(c)
}
func(r *relay)AllocateListener(turn.AllocateListenerConfig)(net.Listener,net.Addr,error){return nil,nil,errors.New("TCP relay allocations disabled")}
func(r *relay)AllocateConn(turn.AllocateConnConfig)(net.Conn,error){return nil,nil,errors.New("TCP relay allocations disabled")}
func publicIPv4(ip net.IP)bool{
 a,ok:=netip.AddrFromSlice(ip);if !ok{return false};a=a.Unmap()
 if !a.Is4()||!a.IsGlobalUnicast()||a.IsPrivate()||a.IsLoopback()||a.IsLinkLocalUnicast(){return false}
 for _,p:=range []string{"0.0.0.0/8","100.64.0.0/10","192.0.0.0/24","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","240.0.0.0/4"}{if netip.MustParsePrefix(p).Contains(a){return false}}
 return true
}

func Run(args []string)error{
 var name,ip,bind,httpsAddr,certPath,keyPath string
 var port,tlsPort,minPort,maxPort int
 fs:=flag.NewFlagSet("ghost-server",flag.ContinueOnError)
 fs.StringVar(&name,"name","","public DNS name on TLS certificate")
 fs.StringVar(&ip,"public-ip","","public IPv4 for relay allocations")
 fs.StringVar(&bind,"bind","0.0.0.0","local IPv4 bind address")
 fs.StringVar(&httpsAddr,"https",":443","HTTPS listener address")
 fs.StringVar(&certPath,"cert","","TLS full-chain PEM")
 fs.StringVar(&keyPath,"key","","TLS private key PEM")
 fs.IntVar(&port,"turn-port",3478,"STUN and TURN UDP/TCP port")
 fs.IntVar(&tlsPort,"turn-tls-port",5349,"TURN TLS TCP port")
 fs.IntVar(&minPort,"relay-min",49160,"first UDP relay port")
 fs.IntVar(&maxPort,"relay-max",49259,"last UDP relay port")
 if err:=fs.Parse(args);err!=nil{if errors.Is(err,flag.ErrHelp){return nil};return err}
 token:=os.Getenv("GHOST_SERVER_TOKEN")
 if len(token)<32||strings.ContainsAny(token," \r\n\t"){return errors.New("set GHOST_SERVER_TOKEN to a random secret of at least 32 characters")}
 public:=net.ParseIP(ip)
 if !publicIPv4(public)||net.ParseIP(bind).To4()==nil||name==""||strings.ContainsAny(name," /:@?#")||certPath==""||keyPath==""{return errors.New("provide -name, public IPv4, bind IPv4, -cert and -key")}
 if port<1||port>65535||tlsPort<1||tlsPort>65535||port==tlsPort||minPort<1024||maxPort>65535||maxPort<minPort||maxPort-minPort>9999{return errors.New("invalid TURN or relay port range")}
 cert,err:=tls.LoadX509KeyPair(certPath,keyPath);if err!=nil{return err}
 s:=&service{records:make(map[string]record),token:token,secret:make([]byte,32)}
 if _,err=rand.Read(s.secret);err!=nil{return err}
 turnAddr:=net.JoinHostPort(name,strconv.Itoa(port));tlsAddr:=net.JoinHostPort(name,strconv.Itoa(tlsPort))
 s.stun=[]string{"stun:"+turnAddr}
 s.turn=[]string{"turn:"+turnAddr+"?transport=udp","turn:"+turnAddr+"?transport=tcp","turns:"+tlsAddr+"?transport=tcp"}
 addr:=func(p int)string{return net.JoinHostPort(bind,strconv.Itoa(p))}
 udp,err:=net.ListenPacket("udp4",addr(port));if err!=nil{return err};defer udp.Close()
 tcp,err:=net.Listen("tcp4",addr(port));if err!=nil{return err};defer tcp.Close()
 tlsRaw,err:=net.Listen("tcp4",addr(tlsPort));if err!=nil{return err};defer tlsRaw.Close()
 tlsListener:=tls.NewListener(tlsRaw,&tls.Config{MinVersion:tls.VersionTLS12,Certificates:[]tls.Certificate{cert}})
 httpsRaw,err:=net.Listen("tcp",httpsAddr);if err!=nil{return err};defer httpsRaw.Close()
 generator:=func()*relay{return &relay{&turn.RelayAddressGeneratorPortRange{RelayAddress:public.To4(),Address:bind,MinPort:uint16(minPort),MaxPort:uint16(maxPort),MaxRetries:40},minPort,maxPort}}
 permission:=func(_ net.Addr,peer net.IP)bool{return publicIPv4(peer)}
 relayServer,err:=turn.NewServer(turn.ServerConfig{Realm:realm,AuthHandler:s.auth,
  PacketConnConfigs:[]turn.PacketConnConfig{{PacketConn:udp,RelayAddressGenerator:generator(),PermissionHandler:permission}},
  ListenerConfigs:[]turn.ListenerConfig{{Listener:tcp,RelayAddressGenerator:generator(),PermissionHandler:permission},{Listener:tlsListener,RelayAddressGenerator:generator(),PermissionHandler:permission}},
 })
 if err!=nil{return err};defer relayServer.Close()
 h:=&http.Server{Handler:s.handler(),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:15*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192,TLSConfig:&tls.Config{MinVersion:tls.VersionTLS12,Certificates:[]tls.Certificate{cert}}}
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt);defer stop()
 failure:=make(chan error,1)
 go func(){failure<-h.ServeTLS(httpsRaw,"","")}()
 fmt.Printf("Ghost Server HTTPS=%s STUN/TURN UDP+TCP=%d TURN TLS=%d relay UDP=%d-%d\n",httpsAddr,port,tlsPort,minPort,maxPort)
 select{case err=<-failure:if !errors.Is(err,http.ErrServerClosed){return err};case <-ctx.Done():}
 shutdown,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 return h.Shutdown(shutdown)
}
