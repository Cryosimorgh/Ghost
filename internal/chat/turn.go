package chat

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "fmt"
 "net"
 "os"
 "strconv"
 "strings"
 "sync"

 "github.com/pion/stun/v4"
 pionturn "github.com/pion/turn/v5"
 "github.com/pion/webrtc/v4"
)

const turnPort=3478
const relayMin=49160
const relayMax=49179
const turnRealm="ghost-room"

type relayCredentials struct {
 URLs []string
 Username string
 Password string
}
func(r relayCredentials)ice()webrtc.ICEServer{
 return webrtc.ICEServer{URLs:r.URLs,Username:r.Username,Credential:r.Password,CredentialType:webrtc.ICECredentialTypePassword}
}
func(r relayCredentials)validate()error{
 if len(r.URLs)<1||len(r.URLs)>4||len(r.Username)<8||len(r.Password)<24{return errors.New("invalid relay credentials")}
 for _,u:=range r.URLs{if !strings.HasPrefix(u,"turn:"){return errors.New("invalid TURN URL")}}
 return nil
}

type hostTURN struct{
 local,remote relayCredentials
 server *pionturn.Server
 once sync.Once
}

func(t *hostTURN)Close(){t.once.Do(func(){_ = t.server.Close()})}
func randomHex(n int)(string,error){b:=make([]byte,n);_,err:=rand.Read(b);return hex.EncodeToString(b),err}

// UDP relay allocations are constrained to the advertised firewall range.
// TURN clients may use UDP or TCP transport, but arbitrary TCP relaying is disabled.
type boundedRelay struct{ *pionturn.RelayAddressGeneratorPortRange }
func(r *boundedRelay)AllocatePacketConn(c pionturn.AllocateListenerConfig)(net.PacketConn,net.Addr,error){
 if c.RequestedPort!=0&&(c.RequestedPort<relayMin||c.RequestedPort>relayMax){return nil,nil,errors.New("relay port outside allowed range")}
 return r.RelayAddressGeneratorPortRange.AllocatePacketConn(c)
}
func(r *boundedRelay)AllocateListener(pionturn.AllocateListenerConfig)(net.Listener,net.Addr,error){
 return nil,nil,errors.New("TCP relay allocations disabled")
}
func(r *boundedRelay)AllocateConn(pionturn.AllocateConnConfig)(net.Conn,error){
 return nil,errors.New("TCP relay allocations disabled")
}

func relayPermission(local,public,peer net.IP)bool{
 ip:=peer.To4()
 if ip==nil{return false}
 // The hosting interface is needed for the host's own ICE checks. Do not
 // expose the rest of its private network to clients.
 if ip.Equal(local)||ip.Equal(public){return true}
 if !ip.IsGlobalUnicast()||ip.IsPrivate()||ip.IsLoopback()||ip.IsLinkLocalUnicast(){return false}
 // Additional non-public, shared, benchmarking and special-use IPv4 ranges.
 if ip[0]==0||ip[0]>=224||
  (ip[0]==100&&ip[1]>=64&&ip[1]<=127)||
  (ip[0]==198&&(ip[1]==18||ip[1]==19))||
  (ip[0]==192&&ip[1]==0&&ip[2]==0){return false}
 return true
}

func publicAddress(ctx context.Context,stunURLs string)(net.IP,net.IP,error){
 override:=strings.TrimSpace(os.Getenv("GHOST_TURN_PUBLIC_IP"))
 // Route discovery uses the STUN destination, not a guessed interface.
 server:=""
 for _,u:=range strings.Split(stunURLs,","){
  if strings.HasPrefix(u,"stun:"){server=strings.TrimPrefix(u,"stun:");break}
 }
 if server==""{
  if override==""{return nil,nil,errors.New("no STUN endpoint or explicit public relay IP")}
  server=net.JoinHostPort(override,"3478")
 }
 conn,err:=(&net.Dialer{}).DialContext(ctx,"udp4",server);if err!=nil{return nil,nil,err}
 local:=conn.LocalAddr().(*net.UDPAddr).IP
 conn.Close()
 if override!=""{
  ip:=net.ParseIP(override).To4();if ip==nil{return nil,nil,errors.New("relay public address must be IPv4")}
  return local,ip,nil
 }
 wire,err:=(&net.Dialer{}).DialContext(ctx,"udp4",server);if err!=nil{return nil,nil,err}
 client,err:=stun.NewClient(wire);if err!=nil{wire.Close();return nil,nil,err}
 defer client.Close()
 stop:=context.AfterFunc(ctx,func(){_ = wire.Close()});defer stop()
 var mapped stun.XORMappedAddress
 var responseErr error
 err=client.Do(stun.MustBuild(stun.TransactionID,stun.BindingRequest),func(e stun.Event){
  if e.Error!=nil{responseErr=e.Error;return}
  responseErr=mapped.GetFrom(e.Message)
 })
 if err!=nil{return nil,nil,err};if responseErr!=nil{return nil,nil,responseErr}
 if mapped.IP.To4()==nil{return nil,nil,errors.New("STUN returned no IPv4 mapping")}
 return local,mapped.IP.To4(),nil
}
func relayURLs(ip string,port int)[]string{
 address:=net.JoinHostPort(ip,strconv.Itoa(port))
 return []string{"turn:"+address+"?transport=udp","turn:"+address+"?transport=tcp"}
}

// The room's relay is part of Ghost's worker process. No external service,
// container, executable or installation is needed.
func startHostTURN(ctx context.Context, stunURLs string)(*hostTURN,error){
 mode:=strings.ToLower(strings.TrimSpace(os.Getenv("GHOST_TURN_MODE")))
 switch mode{
 case "off":return nil,nil
 case "", "auto", "embedded":
 default:return nil,errors.New("GHOST_TURN_MODE must be auto, embedded or off")
 }
 local,public,err:=publicAddress(ctx,stunURLs)
 if err!=nil{return nil,fmt.Errorf("TURN public IP discovery: %w",err)}
 return listenHostTURN(ctx,local,public,turnPort)
}

func listenHostTURN(ctx context.Context,local,public net.IP,port int)(*hostTURN,error){
 if err:=ctx.Err();err!=nil{return nil,err}
 if local.To4()==nil||public.To4()==nil{return nil,errors.New("host TURN currently requires IPv4")}
 user,err:=randomHex(12);if err!=nil{return nil,err}
 password,err:=randomHex(24);if err!=nil{return nil,err}
 address:=net.JoinHostPort(local.String(),strconv.Itoa(port))
 udp,err:=net.ListenPacket("udp4",address)
 if err!=nil{return nil,fmt.Errorf("TURN UDP listener: %w",err)}
 port=udp.LocalAddr().(*net.UDPAddr).Port
 tcp,err:=net.Listen("tcp4",net.JoinHostPort(local.String(),strconv.Itoa(port)))
 if err!=nil{udp.Close();return nil,fmt.Errorf("TURN TCP listener: %w",err)}
 gen:=func()*boundedRelay{return &boundedRelay{&pionturn.RelayAddressGeneratorPortRange{
  RelayAddress:public,Address:local.String(),MinPort:relayMin,MaxPort:relayMax,MaxRetries:40,
 }}}
 permission:=func(_ net.Addr,ip net.IP)bool{return relayPermission(local,public,ip)}
 key:=pionturn.GenerateAuthKey(user,turnRealm,password)
 server,err:=pionturn.NewServer(pionturn.ServerConfig{
  Realm:turnRealm,
  AuthHandler:func(r *pionturn.RequestAttributes)(string,[]byte,bool){
   if r.Username!=user||r.Realm!=turnRealm{return "",nil,false}
   return user,key,true
  },
  PacketConnConfigs:[]pionturn.PacketConnConfig{{PacketConn:udp,RelayAddressGenerator:gen(),PermissionHandler:permission}},
  ListenerConfigs:[]pionturn.ListenerConfig{{Listener:tcp,RelayAddressGenerator:gen(),PermissionHandler:permission}},
 })
 if err!=nil{udp.Close();tcp.Close();return nil,err}
 return &hostTURN{
  server:server,
  local:relayCredentials{URLs:relayURLs(local.String(),port),Username:user,Password:password},
  remote:relayCredentials{URLs:relayURLs(public.String(),port),Username:user,Password:password},
 },nil
}
