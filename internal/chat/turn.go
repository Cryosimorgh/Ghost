package chat

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "net"
 "os"
 "os/exec"
 "runtime"
 "strconv"
 "strings"
 "sync"
 "time"

 "github.com/pion/stun/v4"
 "github.com/pion/webrtc/v4"
)

const turnPort=3478
const relayMin=49160
const relayMax=49179
const coturnImage="coturn/coturn:4.7.0"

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
 cmd *exec.Cmd
 done chan struct{}
 cleanup func()
 once sync.Once
}
func(t *hostTURN)Close(){t.once.Do(func(){
 if t.cleanup!=nil{t.cleanup()}
 if t.cmd!=nil && t.cmd.Process!=nil{_ = t.cmd.Process.Kill()}
 select{case <-t.done:case <-time.After(2*time.Second):}
})}
func randomHex(n int)(string,error){b:=make([]byte,n);_,err:=rand.Read(b);return hex.EncodeToString(b),err}

func publicAddress(stunURLs string)(net.IP,net.IP,error){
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
 addr,err:=net.ResolveUDPAddr("udp4",server);if err!=nil{return nil,nil,err}
 conn,err:=net.DialUDP("udp4",nil,addr);if err!=nil{return nil,nil,err}
 local:=conn.LocalAddr().(*net.UDPAddr).IP
 conn.Close()
 if override!=""{
  ip:=net.ParseIP(override).To4();if ip==nil{return nil,nil,errors.New("relay public address must be IPv4")}
  return local,ip,nil
 }
 client,err:=stun.Dial("udp4",server);if err!=nil{return nil,nil,err}
 defer client.Close()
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
func relayURLs(ip string)[]string{
 address:=net.JoinHostPort(ip,strconv.Itoa(turnPort))
 return []string{"turn:"+address+"?transport=udp","turn:"+address+"?transport=tcp"}
}
func startHostTURN(ctx context.Context, stunURLs string)(*hostTURN,error){
 mode:=strings.ToLower(strings.TrimSpace(os.Getenv("GHOST_TURN_MODE")))
 if mode=="off"{return nil,nil}
 binary,nativeErr:=exec.LookPath("turnserver")
 docker,dockerErr:=exec.LookPath("docker")
 if mode==""||mode=="auto"{
  if nativeErr==nil&&runtime.GOOS!="windows"{mode="native"}else if dockerErr==nil{mode="docker"}else{return nil,errors.New("install coturn or Docker on the host")}
 }
 if mode!="native"&&mode!="docker"{return nil,errors.New("GHOST_TURN_MODE must be auto, native, docker or off")}
 if mode=="native"&&nativeErr!=nil{return nil,nativeErr}
 if mode=="docker"&&dockerErr!=nil{return nil,dockerErr}
 local,public,err:=publicAddress(stunURLs);if err!=nil{return nil,fmt.Errorf("TURN public IP discovery: %w",err)}
 user,err:=randomHex(12);if err!=nil{return nil,err}
 password,err:=randomHex(24);if err!=nil{return nil,err}
 t:=&hostTURN{done:make(chan struct{}),local:relayCredentials{URLs:relayURLs(local.String()),Username:user,Password:password},remote:relayCredentials{URLs:relayURLs(public.String()),Username:user,Password:password}}
 // Per-room long-term credentials, narrow port range and allocation limits.
 // Reject relay targets in private networks except the hosting interface.
 options:=[]string{"-n","--listening-port=3478","--min-port=49160","--max-port=49179","--realm=ghost-room","--lt-cred-mech","--user="+user+":"+password,"--no-cli","--no-tls","--no-dtls","--no-tcp-relay","--no-multicast-peers","--user-quota=4","--total-quota=8","--max-bps=262144","--denied-peer-ip=0.0.0.0-0.255.255.255","--denied-peer-ip=10.0.0.0-10.255.255.255","--denied-peer-ip=127.0.0.0-127.255.255.255","--denied-peer-ip=169.254.0.0-169.254.255.255","--denied-peer-ip=172.16.0.0-172.31.255.255","--denied-peer-ip=192.168.0.0-192.168.255.255","--denied-peer-ip=100.64.0.0-100.127.255.255","--denied-peer-ip=::1-::1","--denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff","--denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff","--allowed-peer-ip="+local.String()}
 if mode=="native"{
  options=append(options,"--listening-ip="+local.String(),"--relay-ip="+local.String())
  if !public.Equal(local){options=append(options,"--external-ip="+public.String()+"/"+local.String())}
  // Keep credentials out of command line/process listings on native hosts.
  f,err:=os.CreateTemp("","ghost-turn-*.conf");if err!=nil{return nil,err}
  name:=f.Name()
  for _,v:=range append(options[1:], "--pidfile="+name+".pid","--log-file=stdout"){if _,err=fmt.Fprintln(f,strings.TrimPrefix(v,"--"));err!=nil{f.Close();os.Remove(name);return nil,err}}
  if err=f.Close();err!=nil{os.Remove(name);return nil,err}
  t.cleanup=func(){_ = os.Remove(name);_ = os.Remove(name+".pid")}
  t.cmd=exec.Command(binary,"-c",name)
 }else{
  // Docker Desktop on Windows/macOS, or Docker Engine on Linux.
  // Bind the fixed relay range one-to-one; external mapping must preserve ports.
  name:="ghost-turn-"+user
  args:=[]string{"run","--rm","--name",name,"--pull=never","-p","3478:3478/tcp","-p","3478:3478/udp","-p","49160-49179:49160-49179/udp",coturnImage}
  options=append(options,"--external-ip="+public.String())
  args=append(args,options...)
  t.cmd=exec.Command(docker,args...)
  t.cleanup=func(){c,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();_ = exec.CommandContext(c,docker,"rm","-f",name).Run()}
 }
 t.cmd.Stdout=io.Discard;t.cmd.Stderr=io.Discard
 if err=t.cmd.Start();err!=nil{if t.cleanup!=nil{t.cleanup()};return nil,err}
 go func(){_ = t.cmd.Wait();close(t.done)}()
 // Verify that the server process stays alive and its TCP listener opens.
 deadline:=time.Now().Add(12*time.Second)
 for time.Now().Before(deadline){
  select{case <-ctx.Done():t.Close();return nil,ctx.Err();case <-t.done:t.Close();return nil,errors.New("coturn exited; check installation, port conflict or Docker image");case <-time.After(250*time.Millisecond):}
  c,err:=net.DialTimeout("tcp",net.JoinHostPort(local.String(),"3478"),300*time.Millisecond)
  if err==nil{c.Close();return t,nil}
 }
 t.Close()
 return nil,errors.New("coturn listener did not start")
}
