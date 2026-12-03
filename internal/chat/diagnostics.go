package chat

import (
 "fmt"
 "io"
 "net"
 "net/netip"
 "os"
 "path/filepath"
 "runtime"
 "strings"
 "sync"
 "time"

 "github.com/pion/logging"
 "github.com/pion/webrtc/v4"
)

const maxDiagnosticBytes = 8 * 1024 * 1024

// A fresh, bounded local file for each attempt. No chat payload or raw SDP is
// recorded. Network addresses and topology ARE recorded; share only as needed.
type diagnosticLog struct {
 mu sync.Mutex
 file *os.File
 console io.Writer
 start time.Time
 bytes int
 capped bool
}
func newDiagnosticLog()(*diagnosticLog,error){
 dir,err:=os.UserConfigDir();if err!=nil{return nil,err}
 dir=filepath.Join(dir,"Ghost","logs")
 if err=os.MkdirAll(dir,0700);err!=nil{return nil,err}
 f,err:=os.CreateTemp(dir,"connection-"+time.Now().UTC().Format("20060102T150405")+"-*.log")
 if err!=nil{return nil,err}
 return &diagnosticLog{file:f,console:os.Stdout,start:time.Now()},nil
}
func (d *diagnosticLog) Write(p []byte)(int,error){
 if d==nil{return len(p),nil}
 d.mu.Lock();defer d.mu.Unlock()
 if d.file==nil&&d.console==nil{return len(p),nil}
 // Suppress sensitive protocol fields even if a dependency logs them.
 lower:=strings.ToLower(string(p))
 for _,word:=range []string{"password","credential","ufrag","username","a=ice-","a=fingerprint","rtc-","authorization","message-integrity","private key"}{
  if strings.Contains(lower,word){return len(p),nil}
 }
 if d.bytes+len(p)>maxDiagnosticBytes-128{
  if !d.capped{msg:="[Diagnostic limit reached; remaining trace suppressed]\n";if d.file!=nil{_,_=d.file.WriteString(msg)};if d.console!=nil{_,_=io.WriteString(d.console,msg)};d.capped=true}
  return len(p),nil
 }
 // Pion emits its own scope, level, source and time; prefix with UTC and
 // elapsed time so events from the two devices can be correlated.
 line:=fmt.Sprintf("[DIAG] %s +%s %s",time.Now().UTC().Format(time.RFC3339Nano),time.Since(d.start).Round(time.Millisecond),string(p))
 d.bytes+=len(line)
 if d.console!=nil{_,_=io.WriteString(d.console,line)}
 if d.file!=nil{_,_=d.file.WriteString(line)}
 return len(p),nil
}
func (d *diagnosticLog) printf(format string,args ...any){
 if d==nil{return}
 _,_=fmt.Fprintf(d,format+"\n",args...)
}
func (d *diagnosticLog) close(){
 if d==nil{return};d.mu.Lock();defer d.mu.Unlock()
 if d.file!=nil{_ = d.file.Close();d.file=nil}
 d.console=nil
}
// Link-local addresses are not useful for Internet rendezvous and lack
// portable interface scope. Preserve ordinary private LAN and VPN addresses.
func usableICEIP(ip net.IP)bool{
 return ip!=nil&&!ip.IsUnspecified()&&!ip.IsLinkLocalUnicast()&&!ip.IsMulticast()
}
func (d *diagnosticLog) engine()webrtc.SettingEngine{
 factory:=logging.NewDefaultLoggerFactory()
 factory.Writer=d
 factory.DefaultLogLevel=logging.LogLevelWarn
 factory.ScopeLevels=map[string]logging.LogLevel{
  "ice":logging.LogLevelTrace,"pc":logging.LogLevelDebug,
  "stun":logging.LogLevelDebug,"turnc":logging.LogLevelDebug,
  "dtls":logging.LogLevelInfo,"sctp":logging.LogLevelInfo,
 }
 var settings webrtc.SettingEngine
 // Keep checking long enough for a slow non-trickle offer/answer exchange.
 settings.SetICEMaxBindingRequests(160)
 settings.SetICETimeouts(5*time.Second,45*time.Second,2*time.Second)
 settings.SetIPFilter(usableICEIP)
 settings.SetRemoteIPFilter(usableICEIP)
 settings.LoggerFactory=factory
 return settings
}
func (d *diagnosticLog) interfaces(){
 if d==nil{return}
 d.printf("platform=%s/%s go=%s",runtime.GOOS,runtime.GOARCH,runtime.Version())
 interfaces,err:=net.Interfaces();if err!=nil{d.printf("interface enumeration failed: %v",err);return}
 for _,iface:=range interfaces{
  addrs,err:=iface.Addrs()
  if err!=nil{d.printf("interface %q flags=%s addresses unavailable: %v",iface.Name,iface.Flags,err);continue}
  d.printf("interface %q index=%d flags=%s mtu=%d addresses=%v",iface.Name,iface.Index,iface.Flags,iface.MTU,addrs)
 }
}

type candidateSummary struct{
 Host,Srflx,Prflx,Relay,Other,UDP,TCP,IPv4,IPv6,MDNS,PublicHost int
}
func countSTUN(value string)int{
 n:=0;for _,s:=range strings.Split(value,","){if strings.TrimSpace(s)!=""{n++}};return n
}
// Parse only candidate fields from the actual SDP, never write entire SDP.
func reportCandidates(w io.Writer,d *diagnosticLog,side,sdp string)candidateSummary{
 var c candidateSummary
 for _,line:=range strings.Split(sdp,"\n"){
  line=strings.TrimSpace(line)
  if !strings.HasPrefix(line,"a=candidate:"){continue}
  f:=strings.Fields(line)
  if len(f)<8||f[6]!="typ"{d.printf("%s malformed candidate omitted",side);continue}
  switch strings.ToLower(f[2]){case "udp":c.UDP++;case "tcp":c.TCP++}
  ip,err:=netip.ParseAddr(f[4])
  if err==nil{if ip.Unmap().Is4(){c.IPv4++}else{c.IPv6++}}else if strings.HasSuffix(strings.ToLower(f[4]),".local"){c.MDNS++}
  switch f[7]{
  case "host":c.Host++;if publicCandidate(f[4]){c.PublicHost++}
  case "srflx":c.Srflx++
  case "prflx":c.Prflx++
  case "relay":c.Relay++
  default:c.Other++
  }
  relatedIP,relatedPort,tcpType:="-","-","-"
  for i:=8;i+1<len(f);i+=2{switch f[i]{case "raddr":relatedIP=f[i+1];case "rport":relatedPort=f[i+1];case "tcptype":tcpType=f[i+1]}}
  d.printf("%s candidate %s %s %s priority=%s component=%s related=%s tcp-type=%s",side,f[7],f[2],net.JoinHostPort(f[4],f[5]),f[3],f[1],net.JoinHostPort(relatedIP,relatedPort),tcpType)
 }
 line:=fmt.Sprintf("ICE %s candidates: host=%d srflx=%d prflx=%d relay=%d other=%d udp=%d tcp=%d ipv4=%d ipv6=%d mdns=%d public-host=%d",side,c.Host,c.Srflx,c.Prflx,c.Relay,c.Other,c.UDP,c.TCP,c.IPv4,c.IPv6,c.MDNS,c.PublicHost)
 fmt.Fprintln(w,line);d.printf("%s",line)
 if c.Host+c.Srflx+c.Prflx+c.Relay+c.Other==0{
  line="ICE "+side+": no candidates gathered or advertised"
  fmt.Fprintln(w,line);d.printf("%s",line)
 }else if c.Srflx+c.Prflx+c.Relay+c.PublicHost==0{
  line="ICE "+side+": no public/reflexive/relay candidates; WAN path uncertain (STUN may be unavailable or filtered)"
  fmt.Fprintln(w,line);d.printf("%s",line)
 }
 return c
}
type pairSummary struct{
 Pairs,Succeeded,Failed,Nominated int
 Sent,Received,Replies uint64
}
func reportChecks(w io.Writer,d *diagnosticLog,pc *webrtc.PeerConnection)pairSummary{
 var s pairSummary
 stats:=pc.GetStats()
 candidate:=func(id string)string{
  if c,ok:=stats[id].(webrtc.ICECandidateStats);ok{
   return fmt.Sprintf("%s/%s/%s",c.CandidateType,c.Protocol,net.JoinHostPort(c.IP,fmt.Sprint(c.Port)))
  }
  return id
 }
 for _,raw:=range stats{
  p,ok:=raw.(webrtc.ICECandidatePairStats);if !ok{continue}
  s.Pairs++
  if p.State==webrtc.StatsICECandidatePairStateSucceeded{s.Succeeded++}
  if p.State==webrtc.StatsICECandidatePairStateFailed{s.Failed++}
  if p.Nominated{s.Nominated++}
  s.Sent+=p.RequestsSent;s.Received+=p.RequestsReceived;s.Replies+=p.ResponsesReceived
  d.printf("pair local=%s remote=%s state=%s nominated=%t checks-sent=%d checks-received=%d responses=%d responses-sent=%d retransmits=%d rtt=%.3fs",candidate(p.LocalCandidateID),candidate(p.RemoteCandidateID),p.State,p.Nominated,p.RequestsSent,p.RequestsReceived,p.ResponsesReceived,p.ResponsesSent,p.RetransmissionsSent,p.CurrentRoundTripTime)
 }
 line:=fmt.Sprintf("ICE checks: pairs=%d succeeded=%d failed=%d nominated=%d sent=%d received=%d replies=%d",s.Pairs,s.Succeeded,s.Failed,s.Nominated,s.Sent,s.Received,s.Replies)
 fmt.Fprintln(w,line);d.printf("%s",line)
 return s
}
