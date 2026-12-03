// Package chat implements WebRTC DataChannels and encrypted rendezvous signaling.
package chat

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"compress/gzip"
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"net"
	"net/netip"
	"strings"
	"time"
	"sync"

	"github.com/pion/webrtc/v4"
	"github.com/Cryosimorgh/Ghost/internal/discovery"
	"github.com/Cryosimorgh/Ghost/internal/settings"
)

const maxMessageBytes = 4096

type Directory struct {
	ctx context.Context
	client *discovery.Client
 diag *diagnosticLog
	HTTPS bool
 endpoints []settings.Endpoint
 Host       string
	Port       int
	Plain      bool
	CA         string
	SNI        string
	Timeout    time.Duration
}

type directoryReply struct {
	OK      bool    `json:"ok"`
	Value   string  `json:"value"`
	Expires float64 `json:"expires"`
	Error   string  `json:"error"`
}

// One TLS session is reused during signaling. Retry read-only GET once
// after transport failure; do not blindly retry writes.
func (d *Directory) close() {
 if d.client!=nil{_ = d.client.Close();d.client=nil}
}
func (d *Directory) request(args ...string)(result directoryReply, resultErr error){
 started:=time.Now()
 defer func(){d.diag.printf("discovery op=%s ok=%t elapsed=%s result-error=%v server-error=%s",args[0],result.OK,time.Since(started).Round(time.Millisecond),resultErr,result.Error)}()
 parent:=d.ctx;if parent==nil{parent=context.Background()}
 ctx,cancel:=context.WithTimeout(parent,2*d.Timeout+time.Second);defer cancel()
 req:=discovery.Request{Op:args[0],Key:args[1]}
 switch req.Op{case "set":req.Value=&args[2];case "del":req.Op="delete"}
 attempts:=1;if req.Op=="get"{attempts=2}
 var last error
 for i:=0;i<attempts;i++{
  if ctx.Err()!=nil{return directoryReply{},ctx.Err()}
  if d.client==nil{
   cfg:=discovery.Config{HTTPS:d.HTTPS,Host:d.Host,Port:d.Port,TLS:!d.Plain,ServerName:d.SNI,CAFiles:d.CA,Timeout:d.Timeout}
   d.diag.printf("discovery connect TLS=%t attempt=%d",cfg.TLS,i+1)
   c,err:=discovery.OpenClient(ctx,cfg);if err!=nil{last=err;continue}
   d.diag.printf("discovery transport connected")
   d.client=c
  }
  c:=d.client
  stop:=context.AfterFunc(ctx,func(){_ = c.Close()})
  reply,err:=c.Execute(req)
  stopped:=stop()
  if err!=nil||!stopped{
   d.close();last=err;if last==nil{last=ctx.Err()};continue
  }
  return directoryReply{OK:reply.OK!=nil&&*reply.OK,Value:reply.Value,Expires:reply.Expires,Error:reply.Error},nil
 }
 return directoryReply{},last
}

type signalStore interface {
	set(key, value string) error
	get(key string) (string, bool, error)
	remove(key string) error
}

func (d *Directory) set(key, value string) error {
	r, err := d.request("set", key, value)
	if err != nil { return err }
	if !r.OK { return fmt.Errorf("registration: %s", r.Error) }
	return nil
}
func (d *Directory) get(key string) (string, bool, error) {
	r, err := d.request("get", key)
	if err != nil { return "", false, err }
	if !r.OK {
		if r.Error == "not found" || r.Error == "expired" { return "", false, nil }
		return "", false, fmt.Errorf("lookup: %s", r.Error)
	}
	return r.Value, true, nil
}
func (d *Directory) remove(key string) error {
	r, err := d.request("del", key)
	if err!=nil{return err};if !r.OK{return fmt.Errorf("cleanup: %s",r.Error)};return nil
}

const chunkSize = 112
const maxChunks = 128
const maxSDP = 64*1024

// A random 128-bit room code is a shared secret, not an IP address.
// The directory sees opaque lookup keys and encrypted signaling records.
type roomSecret struct {
	code string
	key [32]byte
	prefix string
}
func makeRoom(code string) (roomSecret, error) {
	if code == "" {
		var b [16]byte
		if _,err:=rand.Read(b[:]);err!=nil {return roomSecret{},err}
		code="rtc-"+hex.EncodeToString(b[:])
	}
	if !strings.HasPrefix(code,"rtc-") || len(code)!=36 {return roomSecret{},errors.New("invalid WebRTC room code")}
	b,err:=hex.DecodeString(code[4:])
	if err!=nil {return roomSecret{},errors.New("invalid room code")}
	key:=sha256.Sum256(append([]byte("ghost-webrtc-secret-v3:"),b...))
	id:=sha256.Sum256(append([]byte("ghost-webrtc-lookup-v3:"),b...))
	return roomSecret{code:code,key:key,prefix:"r"+hex.EncodeToString(id[:12])},nil
}
func (r roomSecret) name(role string) string {return r.prefix+role}
func (r roomSecret) aead() (cipher.AEAD,error) {
	block,err:=aes.NewCipher(r.key[:])
	if err!=nil {return nil,err}
	return cipher.NewGCM(block)
}
func (r roomSecret) seal(role, sdp string) (string,error) {
	var compressed bytes.Buffer
	w:=gzip.NewWriter(&compressed)
	if _,err:=w.Write([]byte(sdp));err!=nil {return "",err}
	if err:=w.Close();err!=nil {return "",err}
	a,err:=r.aead();if err!=nil {return "",err}
	nonce:=make([]byte,a.NonceSize())
	if _,err=rand.Read(nonce);err!=nil {return "",err}
	ciphertext:=a.Seal(nonce,nonce,compressed.Bytes(),[]byte(role))
	return base64.RawURLEncoding.EncodeToString(ciphertext),nil
}
func (r roomSecret) open(role, value string) (string,error) {
	if len(value)>maxChunks*chunkSize {return "",errors.New("signaling record too large")}
	b,err:=base64.RawURLEncoding.DecodeString(value)
	if err!=nil {return "",err}
	a,err:=r.aead();if err!=nil {return "",err}
	if len(b)<a.NonceSize()+a.Overhead() {return "",errors.New("truncated signaling record")}
	clear,err:=a.Open(nil,b[:a.NonceSize()],b[a.NonceSize():],[]byte(role))
	if err!=nil {return "",errors.New("signaling authentication failed; check room code")}
	reader,err:=gzip.NewReader(bytes.NewReader(clear));if err!=nil {return "",err}
	defer reader.Close()
	decoded,err:=io.ReadAll(io.LimitReader(reader,maxSDP+1))
	if err!=nil {return "",err}
	if len(decoded)>maxSDP {return "",errors.New("SDP too large")}
	return string(decoded),nil
}

// Publish a single encrypted record where supported. Fall back to bounded
// ASCII chunks if the existing server explicitly rejects a large value.
// The manifest is published last, so readers never see partial writes.
func publishSignal(store signalStore, room roomSecret, role,sdp string) ([]string,error) {
	value,err:=room.seal(role,sdp);if err!=nil {return nil,err}
	if len(value)>maxChunks*chunkSize {return nil,errors.New("signaling record too large")}
	key:=room.name(role)
	limit:=128;if d,ok:=store.(*Directory);ok&&d.HTTPS{limit=maxChunks*chunkSize+1}
 if len(value)+1<=limit {if err=store.set(key,"S"+value);err!=nil{return nil,err};return []string{key},nil}
	count:=(len(value)+chunkSize-1)/chunkSize
	keys:=make([]string,0,count+1)
	for i:=0;i<count;i++ {
		part:=key+strconv.Itoa(i)
		end:=min((i+1)*chunkSize,len(value))
		if err=store.set(part,value[i*chunkSize:end]);err!=nil {return keys,fmt.Errorf("signaling chunk %d: %w",i,err)}
		keys=append(keys,part)
	}
	if err=store.set(key,"C"+strconv.Itoa(count));err!=nil {return keys,err}
	return append(keys,key),nil
}
func readSignal(store signalStore, room roomSecret,role string) (string,bool,error) {
	key:=room.name(role)
	header,found,err:=store.get(key)
	if err!=nil || !found {return "",false,err}
	if len(header)<2 {return "",false,errors.New("invalid signaling record")}
	value:=header[1:]
	switch header[0] {
	case 'S':
	case 'C':
		n,err:=strconv.Atoi(value)
		if err!=nil || n<1 || n>maxChunks {return "",false,errors.New("invalid signaling manifest")}
		var b strings.Builder
		for i:=0;i<n;i++ {
			part,ok,err:=store.get(key+strconv.Itoa(i))
			if err!=nil {return "",false,err}
			if !ok {return "",false,errors.New("incomplete signaling record; create a new room")}
			if len(part)>chunkSize {return "",false,errors.New("oversized signaling chunk")}
			b.WriteString(part)
		}
		value=b.String()
	default:return "",false,errors.New("unknown signaling record")
	}
	sdp,err:=room.open(role,value)
	return sdp,err==nil,err
}
func waitSignal(ctx context.Context, store signalStore, room roomSecret,role string)(string,error) {
 delay:=500*time.Millisecond
	for {
		if err:=ctx.Err();err!=nil {return "",fmt.Errorf("waiting for peer signaling: %w",err)}
		sdp,found,err:=readSignal(store,room,role)
		if err!=nil {return "",err}
		if found {return sdp,nil}
		select {case <-ctx.Done():return "",fmt.Errorf("waiting for peer signaling: %w",ctx.Err());case <-time.After(delay):};delay=min(delay*2,4*time.Second)
	}
}

// WebRTC: gather ICE candidates into the SDP before exchanging it.
// DataChannels use reliable, ordered SCTP over DTLS; ICE selects the path.
func newPeer(stun string, relay ...webrtc.ICEServer)(*webrtc.PeerConnection,error) {
 return newPeerWithLog(stun,nil,relay...)
}
func newPeerWithLog(stun string,d *diagnosticLog,relay ...webrtc.ICEServer)(*webrtc.PeerConnection,error) {
	cfg:=webrtc.Configuration{ICEServers:relay}
	if os.Getenv("GHOST_ICE_RELAY_ONLY")=="1"{if len(relay)==0{return nil,errors.New("relay-only requires configured reachable TURN")};cfg.ICETransportPolicy=webrtc.ICETransportPolicyRelay}
	if strings.TrimSpace(stun)!="" {
		for _,url:=range strings.Split(stun,",") {
			url=strings.TrimSpace(url)
			if url!="" {cfg.ICEServers=append(cfg.ICEServers,webrtc.ICEServer{URLs:[]string{url}})}
		}
	}
	return webrtc.NewAPI(webrtc.WithSettingEngine(d.engine())).NewPeerConnection(cfg)
}
func gather(ctx context.Context, pc *webrtc.PeerConnection, desc webrtc.SessionDescription)(string,error) {
	done:=webrtc.GatheringCompletePromise(pc)
	if err:=pc.SetLocalDescription(desc);err!=nil {return "",err}
	select {case <-done:case <-ctx.Done():return "",fmt.Errorf("ICE candidate gathering: %w",ctx.Err())}
	local:=pc.LocalDescription()
	if local==nil {return "",errors.New("no local SDP")}
	return local.SDP,nil
}

type channelSession struct {
	ready chan *webrtc.DataChannel
	ended chan error
	output io.Writer
	once sync.Once
}
func newChannelSession(output io.Writer)*channelSession {
	return &channelSession{ready:make(chan *webrtc.DataChannel,1),ended:make(chan error,1),output:output}
}
func (s *channelSession) end(err error) {s.once.Do(func(){s.ended<-err})}
func (s *channelSession) attach(dc *webrtc.DataChannel) {
	if dc.Label()!="ghost-chat-v1" {_=dc.Close();return}
	dc.OnOpen(func(){select {case s.ready<-dc:default:}})
	dc.OnClose(func(){s.end(nil)})
	dc.OnError(func(err error){s.end(err)})
	dc.OnMessage(func(msg webrtc.DataChannelMessage){
		if !msg.IsString || len(msg.Data)>maxMessageBytes {s.end(errors.New("invalid peer message"));return}
		fmt.Fprintf(s.output,"Peer: %q\n",string(msg.Data))
	})
}
func (s *channelSession) chat(ctx context.Context,input io.Reader) error {
	var dc *webrtc.DataChannel
	select {
	case dc=<-s.ready:
	case err:=<-s.ended:if err==nil {return errors.New("peer disconnected before opening channel")};return err
	case <-ctx.Done():return fmt.Errorf("ICE/DataChannel connection timed out: %w",ctx.Err())
	}
	fmt.Fprintln(s.output,"Connected. WebRTC DataChannel encrypted. Type a message and press Enter. /quit to exit.")
	go func(){
		scanner:=bufio.NewScanner(input)
		scanner.Buffer(make([]byte,1024),maxMessageBytes+2)
		for scanner.Scan() {
			value:=scanner.Text()
			if value=="/quit" {s.end(nil);return}
			if len(value)>maxMessageBytes {s.end(errors.New("message too long"));return}
			if dc.BufferedAmount()>256*1024 {s.end(errors.New("peer send buffer full"));return}
			if err:=dc.SendText(value);err!=nil {s.end(err);return}
		}
		s.end(scanner.Err())
	}()
	return <-s.ended
}

// Optional relay infrastructure must already be reachable from both peers.
// The base client never starts an inbound listener or a TURN server.
func configuredTURN()([]webrtc.ICEServer,error){
 raw:=strings.TrimSpace(os.Getenv("GHOST_TURN_URLS"))
 if raw==""{return nil,nil}
 user,password:=os.Getenv("GHOST_TURN_USERNAME"),os.Getenv("GHOST_TURN_PASSWORD")
 if user==""||password==""{return nil,errors.New("TURN URLs require username and password")}
 var urls []string
 for _,v:=range strings.Split(raw,","){
  v=strings.TrimSpace(v)
  if !strings.HasPrefix(v,"turn:")&&!strings.HasPrefix(v,"turns:"){return nil,errors.New("invalid TURN URL")}
  urls=append(urls,v)
 }
 return []webrtc.ICEServer{{URLs:urls,Username:user,Credential:password,CredentialType:webrtc.ICECredentialTypePassword}},nil
}
func publicCandidate(s string)bool{
 ip,err:=netip.ParseAddr(s);if err!=nil{return false};ip=ip.Unmap()
 return ip.IsGlobalUnicast()&&!ip.IsPrivate()&&!ip.IsLoopback()&&!ip.IsLinkLocalUnicast()&&!netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}
func selectedRoute(pc *webrtc.PeerConnection)(string,error){
 pair,err:=pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
 if err!=nil{return "",err};if pair==nil||pair.Local==nil||pair.Remote==nil{return "",errors.New("no selected ICE candidate pair")}
 route:="direct-local-or-private"
 if pair.Local.Typ==webrtc.ICECandidateTypeRelay||pair.Remote.Typ==webrtc.ICECandidateTypeRelay{route="relay"}else if publicCandidate(pair.Remote.Address){route="direct-public"}
 return fmt.Sprintf("%s local=%s remote=%s protocol=%s",route,pair.Local.Typ,pair.Remote.Typ,pair.Local.Protocol),nil
}

func connectRoom(d Directory, room roomSecret, host bool, stun string, wait time.Duration) (result error) {
 diag,logErr:=newDiagnosticLog()
 if logErr!=nil{
  fmt.Fprintln(os.Stdout,"Diagnostic file unavailable; console logging remains enabled:",logErr)
  diag=&diagnosticLog{console:os.Stdout,start:time.Now()}
 }else{
  fmt.Fprintln(os.Stdout,"Diagnostic log (backup):",diag.file.Name())
 }
 defer diag.close()
 fmt.Fprintln(os.Stdout,"Verbose ICE diagnostics enabled.")
 role:="join";if host{role="host"}
 diag.printf("connection start role=%s setup-timeout=%s",role,wait)
 diag.interfaces()
 defer func(){diag.printf("connection end error=%v",result)}()
 d.diag=diag
 ctx,cancel:=context.WithTimeout(context.Background(),wait)
 defer cancel()
 d.ctx=ctx
 // Consume stdin once. Cancellation works even while gathering or waiting.
 messages:=make(chan string,16)
 stopped:=make(chan struct{})
 inputDone:=make(chan struct{});defer close(inputDone)
 go func(){
  defer close(stopped)
  defer close(messages)
  scanner:=bufio.NewScanner(os.Stdin)
  scanner.Buffer(make([]byte,1024),maxMessageBytes+2)
  for scanner.Scan(){
   v:=scanner.Text()
   if v=="/quit"{cancel();return}
   select{case messages<-v:case <-inputDone:return}
  }
  cancel()
 }()
 var offerCached string
 var managed discovery.ICEConfig
 var selected bool
 var last error
 if len(d.endpoints)==0{d.endpoints=[]settings.Endpoint{{Host:d.Host,Port:d.Port,HTTPS:d.HTTPS}}}
 for _,ep:=range d.endpoints{
  d.close();d.Host,d.Port,d.HTTPS=ep.Host,ep.Port,ep.HTTPS
  diag.printf("discovery preflight endpoint=%s",ep.String())
  if d.HTTPS{
   managed,last=discovery.FetchICE(ctx,discovery.Config{HTTPS:true,TLS:true,Host:d.Host,Port:d.Port,ServerName:d.SNI,CAFiles:d.CA,Timeout:d.Timeout})
   if last!=nil{diag.printf("preflight failed: %v",last);continue}
  }
  if host{
   _,_,last=d.get(room.name("p"))
   if last!=nil{diag.printf("preflight failed: %v",last);continue}
  }else{
   var found bool
   offerCached,found,last=readSignal(&d,room,"o")
   if last!=nil||!found{if last==nil{last=errors.New("room not found on endpoint")};diag.printf("preflight failed: %v",last);continue}
  }
  selected=true;break
 }
 if !selected{return fmt.Errorf("no usable discovery endpoint: %w",last)}
 fmt.Fprintf(os.Stdout,"Discovery endpoint: %s\n",settings.Endpoint{Host:d.Host,Port:d.Port,HTTPS:d.HTTPS}.String())
 diag.printf("discovery endpoint=%s tls=%t timeout=%s",net.JoinHostPort(d.Host,strconv.Itoa(d.Port)),!d.Plain,d.Timeout)
 defer d.close()
 relays,err:=configuredTURN();if err!=nil{return err}
 if d.HTTPS{
  if _,explicit:=os.LookupEnv("GHOST_STUN");!explicit{stun=strings.Join(managed.STUN,",")}
  if len(relays)==0{relays=[]webrtc.ICEServer{{URLs:managed.TURN,Username:managed.Username,Credential:managed.Password,CredentialType:webrtc.ICECredentialTypePassword}}}
  diag.printf("managed ICE configuration obtained; expiry=%d",managed.Expires)
 }
 diag.printf("ICE configuration STUN=%s TURN-configurations=%d max-binding-requests=160 failure-timeout=45s link-local-filter=true",stun,len(relays))
 fmt.Fprintf(os.Stdout,"ICE config: STUN servers=%d TURN configurations=%d\n",countSTUN(stun),len(relays))
 pc,err:=newPeerWithLog(stun,diag,relays...);if err!=nil{return err}
 defer pc.Close()
 session:=newChannelSession(os.Stdout)
 pc.OnICEGatheringStateChange(func(state webrtc.ICEGatheringState){diag.printf("ICE gathering state=%s",state)})
 pc.OnICEConnectionStateChange(func(state webrtc.ICEConnectionState){fmt.Fprintln(os.Stdout,"ICE state:",state);diag.printf("ICE connection state=%s",state)})
 pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState){
  diag.printf("peer connection state=%s",state)
  if state==webrtc.PeerConnectionStateFailed{session.end(errors.New("ICE failed: no usable candidate pair; restrictive NAT/UDP filtering may require reachable TURN"))}
  if state==webrtc.PeerConnectionStateClosed{session.end(nil)}
 })
 pc.OnDataChannel(session.attach)
 var keys []string
 cleanup:=func(){
  d.close()
  if len(keys)==0{return}
  cleanupCtx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
  directory:=Directory{ctx:cleanupCtx,diag:diag,HTTPS:d.HTTPS,Host:d.Host,Port:d.Port,Plain:d.Plain,CA:d.CA,SNI:d.SNI,Timeout:time.Second}
  defer directory.close()
  // Remove manifest first, then chunks. Server TTL handles leftovers.
  for i:=len(keys)-1;i>=0;i--{if e:=directory.remove(keys[i]);e!=nil{fmt.Fprintln(os.Stderr,"Signaling cleanup incomplete; TTL will expire remaining records.");break}}
  keys=nil
 }
 defer cleanup()
 if host{
  dc,err:=pc.CreateDataChannel("ghost-chat-v1",nil);if err!=nil{return err}
  session.attach(dc)
  desc,err:=pc.CreateOffer(nil);if err!=nil{return err}
  diag.printf("gathering local offer")
  local,err:=gather(ctx,pc,desc);if err!=nil{return err}
  reportCandidates(os.Stdout,diag,"local",local)
  diag.printf("publish encrypted offer SDP bytes=%d",len(local))
  keys,err=publishSignal(&d,room,"o",local);if err!=nil{return fmt.Errorf("publish offer: %w",err)}
  fmt.Printf("Room: %s\nWaiting for peer...\n",room.code)
  answer,err:=waitSignal(ctx,&d,room,"a");if err!=nil{return fmt.Errorf("retrieve answer: %w",err)}
  reportCandidates(os.Stdout,diag,"remote",answer)
  if err=pc.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeAnswer,SDP:answer});err!=nil{return err}
 }else{
  offer:=offerCached
  d.close()
  reportCandidates(os.Stdout,diag,"remote",offer)
  if err=pc.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeOffer,SDP:offer});err!=nil{return err}
  answer,err:=pc.CreateAnswer(nil);if err!=nil{return err}
  diag.printf("gathering local answer")
  local,err:=gather(ctx,pc,answer);if err!=nil{return err}
  reportCandidates(os.Stdout,diag,"local",local)
  diag.printf("publish encrypted answer SDP bytes=%d",len(local))
  keys,err=publishSignal(&d,room,"a",local);if err!=nil{return fmt.Errorf("publish answer: %w",err)}
 }
 d.close()
 fmt.Fprintln(os.Stdout,"Negotiating WebRTC connection...")
 var dc *webrtc.DataChannel
 ticker:=time.NewTicker(2*time.Second)
 for dc==nil{
  select{
  case dc=<-session.ready:
  case err:=<-session.ended:
   ticker.Stop()
   reportChecks(os.Stdout,diag,pc)
   if err==nil{return errors.New("peer disconnected before opening channel")}
   return err
  case <-ctx.Done():
   ticker.Stop()
   reportChecks(os.Stdout,diag,pc)
   return fmt.Errorf("ICE/DataChannel connection timed out: %w",ctx.Err())
  case <-ticker.C:reportChecks(os.Stdout,diag,pc)
  }
 }
 ticker.Stop()
 reportChecks(os.Stdout,diag,pc)
 cleanup()
 route,err:=selectedRoute(pc);if err!=nil{return fmt.Errorf("selected ICE route: %w",err)}
 fmt.Fprintln(os.Stdout,"ICE route:",route)
 diag.printf("ICE selected route: %s",route)
 // The setup timeout must not end an established chat session.
 fmt.Fprintln(os.Stdout,"Connected. WebRTC DataChannel encrypted. Type a message and press Enter. /quit to exit.")
 for{
  select{
  case <-stopped:return nil
  case err:=<-session.ended:return err
  case v,ok:=<-messages:
   if !ok{return nil}
   if len(v)>maxMessageBytes{return errors.New("message too long")}
   if dc.BufferedAmount()>256*1024{return errors.New("peer send buffer full")}
   if err:=dc.SendText(v);err!=nil{return err}
  }
 }
}

func Run(args []string) error {
	var d Directory
	var room,stun,legacyListen,legacyAdvertise,endpoint string
	var wait time.Duration
	flags:=flag.NewFlagSet("chat",flag.ContinueOnError)
	var legacyDiscovery string
	var configure bool
	flags.BoolVar(&configure,"configure",false,"save discovery endpoint and exit")
	flags.StringVar(&legacyDiscovery,"discovery","","deprecated; discovery is embedded")
	flags.StringVar(&endpoint,"endpoint","","HTTPS origin or semicolon-separated discovery alternatives")
 flags.StringVar(&d.Host,"host","","discovery host")
	flags.IntVar(&d.Port,"port",443,"discovery port")
	flags.BoolVar(&d.Plain,"plain",false,"plain discovery TCP (local tests only)")
	flags.StringVar(&d.CA,"ca","","discovery CA PEM files")
	flags.StringVar(&d.SNI,"sni","","discovery TLS hostname")
	flags.DurationVar(&d.Timeout,"timeout",10*time.Second,"discovery operation timeout")
	flags.DurationVar(&wait,"wait",2*time.Minute,"WebRTC connection setup timeout")
	flags.StringVar(&room,"room","","room code")
	defaultSTUN,configured:=os.LookupEnv("GHOST_STUN")
	if !configured {defaultSTUN="stun:stun.l.google.com:19302,stun:stun.cloudflare.com:3478"}
	flags.StringVar(&stun,"stun",defaultSTUN,"comma-separated STUN URLs; empty disables STUN")
	flags.StringVar(&legacyListen,"listen","","obsolete; WebRTC discovers ports automatically")
	flags.StringVar(&legacyAdvertise,"advertise","","obsolete; WebRTC discovers addresses automatically")
	if err:=flags.Parse(args);err!=nil {if errors.Is(err,flag.ErrHelp){return nil};return err}
	if configure { _,err:=settings.Prompt(os.Stdin,os.Stderr);return err }
 if endpoint!=""||d.Host=="" {
  value:=endpoint;if value==""{value=settings.Effective()}
  if value=="" {var err error;value,err=settings.Prompt(os.Stdin,os.Stderr);if err!=nil{return err}}
  es,err:=settings.ParseEndpoints(value);if err!=nil{return err};explicitPort:=false;flags.Visit(func(f *flag.Flag){if f.Name=="port"{explicitPort=true}});if explicitPort&&len(es)==1{es[0].Port=d.Port};d.endpoints=es;d.Host=es[0].Host;d.Port=es[0].Port
 }
 if flags.NArg()!=1 || d.Timeout<=0 || wait<=0 || d.Port<1 || d.Port>65535 {return errors.New("usage: chat [flags] host | join")}
	mode:=flags.Arg(0)
	if mode!="host" && mode!="join" {return errors.New("expected host or join")}
	if legacyListen!="" || legacyAdvertise!="" {fmt.Fprintln(os.Stderr,"Manual IP/port ignored: WebRTC uses ICE.")}
	if mode=="join" && room=="" {return errors.New("join requires -room")}
	secret,err:=makeRoom(room);if err!=nil {return err}
	return connectRoom(d,secret,mode=="host",stun,wait)
}
