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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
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

// Use the same compiled discovery implementation as the standalone CLI.
// Each operation retains its own short-lived TLS/JSONL connection.
func (d Directory) request(args ...string) (directoryReply, error) {
	parent:=d.ctx;if parent==nil{parent=context.Background()}
	ctx, cancel := context.WithTimeout(parent, 2*d.Timeout+time.Second)
	defer cancel()
	cfg := discovery.Config{
		Host: d.Host, Port: d.Port, TLS: !d.Plain,
		ServerName: d.SNI, CAFiles: d.CA, Timeout: d.Timeout,
	}
	client, err := discovery.OpenClient(ctx, cfg)
	if err != nil { return directoryReply{}, err }
	defer client.Close()
	stop:=context.AfterFunc(ctx,func(){_ = client.Close()});defer stop()
	req := discovery.Request{Op: args[0], Key: args[1]}
	switch req.Op {
	case "set":
		req.Value = &args[2]
	case "del":
		req.Op = "delete"
	}
	reply, err := client.Execute(req)
	if err != nil { return directoryReply{}, err }
	return directoryReply{
		OK: reply.OK != nil && *reply.OK, Value: reply.Value,
		Expires: reply.Expires, Error: reply.Error,
	}, nil
}

type signalStore interface {
	set(key, value string) error
	get(key string) (string, bool, error)
	remove(key string) error
}

func (d Directory) set(key, value string) error {
	r, err := d.request("set", key, value)
	if err != nil { return err }
	if !r.OK { return fmt.Errorf("registration: %s", r.Error) }
	return nil
}
func (d Directory) get(key string) (string, bool, error) {
	r, err := d.request("get", key)
	if err != nil { return "", false, err }
	if !r.OK {
		if r.Error == "not found" || r.Error == "expired" { return "", false, nil }
		return "", false, fmt.Errorf("lookup: %s", r.Error)
	}
	return r.Value, true, nil
}
func (d Directory) remove(key string) error {
	_, err := d.request("del", key)
	return err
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
	key:=sha256.Sum256(append([]byte("ghost-webrtc-secret-v1:"),b...))
	id:=sha256.Sum256(append([]byte("ghost-webrtc-lookup-v1:"),b...))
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
	if err=store.set(key,"S"+value);err==nil {return []string{key},nil}
	if !strings.Contains(strings.ToLower(err.Error()),"too long") && !strings.Contains(strings.ToLower(err.Error()),"too large") {
		return nil,err
	}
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
			if !ok {return "",false,nil}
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
	for {
		if err:=ctx.Err();err!=nil {return "",fmt.Errorf("waiting for peer signaling: %w",err)}
		sdp,found,err:=readSignal(store,room,role)
		if err!=nil {return "",err}
		if found {return sdp,nil}
		select {case <-ctx.Done():return "",fmt.Errorf("waiting for peer signaling: %w",ctx.Err());case <-time.After(2*time.Second):}
	}
}

// WebRTC: gather ICE candidates into the SDP before exchanging it.
// DataChannels use reliable, ordered SCTP over DTLS; ICE selects the path.
func newPeer(stun string, relay ...webrtc.ICEServer)(*webrtc.PeerConnection,error) {
	cfg:=webrtc.Configuration{ICEServers:relay}
	if os.Getenv("GHOST_ICE_RELAY_ONLY")=="1"{cfg.ICETransportPolicy=webrtc.ICETransportPolicyRelay}
	if strings.TrimSpace(stun)!="" {
		for _,url:=range strings.Split(stun,",") {
			url=strings.TrimSpace(url)
			if url!="" {cfg.ICEServers=append(cfg.ICEServers,webrtc.ICEServer{URLs:[]string{url}})}
		}
	}
	return webrtc.NewPeerConnection(cfg)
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
	fmt.Fprintln(s.output,"Connected directly. WebRTC DataChannel encrypted. Type a message and press Enter. /quit to exit.")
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

type offerEnvelope struct {
 SDP string `json:"sdp"`
 Relay *relayCredentials `json:"relay,omitempty"`
}

func connectRoom(d Directory, room roomSecret, host bool, stun string, wait time.Duration) error {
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
 var hostedRelay *hostTURN
 var offer offerEnvelope
 var relays []webrtc.ICEServer
 if host {
  relay,err:=startHostTURN(ctx,stun)
  if err!=nil {
   if mode:=os.Getenv("GHOST_TURN_MODE");strings.EqualFold(mode,"embedded"){return err}
   fmt.Fprintln(os.Stderr,"TURN unavailable; trying direct ICE:",err)
  } else if relay!=nil {
   hostedRelay=relay
   defer relay.Close()
   offer.Relay=&relay.remote
   relays=append(relays,relay.local.ice())
   fmt.Fprintln(os.Stdout,"Embedded Pion TURN started; relay available when its ports are reachable.")
  }
 } else {
  raw,err:=waitSignal(ctx,d,room,"o");if err!=nil{return err}
  if err=json.Unmarshal([]byte(raw),&offer);err!=nil||offer.SDP==""{return errors.New("incompatible room offer; update both peers")}
  if offer.Relay!=nil {
   if err=offer.Relay.validate();err!=nil{return err}
   relays=append(relays,offer.Relay.ice())
   fmt.Fprintln(os.Stdout,"Host TURN available; ICE will try direct and relay paths.")
  }
 }
 pc,err:=newPeer(stun,relays...);if err!=nil{return err}
 defer pc.Close()
 session:=newChannelSession(os.Stdout)
 pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState){
  if state==webrtc.PeerConnectionStateFailed {session.end(errors.New("ICE failed: check UDP connectivity and host TURN reachability"))}
  if state==webrtc.PeerConnectionStateClosed {session.end(nil)}
 })
 pc.OnDataChannel(session.attach)
 var keys []string
 defer func(){
  _=pc.Close()
  if hostedRelay!=nil{hostedRelay.Close()}
  cleanup:=d;cleanup.ctx=context.Background();cleanup.Timeout=time.Second
  for _,key:=range keys{if err:=cleanup.remove(key);err!=nil{break}}
 }()
 if host {
  dc,err:=pc.CreateDataChannel("ghost-chat-v1",nil);if err!=nil{return err}
  session.attach(dc)
  desc,err:=pc.CreateOffer(nil);if err!=nil{return err}
  offer.SDP,err=gather(ctx,pc,desc);if err!=nil{return err}
  data,err:=json.Marshal(offer);if err!=nil{return err}
  keys,err=publishSignal(d,room,"o",string(data));if err!=nil{return err}
  fmt.Printf("Room: %s\nWaiting for peer...\n",room.code)
  answer,err:=waitSignal(ctx,d,room,"a");if err!=nil{return err}
  if err=pc.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeAnswer,SDP:answer});err!=nil{return err}
 } else {
  if err=pc.SetRemoteDescription(webrtc.SessionDescription{Type:webrtc.SDPTypeOffer,SDP:offer.SDP});err!=nil{return err}
  answer,err:=pc.CreateAnswer(nil);if err!=nil{return err}
  local,err:=gather(ctx,pc,answer);if err!=nil{return err}
  keys,err=publishSignal(d,room,"a",local);if err!=nil{return err}
 }
 fmt.Fprintln(os.Stdout,"Negotiating WebRTC connection...")
 var dc *webrtc.DataChannel
 select{
 case dc=<-session.ready:
 case err:=<-session.ended:if err==nil{return errors.New("peer disconnected before opening channel")};return err
 case <-ctx.Done():return fmt.Errorf("ICE/DataChannel connection timed out: %w",ctx.Err())
 }
 // The setup timeout must not end an established chat session.
 fmt.Fprintln(os.Stdout,"Connected directly. WebRTC DataChannel encrypted. Type a message and press Enter. /quit to exit.")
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
	var room,stun,legacyListen,legacyAdvertise string
	var wait time.Duration
	flags:=flag.NewFlagSet("chat",flag.ContinueOnError)
	var legacyDiscovery string
	var configure bool
	flags.BoolVar(&configure,"configure",false,"save discovery endpoint and exit")
	flags.StringVar(&legacyDiscovery,"discovery","","deprecated; discovery is embedded")
	flags.StringVar(&d.Host,"host","","discovery host")
	flags.IntVar(&d.Port,"port",443,"discovery port")
	flags.BoolVar(&d.Plain,"plain",false,"plain discovery TCP (local tests only)")
	flags.StringVar(&d.CA,"ca","","discovery CA PEM files")
	flags.StringVar(&d.SNI,"sni","","discovery TLS hostname")
	flags.DurationVar(&d.Timeout,"timeout",10*time.Second,"discovery operation timeout")
	flags.DurationVar(&wait,"wait",2*time.Minute,"WebRTC connection setup timeout")
	flags.StringVar(&room,"room","","room code")
	defaultSTUN,configured:=os.LookupEnv("GHOST_STUN")
	if !configured {defaultSTUN="stun:stun.l.google.com:19302"}
	flags.StringVar(&stun,"stun",defaultSTUN,"comma-separated STUN URLs; empty disables STUN")
	flags.StringVar(&legacyListen,"listen","","obsolete; WebRTC discovers ports automatically")
	flags.StringVar(&legacyAdvertise,"advertise","","obsolete; WebRTC discovers addresses automatically")
	if err:=flags.Parse(args);err!=nil {if errors.Is(err,flag.ErrHelp){return nil};return err}
	if configure { _,err:=settings.Prompt(os.Stdin,os.Stderr);return err }
 if d.Host=="" {
  value:=settings.Effective()
  if value=="" {var err error;value,err=settings.Prompt(os.Stdin,os.Stderr);if err!=nil{return err}}
  h,p,err:=settings.Parse(value);if err!=nil{return err};d.Host=h;d.Port=p
 }
 if flags.NArg()!=1 || d.Timeout<=0 || wait<=0 || d.Port<1 || d.Port>65535 {return errors.New("usage: chat [flags] host | join")}
	mode:=flags.Arg(0)
	if mode!="host" && mode!="join" {return errors.New("expected host or join")}
	if legacyListen!="" || legacyAdvertise!="" {fmt.Fprintln(os.Stderr,"Manual IP/port ignored: WebRTC uses ICE.")}
	if mode=="join" && room=="" {return errors.New("join requires -room")}
	secret,err:=makeRoom(room);if err!=nil {return err}
	return connectRoom(d,secret,mode=="host",stun,wait)
}
