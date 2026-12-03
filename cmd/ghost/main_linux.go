// Ghost on Linux: a local browser interface for the existing chat CLI.
package main

import (
	"bufio"
	"crypto/rand"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"github.com/Cryosimorgh/Ghost/internal/worker"
	"github.com/Cryosimorgh/Ghost/internal/settings"
)

type state struct {
	Server string
	Room string
	Status string
	Active bool
	Connected bool
	History []string
}

type session struct {
	cmd *exec.Cmd
	input io.WriteCloser
	outbox chan string
	done chan struct{}
	stopping bool // guarded by app.mu
}

type app struct {
	mu sync.Mutex
	view state
	current *session
	token string
	address string
	quit chan struct{}
}

func (a *app) appendLocked(line string) {
	a.view.History = append(a.view.History, line)
	if len(a.view.History) > 50000 {
		a.view.History = append([]string(nil), a.view.History[len(a.view.History)-40000:]...)
	}
}

func (a *app) begin(host bool, room string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != nil { return fmt.Errorf("disconnect first") }
	args,err:=settings.Args(a.view.Server);if err!=nil{return err};args=append(args,"-timeout","10s","-wait","2m")
	if host {
		args = append(args, "host")
		room = ""
	} else {
		if room == "" { return fmt.Errorf("enter a room code") }
		args = append(args, "-room", room, "join")
	}
	cmd, err := worker.Command(args...)
	if err != nil { return err }
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid:true}
	input, err := cmd.StdinPipe()
	if err != nil { return err }
	reader, writer, err := os.Pipe()
	if err != nil { input.Close(); return err }
	cmd.Stdout, cmd.Stderr = writer, writer
	if err = cmd.Start(); err != nil {
		input.Close(); reader.Close(); writer.Close()
		return err
	}
	writer.Close()
	s := &session{cmd:cmd,input:input,outbox:make(chan string,16),done:make(chan struct{})}
	a.current = s
	a.view = state{Server:a.view.Server,Room:room,Status:"Contacting discovery server…",Active:true,History:[]string{}}
	go a.read(s,reader)
	go a.write(s)
	return nil
}

func (a *app) read(s *session, reader *os.File) {
	defer reader.Close()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte,4096),128*1024)
	for scanner.Scan() {
		line := scanner.Text()
		a.mu.Lock()
		switch {
		case strings.HasPrefix(line,"Room: "):
			a.view.Room = strings.TrimPrefix(line,"Room: ")
		case strings.HasPrefix(line,"Waiting for peer"):
			a.view.Status = "Waiting for peer — share the room code."
		case strings.HasPrefix(line,"Connected."):
			a.view.Connected = true
			a.view.Status = "Connected"
		case strings.HasPrefix(line,"Peer: "):
			if decoded,err := strconv.Unquote(strings.TrimPrefix(line,"Peer: ")); err == nil {
				line = "Peer: "+decoded
			}
		}
		a.appendLocked(line)
		a.mu.Unlock()
	}
	if scanner.Err()!=nil { _=syscall.Kill(-s.cmd.Process.Pid,syscall.SIGKILL) }
	err := s.cmd.Wait()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil { a.appendLocked("Process ended: "+err.Error()) }
	a.current = nil
	a.view.Active = false
	a.view.Connected = false
	a.view.Status = "Disconnected"
	close(s.done)
}

func (a *app) write(s *session) {
	for {
		select {
		case <-s.done: return
		case value := <-s.outbox:
			if _,err := fmt.Fprintln(s.input,value); err != nil {
				a.mu.Lock()
				if a.current==s { a.appendLocked("Send failed: "+err.Error()) }
				a.mu.Unlock()
				return
			}
			if value=="/quit" { s.input.Close(); return }
			a.mu.Lock()
			if a.current==s { a.appendLocked("You: "+value) }
			a.mu.Unlock()
		}
	}
}

func (a *app) send(value string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current==nil || !a.view.Connected { return fmt.Errorf("not connected") }
	if strings.TrimSpace(value)=="" || value=="/quit" || len(value)>4096 || strings.ContainsAny(value,"\r\n") { return fmt.Errorf("enter one message of 1–4096 bytes") }
	select {
	case a.current.outbox <- value: return nil
	default: return fmt.Errorf("send queue full")
	}
}

func (a *app) stop() {
	a.mu.Lock()
	s := a.current
	if s!=nil && s.stopping { a.mu.Unlock(); return }
	if s!=nil {
		s.stopping=true
		a.view.Connected=false
		a.view.Status="Disconnecting…"
	}
	a.mu.Unlock()
	if s==nil { return }
	select {case s.outbox <- "/quit": default:}
	select {case <-s.done:return;case <-time.After(20*time.Second):}
	// Stop a waiting host and any discovery subprocess as a group.
	select {case <-s.done: return;default:}
	_=syscall.Kill(-s.cmd.Process.Pid,syscall.SIGKILL)
	select {case <-s.done:case <-time.After(time.Second):}
}

func (a *app) serve(w http.ResponseWriter,r *http.Request) {
	// Only the loopback origin and a random per-launch token may control chat.
	if r.Host!=a.address { http.Error(w,"invalid host",403);return }
	w.Header().Set("Cache-Control","no-store")
	w.Header().Set("Referrer-Policy","no-referrer")
	w.Header().Set("X-Content-Type-Options","nosniff")
	w.Header().Set("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	if r.URL.Path=="/" && r.Method=="GET" && r.URL.Query().Get("token")==a.token {
		w.Header().Set("Content-Type","text/html; charset=utf-8")
		_=page.Execute(w,a.token)
		return
	}
	if r.Header.Get("X-Ghost-Token")!=a.token { http.Error(w,"forbidden",403);return }
	if r.URL.Path=="/state" && r.Method=="GET" {
		a.mu.Lock()
		defer a.mu.Unlock()
		w.Header().Set("Content-Type","application/json")
		_=json.NewEncoder(w).Encode(a.view)
		return
	}
	if r.Method!="POST" || r.Header.Get("Origin")!="http://"+a.address { http.Error(w,"forbidden",403);return }
	r.Body=http.MaxBytesReader(w,r.Body,32*1024)
	if err:=r.ParseForm();err!=nil {http.Error(w,"invalid request",400);return}
	var err error
	switch r.URL.Path {
	case "/settings":
  a.mu.Lock()
  if a.current!=nil {err=fmt.Errorf("disconnect before editing discovery server")} else {
   var value string
   value,err=settings.Save(r.Form.Get("server"));if err==nil{a.view.Server=value;a.view.Status="Discovery server saved."}
  }
  a.mu.Unlock()
 case "/host","/join": err=a.begin(r.URL.Path=="/host",strings.TrimSpace(r.Form.Get("room")))
	case "/send": err=a.send(r.Form.Get("message"))
	case "/disconnect": a.stop()
	case "/quit": a.stop();select{case a.quit<-struct{}{}:default:}
	default: http.NotFound(w,r);return
	}
	if err!=nil {http.Error(w,err.Error(),400);return}
	w.WriteHeader(http.StatusNoContent)
}

var page=template.Must(template.New("ghost").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ghost — WebRTC chat</title>
<style>
:root{color-scheme:dark;font:16px system-ui;background:#11151d;color:#e9edf4}body{max-width:760px;margin:40px auto;padding:0 20px}h1{font-size:26px;margin-bottom:4px}small{color:#a6b0bf}section{margin-top:22px;padding:18px;border:1px solid #394354;border-radius:12px;background:#1a212c}label{display:block;margin:10px 0 4px}input,button{font:inherit;border-radius:6px;border:1px solid #48566a;padding:9px;color:inherit;background:#242e3c}input{min-width:0;flex:1}button{cursor:pointer}button:disabled{opacity:.4;cursor:default}.row{display:flex;gap:8px;flex-wrap:wrap}#port{max-width:95px}#history{white-space:pre-wrap;overflow:auto;height:300px;overflow-wrap:anywhere;background:#10151d;padding:12px;border-radius:7px}#error{color:#ffadad;min-height:24px}#status{color:#a6d9ee}#room{min-width:160px}
</style></head><body>
<h1>Ghost / WebRTC chat</h1><small>Discovery server · TLS enabled</small><section><label for="server">Discovery server (hostname:port or https://host; alternatives separated by ;)</label><div class="row"><input id="server" autocomplete="off"><button id="saveServer">Save / Edit</button></div></section>
<section><label for="room">Room code</label><div class="row"><input id="room" autocomplete="off"><button id="copy">Copy</button></div>
<p><small>ICE automatically discovers addresses and ports.</small></p>
<p class="row"><button id="host">Host</button><button id="join">Join</button><button id="disconnect">Disconnect</button><button id="quit">Exit Ghost</button></p>
<div id="status">Idle</div></section>
<section><div id="history" role="log" aria-live="polite"></div><form id="sendForm" class="row"><input id="message" maxlength="4096" placeholder="Message" autocomplete="off"><button id="send">Send</button></form><div id="error" role="alert"></div><small>Encrypted peer messages. Share the room code privately.</small></section>
<script>
const token={{.}}, $=id=>document.getElementById(id);
let lastHistory='', running=true, pending=false, serverLoaded=false;
async function request(path,data){
  const opts={headers:{'X-Ghost-Token':token}};
  if(data){opts.method='POST';opts.body=new URLSearchParams(data)}
  const r=await fetch(path,opts);if(!r.ok)throw Error(await r.text());return r;
}
async function poll(){
  if(!running)return;
  try{const s=await (await request('/state')).json();
    $('status').textContent=s.Status;
    $('room').readOnly=s.Active;
    if(s.Active)$('room').value=s.Room;
    if(!serverLoaded){$('server').value=s.Server;serverLoaded=true;if(!s.Server)$('server').focus()}
    for(const k of ['host','join'])$(k).disabled=s.Active||!s.Server;
    $('server').disabled=$('saveServer').disabled=s.Active;
    $('disconnect').disabled=!s.Active;
    $('send').disabled=$('message').disabled=!s.Connected;
    const h=(s.History||[]).join('
');
    if(h!==lastHistory){$('history').textContent=h;$('history').scrollTop=$('history').scrollHeight;lastHistory=h}
  }catch(e){$('status').textContent='Local Ghost process unavailable'}
  if(running)setTimeout(poll,300);
}
async function action(path,data={}){
  if(pending)return false;pending=true;
  try{$('error').textContent='';await request(path,data);return true}
  catch(e){$('error').textContent=e.message;return false}
  finally{pending=false}
}
$('saveServer').onclick=async()=>{if(await action('/settings',{server:$('server').value}))serverLoaded=false};
$('host').onclick=()=>action('/host');
$('join').onclick=()=>action('/join',{room:$('room').value});
$('disconnect').onclick=()=>action('/disconnect');
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('room').value)}catch{$('room').select();document.execCommand('copy')}};
$('quit').onclick=async()=>{if(await action('/quit')){running=false;$('status').textContent='Ghost closed. You may close this tab.'}};
$('sendForm').onsubmit=async e=>{e.preventDefault();const v=$('message').value;if(await action('/send',{message:v}))$('message').value=''};
poll();
</script></body></html>`))

func main(){
	worker.Dispatch()
	listener,err:=net.Listen("tcp4","127.0.0.1:0")
	if err!=nil {log.Fatal(err)}
	defer listener.Close()
	var secret [32]byte
	if _,err=rand.Read(secret[:]);err!=nil {log.Fatal(err)}
	a:=&app{token:hex.EncodeToString(secret[:]),address:listener.Addr().String(),quit:make(chan struct{},1),view:state{Server:settings.Effective(),Status:"Enter a discovery server if not configured.",History:[]string{}}}
	server:=&http.Server{Handler:http.HandlerFunc(a.serve),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:30*time.Second,MaxHeaderBytes:16*1024}
	url:="http://"+a.address+"/?token="+a.token
	fmt.Println("Ghost local interface:",url)
	if os.Getenv("GHOST_NO_BROWSER")=="" { if cmd:=exec.Command("xdg-open",url);cmd.Start()==nil {go cmd.Wait()} }
	signals,stopSignals:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
	defer stopSignals()
	go func(){
		select {case <-a.quit:case <-signals.Done():a.stop()}
		ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
		defer cancel()
		_=server.Shutdown(ctx)
	}()
	if err=server.Serve(listener);err!=nil && err!=http.ErrServerClosed {log.Fatal(err)}
}
