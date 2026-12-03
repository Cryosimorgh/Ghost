// Ghost TUI, adapted from the contributed Linux terminal frontend.
// Presentation and process lifecycle only: the same chat CLI owns WebRTC.
package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"
	"github.com/Cryosimorgh/Ghost/internal/worker"
	"github.com/Cryosimorgh/Ghost/internal/settings"
)

const (
	fRoom = iota
	fHost
	fJoin
	fCopy
	fDisc
	fInput
	focusCount
)

const keyPrev = rune(27)

type event struct {
	line, sent string
	done bool
}
type session struct {
	cmd *exec.Cmd
	stdin io.WriteCloser
	events chan event
	outbox chan string
	finished chan struct{}
	stopping bool
}

// Start the embedded WebRTC worker, independent of the working directory.
func startSession(args []string) (*session,error) {
	cmd,err:=worker.Command(args...)
	if err!=nil{return nil,err}
	configureProcess(cmd)
	stdin,err:=cmd.StdinPipe()
	if err!=nil {return nil,err}
	reader,writer,err:=os.Pipe()
	if err!=nil {stdin.Close();return nil,err}
	cmd.Stdout,cmd.Stderr=writer,writer
	if err=cmd.Start();err!=nil {stdin.Close();reader.Close();writer.Close();return nil,err}
	writer.Close()
	s:=&session{cmd:cmd,stdin:stdin,events:make(chan event,256),outbox:make(chan string,16),finished:make(chan struct{})}
	go s.writeMessages()
	go func(){
		defer reader.Close()
		scanner:=bufio.NewScanner(reader)
		scanner.Buffer(make([]byte,4096),128*1024)
		for scanner.Scan(){s.events<-event{line:scanner.Text()}}
		if err:=scanner.Err();err!=nil {
			killProcess(cmd)
			s.events<-event{line:"error: reading chat output: "+err.Error()}
		}
		err:=cmd.Wait()
		close(s.finished)
		if err!=nil {s.events<-event{line:"Process ended: "+err.Error()}}
		s.events<-event{done:true}
	}()
	return s,nil
}

func(s *session) writeMessages(){
	for {
		select{
		case <-s.finished:return
		case value:=<-s.outbox:
			if _,err:=fmt.Fprintln(s.stdin,value);err!=nil{
				select{case s.events<-event{line:"Send failed: "+err.Error()}:case <-s.finished:}
				return
			}
			if value=="/quit"{s.stdin.Close();return}
			select{case s.events<-event{sent:value}:case <-s.finished:}
		}
	}
}
func(s *session) stop(connected bool){
	if s.stopping{return}
	s.stopping=true
	go func(){
		select{case s.outbox<-"/quit":default:}
		select{case <-s.finished:return;case <-time.After(20*time.Second):killProcess(s.cmd)}
	}()
}

// Only the UI loop mutates application state.
type application struct {
	room,input,status string
	server,serverEdit string
	editingServer bool
	focus int
	log []string
	active *session
	connected,quitting bool
	out *bufio.Writer
	width,height int
}
func(a *application) appendLog(line string){
	if len(a.log)>=50000 {a.log=append(a.log[10000:],"[Older history cleared]")}
	a.log=append(a.log,safeText(line))
}

// Terminal escape/control sequences must never be emitted from peer text.
func safeText(s string)string{
	return strings.Map(func(r rune)rune{
		if unicode.IsControl(r)||unicode.In(r,unicode.Cf){return '�'}
		return r
	},s)
}
func discoveryArgs()[]string{
	host,port:=os.Getenv("GHOST_DISCOVERY_HOST"),os.Getenv("GHOST_DISCOVERY_PORT")
	if host==""{host,_,_=settings.Parse(settings.Effective());if h,p,e:=settings.Parse(settings.Effective());e==nil{host=h;port=strconv.Itoa(p)}}
	if port==""{port="443"}
	args:=[]string{"-host",host,"-port",port,"-timeout","10s","-wait","2m"}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("GHOST_DISCOVERY_PLAIN"))){
	case "1","true","yes","on":args=append(args,"-plain")
	}
	// GHOST_STUN is inherited by the chat subprocess, including an empty value.
	return args
}

func(a *application) begin(host bool){
	if a.active!=nil{return}
	if a.server==""{a.editingServer=true;a.status="Enter discovery server";return}
	args,err:=settings.Args(a.server);if err!=nil{a.status=err.Error();return}
 args=append(args,"-timeout","10s","-wait","2m")
 switch strings.ToLower(strings.TrimSpace(os.Getenv("GHOST_DISCOVERY_PLAIN"))){case "1","true","yes","on":args=append(args,"-plain") }
	if host{args=append(args,"host")}else{
		room:=strings.TrimSpace(a.room)
		if room==""{a.status="Enter the host's room code.";return}
		args=append(args,"-room",room,"join")
	}
	s,err:=startSession(args)
	if err!=nil{a.status="Could not start chat.";a.appendLog(err.Error());return}
	a.active=s
	if host{a.room=""}
	a.connected=false
	a.log=nil
	a.input=""
	a.status="Contacting discovery server..."
	a.focus=fRoom
}

func(a *application) disconnect(){
	if a.active!=nil{
		a.active.stop(a.connected)
		a.connected=false
		a.status="Disconnecting..."
	}
}
func(a *application) send(){
	if a.active==nil||!a.connected||a.active.stopping{a.status="Not connected.";return}
	value:=a.input
	if strings.TrimSpace(value)==""{return}
	if value=="/quit"||len(value)>4096||strings.ContainsAny(value,"\r\n"){a.status="Enter one message of up to 4096 bytes; use Disconnect to quit.";return}
	select{case a.active.outbox<-value:a.input="";default:a.status="Send queue full; try again."}
}
func(a *application) copyRoom(){
	if a.room==""{a.status="No room code to copy.";return}
	// OSC 52 is terminal-dependent; do not claim success without confirmation.
	if nativeCopy(a.room)==nil{a.status="Room code copied.";return}
	a.out.WriteString("\x1b]52;c;"+base64.StdEncoding.EncodeToString([]byte(a.room))+"\a")
	a.status="Clipboard requested (OSC 52); copy manually if unsupported."
}
func(a *application) handleEvent(e event){
	if e.done{
		a.active=nil
		a.connected=false
		a.status="Disconnected — host or join again."
		a.focus=fRoom
		return
	}
	if e.sent!=""{a.appendLog("You: "+e.sent);return}
	line:=e.line
	switch{
	case strings.HasPrefix(line,"Room: "):
		a.room=safeText(strings.TrimPrefix(line,"Room: "))
		a.appendLog(line)
	case strings.HasPrefix(line,"Waiting for peer"):
		a.status="Waiting for peer — share the room code privately."
		a.appendLog(line)
	case strings.HasPrefix(line,"Negotiating WebRTC"):
		a.status="Negotiating WebRTC..."
		a.appendLog(line)
	case strings.HasPrefix(line,"Connected."):
		if a.active!=nil&&!a.active.stopping{
			a.connected=true
			a.status="Connected — encrypted WebRTC"
			a.focus=fInput
		}
		a.appendLog("Connected. Type a message and press Enter.")
	case strings.HasPrefix(line,"Peer: "):
		value:=strings.TrimPrefix(line,"Peer: ")
		if decoded,err:=strconv.Unquote(value);err==nil{value=decoded}
		a.appendLog("Peer: "+value)
	default:a.appendLog(line)
	}
}

func(a *application) enabled(f int)bool{
	switch f {
	case fRoom,fHost,fJoin:return a.active==nil
	case fCopy:return a.room!=""
	case fDisc:return a.active!=nil&&!a.active.stopping
	case fInput:return a.connected&&a.active!=nil&&!a.active.stopping
	}
	return false
}
func(a *application) moveFocus(delta int){
	for i:=0;i<focusCount;i++{
		a.focus=(a.focus+delta+focusCount)%focusCount
		if a.enabled(a.focus){return}
	}
}
func(a *application) handleKey(r rune)bool{
	if a.editingServer {
  switch r {
  case 3:return true
  case 8,127:rr:=[]rune(a.serverEdit);if len(rr)>0{a.serverEdit=string(rr[:len(rr)-1])}
  case '\r','\n':v,e:=settings.Save(a.serverEdit);if e!=nil{a.status=e.Error()}else{a.server=v;a.editingServer=false;a.status="Discovery server saved."}
  default:if !unicode.IsControl(r)&&len(a.serverEdit)<255{a.serverEdit+=string(r)}
  };return false
 }
 if r==19 && a.active==nil {a.editingServer=true;a.serverEdit=a.server;a.status="Edit discovery server; Enter saves";return false}
 switch r{
 case 3: // Ctrl+C
		if a.active==nil{return true}
		a.quitting=true;a.disconnect()
	case 4: // Ctrl+D
		if a.active==nil{return true}
		a.disconnect()
	case 9:a.moveFocus(1)
	case keyPrev,17:a.moveFocus(-1)
	case 8,127:
		var field *string
		if a.focus==fRoom&&a.enabled(fRoom){field=&a.room}
		if a.focus==fInput&&a.enabled(fInput){field=&a.input}
		if field!=nil{runes:=[]rune(*field);if len(runes)>0{*field=string(runes[:len(runes)-1])}}
	case '\r','\n':
		if !a.enabled(a.focus){return false}
		switch a.focus{
		case fHost:a.begin(true)
		case fJoin:a.begin(false)
		case fCopy:a.copyRoom()
		case fDisc:a.disconnect()
		case fInput:a.send()
		case fRoom:a.moveFocus(1)
		}
	default:
		if unicode.IsControl(r)||unicode.In(r,unicode.Cf){return false}
		if a.focus==fRoom&&a.enabled(fRoom)&&len(a.room)+len(string(r))<=64{a.room+=string(r)}
		if a.focus==fInput&&a.enabled(fInput)&&len(a.input)+len(string(r))<=4096{a.input+=string(r)}
	}
	return false
}

// Preserve the patch's ANSI terminal layout, focus highlights and resize
// behavior. Polling dimensions works on Windows as well as Unix.
func tail(s string,n int)string{
	r:=[]rune(s);if n<=0{return ""};if len(r)>n{return string(r[len(r)-n:])};return s
}
func fit(s string,n int)string{
	if n<=0{return ""}
	r:=[]rune(s);if len(r)>n{r=r[:n]};return string(r)
}
func wrapText(s string,w int)[]string{
	if w<1{w=1}
	r:=[]rune(s);var lines []string
	for len(r)>w{lines=append(lines,string(r[:w]));r=r[w:]}
	return append(lines,string(r))
}
func(a *application) draw(){
	w,h,err:=term.GetSize(int(os.Stdout.Fd()))
	if err!=nil||w<1||h<1{w,h=80,24}
	a.width,a.height=w,h
	var b strings.Builder
	b.WriteString("\x1b[H\x1b[?25l")
	if w<45||h<12{
		b.WriteString("\x1b[2J\x1b[H"+fit("Resize terminal (minimum 45 x 12)",w))
		a.out.WriteString(b.String());a.out.Flush();return
	}
	row:=0
	line:=func(s string){b.WriteString(s+"\x1b[0m\x1b[K");row++;if row<h{b.WriteString("\r\n")}}
	line("\x1b[1;36mGhost — WebRTC chat (TUI)")
	if a.editingServer {line(fit("Discovery server: "+safeText(a.serverEdit),w-1))} else {line(fit("Discovery: "+safeText(a.server)+"  [Ctrl+S Edit]",w-1))}
	roomW:=min(w-14,64)
	highlight:=func(s string,f int)string{if a.focus==f&&a.enabled(f){return "\x1b[7m"+s+"\x1b[0m"};return s}
	visible:=tail(a.room,roomW)
	line("Room code: ["+highlight(visible+strings.Repeat(" ",roomW-len([]rune(visible))),fRoom)+"]")
	labels:=[]string{"Host","Join","Copy","Disconnect"}
	var buttons strings.Builder
	for i,label:=range labels{
		attr:="\x1b[90m"
		if a.enabled(fHost+i){attr="\x1b[1m"}
		if a.focus==fHost+i&&a.enabled(fHost+i){attr="\x1b[7;1m"}
		buttons.WriteString(attr+"["+label+"]\x1b[0m ")
	}
	line(buttons.String())
	line("\x1b[33m"+fit("Status: "+safeText(a.status),w-1))
	line("\x1b[90m"+strings.Repeat("─",w-1))
	var logs []string
	for _,entry:=range a.log{logs=append(logs,wrapText(entry,w-1)...)}
	logArea:=h-8
	if len(logs)>logArea{logs=logs[len(logs)-logArea:]}
	for _,entry:=range logs{line(entry)}
	for row<h-2{line("")}
	inputW:=w-4
	input:=tail(a.input,inputW)
	line("› "+highlight(input+strings.Repeat(" ",inputW-len([]rune(input))),fInput))
	line("\x1b[90m"+fit("Tab/Shift+Tab: focus · Enter: action · Ctrl+C: exit",w-1))
	// Place the caret at the end of the currently visible input, not padding.
	if a.focus==fInput&&a.enabled(fInput){fmt.Fprintf(&b,"\x1b[%d;%dH\x1b[?25h",h-1,min(w,3+len([]rune(input))))}
	if a.focus==fRoom&&a.enabled(fRoom){fmt.Fprintf(&b,"\x1b[3;%dH\x1b[?25h",min(w,13+len([]rune(visible))))}
	a.out.WriteString(b.String());a.out.Flush()
}

// Shift+Tab is CSI Z. Other terminal escape sequences are consumed, never
// inserted into fields. Bracketed paste is accepted as ordinary text.
func keyLoop(keys chan<- rune){
	defer close(keys)
	reader:=bufio.NewReader(os.Stdin)
	for{
		r,_,err:=reader.ReadRune();if err!=nil{return}
		if r!=27{keys<-r;continue}
		p,err:=reader.Peek(1);if err!=nil{return}
		if p[0]!='['&&p[0]!='O'{keys<-keyPrev;continue}
		reader.Discard(1)
		for{
			end,_,err:=reader.ReadRune();if err!=nil{return}
			if end>=0x40&&end<=0x7e{if end=='Z'{keys<-keyPrev};break}
		}
	}
}
func runTUI()error{
	if !term.IsTerminal(int(os.Stdin.Fd()))||!term.IsTerminal(int(os.Stdout.Fd())){return fmt.Errorf("an interactive ANSI terminal is required")}
	restoreOutput,err:=prepareOutput();if err!=nil{return err};defer restoreOutput()
	old,err:=term.MakeRaw(int(os.Stdin.Fd()));if err!=nil{return err}
	defer term.Restore(int(os.Stdin.Fd()),old)
	a:=application{server:settings.Effective(),status:"Idle — host or join a room.",focus:fRoom,out:bufio.NewWriter(os.Stdout)}
	if a.server==""{a.editingServer=true;a.status="Enter discovery server (hostname:port or https://host) and press Enter"}
	a.out.WriteString("\x1b[?1049h\x1b[?25l");a.out.Flush()
	defer func(){
		if a.active!=nil{killProcess(a.active.cmd)}
		a.out.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l");a.out.Flush()
	}()
	keys:=make(chan rune,32);go keyLoop(keys)
	signals:=make(chan os.Signal,1);watchSignals(signals);defer signal.Stop(signals)
	ticker:=time.NewTicker(250*time.Millisecond);defer ticker.Stop()
	a.draw()
	for{
		var events <-chan event
		if a.active!=nil{events=a.active.events}
		select{
		case r,ok:=<-keys:
			if !ok||a.handleKey(r){return nil}
			a.draw()
		case e:=<-events:
			a.handleEvent(e);a.draw()
		case <-signals:
			if a.active==nil{return nil}
			a.quitting=true;a.disconnect();a.draw()
		case <-ticker.C:
			w,h,err:=term.GetSize(int(os.Stdout.Fd()))
			if err==nil&&(w!=a.width||h!=a.height){a.draw()}
		}
		if a.quitting&&a.active==nil{return nil}
	}
}
func main(){
	worker.Dispatch()
	if err:=runTUI();err!=nil{fmt.Fprintln(os.Stderr,"error:",err);os.Exit(1)}
}
