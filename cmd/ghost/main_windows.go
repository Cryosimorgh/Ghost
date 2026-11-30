// Ghost GUI is a native Win32 frontend for the already verified chat CLI.
// The GUI owns presentation; the embedded chat worker owns networking.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
	"github.com/Cryosimorgh/Ghost/internal/worker"
	"github.com/Cryosimorgh/Ghost/internal/settings"
)

var (
	user32           = syscall.NewLazyDLL("user32.dll")
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	gdi32            = syscall.NewLazyDLL("gdi32.dll")
	registerClass    = user32.NewProc("RegisterClassExW")
	createWindow     = user32.NewProc("CreateWindowExW")
	defWindow        = user32.NewProc("DefWindowProcW")
	showWindow       = user32.NewProc("ShowWindow")
	updateWindow     = user32.NewProc("UpdateWindow")
	getMessage       = user32.NewProc("GetMessageW")
	translateMessage = user32.NewProc("TranslateMessage")
	dispatchMessage  = user32.NewProc("DispatchMessageW")
	postQuit         = user32.NewProc("PostQuitMessage")
	sendMessage      = user32.NewProc("SendMessageW")
	setText          = user32.NewProc("SetWindowTextW")
	getText          = user32.NewProc("GetWindowTextW")
	getTextLength    = user32.NewProc("GetWindowTextLengthW")
	enableWindow     = user32.NewProc("EnableWindow")
	setFocus         = user32.NewProc("SetFocus")
	setTimer         = user32.NewProc("SetTimer")
	killTimer        = user32.NewProc("KillTimer")
	loadCursor       = user32.NewProc("LoadCursorW")
	moduleHandle     = kernel32.NewProc("GetModuleHandleW")
	createFont       = gdi32.NewProc("CreateFontW")
	messageBox       = user32.NewProc("MessageBoxW")
	isDialogMessage  = user32.NewProc("IsDialogMessageW")
)

const (
	wmCreate      = 1
	wmDestroy     = 2
	wmClose       = 0x10
	wmCommand     = 0x111
	wmTimer       = 0x113
	wmSetFont     = 0x30
	wsChild       = 0x40000000
	wsVisible     = 0x10000000
	wsTabstop     = 0x10000
	wsVscroll     = 0x200000
	wsCaption     = 0x00c00000
	wsSysmenu     = 0x80000
	wsMinimizeBox = 0x20000
	esAutoHscroll = 0x80
	esMultiline   = 4
	esAutoVscroll = 0x40
	esReadOnly    = 0x800
	emSetSel      = 0xb1
	emReplaceSel  = 0xc2
	emScrollCaret = 0xb7
	emLimitText   = 0xc5
	emSetReadOnly = 0xcf
	wmCopy        = 0x301
	idServer      = 106
	idHost        = 101
	idJoin        = 102
	idCopy        = 103
	idDisconnect  = 104
	idSend        = 105
)

type windowClass struct {
	Size, Style                                                        uint32
	Callback                                                           uintptr
	ClassExtra, WindowExtra                                            int32
	Instance, Icon, Cursor, Background, MenuName, ClassName, SmallIcon uintptr
}
type point struct{ X, Y int32 }
type message struct {
	Hwnd           uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Pt             point
	Private        uint32
}

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}
func text(hwnd uintptr) string {
	n, _, _ := getTextLength.Call(hwnd)
	b := make([]uint16, int(n)+1)
	getText.Call(hwnd, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return syscall.UTF16ToString(b)
}
func put(hwnd uintptr, value string) { setText.Call(hwnd, uintptr(unsafe.Pointer(utf16(value)))) }
func enable(hwnd uintptr, yes bool) {
	var b uintptr
	if yes {
		b = 1
	}
	enableWindow.Call(hwnd, b)
}

// A single process represents a session. Only the GUI thread changes UI state.
type event struct {
	line string
	done bool
	sent string
}
type session struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	events   chan event
	outbox   chan string
	finished chan struct{}
	stopping bool
}

func startSession(args []string) (*session, error) {
	cmd, err := worker.Command(args...)
	if err != nil { return nil, err }
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = writer, writer
	if err = cmd.Start(); err != nil {
		stdin.Close()
		reader.Close()
		writer.Close()
		return nil, err
	}
	writer.Close()
	s := &session{cmd: cmd, stdin: stdin, events: make(chan event, 256), outbox: make(chan string, 16), finished: make(chan struct{})}
	go s.writeMessages()
	go func() {
		defer reader.Close()
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 128*1024)
		for scanner.Scan() {
			s.events <- event{line: scanner.Text()}
		}
		if err := scanner.Err(); err != nil {
			s.events <- event{line: "error: reading chat output: " + err.Error()}
		}
		if err := cmd.Wait(); err != nil {
			s.events <- event{line: "Process ended: " + err.Error()}
		}
		close(s.finished)
		s.events <- event{done: true}
	}()
	return s, nil
}

func (s *session) writeMessages() {
	for {
		select {
		case <-s.finished:
			return
		case value := <-s.outbox:
			_, err := fmt.Fprintln(s.stdin, value)
			if err != nil {
				select {
				case s.events <- event{line: "Send failed: " + err.Error()}:
				case <-s.finished:
				}
				return
			}
			if value == "/quit" {
				_ = s.stdin.Close()
				return
			}
			select {
			case s.events <- event{sent: value}:
			case <-s.finished:
				return
			}
		}
	}
}

func (s *session) stop(connected bool) {
	if s.stopping {
		return
	}
	s.stopping = true
	go func() {
		select {
		case s.outbox <- "/quit":
		default:
		}
		select {
		case <-s.finished:
			return
		case <-time.After(20 * time.Second):
			_ = s.cmd.Process.Kill()
		}
	}()
}

var app struct {
	hwnd, font, titleFont                                                  uintptr
	room, ip, port, host, join, copy, disconnect, log, input, send, status uintptr
	active                                                                 *session
	connected                                                              bool
	closing                                                                bool
	serverField, serverButton uintptr
	server string
}

func control(class, value string, style, ex uintptr, x, y, w, h int, id uintptr) uintptr {
	hwnd, _, _ := createWindow.Call(ex, uintptr(unsafe.Pointer(utf16(class))), uintptr(unsafe.Pointer(utf16(value))), style|wsChild|wsVisible, uintptr(x), uintptr(y), uintptr(w), uintptr(h), app.hwnd, id, 0, 0)
	sendMessage.Call(hwnd, wmSetFont, app.font, 1)
	return hwnd
}
func label(value string, x, y, w, h int) uintptr {
	return control("STATIC", value, 0, 0, x, y, w, h, 0)
}
func edit(value string, x, y, w, h int) uintptr {
	return control("EDIT", value, wsTabstop|esAutoHscroll, 0x200, x, y, w, h, 0)
}
func button(value string, x, y, w, h int, id uintptr) uintptr {
	return control("BUTTON", value, wsTabstop, 0, x, y, w, h, id)
}
func font(height, weight int) uintptr {
	h, _, _ := createFont.Call(uintptr(height), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf16("Segoe UI"))))
	return h
}

func createUI() {
	app.font = font(17, 400)
	app.titleFont = font(26, 600)
	title := label("Ghost  /  WebRTC chat", 20, 14, 700, 36)
	sendMessage.Call(title, wmSetFont, app.titleFont, 1)
	label("Discovery server (TLS)", 22, 52, 165, 25)
 app.server=settings.Effective()
 app.serverField=edit(app.server,185,50,390,29)
 app.serverButton=button("Save / Edit",585,50,125,29,idServer)
	label("Room code", 22, 88, 130, 22)
	app.room = edit("", 22, 111, 475, 29)
	app.copy = button("Copy", 507, 111, 90, 29, idCopy)
	label("Automatic ICE address and port discovery", 22, 165, 690, 24)
	app.host = button("Host", 22, 221, 145, 34, idHost)
	app.join = button("Join", 177, 221, 145, 34, idJoin)
	app.disconnect = button("Disconnect", 332, 221, 165, 34, idDisconnect)
	app.status = label("Idle — host or join a room.", 22, 268, 705, 23)
	app.log = control("EDIT", "", esMultiline|esAutoVscroll|esReadOnly|wsVscroll|wsTabstop, 0x200, 22, 299, 700, 231, 0)
	sendMessage.Call(app.log, emLimitText, 1024*1024, 0)
	app.input = edit("", 22, 543, 575, 33)
	sendMessage.Call(app.input, emLimitText, 4096, 0)
	app.send = button("Send", 607, 543, 115, 33, idSend)
	label("Encrypted peer messages. Share the room code privately.", 22, 590, 700, 22)
	if app.server==""{put(app.status,"Enter your discovery server and click Save / Edit.");setFocus.Call(app.serverField)}
 refresh()
 setTimer.Call(app.hwnd, 1, 50, 0)
}
func refresh() {
	idle := app.active == nil
	for _, h := range []uintptr{app.host, app.join} {
		enable(h, idle && app.server!="")
	}
	enable(app.serverField,idle)
	enable(app.serverButton,idle)
	var readOnly uintptr
	if !idle {
		readOnly = 1
	}
	sendMessage.Call(app.room, emSetReadOnly, readOnly, 0)
	enable(app.copy, true)
	enable(app.disconnect, !idle && !app.active.stopping)
	ready := !idle && app.connected && !app.active.stopping
	enable(app.input, ready)
	enable(app.send, ready)
}
func appendLog(s string) {
	if n, _, _ := getTextLength.Call(app.log); n > 900000 {
		put(app.log, "[Older history cleared]\r\n")
	}
	n, _, _ := getTextLength.Call(app.log)
	sendMessage.Call(app.log, emSetReadOnly, 0, 0)
	sendMessage.Call(app.log, emSetSel, n, n)
	sendMessage.Call(app.log, emReplaceSel, 0, uintptr(unsafe.Pointer(utf16(s+"\r\n"))))
	sendMessage.Call(app.log, emSetReadOnly, 1, 0)
	sendMessage.Call(app.log, emScrollCaret, 0, 0)
}
func begin(host bool) {
	if app.active != nil {
		return
	}
	if strings.TrimSpace(text(app.serverField))!=app.server {put(app.status,"Save / Edit the discovery address first.");return}
 args,err:=settings.Args(app.server);if err!=nil{put(app.status,err.Error());return}
 args=append(args,"-timeout","10s","-wait","2m")
	room := strings.TrimSpace(text(app.room))
	if !host && room != "" {
		args = append(args, "-room", room)
	}
	if host {
		args = append(args, "host")
	} else {
		if room == "" {
			put(app.status, "Enter the host's room code.")
			return
		}
		args = append(args, "join")
	}
	s, err := startSession(args)
	if err != nil {
		put(app.status, "Could not start chat.")
		appendLog(err.Error())
		return
	}
	app.active = s
	if host {
		put(app.room, "")
	}
	app.connected = false
	put(app.log, "")
	put(app.status, "Contacting discovery server…")
	refresh()
}
func handleEvent(e event) {
	if e.done {
		app.active = nil
		app.connected = false
		put(app.status, "Disconnected — host or join again.")
		refresh()
		if app.closing {
			postQuit.Call(0)
		}
		return
	}
	if e.sent != "" {
		appendLog("You: " + e.sent)
		return
	}
	line := e.line
	switch {
	case strings.HasPrefix(line, "Room: "):
		put(app.room, strings.TrimPrefix(line, "Room: "))
		appendLog(line)
	case strings.HasPrefix(line, "Waiting for peer"):
		put(app.status, "Waiting for peer — copy and share the room code.")
		appendLog(line)
	case strings.HasPrefix(line, "Connected directly."):
		app.connected = true
		put(app.status, "Connected directly")
		appendLog("Connected. You can now send messages.")
		refresh()
		setFocus.Call(app.input)
	case strings.HasPrefix(line, "Peer: "):
		value := strings.TrimPrefix(line, "Peer: ")
		if decoded, err := strconv.Unquote(value); err == nil {
			value = decoded
		}
		value = strings.NewReplacer("\r", "\\r", "\n", "\\n", "\x00", "\\0").Replace(value)
		appendLog("Peer: " + value)
	default:
		appendLog(line)
	}
}
func drain() {
	if app.active == nil {
		return
	}
	for i := 0; i < 100; i++ {
		select {
		case e := <-app.active.events:
			handleEvent(e)
			if app.active == nil {
				return
			}
		default:
			return
		}
	}
}
func send() {
	if app.active == nil || !app.connected || app.active.stopping {
		return
	}
	value := text(app.input)
	if strings.TrimSpace(value) == "" {
		return
	}
	if value == "/quit" || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
		put(app.status, "Use Disconnect, or enter a single message up to 4096 bytes.")
		return
	}
	// Queue writes off the GUI thread, so a stalled peer cannot freeze the window.
	select {
	case app.active.outbox <- value:
	default:
		put(app.status, "Send queue full; try again.")
		return
	}
	put(app.input, "")
	setFocus.Call(app.input)
}
func disconnect() {
	if app.active != nil {
		app.active.stop(app.connected)
		put(app.status, "Disconnecting…")
		refresh()
	}
}
func wndProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCreate:
		app.hwnd = hwnd
		createUI()
		return 0
	case wmTimer:
		drain()
		return 0
	case wmCommand:
		switch wparam & 0xffff {
		case idServer:
   if app.active==nil {
    value,err:=settings.Save(text(app.serverField));if err!=nil{put(app.status,err.Error());return 0}
    app.server=value;put(app.serverField,value);put(app.status,"Discovery server saved.");refresh()
   }
  case idHost:
			begin(true)
		case idJoin:
			begin(false)
		case idSend:
			send()
		case idDisconnect:
			disconnect()
		case idCopy:
			sendMessage.Call(app.room, emSetSel, 0, ^uintptr(0))
			sendMessage.Call(app.room, wmCopy, 0, 0)
		}
		return 0
	case wmClose:
		if app.active != nil {
			app.closing = true
			disconnect()
			showWindow.Call(hwnd, 0)
			return 0
		}
	case wmDestroy:
		killTimer.Call(hwnd, 1)
		postQuit.Call(0)
		return 0
	}
	r, _, _ := defWindow.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}
func main() {
	worker.Dispatch()
	// Win32 window creation and event dispatch must stay on one OS thread.
	runtime.LockOSThread()
	runWindow()
}
func runWindow() {
	instance, _, _ := moduleHandle.Call(0)
	cursor, _, _ := loadCursor.Call(0, 32512)
	className := utf16("GhostChatWindow")
	class := windowClass{Style: 3, Callback: syscall.NewCallback(wndProc), Instance: instance, Cursor: cursor, Background: 6, ClassName: uintptr(unsafe.Pointer(className))}
	class.Size = uint32(unsafe.Sizeof(class))
	if r, _, e := registerClass.Call(uintptr(unsafe.Pointer(&class))); r == 0 {
		messageBox.Call(0, uintptr(unsafe.Pointer(utf16(fmt.Sprint(e)))), uintptr(unsafe.Pointer(utf16("Ghost GUI startup error"))), 0x10)
		return
	}
	hwnd, _, e := createWindow.Call(0, class.ClassName, uintptr(unsafe.Pointer(utf16("Ghost — Messaging test"))), wsCaption|wsSysmenu|wsMinimizeBox, 0x80000000, 0x80000000, 760, 665, 0, 0, instance, 0)
	if hwnd == 0 {
		messageBox.Call(0, uintptr(unsafe.Pointer(utf16(fmt.Sprint(e)))), uintptr(unsafe.Pointer(utf16("Ghost GUI startup error"))), 0x10)
		return
	}
	runtime.KeepAlive(className)
	showWindow.Call(hwnd, 5)
	updateWindow.Call(hwnd)
	var msg message
	for {
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if msg.Message == 0x100 && msg.WParam == 13 && msg.Hwnd == app.input {
			send()
			continue
		}
		if result, _, _ := isDialogMessage.Call(hwnd, uintptr(unsafe.Pointer(&msg))); result == 0 {
			translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}
}
