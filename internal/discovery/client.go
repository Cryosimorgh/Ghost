// Package discovery implements the existing TLS/JSONL rendezvous protocol.
package discovery

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"github.com/Cryosimorgh/Ghost/internal/settings"
)

const maxLineBytes = 64 * 1024 // Local safety limit, not the server's advertised limit.

// Configuration and transport -------------------------------------------------

type Config struct {
	HTTPS bool
 Host       string
	Port       int
	TLS        bool
	ServerName string
	Insecure   bool // Explicit testing override only.
	CAFiles    string
	Timeout    time.Duration
}

func (cfg Config) connect(ctx context.Context) (net.Conn, error) {
	if cfg.Host == "" || cfg.Port < 1 || cfg.Port > 65535 || cfg.Timeout <= 0 {
		return nil, errors.New("invalid host, port or timeout")
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	address := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{}
	
	tlsConfig := &tls.Config{ServerName: cfg.ServerName, MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.Insecure}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = cfg.Host
	}
	if cfg.CAFiles != "" {
		roots := x509.NewCertPool() // Explicit CA files replace the system trust pool.
		for _, path := range strings.Split(cfg.CAFiles, ",") {
			path = strings.TrimSpace(path)
			pem, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read CA %q: %w", path, err)
			}
			if !roots.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("no valid certificate in %q", path)
			}
		}
		tlsConfig.RootCAs = roots
	}
	started:=time.Now()
 raw,err:=dialer.DialContext(ctx,"tcp",address)
 if err!=nil{
  var dns *net.DNSError
  if errors.As(err,&dns){return nil,fmt.Errorf("discovery DNS resolution failed after %s: %w",time.Since(started).Round(time.Millisecond),err)}
  return nil,fmt.Errorf("discovery TCP connection failed after %s: %w",time.Since(started).Round(time.Millisecond),err)
 }
 if !cfg.TLS{return raw,nil}
 tcpElapsed:=time.Since(started).Round(time.Millisecond)
 conn:=tls.Client(raw,tlsConfig)
 if err=conn.HandshakeContext(ctx);err!=nil{
  _=raw.Close()
  return nil,fmt.Errorf("discovery TLS handshake failed (TCP connected in %s; total %s): %w",tcpElapsed,time.Since(started).Round(time.Millisecond),err)
 }
 return conn,nil
}

// Wire protocol ---------------------------------------------------------------

type Request struct {
	Op    string  `json:"op"`
	Key   string  `json:"key"`
	Value *string `json:"value,omitempty"` // Preserve empty values on SET.
}

type Reply struct {
	OK      *bool   `json:"ok"` // A missing field is a malformed reply, not a server rejection.
	Key     string  `json:"key,omitempty"`
	Value   string  `json:"value"`
	Expires float64 `json:"expires,omitempty"`
	Deleted bool    `json:"deleted"`
	Error   string  `json:"error,omitempty"`
}

func (r Reply) accepted() bool { return r.OK != nil && *r.OK }
func (r Reply) missing() bool {
	return !r.accepted() && (r.Error == "not found" || r.Error == "expired")
}
func (r Reply) check() error {
	if r.accepted() {
		return nil
	}
	if r.Error == "" {
		return errors.New("server rejected operation")
	}
	return fmt.Errorf("server: %s", r.Error)
}

// Client owns a sequential request/reply stream. A transport or framing error
// invalidates the connection: retrying blindly could duplicate a write or read
// the previous operation's reply. Callers must open a fresh client instead.
type Client struct {
 http *httpSession
	conn    net.Conn
	reader  *bufio.Reader
	timeout time.Duration
	mu      sync.Mutex
	broken  bool
}

func OpenClient(ctx context.Context, cfg Config) (*Client, error) {
 if cfg.HTTPS{h,err:=newHTTP(cfg);if err!=nil{return nil,err};return &Client{http:h,timeout:cfg.Timeout},nil}
	conn, err := cfg.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	return &Client{conn: conn, reader: bufio.NewReaderSize(conn, maxLineBytes+1), timeout: cfg.Timeout}, nil
}

func (c *Client) Close() error { if c.http!=nil{c.http.close();return nil};return c.conn.Close() }

func (c *Client) exchange(line []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return nil, errors.New("connection unusable; reconnect")
	}
	if len(line) > maxLineBytes || strings.ContainsAny(string(line), "\r\n") {
		return nil, errors.New("request must be a single bounded JSON line")
	}
	response, err := c.exchangeLine(line)
	if err != nil {
		c.broken = true
		_ = c.Close()
	}
	return response, err
}

func (c *Client) exchangeLine(line []byte) ([]byte, error) {
 if c.http!=nil{return c.http.request("POST","/v1/discovery",line)}
	if err := c.conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, err
	}
	defer c.conn.SetDeadline(time.Time{})
	if _, err := c.conn.Write(append(append([]byte(nil), line...), '\n')); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}
	reply, err := c.reader.ReadSlice('\n')
	if err != nil {
		return nil, fmt.Errorf("read complete reply: %w", err)
	}
	if len(reply)-1 > maxLineBytes {
		return nil, errors.New("reply exceeds local size limit")
	}
	return append([]byte(nil), reply...), nil
}

// Execute is the typed protocol entry point; server rejections are returned as
// replies so that GET misses remain distinguishable from network failures.
func (c *Client) Execute(req Request) (Reply, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return Reply{}, err
	}
	raw, err := c.exchange(line)
	if err != nil {
		return Reply{}, err
	}
	var reply Reply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return Reply{}, fmt.Errorf("invalid server JSON: %w", err)
	}
	if reply.OK == nil {
		return Reply{}, errors.New("server reply has no ok field")
	}
	return reply, nil
}

// Small, typed API for application code.
func (c *Client) Set(key, value string) (float64, error) {
	r, err := c.Execute(Request{Op: "set", Key: key, Value: &value})
	if err != nil {
		return 0, err
	}
	return r.Expires, r.check()
}
func (c *Client) Get(key string) (value string, expires float64, found bool, err error) {
	r, err := c.Execute(Request{Op: "get", Key: key})
	if err != nil {
		return "", 0, false, err
	}
	if r.missing() {
		return "", 0, false, nil
	}
	if err := r.check(); err != nil {
		return "", 0, false, err
	}
	return r.Value, r.Expires, true, nil
}
func (c *Client) Delete(key string) (bool, error) {
	r, err := c.Execute(Request{Op: "delete", Key: key})
	if err != nil {
		return false, err
	}
	return r.Deleted, r.check()
}

// CLI -------------------------------------------------------------------------

func Run(args []string, in io.Reader, out, diagnostics io.Writer) error {
	var cfg Config
 var endpoint string
	var plain, jsonOutput, configure bool
	flags := flag.NewFlagSet("discovery", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	flags.BoolVar(&configure,"configure",false,"save discovery endpoint and exit")
	flags.StringVar(&endpoint,"endpoint","","HTTPS discovery origin or legacy hostname:port")
 flags.StringVar(&cfg.Host, "host", "", "server hostname or IP")
	flags.IntVar(&cfg.Port, "port", 443, "server TCP port")
	flags.BoolVar(&cfg.TLS, "tls", true, "enable TLS")
	flags.BoolVar(&plain, "plain", false, "disable TLS (local development only)")
	flags.StringVar(&cfg.ServerName, "sni", "", "TLS certificate hostname override")
	flags.BoolVar(&cfg.Insecure, "insecure", false, "skip certificate verification (testing only)")
	flags.StringVar(&cfg.CAFiles, "ca", "", "comma-separated trusted PEM files")
	flags.DurationVar(&cfg.Timeout, "timeout", 10*time.Second, "connection and per-request timeout")
	flags.BoolVar(&jsonOutput, "json", false, "machine-readable reply for set/get/del")
	flags.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: discovery [flags] [demo | relay | set KEY VALUE | get KEY | del KEY]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if configure {
  _,err:=settings.Prompt(in,diagnostics);return err
 }
 if endpoint!=""||cfg.Host=="" {
  value:=endpoint;if value==""{value=settings.Effective()}
  if value=="" { var err error;value,err=settings.Prompt(in,diagnostics);if err!=nil{return err} }
  es,err:=settings.ParseEndpoints(value);if err!=nil{return err};if len(es)!=1{return errors.New("discovery CLI requires one endpoint; use -endpoint")};cfg.Host=es[0].Host;cfg.HTTPS=es[0].HTTPS;p:=es[0].Port
  explicitPort:=false;flags.Visit(func(f *flag.Flag){if f.Name=="port"{explicitPort=true}});if !explicitPort{cfg.Port=p}
 }
 cfg.TLS = cfg.TLS && !plain
	command := flags.Arg(0)
	if command == "" {
		command = "demo"
	}
	operands := flags.Args()
	if len(operands) > 0 {
		operands = operands[1:]
	}
	expectedArgs := map[string]int{"demo": 0, "relay": 0, "set": 2, "get": 1, "del": 1, "delete": 1}
	n, valid := expectedArgs[command]
	if !valid || len(operands) != n {
		flags.Usage()
		return errors.New("invalid command or arguments")
	}
	if jsonOutput && (command == "demo" || command == "relay") {
		return errors.New("-json is for set/get/del only")
	}
	client, err := OpenClient(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer client.Close()
	switch command {
	case "demo":
		return runDemo(client, out)
	case "relay":
		return runRelay(client, in, out)
	}
	req := Request{Op: command, Key: operands[0]}
	if command == "set" {
		req.Value = &operands[1]
	}
	if command == "del" {
		req.Op = "delete"
	}
	reply, err := client.Execute(req)
	if err != nil {
		return err
	}
	if jsonOutput {
		if err := json.NewEncoder(out).Encode(reply); err != nil {
			return err
		}
	} else if req.Op == "get" && reply.missing() {
		fmt.Fprintf(out, "get %q -> not found\n", req.Key)
	} else if reply.accepted() {
		switch req.Op {
		case "set":
			fmt.Fprintf(out, "set %q -> ok expires=%v\n", req.Key, reply.Expires)
		case "get":
			fmt.Fprintf(out, "get %q -> %q expires=%v\n", req.Key, reply.Value, reply.Expires)
		case "delete":
			fmt.Fprintf(out, "del %q -> deleted=%v\n", req.Key, reply.Deleted)
		}
	}
	if req.Op == "get" && reply.missing() {
		return nil
	}
	return reply.check()
}

// Relay forwards raw lines without re-encoding them; idle stdin is intentional.
// Each network round trip is still bounded by Config.Timeout.
func runRelay(client *Client, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxLineBytes+2)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		reply, err := client.exchange(line)
		if err != nil {
			return err
		}
		if _, err := out.Write(reply); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func runDemo(client *Client, out io.Writer) error {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	key := "demo-" + hex.EncodeToString(nonce[:])
	value := "JSONL round-trip: empty? no; unicode: سلام"
	expires, err := client.Set(key, value)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_, _ = client.Delete(key)
		}
	}() // Best-effort cleanup on failure.
	fmt.Fprintf(out, "SET OK (expires=%v)\n", expires)
	got, _, found, err := client.Get(key)
	if err != nil {
		return err
	}
	if !found || got != value {
		return errors.New("GET round-trip mismatch")
	}
	fmt.Fprintln(out, "GET OK (value matches)")
	deleted, err := client.Delete(key)
	if err != nil {
		return err
	}
	if !deleted {
		return errors.New("DELETE did not remove the demo key")
	}
	cleanup = false
	fmt.Fprintln(out, "DELETE OK")
	_, _, found, err = client.Get(key)
	if err != nil {
		return err
	}
	if found {
		return errors.New("deleted key still found")
	}
	fmt.Fprintln(out, "GET MISS OK\nDemo passed.")
	return nil
}
