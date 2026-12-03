package discovery

import (
 "bytes"
 "context"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "os"
 "strconv"
 "strings"
)

type ICEConfig struct{
 STUN []string `json:"stun"`
 TURN []string `json:"turn"`
 Username string `json:"username"`
 Password string `json:"password"`
 Expires int64 `json:"expires"`
}
type httpSession struct{
 client *http.Client
 transport *http.Transport
 origin,token string
 ctx context.Context
 cancel context.CancelFunc
}
func newHTTP(cfg Config)(*httpSession,error){
 if !cfg.TLS{return nil,errors.New("managed discovery requires HTTPS")}
 token:=os.Getenv("GHOST_SERVER_TOKEN")
 if token==""{return nil,errors.New("managed discovery requires GHOST_SERVER_TOKEN")}
 tlsCfg:=&tls.Config{MinVersion:tls.VersionTLS12,ServerName:cfg.ServerName}
 if cfg.CAFiles!=""{
  pool:=x509.NewCertPool()
  for _,p:=range strings.Split(cfg.CAFiles,","){b,e:=os.ReadFile(strings.TrimSpace(p));if e!=nil{return nil,e};if !pool.AppendCertsFromPEM(b){return nil,errors.New("invalid CA PEM")}}
  tlsCfg.RootCAs=pool
 }
 tr:=&http.Transport{TLSClientConfig:tlsCfg,ForceAttemptHTTP2:true,MaxIdleConnsPerHost:2,TLSHandshakeTimeout:cfg.Timeout}
 ctx,cancel:=context.WithCancel(context.Background())
 return &httpSession{client:&http.Client{Transport:tr,Timeout:cfg.Timeout,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}},transport:tr,origin:"https://"+net.JoinHostPort(cfg.Host,strconv.Itoa(cfg.Port)),token:token,ctx:ctx,cancel:cancel},nil
}
func(h *httpSession)close(){h.cancel();h.transport.CloseIdleConnections()}
func(h *httpSession)request(method,path string,body []byte)([]byte,error){
 req,err:=http.NewRequestWithContext(h.ctx,method,h.origin+path,bytes.NewReader(body));if err!=nil{return nil,err}
 req.Header.Set("Authorization","Bearer "+h.token)
 req.Header.Set("Content-Type","application/json")
 res,err:=h.client.Do(req);if err!=nil{return nil,fmt.Errorf("HTTPS discovery: %w",err)}
 defer res.Body.Close()
 if res.StatusCode!=200{return nil,fmt.Errorf("HTTPS discovery status %d",res.StatusCode)}
 b,err:=io.ReadAll(io.LimitReader(res.Body,maxLineBytes+1));if err!=nil{return nil,err}
 if len(b)>maxLineBytes{return nil,errors.New("HTTPS response too large")}
 return b,nil
}
func FetchICE(ctx context.Context,cfg Config)(ICEConfig,error){
 var out ICEConfig
 h,e:=newHTTP(cfg);if e!=nil{return out,e};defer h.close()
 stop:=context.AfterFunc(ctx,h.close);defer stop()
 b,e:=h.request("GET","/v1/ice",nil);if e!=nil{return out,e}
 e=json.Unmarshal(b,&out);if e!=nil{return out,e}
 if len(out.STUN)==0||len(out.TURN)==0||out.Username==""||out.Password==""{return out,errors.New("incomplete managed ICE configuration")}
 return out,nil
}
