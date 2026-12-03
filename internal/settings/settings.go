// Package settings stores the user's discovery endpoint outside the repository.
package settings

import (
 "bufio"
 "errors"
 "fmt"
 "io"
 "net"
 "net/url"
 "os"
 "path/filepath"
 "strconv"
 "strings"
)

func Parse(value string) (string, int, error) {
 value = strings.TrimSpace(value)
 if value == "" || strings.ContainsAny(value, " \t\r\n/\\@?#") { return "",0,errors.New("enter a hostname or host:port (not a URL)") }
 host, port := value, 443
 if h,p,err:=net.SplitHostPort(value);err==nil {
  host=h
  port,err=strconv.Atoi(p);if err!=nil{return "",0,errors.New("invalid port")}
 } else if strings.Contains(value,":") {
  if net.ParseIP(strings.Trim(value,"[]"))==nil {return "",0,errors.New("invalid address")}
  host=strings.Trim(value,"[]")
 }
 if host==""||port<1||port>65535{return "",0,errors.New("invalid server address")}
 return host,port,nil
}

type Endpoint struct{Host string;Port int;HTTPS bool}
func (e Endpoint) String()string{
 s:=net.JoinHostPort(e.Host,strconv.Itoa(e.Port));if e.HTTPS{return "https://"+s};return s
}
func ParseEndpoints(value string)([]Endpoint,error){
 parts:=strings.Split(value,";");if len(parts)>4{return nil,errors.New("maximum four discovery endpoints")}
 var out []Endpoint
 for _,p:=range parts{
  p=strings.TrimSpace(p)
  secure:=strings.HasPrefix(p,"https://")
  if secure{
   u,err:=url.Parse(p);if err!=nil||u.User!=nil||u.RawQuery!=""||u.Fragment!=""||(u.Path!=""&&u.Path!="/"){return nil,errors.New("enter HTTPS server origin only")}
   p=u.Host
  }
  h,n,err:=Parse(p);if err!=nil{return nil,err}
  out=append(out,Endpoint{Host:h,Port:n,HTTPS:secure})
 }
 return out,nil
}
func Normalize(value string)(string,error){
 es,err:=ParseEndpoints(value);if err!=nil{return "",err}
 var parts []string;for _,e:=range es{parts=append(parts,e.String())};return strings.Join(parts,";"),nil
}
func Path() (string,error) {
 dir,err:=os.UserConfigDir();if err!=nil{return "",err}
 return filepath.Join(dir,"Ghost","discovery.txt"),nil
}
func Load() (string,error) {
 p,err:=Path();if err!=nil{return "",err}
 b,err:=os.ReadFile(p)
 if os.IsNotExist(err){return "",nil}
 if err!=nil{return "",err}
 return Normalize(string(b))
}
func Save(value string) (string,error) {
 value,err:=Normalize(value);if err!=nil{return "",err}
 p,err:=Path();if err!=nil{return "",err}
 if err=os.MkdirAll(filepath.Dir(p),0700);err!=nil{return "",err}
 f,err:=os.CreateTemp(filepath.Dir(p),".discovery-*");if err!=nil{return "",err}
 defer os.Remove(f.Name())
 if _,err=f.WriteString(value+"\n");err!=nil{f.Close();return "",err}
 if err=f.Close();err!=nil{return "",err}
 if err=os.Rename(f.Name(),p);err!=nil{return "",err}
 return value,nil
}

// Effective respects explicit environment overrides for testing and automation.
func Effective() string {
 if h:=os.Getenv("GHOST_DISCOVERY_HOST");h!="" {
  p:=os.Getenv("GHOST_DISCOVERY_PORT");if p==""{p="443"}
  return net.JoinHostPort(h,p)
 }
 v,_:=Load()
 return v
}
func Prompt(in io.Reader,out io.Writer)(string,error){
 fmt.Fprint(out,"Discovery server (hostname:port or https://hostname; separate alternatives with semicolons): ")
 line,err:=bufio.NewReader(in).ReadString('\n')
 if err!=nil&&len(line)==0{return "",errors.New("no discovery server configured; supply -host or configure first")}
 return Save(strings.TrimSpace(line))
}
func Args(value string)([]string,error){
 es,err:=ParseEndpoints(value);if err!=nil{return nil,err}
 if len(es)==1&&!es[0].HTTPS{return []string{"-host",es[0].Host,"-port",strconv.Itoa(es[0].Port)},nil}
 normalized,err:=Normalize(value);if err!=nil{return nil,err};return []string{"-endpoint",normalized},nil
}
