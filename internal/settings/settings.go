// Package settings stores the user's discovery endpoint outside the repository.
package settings

import (
 "bufio"
 "errors"
 "fmt"
 "io"
 "net"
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

func Path() (string,error) {
 dir,err:=os.UserConfigDir();if err!=nil{return "",err}
 return filepath.Join(dir,"Ghost","discovery.txt"),nil
}
func Load() (string,error) {
 p,err:=Path();if err!=nil{return "",err}
 b,err:=os.ReadFile(p)
 if os.IsNotExist(err){return "",nil}
 if err!=nil{return "",err}
 h,n,err:=Parse(string(b));if err!=nil{return "",err}
 return net.JoinHostPort(h,strconv.Itoa(n)),nil
}
func Save(value string) (string,error) {
 h,n,err:=Parse(value);if err!=nil{return "",err}
 value=net.JoinHostPort(h,strconv.Itoa(n))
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
 fmt.Fprint(out,"Discovery server (hostname[:port], TLS by default): ")
 line,err:=bufio.NewReader(in).ReadString('\n')
 if err!=nil&&len(line)==0{return "",errors.New("no discovery server configured; supply -host or configure first")}
 return Save(strings.TrimSpace(line))
}
func Args(value string)([]string,error){
 h,p,err:=Parse(value);if err!=nil{return nil,err}
 return []string{"-host",h,"-port",strconv.Itoa(p)},nil
}
