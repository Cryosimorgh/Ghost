package settings
import "testing"
func TestParse(t *testing.T){
 for _,tc:=range []struct{input,host string; port int; valid bool}{
  {"directory.example","directory.example",443,true},
  {"127.0.0.1:8098","127.0.0.1",8098,true},
  {"[2001:db8::1]:443","2001:db8::1",443,true},
  {"https://directory.example","",0,false},
  {"","",0,false},
  {"directory.example:0","",0,false},
 }{
  h,p,e:=Parse(tc.input);if (e==nil)!=tc.valid||h!=tc.host||p!=tc.port{t.Fatalf("%q -> %q %d %v",tc.input,h,p,e)}
 }
}
