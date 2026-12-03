package server
import("testing";"net/http/httptest";"net/http";"strings";"encoding/json";"time";"github.com/Cryosimorgh/Ghost/internal/discovery")
func TestDirectoryAndICE(t *testing.T){
 s:=&service{records:make(map[string]record),token:strings.Repeat("x",32),secret:[]byte("test signing key"),stun:[]string{"stun:example.test:3478"},turn:[]string{"turn:example.test:3478"}}
 h:=s.handler()
 req:=httptest.NewRequest("GET","/v1/ice",nil);w:=httptest.NewRecorder();h.ServeHTTP(w,req);if w.Code!=http.StatusUnauthorized{t.Fatal(w.Code)}
 req=httptest.NewRequest("GET","/v1/ice",nil);req.Header.Set("Authorization","Bearer "+s.token);w=httptest.NewRecorder();h.ServeHTTP(w,req)
 var cfg discovery.ICEConfig;if err:=json.Unmarshal(w.Body.Bytes(),&cfg);err!=nil||cfg.Password!=s.password(cfg.Username)||cfg.Expires<=time.Now().Unix(){t.Fatalf("invalid ICE config: %v",err)}
 v:=strings.Repeat("a",2000)
 r:=s.operate(discovery.Request{Op:"set",Key:"room",Value:&v});if !*r.OK{t.Fatal(r.Error)}
 r=s.operate(discovery.Request{Op:"get",Key:"room"});if !*r.OK||r.Value!=v{t.Fatal("get")}
 r=s.operate(discovery.Request{Op:"delete",Key:"room"});if !*r.OK||!r.Deleted{t.Fatal("delete")}
 r=s.operate(discovery.Request{Op:"get",Key:"room"});if *r.OK{t.Fatal("deleted record still exists")}
}
