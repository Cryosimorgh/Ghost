package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalAccess(t *testing.T) {
	a:=&app{address:"127.0.0.1:12345",token:"test-secret",view:state{Status:"Idle"}}
	for _,tc:=range []struct{path,host,method,token,origin string; want int}{
		{"/state",a.address,"GET","","",403},
		{"/state","example.org","GET",a.token,"",403},
		{"/state",a.address,"GET",a.token,"",200},
		{"/host",a.address,"POST",a.token,"http://evil.example",403},
		{"/send",a.address,"POST",a.token,"http://"+a.address,400},
		{"/?token=test-secret",a.address,"GET","","",200},
	}{
		r:=httptest.NewRequest(tc.method,"http://"+tc.host+tc.path,strings.NewReader("message=hello"))
		r.Header.Set("X-Ghost-Token",tc.token)
		r.Header.Set("Origin",tc.origin)
		r.Header.Set("Content-Type","application/x-www-form-urlencoded")
		w:=httptest.NewRecorder()
		a.serve(w,r)
		if w.Code!=tc.want {t.Errorf("%s %s: status %d want %d",tc.method,tc.path,w.Code,tc.want)}
		if tc.path=="/?token=test-secret" && !strings.Contains(w.Body.String(), "const token=\"test-secret\"") && !strings.Contains(w.Body.String(), "const token= \"test-secret\"") {
			t.Error("page does not contain JS token")
		}
	}
}
