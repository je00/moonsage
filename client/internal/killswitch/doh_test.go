package killswitch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// K5：DoH 照 DNS JSON 回法解析：只收 A 记录里的公网 IPv4，去重、排好序；一个服务器不通试下一个；都不通回错（沿用上次的由 Keeper 管）。
func TestResolveDoH(t *testing.T) {
	var asked []string
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query().Get("name")+" "+r.URL.Query().Get("type"))
		if r.Header.Get("Accept") != "application/dns-json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"Status":0,"Answer":[{"name":"www.moonsage.test.","type":5,"data":"cdn.moonsage.test."},` +
			`{"type":1,"data":"203.0.113.12"},{"type":1,"data":"10.0.0.1"},{"type":1,"data":"203.0.113.10"},{"type":1,"data":"203.0.113.12"},` +
			`{"type":28,"data":"2001:db8::1"}]}`))
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer bad.Close()
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Status":3}`))
	}))
	defer empty.Close()

	got, err := Resolve(context.Background(), good.Client(), []string{bad.URL + "/resolve", empty.URL + "/resolve", good.URL + "/resolve"}, "www.moonsage.test")
	if err != nil || !reflect.DeepEqual(got, []string{"203.0.113.10", "203.0.113.12"}) {
		t.Fatalf("%v %v", got, err)
	}
	if !reflect.DeepEqual(asked, []string{"www.moonsage.test A"}) {
		t.Fatalf("问法：%q", asked)
	}
	if _, err := Resolve(context.Background(), good.Client(), []string{bad.URL + "/resolve", empty.URL + "/resolve"}, "www.moonsage.test"); err == nil {
		t.Fatal("都不通要回错")
	}
}
