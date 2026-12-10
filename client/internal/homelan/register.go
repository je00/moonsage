package homelan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"moonsage/client/internal/report"
)

// Gateway 是报给 VPS 的那份（设计 7.6，四项都必填）。
type Gateway struct {
	Network        string `json:"network"`
	Gateway        string `json:"gateway"`
	GatewayMAC     string `json:"gateway_mac"`
	AnchorVerified bool   `json:"anchor_verified"`
}

// Registered 说 VPS 怎么回的：Pending 是收下了、等面板确认（202）；否则是已经登记的就是它（200）。
type Registered struct{ Pending bool }

// fieldText 是 400 里 field 的人话。
var fieldText = map[string]string{
	"network":         "档案里的家里网络名和面板现在登记的对不上（面板刚改过？等档案刷新再试）",
	"gateway":         "这里的网关不是面板登记的网关",
	"gateway_mac":     "网关 MAC 不合格",
	"anchor_verified": "没核过锚点",
}

// Register 经隧道 POST 到档案的 home.register（照原样用，客户端不自己拼）。不走环境变量里的代理，5 秒超时。
// 返回的错误是给人看的一句话，不带网址以外的东西。
func Register(ctx context.Context, client *http.Client, raw string, g Gateway) (Registered, error) {
	if client == nil {
		client = report.NewClient()
	}
	body, _ := json.Marshal(g)
	ctx, cancel := context.WithTimeout(ctx, report.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
	if err != nil {
		return Registered{}, errors.New("档案里报网关的地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Registered{}, fmt.Errorf("连不上 %s（隧道通吗？）：%v", req.URL.Host, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	var r struct {
		State string `json:"state"`
		Error string `json:"error"`
		Field string `json:"field"`
	}
	json.Unmarshal(b, &r)
	switch {
	case resp.StatusCode == http.StatusAccepted:
		return Registered{Pending: true}, nil
	case resp.StatusCode == http.StatusOK:
		return Registered{}, nil
	case resp.StatusCode == http.StatusBadRequest && r.Error == "invalid":
		t := fieldText[r.Field]
		if t == "" {
			t = "字段 " + r.Field + " 不对"
		}
		return Registered{}, errors.New("VPS 不收：" + t)
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := strings.TrimSpace(resp.Header.Get("Retry-After"))
		if _, err := strconv.Atoi(wait); err != nil {
			wait = "60"
		}
		return Registered{}, fmt.Errorf("报得太频了，%s 秒后再试", wait)
	case resp.StatusCode == http.StatusForbidden && r.Error == "unknown_source":
		return Registered{}, errors.New("VPS 不认这台设备（它的 AWG 地址没登记成节点）")
	case resp.StatusCode == http.StatusServiceUnavailable && r.Error == "home_lan":
		return Registered{}, errors.New("VPS 那头面板的在家直连登记读不了，过一会儿再试")
	}
	msg := strings.TrimSpace(string(b))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return Registered{}, fmt.Errorf("VPS 回 %d %s", resp.StatusCode, msg)
}
