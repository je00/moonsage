package killswitch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"time"
)

// Resolve 用 DoH 解析一个名字：只收 A 记录里的公网 IPv4，去重、排好序。一个服务器不通、没有答案就试下一个；都不行回错
// （沿用上次的由 Keeper 管）。
func Resolve(ctx context.Context, c *http.Client, urls []string, name string) ([]string, error) {
	var last error
	for _, u := range urls {
		addrs, err := resolveOne(ctx, c, u, name)
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
		if err == nil {
			err = fmt.Errorf("%s 没有给 %s 公网地址", u, name)
		}
		last = err
	}
	if last == nil {
		last = errors.New("没有 DoH 服务器")
	}
	return nil, last
}

func resolveOne(ctx context.Context, c *http.Client, base, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?name="+url.QueryEscape(name)+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s 回 %d", base, resp.StatusCode)
	}
	var out struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("%s 的回话读不懂：%w", base, err)
	}
	seen := map[string]bool{}
	var addrs []string
	for _, a := range out.Answer {
		if a.Type == 1 && GlobalIPv4(a.Data) && !seen[a.Data] {
			seen[a.Data] = true
			addrs = append(addrs, a.Data)
		}
	}
	sort.Strings(addrs)
	return addrs, nil
}
