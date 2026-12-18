package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const latest = "https://github.com/je00/moonsage-app/releases/latest/download/latest.json"

type Source struct{ File, Mirror string }

func secureURL(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (s Source) endpoints() ([]string, error) {
	if s.Mirror == "" {
		return []string{latest}, nil
	}
	u, err := url.Parse(s.Mirror)
	if s.File != "" || err != nil || !secureURL(u) || u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("镜像要用 HTTPS 基地址，不能带账号、参数或和本地文件一起用")
	}
	return []string{strings.TrimRight(s.Mirror, "/") + "/latest.json", latest}, nil
}

func bounded(dst io.Writer, src io.Reader, limit int64) error {
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if n > limit {
		return errors.New("更新文件过大")
	}
	return err
}

func readLocal(name string, dst io.Writer, limit int64) error {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s 不是普通文件", name)
	}
	_, err = unix.Fgetxattr(int(f.Fd()), quarantine, nil)
	if err := attributeError(name, err); err != nil {
		return err
	}
	return bounded(dst, f, limit)
}

func download(ctx context.Context, raw string, dst io.Writer, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil || !secureURL(req.URL) {
		return errors.New("更新地址必须用 HTTPS 且不能含账号")
	}
	client := http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !secureURL(r.URL) || len(via) >= 10 {
			return errors.New("拒绝不安全或过多的重定向")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			return requestErr.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载失败 HTTP %d", resp.StatusCode)
	}
	return bounded(dst, resp.Body, limit)
}

type manifest struct {
	Version   string
	Platforms map[string]struct{ URL, Signature string }
}

func fetchOffer(ctx context.Context, endpoint, current string, f *os.File) (string, error) {
	var data bytes.Buffer
	if err := download(ctx, endpoint, &data, 1<<20); err != nil {
		return "", err
	}
	var m manifest
	if err := json.Unmarshal(data.Bytes(), &m); err != nil {
		return "", err
	}
	if !newer(m.Version, current) {
		return "", fmt.Errorf("清单版本 %q 不高于 %s 或版本格式错误", m.Version, current)
	}
	key := "darwin-aarch64"
	if runtime.GOARCH == "amd64" {
		key = "darwin-x86_64"
	}
	offer, ok := m.Platforms[key]
	if !ok || offer.Signature == "" {
		return "", fmt.Errorf("清单没有 %s 的签名包", key)
	}
	if err := download(ctx, offer.URL, f, maxArchive); err != nil {
		return "", err
	}
	return verifyFile(f, offer.Signature, current, m.Version)
}

func verifyFile(f *os.File, sig, current, offer string) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	return verifyUpdate(f, sig, releaseKey, current, offer)
}

func (s Source) fetch(ctx context.Context, out io.Writer, current string, f *os.File) (string, error) {
	endpoints, err := s.endpoints()
	if err != nil {
		return "", err
	}
	if s.File != "" {
		var sig bytes.Buffer
		if err := readLocal(s.File+".sig", &sig, 16<<10); err != nil {
			return "", err
		}
		if err := readLocal(s.File, f, maxArchive); err != nil {
			return "", err
		}
		return verifyFile(f, sig.String(), current, "")
	}
	for _, endpoint := range endpoints {
		if err := f.Truncate(0); err != nil {
			return "", err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		version, err := fetchOffer(ctx, endpoint, current, f)
		if err == nil {
			return version, nil
		}
		fmt.Fprintf(out, "%s：%v\n", endpoint, err)
	}
	return "", errors.New("没有可用且通过验签的新版")
}
