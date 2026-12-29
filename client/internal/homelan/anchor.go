package homelan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"moonsage/client/internal/profile"
	"moonsage/client/internal/wst"
)

// AnchorTimeout 是连锚点、握手最多等多久（家里内网一来一回约 1.5 毫秒，等久了也只是在别的网络里白等）。
const AnchorTimeout = 5 * time.Second

// AnchorError 是锚点没核过：Why 是给人看的原因（连不上、证书哪里不对），Err 是 Go 的原话。
type AnchorError struct {
	Why  string
	Err  error
	Cert bool // 证书没验过（CA、名字、过期）：明确不是家里那台；别的（超时、连不上、握手断了）只是这次没核成
}

func (e *AnchorError) Error() string { return e.Why + "（" + e.Err.Error() + "）" }

// VerifyAnchor 连锚点 address:port，SNI 用 host，验证书链和名字：roots 为 nil 用系统根证书库，
// 不为 nil 只信它（测试机照配置的 test_ca_file）。握手成功就关掉，不发别的。
func VerifyAnchor(ctx context.Context, a profile.HomeAnchor, roots *x509.CertPool, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := tls.Dialer{
		NetDialer: &net.Dialer{},
		Config:    &tls.Config{ServerName: a.Host, RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.Address, strconv.Itoa(a.Port)))
	if err == nil {
		c.Close()
		return nil
	}
	if why := wst.Classify(err); why != "" {
		return &AnchorError{Why: "证书没验过：" + why, Err: err, Cert: true}
	}
	var ne net.Error
	var oe *net.OpError
	switch {
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return &AnchorError{Why: fmt.Sprintf("连不上（%d 秒没连通）", int(timeout/time.Second)), Err: err}
	case errors.As(err, &oe) && oe.Op == "dial":
		return &AnchorError{Why: "连不上", Err: err}
	}
	return &AnchorError{Why: "握手没成", Err: err}
}
