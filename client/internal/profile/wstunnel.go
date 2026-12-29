package profile

// SignedWstunnel 是我们用 Developer ID 签过名的 macOS wstunnel：签过的 sha256 → 签名前上游原样的 sha256。
// 档案里一直给上游值（首版 Mac 包里就是上游原样的，换了它们会停用 TCP 线路），新包里签过的靠这张表认回去。
// 照 management/binaries/wstunnel-darwin-*.json 填：binary_sha256 → upstream_binary_sha256，两处不一致测试就红。
// 还没签（清单里没有 upstream_binary_sha256），所以是空的。只有测试会改它。
var SignedWstunnel = map[string]string{}

// WstunnelListed：sha256 是 sum 的 wstunnel 能不能用。want 是档案给本平台的值。只认两种：就是 want，
// 或者是对照表里由 want 签出来的那份；别的一律不认。
func WstunnelListed(want, sum string) bool {
	return want != "" && (sum == want || SignedWstunnel[sum] == want)
}
