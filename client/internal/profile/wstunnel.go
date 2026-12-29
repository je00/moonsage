package profile

// SignedWstunnel 是我们用 Developer ID 签过名的 macOS wstunnel：签过的 sha256 → 签名前上游原样的 sha256。
// 档案里一直给上游值（首版 Mac 包里就是上游原样的，换了它们会停用 TCP 线路），新包里签过的靠这张表认回去。
// 照 management/binaries/wstunnel-darwin-*.json 填：binary_sha256 → upstream_binary_sha256，两处不一致测试就红。
// 程序里只读，只有测试会临时改它。
var SignedWstunnel = map[string]string{
	"1a9c56eeb744a2dd44ceabea3d86610972497cd9a5473d707cbac750c805b2e2": "9ec28e4b382346acbdf4ed016fd6c73a101d9744fbfb1a0a0e2840a35865eacf", // arm64
	"504cae8f739cefc90bb7ee1558a1a2a871d25b2257076896f418c3f2c0d650a5": "07e96317436630be9c8d3aaea50ddc3097357ca775248d926ac5dc2a6d081bf4", // amd64
}

// WstunnelListed：sha256 是 sum 的 wstunnel 能不能用。want 是档案给本平台的值。只认两种：就是 want，
// 或者是对照表里由 want 签出来的那份；别的一律不认。
func WstunnelListed(want, sum string) bool {
	return want != "" && (sum == want || SignedWstunnel[sum] == want)
}
