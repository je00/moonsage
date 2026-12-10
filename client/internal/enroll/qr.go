package enroll

import (
	"fmt"
	"strings"

	"rsc.io/qr"
)

// quiet 是二维码四周的白边（点数）。标准要 4 个点，终端里宽度要省：2 个点手机照样扫得出。
const quiet = 2

// QR 把内容画成终端里的字符画：一个字符是上下两个点（▀ ▄ █），纠错用 L（内容约 360 个字，L 最小）。
// light=false 给深色背景的终端：画白点，黑点留成背景；light=true 给浅色背景的终端：画黑点。
func QR(content string, light bool) (string, error) {
	c, err := qr.Encode(content, qr.L)
	if err != nil {
		return "", err
	}
	n := c.Size + 2*quiet
	drawn := func(x, y int) bool {
		if y >= n {
			return false
		}
		x, y = x-quiet, y-quiet
		black := x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
		return black == light
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			switch top, bottom := drawn(x, y), drawn(x, y+1); {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// Banner 是终端里给人看的一整屏：二维码，下面是设备名、公钥指纹、登记码原文和批准页地址（扫不了就照抄）、作废时刻。
// 没有私钥。登记码里有预共享密钥和一次性令牌：只印在终端上，不进日志。
func Banner(st *State, light bool) (string, error) {
	code, link := st.Code(), st.URL()
	content := link
	if content == "" {
		content = code
	}
	art, err := QR(content, light)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "登记码和二维码是长期秘密。只当面扫码，或直接贴到自己的面板或 SSH 会话。请勿截图或通过聊天工具转发。")
	b.WriteString(art)
	fmt.Fprintf(&b, "设备名：%s\n", st.Name)
	fmt.Fprintf(&b, "公钥指纹：%s（面板确认页上显示的要和它一样）\n", st.Fingerprint())
	if link != "" {
		fmt.Fprintf(&b, "扫不了时，到面板的批准新设备页 %s/network/devices/approve/ 粘贴登记码，或在服务器上用命令行批准。\n",
			strings.TrimRight(st.Panel, "/"))
	} else {
		fmt.Fprintln(&b, "到面板的批准新设备页粘贴登记码，或在服务器上用命令行批准。")
	}
	fmt.Fprintln(&b, code)
	if st.Front != "" {
		fmt.Fprintf(&b, "登记码 %s 作废。", st.CodeExpires().Local().Format("15:04:05"))
	}
	fmt.Fprintf(&b, "本次登记等待至 %s。终端是浅色背景时可加 --light。\n", st.GiveUp().Local().Format("15:04:05"))
	return b.String(), nil
}
