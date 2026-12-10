package daemon

import (
	"context"
	"errors"

	"moonsage/client/internal/awgconf"
)

func profilePSK(c Config, goos string, readFile func(string) ([]byte, error)) func(context.Context) (string, error) {
	path, pathErr := awg1ConfPath(c, goos)
	return func(context.Context) (string, error) {
		if pathErr != nil {
			return "", pathErr
		}
		b, err := readFile(path)
		if err != nil {
			return "", errors.New("主隧道的 AWG 配置读不了")
		}
		conf, err := awgconf.Parse(b)
		if err != nil {
			return "", errors.New("主隧道的 AWG 配置无效")
		}
		return conf.Get("Peer.PresharedKey"), nil
	}
}
