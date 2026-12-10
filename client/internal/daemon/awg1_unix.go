//go:build linux || darwin

package daemon

func awg1Source(c Config, goos string) (awg1Src, error) {
	conf, err := awg1ConfPath(c, goos)
	return awg1Src{conf: conf}, err
}

func newP2PHooks(AWG, func(string)) p2pHooks { return p2pHooks{} }
