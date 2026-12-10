//go:build !linux

package daemon

func defaultRoute() string { return "" }
