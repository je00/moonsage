package ctl

import (
	"os/user"
	"strconv"
)

// LinuxAdminGroup returns the local group selected for read access to the desktop socket.
func LinuxAdminGroup() (string, int) {
	return linuxAdminGroup(user.LookupGroup)
}

func linuxAdminGroup(lookup func(string) (*user.Group, error)) (string, int) {
	for _, name := range []string{"sudo", "wheel"} {
		if g, err := lookup(name); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil && gid >= 0 {
				return name, gid
			}
		}
	}
	return "", 0
}
