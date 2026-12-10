package ctl

import (
	"errors"
	"os/user"
	"testing"
)

func TestLinuxAdminGroup(t *testing.T) {
	for _, tt := range []struct {
		sudo, wheel bool
		want        string
	}{{true, false, "sudo"}, {false, true, "wheel"}, {true, true, "sudo"}, {false, false, ""}} {
		name, gid := linuxAdminGroup(func(name string) (*user.Group, error) {
			if (name == "sudo" && tt.sudo) || (name == "wheel" && tt.wheel) {
				return &user.Group{Name: name, Gid: "123"}, nil
			}
			return nil, errors.New("unknown group")
		})
		if name != tt.want || (tt.want != "" && gid != 123) {
			t.Errorf("sudo=%v wheel=%v: got %q/%d, want %q", tt.sudo, tt.wheel, name, gid, tt.want)
		}
	}
}
