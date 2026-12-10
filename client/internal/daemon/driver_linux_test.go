package daemon

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestLinuxDriverSelection(t *testing.T) {
	for _, tt := range []struct {
		name, missing, link            string
		load, residual, kernel, remove bool
	}{
		{name: "tools absent with stale kernel link", missing: "awg-quick", link: "amneziawg", remove: true},
		{name: "existing kernel link", link: "amneziawg", kernel: true},
		{name: "module available", load: true, kernel: true},
		{name: "module blocked", link: "tun"},
		{name: "leftover probe", load: true, residual: true, kernel: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			lookup := func(name string) (string, error) {
				if name == tt.missing {
					return "", errors.New("not on PATH")
				}
				return name, nil
			}
			var probe = tt.residual
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				cmd := name + " " + strings.Join(args, " ")
				calls = append(calls, cmd)
				switch cmd {
				case "ip -d link show dev moonsage":
					if tt.link != "" {
						return []byte("42: moonsage: <UP>\n    " + tt.link + "  addrgenmode none\n"), nil
					}
				case "ip -d link show dev moonsage-probe":
					if probe {
						return []byte("43: moonsage-probe: <DOWN>\n    amneziawg  addrgenmode none\n"), nil
					}
				case "ip link add dev moonsage-probe type amneziawg":
					if tt.load && !probe {
						probe = true
						return nil, nil
					}
				case "ip link del dev moonsage-probe":
					if probe {
						probe = false
						return nil, nil
					}
				case "ip link del dev moonsage":
					return nil, nil
				default:
					t.Fatalf("unexpected command %s", cmd)
				}
				return nil, errors.New("unavailable")
			}
			c := Defaults()
			c.Interface = "moonsage"
			drv, err := linuxDriver(context.Background(), c, lookup, run, func(string) {})
			want := "embedded"
			if tt.kernel {
				want = "kernel"
			}
			if err != nil || driverKind(drv) != want || probe {
				t.Fatalf("driver=%T err=%v leftover=%v, commands %v", drv, err, probe, calls)
			}
			probed := slices.Contains(calls, "ip link add dev moonsage-probe type amneziawg")
			removed := slices.Contains(calls, "ip link del dev moonsage")
			if probed != (tt.missing == "" && tt.link != "amneziawg") || removed != tt.remove {
				t.Errorf("unexpected commands: %v", calls)
			}
		})
	}
}

func TestLinuxEmbeddedNetwork(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParsePrefix("10.99.0.2/32")
	routes := []netip.Prefix{netip.MustParsePrefix("10.99.0.99/24")}
	for _, tt := range []struct {
		name, routesJSON string
		conflict         bool
	}{
		{name: "first configure", routesJSON: `[]`},
		{name: "pull keeps this device's route", routesJSON: `[{"dev":"moonsage"}]`},
		{name: "existing route on another device", routesJSON: `[{"dev":"eth0","metric":100}]`, conflict: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			n := linuxNet{run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if args[0] == "-j" {
					return []byte(tt.routesJSON), nil
				}
				return nil, nil
			}}
			if err := n.Configure(ctx, "moonsage", addr, 1280, routes); (err != nil) != tt.conflict {
				t.Fatalf("configure: %v", err)
			}
			n.Remove(ctx, "moonsage", routes)
			if err := n.Guard(ctx, routes); err != nil {
				t.Fatal(err)
			}
			want := []string{
				"ip addr replace 10.99.0.2/32 dev moonsage",
				"ip link set dev moonsage mtu 1280 up",
				"ip -j route show exact 10.99.0.0/24 type unicast",
			}
			if tt.routesJSON == "[]" {
				want = append(want, "ip route add 10.99.0.0/24 dev moonsage")
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("got %v, want %v", calls, want)
			}
		})
	}
}

func TestReadOnlyReversePathFilter(t *testing.T) {
	for _, tt := range []struct {
		all, own int
		strict   bool
	}{
		{0, 0, false}, {1, 0, true}, {0, 1, true}, {1, 2, false}, {2, 1, false},
	} {
		if rpStrict(tt.all, tt.own) != tt.strict {
			t.Errorf("all=%d, interface=%d, want strict=%v", tt.all, tt.own, tt.strict)
		}
	}
}
