package daemon

import (
	"context"
	"testing"

	"moonsage/client/internal/machine"
)

type movingTunnel struct {
	busyDrv
	name string
}

func (d *movingTunnel) Name() string { return d.name }
func (d *movingTunnel) Restart(context.Context) error {
	d.name = "utun7"
	return nil
}

func TestDynamicTunnelName(t *testing.T) {
	w, _ := newWorld(t, machine.ExecRelay, false, "")
	d := &movingTunnel{name: "utun4"}
	w.Driver = d
	c := Defaults()
	c.Interface = "utun"
	if got := BuildStatus(Snapshot{}, w, c, w.Store).Iface; got != "utun4" {
		t.Fatalf("initial interface=%q", got)
	}
	if err := d.Restart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := BuildStatus(Snapshot{}, w, c, w.Store).Iface; got != "utun7" {
		t.Fatalf("interface after restart=%q", got)
	}
}
