package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// Tauri's .sig wraps a prehashed minisign signature and a signed trusted comment.
func signed(t *testing.T, data, version string) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString
	hash := blake2b.Sum512([]byte(data))
	sig := ed25519.Sign(priv, hash[:])
	comment := "timestamp:1\tfile:MoonSage.app.tar.gz\tversion:" + version
	global := ed25519.Sign(priv, append(sig, comment...))
	raw := fmt.Sprintf("untrusted comment: test\n%s\ntrusted comment: %s\n%s\n", enc(append([]byte("ED12345678"), sig...)), comment, enc(global))
	return enc(append([]byte("Ed12345678"), pub...)), enc([]byte(raw))
}

func TestSignedVersion(t *testing.T) {
	const newer = "1.0.0-rc.10"
	key, sig := signed(t, "app", newer)
	other, _ := signed(t, "app", newer) // same key ID, different public key
	raw, _ := base64.StdEncoding.DecodeString(sig)
	altered := base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte(newer), []byte("2.0.0"), 1))
	for _, c := range []struct {
		name, data, key, sig, current, offer string
		ok                                   bool
	}{
		{"local", "app", key, sig, "1.0.0-rc.9", "", true},
		{"manifest", "app", key, sig, "0.9.0", newer, true},
		{"tampered", "bad", key, sig, "0.9.0", newer, false},
		{"unknown key", "app", other, sig, "0.9.0", newer, false},
		{"unsigned version", "app", key, altered, "0.9.0", "2.0.0", false},
		{"manifest mismatch", "app", key, sig, "0.9.0", "2.0.0", false},
		{"same", "app", key, sig, newer, "", false},
		{"same plus build", "app", key, sig, newer + "+1", "", false},
		{"older", "app", key, sig, "1.0.0", "", false},
		{"unknown current", "app", key, sig, "invalid", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := verifyUpdate(strings.NewReader(c.data), c.sig, c.key, c.current, c.offer)
			if (err == nil) != c.ok || c.ok && got != newer {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestAppSwitchResults(t *testing.T) {
	for _, c := range []struct {
		name     string
		gui      bool
		fail     string
		sequence string
		code     int
	}{
		{"no login", false, "", "x", 0},
		{"reattached", true, "", "sxr", 0},
		{"refused", true, "s", "s", 1},
		{"cannot swap", true, "x", "sxr", 1},
		{"bad app", true, "r", "sxrsxr", 2},
		{"failed restore", true, "rr", "sxrsxr", 3},
		{"cannot undo swap", true, "rx", "sxrsx", 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got string
			call := func(op string) func() error {
				return func() error {
					got += op
					if strings.HasPrefix(c.fail, op) {
						c.fail = c.fail[1:]
						return errors.New("failed")
					}
					return nil
				}
			}
			app := appSwitch{gui: c.gui, stop: call("s"), swap: call("x"), start: call("r")}
			if code := app.run(io.Discard); code != c.code || got != c.sequence {
				t.Fatalf("code %d sequence %q", code, got)
			}
		})
	}
}

func TestArchiveBoundaries(t *testing.T) {
	for _, c := range []struct {
		name     string
		kind     byte
		attr, ok bool
	}{
		{"MoonSage.app/Contents/file", tar.TypeReg, false, true},
		{"MoonSage.app/../file", tar.TypeReg, false, false},
		{"/MoonSage.app/file", tar.TypeReg, false, false},
		{"MoonSage.app/file", tar.TypeSymlink, false, false},
		{"MoonSage.app/file", tar.TypeLink, false, false},
		{"MoonSage.app/file", tar.TypeReg, true, false},
		{"MoonSage.app/._file", tar.TypeReg, false, false},
	} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		h := &tar.Header{Name: c.name, Typeflag: c.kind, Mode: 0755}
		if c.attr {
			h.Xattrs = map[string]string{quarantine: "0081;00000000;test;"}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := unpack(&buf, t.TempDir()); (err == nil) != c.ok {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}
