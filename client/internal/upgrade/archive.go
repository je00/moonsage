package upgrade

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	appName    = "MoonSage.app"
	quarantine = "com.apple.quarantine"
	maxArchive = 512 << 20
)

// Extract only a single, ordinary Tauri app. Do not restore owners,
// permissions, ACLs, links or AppleDouble metadata from the archive.
func unpack(src io.Reader, dir string) error {
	gz, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: 1 << 30}
	tr := tar.NewReader(limited)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for count := 0; count < 20000; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			// Read through the gzip trailer; tar stops at the first end marker.
			if _, err := io.Copy(io.Discard, limited); err != nil {
				return err
			}
			if limited.N <= 0 {
				return errors.New("更新包解开后过大")
			}
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name != path.Clean(name) || name != appName && !strings.HasPrefix(name, appName+"/") ||
			strings.Contains(name, "/._") || strings.ContainsAny(name, "\\:") {
			return fmt.Errorf("更新包内不安全的路径 %q", name)
		}
		for key := range h.PAXRecords {
			if strings.Contains(key, quarantine) {
				return fmt.Errorf("%s 含 %s", name, quarantine)
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(filepath.Join(dir, name), 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Join(dir, path.Dir(name)), 0755); err != nil {
				return err
			}
			mode := os.FileMode(0644)
			if h.Mode&0111 != 0 {
				mode = 0755
			}
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, tr)
			if err := errors.Join(copyErr, f.Close()); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s 不是目录或普通文件", name)
		}
	}
	return errors.New("更新包文件过多")
}
