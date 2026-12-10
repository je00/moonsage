//go:build !unix

package hostsfile

import "os"

func chown(*os.File, os.FileInfo) {}
