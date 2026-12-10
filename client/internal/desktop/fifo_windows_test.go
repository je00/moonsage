package desktop

import "errors"

func mkfifo(string) error { return errors.New("Windows 上没有 FIFO") }
