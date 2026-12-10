package wfp

import (
	"testing"
	"time"
)

// Z9c（主线 11-19）：会话等别人的写事务有上限，不一直等。
func TestSessionTxnWaitTimeout(t *testing.T) {
	s := newSession()
	if s.txnWaitTimeoutInMSec == 0 || time.Duration(s.txnWaitTimeoutInMSec)*time.Millisecond != TxnWaitTimeout {
		t.Fatalf("txnWaitTimeoutInMSec = %d", s.txnWaitTimeoutInMSec)
	}
	if TxnWaitTimeout < 10*time.Second || TxnWaitTimeout > 30*time.Second {
		t.Fatalf("超时 %v 不在 10–30 秒", TxnWaitTimeout)
	}
}
