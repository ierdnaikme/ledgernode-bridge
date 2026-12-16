package unlock

import (
	"crypto/rand"
	"time"
)

type randReader struct{}

func (randReader) Read(p []byte) (int, error) { return rand.Read(p) }

var nowForTest = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
