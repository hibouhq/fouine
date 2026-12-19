package holdout

import (
	"crypto/rand"
	"net"
)

func GoHoldoutSafe() {
	_, _ = rand.Read(make([]byte, 16))
	_, _ = net.Listen("tcp", "127.0.0.1:9090")
}
