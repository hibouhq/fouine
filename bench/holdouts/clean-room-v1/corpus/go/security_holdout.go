package holdout

import (
	"html/template"
	"math/rand"
	"net"
)

func GoHoldoutBad() {
	_ = rand.Intn(10)
	_ = template.HTML("<b>unsafe</b>")
	_, _ = net.Listen("tcp", "0.0.0.0:9090")
}
