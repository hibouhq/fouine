package holdout

import (
	"crypto/tls"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

func GoFrameworkExposed(srv *grpc.Server) {
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = grpc.WithInsecure()
	reflection.Register(srv)
}
