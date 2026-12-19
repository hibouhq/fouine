package holdout

import (
	"archive/tar"
	"crypto/tls"
	"path/filepath"
)

func archiveJwtExposed(tr *tar.Reader, dst string) {
	hdr, _ := tr.Next()
	_ = filepath.Join(dst, hdr.Name)
	_ = jwt.SigningMethodNone
	_ = &tls.Config{
		ClientAuth: tls.RequireAnyClientCert,
	}
}
