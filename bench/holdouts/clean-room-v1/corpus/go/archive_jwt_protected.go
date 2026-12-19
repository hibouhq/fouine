package holdout

import (
	"archive/tar"
	"crypto/tls"
	"path/filepath"
)

func archiveJwtProtected(tr *tar.Reader, dst string) {
	hdr, _ := tr.Next()
	_ = filepath.Join(dst, filepath.Base(hdr.Name))
	_ = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
}
