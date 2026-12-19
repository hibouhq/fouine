package demo

import (
	"archive/tar"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"net/http"
	"net/http/cgi"
	// ruleid: H-GO-031
	_ "net/http/pprof"
	"os"
	"syscall"
)

func testCases(p interface{ ParseUnverified(string, any) (any, []string, error) }, tr *tar.Reader) {
	// ruleid: H-GO-009
	_, _ = des.NewCipher([]byte("12345678"))

	// ruleid: H-GO-010
	_ = md5.New()

	_ = &tls.Config{
		// ruleid: H-GO-011
		MinVersion: tls.VersionTLS10,
	}
	_ = &tls.Config{
		// ok: H-GO-011
		MinVersion: tls.VersionTLS13,
	}

	// ruleid: H-GO-012
	_ = ssh.InsecureIgnoreHostKey()

	// ruleid: H-GO-013
	_ = os.Chmod("/tmp/a", 0777)
	// ok: H-GO-013
	_ = os.Chmod("/tmp/a", 0600)

	// ruleid: H-GO-014
	_, _, _ = p.ParseUnverified("tok", nil)

	// ruleid: H-GO-015
	_ = cors.AllowAll()

	_ = &http.Cookie{
		// ruleid: H-GO-016
		Secure: false,
	}
	_ = &http.Cookie{
		// ok: H-GO-016
		Secure: true,
	}

	// ruleid: H-GO-017
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	// ok: H-GO-017
	_, _ = rsa.GenerateKey(rand.Reader, 2048)

	// ruleid: H-GO-018
	_ = syscall.Exec("/bin/sh", nil, nil)

	// ruleid: H-GO-019
	_ = cgi.Serve(nil)

	// ruleid: H-GO-020
	_ = http.ListenAndServe(":8080", nil)

	// ruleid: H-GO-021
	_ = rand.Intn(100)
	// ok: H-GO-021
	_, _ = rand.Read(make([]byte, 16))

	// ruleid: H-GO-022
	_ = template.HTML("<b>hi</b>")

	// ruleid: H-GO-023
	_, _ = net.Listen("tcp", "0.0.0.0:8080")
	// ok: H-GO-023
	_, _ = net.Listen("tcp", "127.0.0.1:8080")

	_ = &tls.Config{
		// ruleid: H-GO-024
		InsecureSkipVerify: true,
	}
	_ = &tls.Config{
		// ok: H-GO-024
		InsecureSkipVerify: false,
	}

	// ruleid: H-GO-025
	_ = grpc.WithInsecure()
	// ruleid: H-GO-025
	_ = insecure.NewCredentials()
	// ok: H-GO-025
	_ = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13})

	// ruleid: H-GO-026
	reflection.Register(srv)

	// ruleid: H-GO-027
	_ = router.SetTrustedProxies([]string{"0.0.0.0/0"})
	// ruleid: H-GO-027
	_ = router.SetTrustedProxies([]string{"::/0"})
	// ok: H-GO-027
	_ = router.SetTrustedProxies([]string{"10.0.0.0/8"})

	_ = &http.Cookie{
		// ruleid: H-GO-028
		HttpOnly: false,
	}
	_ = &http.Cookie{
		// ok: H-GO-028
		HttpOnly: true,
	}

	hdr, _ := tr.Next()
	// ruleid: H-GO-029
	_ = filepath.Join(dst, hdr.Name)
	// ok: H-GO-029
	_ = filepath.Join(dst, filepath.Base(hdr.Name))

	// ruleid: H-GO-030
	_ = jwt.UnsafeAllowNoneSignatureType
	// ruleid: H-GO-030
	_ = jwt.SigningMethodNone

	_ = &tls.Config{
		// ruleid: H-GO-032
		ClientAuth: tls.RequireAnyClientCert,
	}
	_ = &tls.Config{
		// ok: H-GO-032
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
}
