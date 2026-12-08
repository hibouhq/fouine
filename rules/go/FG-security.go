package demo

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"net/http"
	"net/http/cgi"
	"os"
	"syscall"
)

func testCases(p interface{ ParseUnverified(string, any) (any, []string, error) }) {
	// ruleid: FG327
	_, _ = des.NewCipher([]byte("12345678"))

	// ruleid: FG328
	_ = md5.New()

	_ = &tls.Config{
		// ruleid: FG326
		MinVersion: tls.VersionTLS10,
	}
	_ = &tls.Config{
		// ok: FG326
		MinVersion: tls.VersionTLS13,
	}

	// ruleid: FG296
	_ = ssh.InsecureIgnoreHostKey()

	// ruleid: FG276
	_ = os.Chmod("/tmp/a", 0777)
	// ok: FG276
	_ = os.Chmod("/tmp/a", 0600)

	// ruleid: FG347
	_, _, _ = p.ParseUnverified("tok", nil)

	// ruleid: FG942
	_ = cors.AllowAll()

	_ = &http.Cookie{
		// ruleid: FG614
		Secure: false,
	}
	_ = &http.Cookie{
		// ok: FG614
		Secure: true,
	}

	// ruleid: FG330
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	// ok: FG330
	_, _ = rsa.GenerateKey(rand.Reader, 2048)

	// ruleid: FG676
	_ = syscall.Exec("/bin/sh", nil, nil)

	// ruleid: FG242
	_ = cgi.Serve(nil)

	// ruleid: FG319
	_ = http.ListenAndServe(":8080", nil)
}
