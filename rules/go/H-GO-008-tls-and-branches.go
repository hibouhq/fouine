package demo

import "crypto/tls"

func BadTLS() *tls.Config {
	return &tls.Config{
		// ruleid: H-GO-008
		InsecureSkipVerify: true,
	}
}

func GoodTLS() *tls.Config {
	return &tls.Config{
		// ok: H-GO-008
		InsecureSkipVerify: false,
	}
}

func BranchSanitizer(r Request, flag bool) {
	id := r.FormValue("id")
	if flag {
		id = strconv.Atoi(id)
	}
	// Sanitized in only one branch -> still tainted after merge (must-sanitize)!
	// ruleid: H-GO-001
	db.Query("SELECT * FROM t WHERE id = " + id)
}

func AllowlistBranch(r Request) {
	id := r.FormValue("id")
	if allowlist(id) {
		// ok: H-GO-001
		db.Query("SELECT * FROM t WHERE id = " + id)
	}
}
