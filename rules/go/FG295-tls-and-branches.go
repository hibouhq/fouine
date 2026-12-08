package demo

import "crypto/tls"

func BadTLS() *tls.Config {
	return &tls.Config{
		// ruleid: FG295
		InsecureSkipVerify: true,
	}
}

func GoodTLS() *tls.Config {
	return &tls.Config{
		// ok: FG295
		InsecureSkipVerify: false,
	}
}

func BranchSanitizer(r Request, flag bool) {
	id := r.FormValue("id")
	if flag {
		id = strconv.Atoi(id)
	}
	// Sanitized in only one branch -> still tainted after merge (must-sanitize)!
	// ruleid: FG089
	db.Query("SELECT * FROM t WHERE id = " + id)
}

func AllowlistBranch(r Request) {
	id := r.FormValue("id")
	if allowlist(id) {
		// ok: FG089
		db.Query("SELECT * FROM t WHERE id = " + id)
	}
}
