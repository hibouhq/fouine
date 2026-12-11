package demo

import "fmt"

func BadSql(r Request) {
	id := r.FormValue("id")
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
	// ruleid: H-GO-001
	db.Query(q)
}

func SafeSql(r Request) {
	id := strconv.Atoi(r.FormValue("id"))
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
	// ok: H-GO-001
	db.Query(q)
}
