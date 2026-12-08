package demo

import "fmt"

func BadSql(r Request) {
	id := r.FormValue("id")
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
	// ruleid: FG089
	db.Query(q)
}

func SafeSql(r Request) {
	id := strconv.Atoi(r.FormValue("id"))
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
	// ok: FG089
	db.Query(q)
}
