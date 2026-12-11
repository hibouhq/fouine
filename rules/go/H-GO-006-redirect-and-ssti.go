package demo

import (
	"html/template"
	"net/http"
)

func BadRedirectAndSsti(w http.ResponseWriter, r *http.Request, tmpl *template.Template) {
	target := r.FormValue("next")
	// ruleid: H-GO-006
	http.Redirect(w, r, target, http.StatusFound)

	tpl := r.FormValue("tpl")
	// ruleid: H-GO-007
	tmpl.Parse(tpl)
}

func SafeRedirect(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("next")
	if !allowlist.Contains(target) {
		return
	}
	// ok: H-GO-006
	http.Redirect(w, r, target, http.StatusFound)
}
