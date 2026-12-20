package demo

import (
	html "html/template"
	"net/http"
	"net/url"
	"time"
)

func BadRedirectAndSsti(w http.ResponseWriter, r *http.Request, tmpl *html.Template) {
	target := r.FormValue("next")
	// ruleid: H-GO-006
	http.Redirect(w, r, target, http.StatusFound)

	tpl := r.FormValue("tpl")
	// ruleid: H-GO-007
	tmpl.Parse(tpl)
}

func SafeParse(r *http.Request) {
	value := r.FormValue("value")
	// ok: H-GO-007
	url.Parse(value)
	// ok: H-GO-007
	time.Parse(value, value)
}

func SafeRedirect(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("next")
	if !allowlist.Contains(target) {
		return
	}
	// ok: H-GO-006
	http.Redirect(w, r, target, http.StatusFound)
}
