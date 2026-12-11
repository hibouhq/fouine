def bad_ssti_and_redirect():
    tpl = request.args.get("tpl")
    # ruleid: H-PY-007
    render_template_string(tpl)
    nxt = request.args.get("next")
    # ruleid: H-PY-008
    flask.redirect(nxt)


def safe_redirect():
    nxt = request.args.get("next")
    if nxt not in ALLOWLIST:
        return
    # ok: H-PY-008
    flask.redirect(nxt)
