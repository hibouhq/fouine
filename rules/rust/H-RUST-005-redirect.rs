fn bad_redirect(Query(next): Query<String>) {
    // ruleid: H-RUST-005
    Redirect::to(next);
}

fn safe_redirect(Query(next): Query<String>) {
    if !allowlist.contains(next) {
        return;
    }
    // ok: H-RUST-005
    Redirect::to(next);
}
