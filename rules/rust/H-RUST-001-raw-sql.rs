fn bad_sql(Query(id): Query<String>) {
    let q = format!("SELECT * FROM items WHERE id = {}", id);
    // ruleid: H-RUST-001
    sqlx::raw_sql(q);
}

fn safe_sql() {
    // ok: H-RUST-001
    sqlx::raw_sql("SELECT 1");
}
