fn bad_sql(Query(id): Query<String>) {
    let q = format!("SELECT * FROM items WHERE id = {}", id);
    // ruleid: FR089
    sqlx::raw_sql(q);
}

fn safe_sql() {
    // ok: FR089
    sqlx::raw_sql("SELECT 1");
}
