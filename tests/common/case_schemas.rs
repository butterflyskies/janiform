//! Keeps a test that opens a schema for every case from filling the test
//! database, which CI holds in memory.

use std::cell::RefCell;

thread_local! {
    /// The schemas this test has opened and not dropped, oldest first. A
    /// `#[tokio::test]` stays on one thread, so no other running test's are
    /// here.
    static OPENED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Notes that this test opens `schema` for a case, and drops, at `url`, the
/// ones its earlier cases are done with. It keeps the newest two, because one
/// of the contracts' cases opens two at once. Only for a test that runs its
/// cases one after another and needs no more than two schemas at a time.
pub async fn opened(url: &str, schema: &str) {
    let spent = OPENED.with_borrow_mut(|opened| {
        opened.push(schema.to_owned());
        (opened.len() > 2).then(|| opened.remove(0))
    });
    if let Some(spent) = spent {
        let mut conn = <sqlx::PgConnection as sqlx::Connection>::connect(url)
            .await
            .unwrap();
        // If the case failed to open it, it may not be there.
        let drop = format!("DROP SCHEMA IF EXISTS \"{spent}\" CASCADE");
        sqlx::raw_sql(sqlx::AssertSqlSafe(drop))
            .execute(&mut conn)
            .await
            .unwrap();
    }
}
