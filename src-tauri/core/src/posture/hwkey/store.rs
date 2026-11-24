//! Persistent record of which hardware device key has been registered with each instance.
//!
//! Stored in a dedicated table (`instance_hardware_key`) with runtime SQL so `SQLX_OFFLINE=true`
//! stays valid without regenerating `.sqlx/` query caches for `instance.rs`.

use chrono::Utc;
use sqlx::{Row, SqliteExecutor, query};

use crate::database::models::Id;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHardwareKey {
    pub instance_id: Id,
    pub fingerprint: String,
    pub backing: String,
    pub registered_at: i64,
}

/// Returns the last hardware key fingerprint and backing registered for `instance_id`.
pub async fn load<'e, E: SqliteExecutor<'e>>(
    executor: E,
    instance_id: Id,
) -> Option<StoredHardwareKey> {
    let row = query(
        "SELECT instance_id, fingerprint, backing, registered_at \
         FROM instance_hardware_key WHERE instance_id = $1",
    )
    .bind(instance_id)
    .fetch_optional(executor)
    .await
    .ok()
    .flatten()?;

    Some(StoredHardwareKey {
        instance_id: row.try_get("instance_id").ok()?,
        fingerprint: row.try_get("fingerprint").ok()?,
        backing: row.try_get("backing").ok()?,
        registered_at: row.try_get("registered_at").ok()?,
    })
}

/// Upserts the registered hardware key metadata for `instance_id`.
pub async fn save<'e, E: SqliteExecutor<'e>>(
    executor: E,
    instance_id: Id,
    fingerprint: &str,
    backing: &str,
) -> sqlx::Result<()> {
    let now = Utc::now().timestamp();
    query(
        "INSERT INTO instance_hardware_key (instance_id, fingerprint, backing, registered_at) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (instance_id) DO UPDATE SET \
             fingerprint = excluded.fingerprint, \
             backing = excluded.backing, \
             registered_at = excluded.registered_at",
    )
    .bind(instance_id)
    .bind(fingerprint)
    .bind(backing)
    .bind(now)
    .execute(executor)
    .await?;
    Ok(())
}

/// Removes any recorded hardware key registration for `instance_id`.
pub async fn delete<'e, E: SqliteExecutor<'e>>(
    executor: E,
    instance_id: Id,
) -> sqlx::Result<()> {
    query("DELETE FROM instance_hardware_key WHERE instance_id = $1")
        .bind(instance_id)
        .execute(executor)
        .await?;
    Ok(())
}
