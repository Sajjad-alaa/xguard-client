//! The posture probe inputs of each location (`DeviceConfig.posture_probes`), kept next to the
//! location so collection never waits for the network.
//!
//! Static SQL through the runtime query API: no offline query data needed.

use sqlx::{query, query_scalar, SqliteExecutor};
use xguard_client_proto::xguard::client_types::PostureProbeConfig;

use crate::database::models::Id;

/// Most watchlist entries and thumbprints kept (Core sends at most 64 and 16 per policy).
const MAX_ENTRIES: usize = 512;
const MAX_ENTRY_LEN: usize = 128;

/// Keeps well-formed entries only: Core is trusted, but a bad answer must not grow the
/// database or reach a probe unchecked.
#[must_use]
pub fn sanitize(config: &PostureProbeConfig) -> PostureProbeConfig {
    let clean = |values: &[String], valid: fn(&str) -> bool| {
        let mut values: Vec<String> = values
            .iter()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty() && value.len() <= MAX_ENTRY_LEN && valid(value))
            .take(MAX_ENTRIES)
            .collect();
        values.sort_unstable();
        values.dedup();
        values
    };
    PostureProbeConfig {
        forbidden_processes: clean(&config.forbidden_processes, |name| {
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '+'))
        }),
        trusted_root_sha256: clean(&config.trusted_root_sha256, |hex| {
            hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
        }),
        custom_checks: config
            .custom_checks
            .iter()
            .filter(|c| !c.id.is_empty() && c.id.len() <= 64)
            .take(100)
            .cloned()
            .collect(),
        catalog_products: config
            .catalog_products
            .iter()
            .filter(|p| !p.id.is_empty() && p.id.len() <= 64)
            .take(64)
            .cloned()
            .collect(),
        collect_windows_av_status: config.collect_windows_av_status,
    }
}

/// Stores (or, for `None`, removes) the probe inputs of a location.
pub async fn save<'e, E: SqliteExecutor<'e>>(
    executor: E,
    location_id: Id,
    config: Option<&PostureProbeConfig>,
) -> sqlx::Result<()> {
    let config = config.map(sanitize).filter(|config| {
        !config.forbidden_processes.is_empty()
            || !config.trusted_root_sha256.is_empty()
            || !config.custom_checks.is_empty()
            || !config.catalog_products.is_empty()
            || config.collect_windows_av_status
    });
    match config {
        Some(config) => {
            let json = serde_json::to_string(&config).unwrap_or_else(|_| "{}".into());
            query(
                "INSERT INTO location_posture_probes (location_id, config) VALUES ($1, $2) \
                 ON CONFLICT (location_id) DO UPDATE SET config = excluded.config",
            )
            .bind(location_id)
            .bind(json)
            .execute(executor)
            .await?;
        }
        None => {
            query("DELETE FROM location_posture_probes WHERE location_id = $1")
                .bind(location_id)
                .execute(executor)
                .await?;
        }
    }
    Ok(())
}

/// Like [`save`], but writes only when the stored inputs differ (config polling runs every
/// minute and most answers change nothing).
pub async fn save_if_changed(
    conn: &mut sqlx::SqliteConnection,
    location_id: Id,
    config: Option<&PostureProbeConfig>,
) -> sqlx::Result<()> {
    let wanted = config.map(sanitize).unwrap_or_default();
    if load(&mut *conn, location_id).await == wanted {
        return Ok(());
    }
    save(&mut *conn, location_id, Some(&wanted)).await
}

/// The probe inputs of a location; empty when there are none or they cannot be read.
pub async fn load<'e, E: SqliteExecutor<'e>>(executor: E, location_id: Id) -> PostureProbeConfig {
    let stored: Option<String> =
        query_scalar("SELECT config FROM location_posture_probes WHERE location_id = $1")
            .bind(location_id)
            .fetch_optional(executor)
            .await
            .unwrap_or_else(|err| {
                warn!("Failed to load the posture probes of location {location_id}: {err}");
                None
            });
    stored
        .and_then(|json| serde_json::from_str::<PostureProbeConfig>(&json).ok())
        .map(|config| sanitize(&config))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_drops_bad_entries() {
        let config = sanitize(&PostureProbeConfig {
            forbidden_processes: vec![
                "NGROK".into(),
                "ngrok".into(),
                "../../bin/sh".into(),
                String::new(),
                "x".repeat(200),
            ],
            trusted_root_sha256: vec!["AB".repeat(32), "abc".into()],
            ..Default::default()
        });
        assert_eq!(config.forbidden_processes, ["ngrok"]);
        assert_eq!(config.trusted_root_sha256, ["ab".repeat(32)]);
    }

    #[tokio::test]
    async fn save_persists_custom_checks_catalog_and_windows_av_status() {
        use xguard_client_proto::xguard::client_types::{
            PostureCatalogProduct, PostureCustomCheck, PostureCustomCheckKind,
        };

        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE location_posture_probes (location_id INTEGER PRIMARY KEY, config TEXT NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let only_custom = PostureProbeConfig {
            custom_checks: vec![PostureCustomCheck {
                id: "cc_0123456789abcdef".into(),
                kind: PostureCustomCheckKind::FileExists as i32,
                path: Some("/usr/bin/true".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        save(&pool, 1, Some(&only_custom)).await.unwrap();
        assert_eq!(load(&pool, 1).await.custom_checks.len(), 1);

        let only_catalog = PostureProbeConfig {
            catalog_products: vec![PostureCatalogProduct {
                id: "bitdefender".into(),
                name: "Bitdefender".into(),
                process_names: vec!["bdagent".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        save(&pool, 2, Some(&only_catalog)).await.unwrap();
        assert_eq!(load(&pool, 2).await.catalog_products.len(), 1);

        let only_win_av = PostureProbeConfig {
            collect_windows_av_status: true,
            ..Default::default()
        };
        save(&pool, 3, Some(&only_win_av)).await.unwrap();
        assert!(load(&pool, 3).await.collect_windows_av_status);

        // Truly empty config still deletes the row.
        save(&pool, 3, Some(&PostureProbeConfig::default()))
            .await
            .unwrap();
        assert!(!load(&pool, 3).await.collect_windows_av_status);
    }
}
