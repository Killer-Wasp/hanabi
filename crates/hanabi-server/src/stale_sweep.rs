use std::collections::HashMap;
use std::time::Duration;

use hanabi_common::dto::{DerivedAgentStatus, SseEvent};
use sqlx_postgres::PgPool;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::db::agents::list_agents;

/// Spawns a periodic task that detects newly stale agents and broadcasts SSE status events.
pub fn spawn_stale_sweep(
    pool: PgPool,
    sse_tx: broadcast::Sender<SseEvent>,
    interval_secs: u64,
    shutdown: CancellationToken,
) {
    let interval = Duration::from_secs(interval_secs.max(1));
    tokio::spawn(async move {
        let mut last_seen_statuses: HashMap<String, DerivedAgentStatus> = HashMap::new();
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    match list_agents(&pool).await {
                        Ok(agents) => {
                            let mut current_ids = HashMap::with_capacity(agents.len());
                            for agent in agents {
                                let prev = last_seen_statuses.get(&agent.agent_id).copied();
                                current_ids.insert(agent.agent_id.clone(), agent.status);
                                if prev.is_some_and(|p| p != agent.status)
                                    && agent.status == DerivedAgentStatus::Stale
                                {
                                    let _ = sse_tx.send(SseEvent::AgentStatus(Box::new(agent)));
                                }
                            }
                            last_seen_statuses = current_ids;
                        }
                        Err(err) => {
                            tracing::warn!("stale sweep query failed: {err:?}");
                        }
                    }
                }
            }
        }
    });
}
