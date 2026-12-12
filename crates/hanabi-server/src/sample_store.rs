use std::collections::{HashMap, VecDeque};

use hanabi_common::dto::{LiveSampleEvent, LiveSampleRecord};

const MAX_SAMPLES_PER_SCHEMA: usize = 50;
const MAX_TOTAL_SAMPLES: usize = 500;

/// Bounded in-memory store holding recent live sample tap events received from agents.
#[derive(Debug, Default)]
pub struct SampleTapStore {
    by_schema: HashMap<String, VecDeque<LiveSampleRecord>>,
    total_count: usize,
}

impl SampleTapStore {
    /// Creates an empty [`SampleTapStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a batch of live sample events reported by `agent_id`, evicting oldest records if capped.
    pub fn push_batch(&mut self, agent_id: &str, samples: Vec<LiveSampleEvent>) {
        for sample in samples {
            let schema = sample.schema.clone();
            let record = LiveSampleRecord {
                agent_id: agent_id.to_string(),
                sample,
            };

            let queue = self.by_schema.entry(schema).or_default();
            if queue.len() >= MAX_SAMPLES_PER_SCHEMA {
                queue.pop_back();
                self.total_count = self.total_count.saturating_sub(1);
            }
            queue.push_front(record);
            self.total_count += 1;

            if self.total_count > MAX_TOTAL_SAMPLES {
                self.evict_oldest();
            }
        }
    }

    fn evict_oldest(&mut self) {
        let mut oldest_key: Option<String> = None;
        let mut oldest_ts = None;
        for (schema, queue) in &self.by_schema {
            if let Some(back) = queue.back()
                && oldest_ts.is_none_or(|ts| back.sample.captured_at < ts)
            {
                oldest_ts = Some(back.sample.captured_at);
                oldest_key = Some(schema.clone());
            }
        }
        if let Some(key) = oldest_key
            && let Some(queue) = self.by_schema.get_mut(&key)
            && queue.pop_back().is_some()
        {
            self.total_count = self.total_count.saturating_sub(1);
        }
    }

    /// Queries recent live sample records optionally filtered by `schema` and `agent_id`.
    pub fn query(
        &self,
        schema: Option<&str>,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Vec<LiveSampleRecord> {
        let capped_limit = limit.clamp(1, 200);
        let mut matches: Vec<LiveSampleRecord> = match schema {
            Some(s) => self
                .by_schema
                .get(s)
                .map(|q| q.iter().cloned().collect())
                .unwrap_or_default(),
            None => self
                .by_schema
                .values()
                .flat_map(|q| q.iter().cloned())
                .collect(),
        };

        if let Some(aid) = agent_id {
            matches.retain(|r| r.agent_id == aid);
        }

        matches.sort_by_key(|a| std::cmp::Reverse(a.sample.captured_at));
        matches.truncate(capped_limit);
        matches
    }
}
