import type { AgentSummary } from '../../api/types';

interface Point {
  heartbeat: number;
  eps: number;
}

export type ThroughputHistory = ReadonlyMap<string, readonly Point[]>;

export function recordThroughput(
  history: ThroughputHistory,
  agents: Pick<AgentSummary, 'agent_id' | 'last_heartbeat_at' | 'eps'>[],
): ThroughputHistory {
  const updated = new Map<string, readonly Point[]>();
  for (const agent of agents) {
    const points = history.get(agent.agent_id) ?? [];
    const heartbeat = Date.parse(agent.last_heartbeat_at);
    const latest = points.at(-1);
    const isNew = Number.isFinite(heartbeat) && (!latest || heartbeat > latest.heartbeat);
    updated.set(agent.agent_id, isNew
      ? [...points.slice(-11), { heartbeat, eps: agent.eps }]
      : points);
  }
  return updated;
}
