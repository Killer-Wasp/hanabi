import { expect, it } from 'vitest';
import { recordThroughput, type ThroughputHistory } from './history';

it('keeps the twelve latest distinct heartbeat observations for each present agent', () => {
  const sample = (index: number) => ({
    agent_id: 'node-a',
    last_heartbeat_at: new Date(index * 1000).toISOString(),
    eps: index,
  });
  let history: ThroughputHistory = new Map();
  for (let index = 1; index <= 15; index++) {
    history = recordThroughput(history, [sample(index)]);
    history = recordThroughput(history, [sample(index)]);
    history = recordThroughput(history, [sample(index - 1)]);
  }
  expect(history.get('node-a')?.map(({ eps }) => eps)).toEqual(
    Array.from({ length: 12 }, (_, index) => index + 4),
  );
  expect(recordThroughput(history, []).size).toBe(0);
});
