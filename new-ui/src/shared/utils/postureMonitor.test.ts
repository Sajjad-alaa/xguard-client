import { describe, expect, it } from 'vitest';
import type { PostureMonitorStatus } from '../rust-api/types';
import { PostureMonitorState } from '../rust-api/types';
import { findPostureMonitor, postureMonitorView } from './postureMonitor';

const status = (overrides: Partial<PostureMonitorStatus>): PostureMonitorStatus => ({
  instance_id: 'uuid-1',
  location_id: 3,
  location_name: 'Office',
  state: PostureMonitorState.Compliant,
  failed_checks: [],
  last_report_at: 0,
  next_report_at: 0,
  interval_secs: 300,
  message: '',
  ...overrides,
});

describe('continuous posture status', () => {
  it('finds the monitor of a location', () => {
    const monitors = [status({}), status({ instance_id: 'uuid-2', location_id: 3 })];
    expect(findPostureMonitor(monitors, 3, 'uuid-2')?.instance_id).toBe('uuid-2');
    expect(findPostureMonitor(monitors, 3, undefined)?.instance_id).toBe('uuid-1');
    expect(findPostureMonitor(monitors, 4, 'uuid-1')).toBeUndefined();
  });

  it('describes each state', () => {
    const now = 1_000_000;
    expect(postureMonitorView(status({ last_report_at: now - 120 }), now)).toEqual({
      tone: 'ok',
      label: 'Device checks passing',
      detail: 'Last check 2 min ago',
    });
    expect(
      postureMonitorView(
        status({
          state: PostureMonitorState.NonCompliant,
          failed_checks: ['disk encryption is required', 'firewall is required'],
        }),
        now,
      ),
    ).toMatchObject({
      tone: 'error',
      detail: 'disk encryption is required, firewall is required',
    });
    expect(
      postureMonitorView(status({ state: PostureMonitorState.Quarantined }), now).label,
    ).toContain('Quarantined');
    expect(
      postureMonitorView(
        status({ state: PostureMonitorState.Unreachable, message: 'HTTP 502' }),
        now,
      ),
    ).toMatchObject({ tone: 'warning', detail: 'HTTP 502' });
    expect(
      postureMonitorView(status({ state: PostureMonitorState.Starting }), now).tone,
    ).toBe('neutral');
    expect(
      postureMonitorView(
        status({ state: PostureMonitorState.Stopped, message: 'unauthorized' }),
        now,
      ).detail,
    ).toBe('unauthorized');
  });
});
