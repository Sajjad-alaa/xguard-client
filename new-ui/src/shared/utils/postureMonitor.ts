import type { PostureMonitorStatus } from '../rust-api/types';
import { PostureMonitorState } from '../rust-api/types';

/**
 * Continuous posture: what the connection views show about the background service's scan
 * loop. Status only: the service scans and reports; the app never sends anything itself.
 */
export type PostureMonitorView = {
  tone: 'ok' | 'warning' | 'error' | 'neutral';
  label: string;
  detail: string | null;
};

/** The monitor of a location, matched on the Core location ID and the instance UUID. */
export const findPostureMonitor = (
  monitors: readonly PostureMonitorStatus[],
  networkId: number,
  instanceUuid: string | undefined,
): PostureMonitorStatus | undefined =>
  monitors.find(
    (monitor) =>
      monitor.location_id === networkId &&
      (instanceUuid === undefined || monitor.instance_id === instanceUuid),
  );

const relative = (unixSeconds: number, now: number): string | null => {
  if (unixSeconds <= 0) return null;
  const seconds = Math.round(now - unixSeconds);
  if (seconds < 60) return 'just now';
  const minutes = Math.round(seconds / 60);
  return `${minutes} min ago`;
};

export const postureMonitorView = (
  status: PostureMonitorStatus,
  nowSeconds: number = Date.now() / 1000,
): PostureMonitorView => {
  const checks = status.failed_checks.filter((check) => check.length > 0).join(', ');
  const last = relative(status.last_report_at, nowSeconds);
  switch (status.state) {
    case PostureMonitorState.Starting:
      return { tone: 'neutral', label: 'Device checks starting', detail: null };
    case PostureMonitorState.Compliant:
      return {
        tone: 'ok',
        label: 'Device checks passing',
        detail: last ? `Last check ${last}` : null,
      };
    case PostureMonitorState.NonCompliant:
      return {
        tone: 'error',
        label: 'Device no longer meets the requirements',
        detail: checks || status.message || null,
      };
    case PostureMonitorState.Quarantined:
      return {
        tone: 'error',
        label: 'Quarantined: fix the device to reconnect',
        detail: checks || null,
      };
    case PostureMonitorState.Unreachable:
      return {
        tone: 'warning',
        label: 'Cannot reach the server for device checks',
        detail: status.message || null,
      };
    case PostureMonitorState.Stopped:
      return {
        tone: 'neutral',
        label: 'Device checks stopped',
        detail: status.message || null,
      };
    default:
      return { tone: 'neutral', label: 'Device checks', detail: null };
  }
};
