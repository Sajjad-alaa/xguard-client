import './style.scss';
import { useQuery } from '@tanstack/react-query';
import clsx from 'clsx';
import { api } from '../../rust-api/api';
import type { LocationInfo } from '../../rust-api/types';
import { findPostureMonitor, postureMonitorView } from '../../utils/postureMonitor';

type Props = {
  location: LocationInfo;
  instanceUuid?: string;
};

/** Continuous posture status of a location (from the background service). */
export const PostureMonitorStatus = ({ location, instanceUuid }: Props) => {
  const { data: monitors } = useQuery({
    queryKey: ['posture-monitors'],
    queryFn: api.getPostureMonitors,
    refetchInterval: 10_000,
    enabled: location.posture_check_required,
  });
  if (!location.posture_check_required || !monitors) return null;
  const monitor = findPostureMonitor(monitors, location.network_id, instanceUuid);
  if (!monitor) return null;
  const view = postureMonitorView(monitor);
  return (
    <div className={clsx('posture-monitor-status', view.tone)}>
      <p className="label">{view.label}</p>
      {view.detail && <p className="detail">{view.detail}</p>}
    </div>
  );
};
