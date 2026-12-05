/** Shown when the administrator changed a location the user is connected to and the tunnel
 * needs a manual reconnect (MFA locations cannot reconnect on their own). */
export const configChangedMessage = (instanceName: string): string =>
  `The configuration of ${instanceName} changed. Reconnect to apply it.`;

/** Shown when the background service refused or could not take an instance's service
 * locations (always-on / pre-logon tunnels), so they may be missing or stale. */
export const serviceLocationsErrorMessage = (payload: {
  instance: string;
  message: string;
}): string => {
  const reason = payload.message.trim().slice(0, 200);
  return `Always-on tunnels of ${payload.instance} could not be updated${reason ? `: ${reason}` : ''}.`;
};
