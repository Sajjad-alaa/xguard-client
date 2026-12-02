/** Mirrors `xguard_client_core::proxy::fido2_host_to_confirm`: the instance (Core) host the user
 * must confirm at enrollment before security keys may be used for it, because it differs from
 * the Edge host they entered. `null` when the hosts match or a URL is not trusted HTTP(S). */
const isLoopback = (host: string): boolean =>
  host === 'localhost' ||
  host === '[::1]' ||
  /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);

const isIp = (host: string): boolean =>
  host.startsWith('[') || /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);

const parseTrusted = (raw: string): URL | null => {
  try {
    const url = new URL(raw.trim());
    if (url.username || url.password || !url.hostname) return null;
    const host = url.hostname.toLowerCase();
    if (url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(host))) {
      return url;
    }
    return null;
  } catch {
    return null;
  }
};

const normalizedHost = (url: URL): string =>
  url.hostname.toLowerCase().replace(/\.$/, '');

export const fido2HostToConfirm = (
  enteredUrl: string,
  instanceUrl: string,
): string | null => {
  const edge = parseTrusted(enteredUrl);
  const instance = parseTrusted(instanceUrl);
  if (!edge || !instance) return null;
  const host = normalizedHost(instance);
  if (isIp(host)) return null;
  if (host === normalizedHost(edge)) return null;
  if (isLoopback(host) && isLoopback(normalizedHost(edge))) return null;
  return host;
};
