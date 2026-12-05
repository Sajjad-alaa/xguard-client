import { describe, expect, it } from 'vitest';
import { fido2HostToConfirm } from './fido2Host';

// Same vectors as `fido2_rp_host_is_the_exact_enrolled_or_confirmed_host` in core/src/proxy.rs.
describe('fido2HostToConfirm', () => {
  it('asks nothing when the instance is on the entered host', () => {
    expect(
      fido2HostToConfirm('https://VPN.corp.example./x', 'https://vpn.corp.example/'),
    ).toBeNull();
    expect(
      fido2HostToConfirm('http://127.0.0.1:8080', 'http://localhost:8000'),
    ).toBeNull();
  });

  it('asks the user to confirm any other host, even of the same domain', () => {
    expect(
      fido2HostToConfirm('https://vpn.corp.example', 'https://core.corp.example'),
    ).toBe('core.corp.example');
    expect(
      fido2HostToConfirm(
        'https://vpn.corp.example',
        'https://login.microsoftonline.com/',
      ),
    ).toBe('login.microsoftonline.com');
  });

  it('never offers insecure or IP relying parties', () => {
    expect(
      fido2HostToConfirm('https://vpn.corp.example', 'http://core.corp.example'),
    ).toBeNull();
    expect(fido2HostToConfirm('https://vpn.corp.example', 'https://10.0.0.1')).toBeNull();
    expect(
      fido2HostToConfirm('https://vpn.corp.example', 'https://u:p@core.corp.example'),
    ).toBeNull();
  });
});
