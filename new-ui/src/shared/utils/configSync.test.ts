import { describe, expect, it } from 'vitest';
import { configChangedMessage, serviceLocationsErrorMessage } from './configSync';

describe('configChangedMessage', () => {
  it('names the instance and asks for a reconnect', () => {
    const message = configChangedMessage('Office');
    expect(message).toContain('Office');
    expect(message).toContain('Reconnect');
  });
});

describe('serviceLocationsErrorMessage', () => {
  it('names the instance and the reason', () => {
    const message = serviceLocationsErrorMessage({
      instance: 'Office',
      message: 'the instance is registered by another user',
    });
    expect(message).toContain('Office');
    expect(message).toContain('registered by another user');
  });

  it('bounds a long reason and omits an empty one', () => {
    expect(
      serviceLocationsErrorMessage({ instance: 'Lab', message: 'x'.repeat(1000) }).length,
    ).toBeLessThan(300);
    expect(serviceLocationsErrorMessage({ instance: 'Lab', message: ' ' })).toBe(
      'Always-on tunnels of Lab could not be updated.',
    );
  });
});
