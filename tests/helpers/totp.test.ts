/** The TOTP helper against the RFC 6238 appendix B vectors (SHA-1 seed "12345678901234567890"). */
import { describe, expect, test } from 'vitest';
import { base32Decode, totp } from './totp';

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('totp helper', () => {
  test('base32 decodes the RFC seed', () => {
    expect(base32Decode(SECRET).toString('ascii')).toBe('12345678901234567890');
    expect(base32Decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq====').toString('ascii')).toBe('12345678901234567890');
  });

  test.each([
    [59, '94287082'],
    [1_111_111_109, '07081804'],
    [1_111_111_111, '14050471'],
    [1_234_567_890, '89005924'],
    [2_000_000_000, '69279037'],
  ])('at %i s the 8-digit code is %s', (seconds, code) => {
    expect(totp(SECRET, seconds * 1000, { digits: 8 })).toBe(code);
  });

  test('6 digits by default: the last six of the 8-digit code', () => {
    expect(totp(SECRET, 59_000)).toBe('287082');
  });

  test('the next 30 s step gives another code', () => {
    expect(totp(SECRET, 1_111_111_109_000, { digits: 8 })).not.toBe(totp(SECRET, 1_111_111_139_000, { digits: 8 }));
  });
});
