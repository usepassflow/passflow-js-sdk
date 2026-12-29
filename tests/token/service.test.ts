import { beforeEach, describe, expect, test } from 'vitest';
import { StorageManager } from '../../lib/storage';
import { isTokenExpired, parseToken, Token, TokenService, TokenType } from '../../lib/token';

import { FakeStorage } from '../storage/fake-storage';

describe('token service', () => {
  let storageManager: StorageManager;
  let tokenService: TokenService;
  beforeEach(() => {
    const fakeStorage = new FakeStorage();
    storageManager = new StorageManager({ storage: fakeStorage });
    tokenService = new TokenService();
    // @ts-expect-error storage manager is protected
    tokenService.storageManager = storageManager;
  });

  describe('working with tokens expiration', () => {
    test('isTokenExpired', () => {
      const token = emptyToken();
      token.exp = Math.floor(Date.now() / 1000) - 1; // minus one second from now
      expect(isTokenExpired(token)).toBe(true);
    });
    test('isTokenExpired false', () => {
      const token = emptyToken();
      token.exp = Math.floor(Date.now() / 1000) + 100; // JS is slow, let's add  one hundred second
      expect(isTokenExpired(token)).toBe(false);
    });
    test('isTokenTypeExpired with no token', () => {
      // not token, it means it is expired
      expect(tokenService.isTokenTypeExpired(TokenType.access_token)).toBe(true);
    });
    test('isTokenTypeExpired with token, which expired', () => {
      // not token, it means it is expired
      const token = emptyToken();
      token.exp = Math.floor(Date.now() / 1000) - 1; // minus one second from now
      storageManager.saveTokens({ access_token: tokenString(token) });
      expect(tokenService.isTokenTypeExpired(TokenType.access_token)).toBe(true);
    });
    test('isTokenTypeExpired with token, which is not expired', () => {
      // not token, it means it is expired
      const token = emptyToken();
      token.exp = Math.floor(Date.now() / 1000) + 100;
      storageManager.saveTokens({ access_token: tokenString(token) });
      expect(tokenService.isTokenTypeExpired(TokenType.access_token)).toBe(false);
      expect(tokenService.isTokenTypeExpired(TokenType.id_token)).toBe(true);
      expect(tokenService.isTokenTypeExpired(TokenType.refresh_token)).toBe(true);
    });
  });

  describe('parsing the token', () => {
    test('parse empty token', () => {
      // eslint-disable-next-line max-nested-callbacks
      expect(() => parseToken('')).toThrow('Invalid token string');
      // eslint-disable-next-line max-nested-callbacks
      expect(() => parseToken('randomvalue')).toThrow('Invalid token string');
      // eslint-disable-next-line max-nested-callbacks
      expect(() => parseToken(btoa(JSON.stringify(emptyToken())))).toThrow('Invalid token string');
    });
    test('parse simple token', () => {
      const token1 =
        // eslint-disable-next-line max-len
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      const token = parseToken(token1);
      expect(token).not.toBeUndefined();
      expect(token?.sub).toBe('1234567890');
      expect(token?.iat).toBe(1516239022);
    });
    test('parse token with the SSO claim, with and without a company', () => {
      const ofCompany = { connection_id: 'c1', tenant_id: 't1' };
      const ofService = { connection_id: 'c2' };
      expect(parseToken(tokenString({ ...emptyToken(), pf_sso: ofCompany })).pf_sso).toEqual(ofCompany);
      expect(parseToken(tokenString({ ...emptyToken(), pf_sso: ofService })).pf_sso).toEqual(ofService);
      expect(parseToken(tokenString(emptyToken())).pf_sso).toBeUndefined();
    });
    test('parse token with the tenants claim', () => {
      const tenants = [
        { id: 't1', name: 'Workspace', roles: ['owner'], groups: [{ id: 'g1', name: 'Engineering', roles: ['editor'] }] },
        { id: 't2', name: 'Another', roles: ['admin'], groups: [] },
      ];
      const token = parseToken(tokenString({ ...emptyToken(), sub: 'u1', tenants }));
      expect(token.tenants).toEqual(tenants);
      expect(token.membership).toEqual({
        raw: tenants,
        tenants: [
          {
            tenant: { id: 't1', name: 'Workspace' },
            roles: ['owner'],
            groups: [{ group: { id: 'g1', name: 'Engineering' }, roles: ['editor'] }],
          },
          { tenant: { id: 't2', name: 'Another' }, roles: ['admin'], groups: [] },
        ],
      });
    });
    test('an access token without tenants has no membership and keeps its scope string', () => {
      const token = parseToken(tokenString({ ...emptyToken(), type: 'access', scope: 'openid offline tenant:all' }));
      expect(token.membership).toBeUndefined();
      expect(token.scope).toBe('openid offline tenant:all');
    });
    test('a tenants claim that is not a list is ignored', () => {
      const raw = { ...emptyToken(), tenants: { t1: { id: 't1' } } } as unknown as Token;
      const token = parseToken(tokenString(raw));
      expect(token.membership).toBeUndefined();
    });
    test('an invitation token gets no membership', () => {
      const withKeyedClaim = { ...emptyToken(), type: 'invite', passflow_tm: { t1: { tenant_id: 't1' } } } as Token;
      expect(parseToken(tokenString(withKeyedClaim)).membership).toBeUndefined();
      const withTenants = { ...emptyToken(), type: 'invite', tenants: [{ id: 't1', name: 'T', roles: [], groups: [] }] };
      expect(parseToken(tokenString(withTenants)).membership).toBeUndefined();
    });
    test('parse token type', () => {
      const token = emptyToken();
      token.exp = Math.floor(Date.now() / 1000) + 100;
      token.aud = ['audience'];
      storageManager.saveTokens({ access_token: tokenString(token) });
      const token2 = tokenService.parseTokenType(TokenType.access_token);
      expect(token2).not.toBeNull();
      expect(token2?.sub).toBe('');
      expect(token2?.aud).toEqual(['audience']);
      expect(tokenService.parseTokenType(TokenType.refresh_token)).toBe(undefined);
      expect(tokenService.parseTokenType(TokenType.id_token)).toBe(undefined);
    });
  });
});

function emptyToken(): Token {
  return {
    aud: [],
    exp: 0,
    iat: 0,
    iss: '',
    jti: '',
    sub: '',
    type: '',
  };
}

function tokenString(token: Token): string {
  return `header.${btoa(JSON.stringify(token))}.signature`;
}
