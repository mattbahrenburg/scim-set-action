import { createHmac } from 'node:crypto';
import script, {
  base64url,
  jwtEncode,
  buildScimEvent,
  deliverEvent,
  validateEventType,
  parseJSON,
  SCIM_EVENT_CREATE,
  SCIM_EVENT_UPDATE,
  SCIM_EVENT_DELETE,
  VALID_EVENT_TYPES,
} from '../src/script.mjs';

// ─── Test Utilities ─────────────────────────────────────────────────

function decodeJWT(token) {
  const [headerB64, payloadB64] = token.split('.');
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString());
  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString());
  return { header, payload };
}

// ─── Test Fixtures ──────────────────────────────────────────────────

const SIGNING_KEY = 'test-secret-key-for-hmac-256';
const ENDPOINT = 'https://receiver.example.com/.well-known/set';

const mockContext = {
  env: {
    ENVIRONMENT: 'test',
  },
  secrets: {
    SIGNING_KEY,
  },
  outputs: {},
  partial_results: {},
  current_step: 'start',
};

const baseParams = {
  endpoint_url: ENDPOINT,
  event_type: SCIM_EVENT_CREATE,
  entity_name: 'User',
  unique_id: '00u9zm535bdvkvBB61d7',
  event_data: JSON.stringify({
    id: '00u9zm535bdvkvBB61d7',
    'profile__firstName': 'Atul_updated_by_Bruno',
  }),
  issuer: 'https://matts-laptop.com',
  audience: 'https://mattb-dev-ch2.sgnl.cloud',
};

// ─── base64url ──────────────────────────────────────────────────────

describe('base64url', () => {
  test('encodes without padding', () => {
    const result = base64url('test');
    expect(result).not.toContain('=');
    expect(result).toBe('dGVzdA');
  });

  test('handles binary data correctly', () => {
    const buf = Buffer.from([0xff, 0xfe, 0xfd]);
    const result = base64url(buf);
    expect(result).not.toContain('+');
    expect(result).not.toContain('/');
  });
});

// ─── jwtEncode ──────────────────────────────────────────────────────

describe('jwtEncode', () => {
  test('produces three dot-separated segments', () => {
    const token = jwtEncode({ foo: 'bar' }, 'secret');
    expect(token.split('.')).toHaveLength(3);
  });

  test('has correct header (alg=HS256, typ=secevent+jwt)', () => {
    const token = jwtEncode({ foo: 'bar' }, 'secret');
    const { header } = decodeJWT(token);
    expect(header).toEqual({ alg: 'HS256', typ: 'secevent+jwt' });
  });

  test('has correct payload', () => {
    const payload = { iss: 'test-issuer', aud: 'test-audience', jti: '123' };
    const token = jwtEncode(payload, 'secret');
    const decoded = decodeJWT(token);
    expect(decoded.payload).toEqual(payload);
  });

  test('signature verifies with same secret', () => {
    const token = jwtEncode({ foo: 'bar' }, 'my-secret');
    const parts = token.split('.');
    const signingInput = `${parts[0]}.${parts[1]}`;
    const expectedSig = createHmac('sha256', 'my-secret')
      .update(signingInput)
      .digest('base64url');
    expect(parts[2]).toBe(expectedSig);
  });

  test('different secrets produce different signatures', () => {
    const token1 = jwtEncode({ foo: 'bar' }, 'secret-1');
    const token2 = jwtEncode({ foo: 'bar' }, 'secret-2');
    const sig1 = token1.split('.')[2];
    const sig2 = token2.split('.')[2];
    expect(sig1).not.toBe(sig2);
  });
});

// ─── buildScimEvent ─────────────────────────────────────────────────

describe('buildScimEvent', () => {
  test('builds CREATE event with all event data attributes', () => {
    const { payload, jti } = buildScimEvent({
      eventType: SCIM_EVENT_CREATE,
      entityName: 'User',
      uniqueId: 'abc-123',
      eventData: { attr1: 'v1', attr2: 'v2' },
      iss: 'test-iss',
      aud: 'test-aud',
    });

    expect(payload.iss).toBe('test-iss');
    expect(payload.aud).toBe('test-aud');
    expect(payload.jti).toBe(jti);
    expect(payload.iat).toBeGreaterThan(0);
    expect(payload.sub_id).toEqual({
      format: 'scim',
      uri: '/User/abc-123',
      externalId: 'id',
      id: 'abc-123',
    });

    const data = payload.events[SCIM_EVENT_CREATE].data;
    expect(data.schemas).toEqual(['urn:ietf:params:scim:schemas:core:2.0:User']);
    expect(data.attr1).toBe('v1');
    expect(data.attr2).toBe('v2');
  });

  test('builds UPDATE event with all event data attributes', () => {
    const { payload } = buildScimEvent({
      eventType: SCIM_EVENT_UPDATE,
      entityName: 'Group',
      uniqueId: 'grp-456',
      eventData: { displayName: 'Admins' },
      iss: 'iss',
      aud: 'aud',
    });

    const data = payload.events[SCIM_EVENT_UPDATE].data;
    expect(data.schemas).toEqual(['urn:ietf:params:scim:schemas:core:2.0:Group']);
    expect(data.displayName).toBe('Admins');
  });

  test('builds DELETE event with only schemas', () => {
    const { payload } = buildScimEvent({
      eventType: SCIM_EVENT_DELETE,
      entityName: 'User',
      uniqueId: 'abc-123',
      eventData: { attr1: 'should-be-ignored' },
      iss: 'iss',
      aud: 'aud',
    });

    const data = payload.events[SCIM_EVENT_DELETE].data;
    expect(data.schemas).toEqual(['urn:ietf:params:scim:schemas:core:2.0:User']);
    expect(Object.keys(data)).toEqual(['schemas']);
  });

  test('generates unique jti for each call', () => {
    const { jti: jti1 } = buildScimEvent({
      eventType: SCIM_EVENT_CREATE,
      entityName: 'User',
      uniqueId: '1',
      eventData: {},
      iss: 'iss',
      aud: 'aud',
    });
    const { jti: jti2 } = buildScimEvent({
      eventType: SCIM_EVENT_CREATE,
      entityName: 'User',
      uniqueId: '1',
      eventData: {},
      iss: 'iss',
      aud: 'aud',
    });
    expect(jti1).not.toBe(jti2);
  });
});

// ─── validateEventType ──────────────────────────────────────────────

describe('validateEventType', () => {
  test.each(VALID_EVENT_TYPES)('accepts valid event type: %s', (eventType) => {
    expect(validateEventType(eventType)).toBe(eventType);
  });

  test('rejects invalid event type', () => {
    expect(() => validateEventType('invalid:uri')).toThrow('Invalid event_type');
  });

  test('rejects empty string', () => {
    expect(() => validateEventType('')).toThrow('Invalid event_type');
  });
});

// ─── parseJSON ──────────────────────────────────────────────────────

describe('parseJSON', () => {
  test('parses valid JSON', () => {
    const result = parseJSON('{"key": "value"}', 'test_field');
    expect(result).toEqual({ key: 'value' });
  });

  test('throws descriptive error on invalid JSON', () => {
    expect(() => parseJSON('{broken', 'event_data')).toThrow('Failed to parse event_data as JSON');
  });

  test('handles arrays', () => {
    const result = parseJSON('[1, 2, 3]', 'field');
    expect(result).toEqual([1, 2, 3]);
  });
});

// ─── deliverEvent ───────────────────────────────────────────────────

describe('deliverEvent', () => {
  let originalFetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('POSTs token with correct Content-Type and Authorization', async () => {
    globalThis.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 202,
      text: () => Promise.resolve(''),
    });

    await deliverEvent('jwt-token', ENDPOINT, 'my-bearer-token');

    expect(fetch).toHaveBeenCalledWith(ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/secevent+jwt',
        Accept: 'application/json',
        Authorization: 'Bearer my-bearer-token',
      },
      body: 'jwt-token',
    });
  });

  test('returns status and body on success', async () => {
    globalThis.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 202,
      text: () => Promise.resolve('accepted'),
    });

    const result = await deliverEvent('token', ENDPOINT, 'key');
    expect(result.status).toBe(202);
    expect(result.body).toBe('accepted');
  });

  test('throws on non-OK HTTP response', async () => {
    globalThis.fetch = jest.fn().mockResolvedValue({
      ok: false,
      status: 400,
      text: () => Promise.resolve('Bad Request: invalid token'),
    });

    await expect(deliverEvent('token', ENDPOINT, 'key'))
      .rejects.toThrow('SET delivery failed: HTTP 400 - Bad Request: invalid token');
  });

  test('propagates network errors', async () => {
    globalThis.fetch = jest.fn().mockRejectedValue(new Error('fetch failed'));

    await expect(deliverEvent('token', ENDPOINT, 'key'))
      .rejects.toThrow('fetch failed');
  });

  test('omits Authorization header when bearerToken is falsy', async () => {
    globalThis.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 202,
      text: () => Promise.resolve(''),
    });

    await deliverEvent('token', ENDPOINT, '');

    const callHeaders = fetch.mock.calls[0][1].headers;
    expect(callHeaders['Authorization']).toBeUndefined();
  });
});

// ─── invoke handler ─────────────────────────────────────────────────

describe('invoke handler', () => {
  let originalFetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    globalThis.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 202,
      text: () => Promise.resolve(''),
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('sends SET event and returns success', async () => {
    const result = await script.invoke(baseParams, mockContext);

    expect(result.status).toBe('success');
    expect(result.jti).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
    );
    expect(result.http_status).toBe('202');
    expect(result.processed_at).toBeDefined();
  });

  test('dry_run creates token without sending', async () => {
    const params = { ...baseParams, dry_run: true };
    const result = await script.invoke(params, mockContext);

    expect(result.status).toBe('dry_run_completed');
    expect(result.jti).toBeTruthy();
    expect(result.http_status).toBe('');
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  test('sends correctly structured JWT to endpoint', async () => {
    await script.invoke(baseParams, mockContext);

    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe(ENDPOINT);
    expect(options.headers['Content-Type']).toBe('application/secevent+jwt');

    // Decode the sent token
    const { header, payload } = decodeJWT(options.body);
    expect(header).toEqual({ alg: 'HS256', typ: 'secevent+jwt' });
    expect(payload.iss).toBe('https://matts-laptop.com');
    expect(payload.aud).toBe('https://mattb-dev-ch2.sgnl.cloud');
    expect(payload.sub_id.uri).toBe('/User/00u9zm535bdvkvBB61d7');
    expect(payload.sub_id.id).toBe('00u9zm535bdvkvBB61d7');
    expect(payload.events[SCIM_EVENT_CREATE].data.schemas).toEqual([
      'urn:ietf:params:scim:schemas:core:2.0:User',
    ]);
    expect(payload.events[SCIM_EVENT_CREATE].data['profile__firstName']).toBe('Atul_updated_by_Bruno');
  });

  test('rejects invalid event_type', async () => {
    const params = { ...baseParams, event_type: 'invalid:type' };
    await expect(script.invoke(params, mockContext)).rejects.toThrow('Invalid event_type');
  });

  test('rejects malformed event_data JSON', async () => {
    const params = { ...baseParams, event_data: '{not valid json' };
    await expect(script.invoke(params, mockContext)).rejects.toThrow('Failed to parse event_data');
  });

  test('requires SIGNING_KEY secret', async () => {
    const ctx = { ...mockContext, secrets: {} };
    await expect(script.invoke(baseParams, ctx)).rejects.toThrow('SIGNING_KEY secret is required');
  });

  test.each([
    SCIM_EVENT_CREATE,
    SCIM_EVENT_UPDATE,
    SCIM_EVENT_DELETE,
  ])('accepts event type: %s', async (eventType) => {
    const params = { ...baseParams, event_type: eventType };
    const result = await script.invoke(params, mockContext);
    expect(result.status).toBe('success');
  });
});

// ─── error handler ──────────────────────────────────────────────────

describe('error handler', () => {
  test('throws with error message', async () => {
    const params = {
      error: { message: 'connection timeout' },
    };

    await expect(script.error(params, mockContext))
      .rejects.toThrow('Unable to recover from error: connection timeout');
  });
});

// ─── halt handler ───────────────────────────────────────────────────

describe('halt handler', () => {
  test('returns halted status with reason', async () => {
    const result = await script.halt({ reason: 'timeout' }, mockContext);

    expect(result.status).toBe('halted');
    expect(result.jti).toBe('');
    expect(result.http_status).toBe('');
    expect(result.processed_at).toBeDefined();
  });
});
