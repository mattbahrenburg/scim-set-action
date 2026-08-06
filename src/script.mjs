/**
 * SGNL SCIM SET Action
 *
 * Constructs and delivers SCIM Security Event Tokens (SET) per RFC 8417.
 * Events are JWT-encoded (HS256, secevent+jwt) and POSTed to the configured endpoint.
 */

import { createHmac, randomUUID } from 'node:crypto';

// ─── Constants ──────────────────────────────────────────────────────

export const SCIM_EVENT_CREATE = 'urn:ietf:params:SCIM:event:prov:create:full';
export const SCIM_EVENT_UPDATE = 'urn:ietf:params:SCIM:event:prov:put:full';
export const SCIM_EVENT_DELETE = 'urn:ietf:params:SCIM:event:prov:delete';

export const VALID_EVENT_TYPES = [
  SCIM_EVENT_CREATE,
  SCIM_EVENT_UPDATE,
  SCIM_EVENT_DELETE,
];

// ─── Internal Helpers ───────────────────────────────────────────────

/**
 * Base64url encode a Buffer (no padding).
 */
export function base64url(data) {
  return Buffer.from(data).toString('base64url');
}

/**
 * Encode a payload as an HS256-signed JWT with typ secevent+jwt.
 */
export function jwtEncode(payload, secret) {
  const header = { alg: 'HS256', typ: 'secevent+jwt' };
  const headerB64 = base64url(JSON.stringify(header));
  const payloadB64 = base64url(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = createHmac('sha256', secret)
    .update(signingInput)
    .digest();
  return `${signingInput}.${base64url(signature)}`;
}

/**
 * Build a SCIM SET event payload.
 *
 * @param {Object} options
 * @param {string} options.eventType - SCIM event URI
 * @param {string} options.entityName - Entity type (e.g., User, Group)
 * @param {string} options.uniqueId - Resource identifier
 * @param {Object} options.eventData - Parsed event data attributes
 * @param {string} options.iss - Issuer
 * @param {string} options.aud - Audience
 * @returns {{ payload: Object, jti: string }}
 */
export function buildScimEvent({ eventType, entityName, uniqueId, eventData, iss, aud }) {
  const jti = randomUUID();
  const iat = Math.floor(Date.now() / 1000);

  const data = {
    schemas: [`urn:ietf:params:scim:schemas:core:2.0:${entityName}`],
  };

  // For create/update, merge in all event data attributes
  // For delete, only include schemas
  if (eventType !== SCIM_EVENT_DELETE && eventData) {
    Object.assign(data, eventData);
  }

  const payload = {
    iss,
    iat,
    jti,
    aud,
    sub_id: {
      format: 'scim',
      uri: `/${entityName}/${uniqueId}`,
      externalId: 'id',
      id: uniqueId,
    },
    events: {
      [eventType]: {
        data,
      },
    },
  };

  return { payload, jti };
}

/**
 * POST a SET token to the receiver endpoint.
 *
 * @param {string} token - The signed JWT string
 * @param {string} url - Receiver endpoint URL
 * @param {string} bearerToken - Bearer token for Authorization header
 * @returns {Promise<{ status: number, body: string }>}
 */
export async function deliverEvent(token, url, bearerToken) {
  const headers = {
    'Content-Type': 'application/secevent+jwt',
    Accept: 'application/json',
  };

  if (bearerToken) {
    headers['Authorization'] = `Bearer ${bearerToken}`;
  }

  const response = await fetch(url, {
    method: 'POST',
    headers,
    body: token,
  });

  const body = await response.text();

  if (!response.ok) {
    throw new Error(`SET delivery failed: HTTP ${response.status} - ${body}`);
  }

  return { status: response.status, body };
}

/**
 * Validate that event_type is one of the allowed SCIM SET URIs.
 */
export function validateEventType(eventType) {
  if (!VALID_EVENT_TYPES.includes(eventType)) {
    throw new Error(
      `Invalid event_type: "${eventType}". Must be one of: ${VALID_EVENT_TYPES.join(', ')}`
    );
  }
  return eventType;
}

/**
 * Safely parse a JSON string parameter with a descriptive error on failure.
 */
export function parseJSON(jsonString, fieldName) {
  try {
    return JSON.parse(jsonString);
  } catch (err) {
    throw new Error(`Failed to parse ${fieldName} as JSON: ${err.message}`);
  }
}

// ─── Exported Handlers ──────────────────────────────────────────────

export default {
  /**
   * Main execution handler - builds and delivers a SCIM SET event
   * @param {Object} params - Job input parameters
   * @param {Object} context - Execution context with env, secrets, outputs
   * @returns {Object} Job results
   */
  invoke: async (params, context) => {
    console.log('Starting SCIM SET event creation');

    // 1. Extract and validate inputs
    const {
      endpoint_url,
      event_type,
      entity_name,
      unique_id,
      event_data: eventDataStr,
      issuer,
      audience,
      dry_run = false,
    } = params;

    const validatedEventType = validateEventType(event_type);
    const eventData = parseJSON(eventDataStr, 'event_data');

    // 2. Resolve signing key and bearer token
    const signingKey = (context.secrets && context.secrets.SIGNING_KEY) || 'a-string-secret-at-least-256-bits-long';
    const bearerToken = (context.secrets && context.secrets.BEARER_AUTH_TOKEN) || signingKey;

    // 3. Build the SCIM SET event payload
    const { payload, jti } = buildScimEvent({
      eventType: validatedEventType,
      entityName: entity_name,
      uniqueId: unique_id,
      eventData,
      iss: issuer,
      aud: audience,
    });

    console.log(`Created SET: jti=${jti}, type=${validatedEventType}, entity=${entity_name}/${unique_id}`);

    // 4. Sign as JWT
    const token = jwtEncode(payload, signingKey);

    // 5. Deliver or dry-run
    if (dry_run) {
      console.log('DRY RUN: Token created but not sent');
      console.log(`Token preview (first 80 chars): ${token.substring(0, 80)}...`);
      return {
        status: 'dry_run_completed',
        jti,
        http_status: '',
        processed_at: new Date().toISOString(),
      };
    }

    const result = await deliverEvent(token, endpoint_url, bearerToken);
    console.log(`SET delivered successfully: HTTP ${result.status}`);

    return {
      status: 'success',
      jti,
      http_status: String(result.status),
      processed_at: new Date().toISOString(),
    };
  },

  /**
   * Error recovery handler
   * @param {Object} params - Original params plus error information
   * @param {Object} context - Execution context
   */
  error: async (params, _context) => {
    const { error } = params;
    console.error(`SCIM SET action error: ${error.message}`);

    throw new Error(`Unable to recover from error: ${error.message}`);
  },

  /**
   * Graceful shutdown handler
   * @param {Object} params - Original params plus halt reason
   * @param {Object} context - Execution context
   * @returns {Object} Cleanup results
   */
  halt: async (params, _context) => {
    const { reason } = params;
    console.log(`SCIM SET action halted: ${reason}`);

    return {
      status: 'halted',
      jti: '',
      http_status: '',
      processed_at: new Date().toISOString(),
    };
  },
};
