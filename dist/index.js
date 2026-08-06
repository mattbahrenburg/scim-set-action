/**
 * @license MIT
 * Copyright (c) 2025 SGNL.ai, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
"use strict";

const { createHmac, randomUUID } = require("node:crypto");

const SCIM_EVENT_CREATE = "urn:ietf:params:SCIM:event:prov:create:full";
const SCIM_EVENT_UPDATE = "urn:ietf:params:SCIM:event:prov:put:full";
const SCIM_EVENT_DELETE = "urn:ietf:params:SCIM:event:prov:delete";

const VALID_EVENT_TYPES = [
  SCIM_EVENT_CREATE,
  SCIM_EVENT_UPDATE,
  SCIM_EVENT_DELETE,
];

function base64url(data) {
  return Buffer.from(data).toString("base64url");
}

function jwtEncode(payload, secret) {
  const header = { alg: "HS256", typ: "secevent+jwt" };
  const headerB64 = base64url(JSON.stringify(header));
  const payloadB64 = base64url(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = createHmac("sha256", secret).update(signingInput).digest();
  return `${signingInput}.${base64url(signature)}`;
}

function buildScimEvent({ eventType, entityName, uniqueId, eventData, iss, aud }) {
  const jti = randomUUID();
  const iat = Math.floor(Date.now() / 1000);

  const data = {
    schemas: [`urn:ietf:params:scim:schemas:core:2.0:${entityName}`],
  };

  if (eventType !== SCIM_EVENT_DELETE && eventData) {
    Object.assign(data, eventData);
  }

  const payload = {
    iss,
    iat,
    jti,
    aud,
    sub_id: {
      format: "scim",
      uri: `/${entityName}/${uniqueId}`,
      externalId: "id",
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

async function deliverEvent(token, url, bearerToken) {
  const headers = {
    "Content-Type": "application/secevent+jwt",
    Accept: "application/json",
  };

  if (bearerToken) {
    headers["Authorization"] = `Bearer ${bearerToken}`;
  }

  const response = await fetch(url, {
    method: "POST",
    headers,
    body: token,
  });

  const body = await response.text();

  if (!response.ok) {
    throw new Error(`SET delivery failed: HTTP ${response.status} - ${body}`);
  }

  return { status: response.status, body };
}

function validateEventType(eventType) {
  if (!VALID_EVENT_TYPES.includes(eventType)) {
    throw new Error(
      `Invalid event_type: "${eventType}". Must be one of: ${VALID_EVENT_TYPES.join(", ")}`
    );
  }
  return eventType;
}

function parseJSON(jsonString, fieldName) {
  try {
    return JSON.parse(jsonString);
  } catch (err) {
    throw new Error(`Failed to parse ${fieldName} as JSON: ${err.message}`);
  }
}

module.exports = {
  invoke: async (params, context) => {
    console.log("Starting SCIM SET event creation");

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
    const eventData = parseJSON(eventDataStr, "event_data");

    const signingKey = (context.secrets && context.secrets.SIGNING_KEY) || "a-string-secret-at-least-256-bits-long";
    const bearerToken = (context.secrets && context.secrets.BEARER_AUTH_TOKEN) || signingKey;

    const { payload, jti } = buildScimEvent({
      eventType: validatedEventType,
      entityName: entity_name,
      uniqueId: unique_id,
      eventData,
      iss: issuer,
      aud: audience,
    });

    console.log(`Created SET: jti=${jti}, type=${validatedEventType}, entity=${entity_name}/${unique_id}`);

    const token = jwtEncode(payload, signingKey);

    if (dry_run) {
      console.log("DRY RUN: Token created but not sent");
      console.log(`Token preview (first 80 chars): ${token.substring(0, 80)}...`);
      return {
        status: "dry_run_completed",
        jti,
        http_status: "",
        processed_at: new Date().toISOString(),
      };
    }

    const result = await deliverEvent(token, endpoint_url, bearerToken);
    console.log(`SET delivered successfully: HTTP ${result.status}`);

    return {
      status: "success",
      jti,
      http_status: String(result.status),
      processed_at: new Date().toISOString(),
    };
  },

  error: async (params, _context) => {
    const { error } = params;
    console.error(`SCIM SET action error: ${error.message}`);
    throw new Error(`Unable to recover from error: ${error.message}`);
  },

  halt: async (params, _context) => {
    const { reason } = params;
    console.log(`SCIM SET action halted: ${reason}`);
    return {
      status: "halted",
      jti: "",
      http_status: "",
      processed_at: new Date().toISOString(),
    };
  },
};
