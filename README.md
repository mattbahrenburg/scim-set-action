# SCIM SET Action

A SGNL action for constructing and delivering **SCIM Security Event Tokens (SET)** per [RFC 8417](https://datatracker.ietf.org/doc/html/rfc8417). Events are JWT-encoded (HS256, `secevent+jwt`) and POSTed to the configured receiver endpoint.

## Event Types

| Event Type | URI | Description |
|-----------|-----|-------------|
| Create | `urn:ietf:params:SCIM:event:prov:create:full` | New resource provisioned |
| Update | `urn:ietf:params:SCIM:event:prov:put:full` | Existing resource modified |
| Delete | `urn:ietf:params:SCIM:event:prov:delete` | Resource deprovisioned |

## Inputs

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `endpoint_url` | text | ✅ | The SET receiver endpoint URL to POST the token to |
| `event_type` | text | ✅ | One of the three SCIM event type URIs |
| `entity_name` | text | ✅ | Entity type (e.g., `User`, `Group`) — used in `sub_id.uri` and schemas |
| `unique_id` | text | ✅ | Unique identifier of the resource being acted upon |
| `event_data` | text | ✅ | JSON string with attribute data (flexible structure) |
| `issuer` | text | ✅ | JWT `iss` claim — identifies the event source |
| `audience` | text | ✅ | JWT `aud` claim — identifies the receiver |
| `dry_run` | boolean | ❌ | Build and log the SET token without actually sending it (default: `false`) |

## Outputs

| Field | Type | Description |
|-------|------|-------------|
| `status` | text | `success`, `dry_run_completed`, or `failed` |
| `jti` | text | The UUID assigned to the event |
| `http_status` | text | HTTP response status code from the receiver |
| `processed_at` | datetime | ISO 8601 timestamp of completion |

## Secrets

| Secret | Required | Description |
|--------|----------|-------------|
| `SIGNING_KEY` | ✅ | Shared secret for HS256 JWT signing and Bearer authentication |

## Event Payload Structure

The JWT payload follows this structure:

```json
{
  "iss": "https://your-issuer.com",
  "iat": 1745524800,
  "jti": "550e8400-e29b-41d4-a716-446655440000",
  "aud": "https://receiver.sgnl.cloud",
  "sub_id": {
    "format": "scim",
    "uri": "/User/000000000000001",
    "externalId": "id",
    "id": "000000000000001"
  },
  "events": {
    "urn:ietf:params:SCIM:event:prov:create:full": {
      "data": {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "profile__firstName": "Test"
      }
    }
  }
}
```

## Flexible Event Data

The `event_data` parameter accepts any valid JSON string, allowing you to pass arbitrary attribute structures without code changes. For example:

**User with profile attributes:**
```json
{
  "id": "00u9zm535bdvkvBB61d7",
  "profile__firstName": "Jane",
  "profile__lastName": "Doe",
  "profile__email": "jane@example.com"
}
```

**Group with membership:**
```json
{
  "displayName": "Engineering",
  "members": ["user1", "user2", "user3"]
}
```

**Delete events** only include the `schemas` array in the data — any `event_data` attributes are ignored for delete operations.

## Usage Examples

### Job Specification (Create Event)

```json
{
  "id": "scim-create-user",
  "type": "nodejs-20",
  "tenant_id": "your-tenant",
  "timeout": "60s",
  "script": {
    "repository": "scim-set-action",
    "version": "main",
    "type": "nodejs",
    "entry_point": "index.js"
  },
  "inputs": {
    "endpoint_url": "https://receiver.sgnl.cloud/.well-known/set",
    "event_type": "urn:ietf:params:SCIM:event:prov:create:full",
    "entity_name": "User",
    "unique_id": "00u9zm535bdvkvBB61d7",
    "event_data": "{\"id\":\"00u9zm535bdvkvBB61d7\",\"profile__firstName\":\"Jane\"}",
    "issuer": "https://your-source.com",
    "audience": "https://receiver.sgnl.cloud"
  }
}
```

## Development

```bash
# Install dependencies
npm install

# Run tests
npm test

# Run tests with coverage
npm run test:coverage

# Lint
npm run lint

# Build
npm run build

# Validate metadata.yaml
npm run validate

# Local development run (dry_run mode)
npm run dev
```

## Handler Contract

This action implements the SGNL job handler pattern:

| Handler | Purpose |
|---------|---------|
| `invoke(params, context)` | Main execution — builds and delivers the SET |
| `error(params, context)` | Error recovery (re-throws by default) |
| `halt(params, context)` | Graceful shutdown — returns halted status |

The `context` object provides:
- `context.secrets.SIGNING_KEY` — The HS256 shared secret
- `context.env` — Environment variables
- `context.outputs` — Outputs from previous jobs in a workflow

## License

MIT
