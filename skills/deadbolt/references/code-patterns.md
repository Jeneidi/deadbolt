# Manual review and paste-ready code patterns

This is the de-duplicated, Solana-free subset of `security-review`, its cloud companion, and `fable-security`. Use it to trace findings and provide concrete fixes. Keep framework examples only when the target already uses their dependencies.

## Contents

- Boundary-to-sink reasoning
- Secrets
- Input and upload validation
- Parameterized queries
- Authentication and authorization
- XSS and CSP
- CSRF
- Rate limiting
- Errors and logs
- Cloud and CI/CD
- Verification probes

## Boundary-to-sink reasoning

Security bugs live where hostile data reaches a place where data becomes power. Prove safety at the sink.

1. Enumerate hostile inputs: HTTP parameters, headers, cookies, bodies, URLs, filenames, file contents, CLI arguments, shared environment, user-written database rows, third-party responses, IPC or WebSocket frames, archives, model output, and repository content used in CI.
2. Enumerate sinks: SQL or NoSQL, shell execution, file paths, HTML or DOM, `eval`, templates, redirects, outbound fetch, headers, logs, deserializers, regular expressions, LDAP, XPath, XML, cloud SDK calls, prompts, and tool arguments.
3. Trace every hostile input to every sink, including error paths, callbacks, and background jobs. Apply validation at the boundary and the sink-specific defense at the sink.
4. Sweep every route, handler, RPC, and job for both authentication and exact object-level authorization. Check GET and non-GET entry points.
5. Sweep source, history, bundles, URLs, logs, errors, and prompts for secrets.
6. Limit blast radius with least-privilege database accounts, API scopes, file permissions, containers, and agent tools.
7. Verify by attacking with the smallest applicable probe and capture the actual denial.

Hard rules:

- Parameterize all queries. Do not string-build SQL or NoSQL.
- Canonicalize a path before checking it against an allowed root.
- Never roll cryptography. Use Argon2id or bcrypt for passwords and a CSPRNG for security randomness. Never disable TLS verification.
- Authorize the exact object server-side before work begins. Deny by default.
- Use data-only deserialization for untrusted input, such as JSON or `yaml.safe_load`. Never use pickle, `ObjectInputStream`, or `yaml.load` on external input.
- Treat model output and tool proposals as hostile input with normal authorization, validation, and output encoding.

## Secrets

Never hard-code secrets:

```typescript
const apiKey = process.env.OPENAI_API_KEY
const dbUrl = process.env.DATABASE_URL

// Verify secrets exist
if (!apiKey) {
  throw new Error('OPENAI_API_KEY not configured')
}
```

Verify:

- Secrets are in environment variables or the deployment secret manager.
- `.env.local` is ignored.
- No secret exists in Git history or built output.
- Logs, errors, URLs, prompts, and model context contain no secret.
- A confirmed leak is rotated before source cleanup.

## Input and upload validation

Use an existing schema validator when present:

```typescript
import { z } from 'zod'

const CreateUserSchema = z.object({
  email: z.string().email(),
  name: z.string().min(1).max(100),
  age: z.number().int().min(0).max(150)
})

export async function createUser(input: unknown) {
  try {
    const validated = CreateUserSchema.parse(input)
    return await db.users.create(validated)
  } catch (error) {
    if (error instanceof z.ZodError) {
      return { success: false, errors: error.issues }
    }
    throw error
  }
}
```

Validate uploads by size, MIME type, and extension:

```typescript
function validateFileUpload(file: File) {
  // Size check (5MB max)
  const maxSize = 5 * 1024 * 1024
  if (file.size > maxSize) {
    throw new Error('File too large (max 5MB)')
  }

  // Type check
  const allowedTypes = ['image/jpeg', 'image/png', 'image/gif']
  if (!allowedTypes.includes(file.type)) {
    throw new Error('Invalid file type')
  }

  // Extension check
  const allowedExtensions = ['.jpg', '.jpeg', '.png', '.gif']
  const extension = file.name.toLowerCase().match(/\.[^.]+$/)?.[0]
  if (!extension || !allowedExtensions.includes(extension)) {
    throw new Error('Invalid file extension')
  }

  return true
}
```

Use allowlists. Return generic errors. File metadata is attacker-controlled, so server-side content inspection and safe storage boundaries may still be required.

## Parameterized queries

Do not concatenate user input:

```typescript
// DANGEROUS - SQL Injection vulnerability
const query = `SELECT * FROM users WHERE email = '${userEmail}'`
await db.query(query)
```

Use a query builder or parameters:

```typescript
// Safe - parameterized query
const { data } = await supabase
  .from('users')
  .select('*')
  .eq('email', userEmail)

// Or with raw SQL
await db.query(
  'SELECT * FROM users WHERE email = $1',
  [userEmail]
)
```

Re-test the exact input path. A parameterized query does not replace object authorization or RLS.

## Authentication and authorization

Do not store a session token in `localStorage`. Set a protected cookie:

```typescript
res.setHeader('Set-Cookie',
  `token=${token}; HttpOnly; Secure; SameSite=Strict; Max-Age=3600`)
```

Authorize before a sensitive operation:

```typescript
export async function deleteUser(userId: string, requesterId: string) {
  // ALWAYS verify authorization first
  const requester = await db.users.findUnique({
    where: { id: requesterId }
  })

  if (requester.role !== 'admin') {
    return NextResponse.json(
      { error: 'Unauthorized' },
      { status: 403 }
    )
  }

  // Proceed with deletion
  await db.users.delete({ where: { id: userId } })
}
```

This role example is only a starting point. For user-owned records, also prove the target object belongs to the authenticated principal. Never trust a client-supplied user ID or role.

Supabase owner policy example:

```sql
-- Enable RLS on all tables
ALTER TABLE users ENABLE ROW LEVEL SECURITY;

-- Users can only view their own data
CREATE POLICY "Users view own data"
  ON users FOR SELECT
  USING (auth.uid() = id);

-- Users can only update their own data
CREATE POLICY "Users update own data"
  ON users FOR UPDATE
  USING (auth.uid() = id);
```

Use [stack-config.md](stack-config.md) to audit all policies, callable functions, views, and Storage. Do not paste this example across tables without mapping the real ownership column.

## XSS and CSP

React escapes ordinary text. If HTML rendering is necessary and the project already has DOMPurify, sanitize with a restrictive allowlist immediately before the sink:

```typescript
import DOMPurify from 'isomorphic-dompurify'

function renderUserContent(html: string) {
  const clean = DOMPurify.sanitize(html, {
    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'p'],
    ALLOWED_ATTR: []
  })
  return <div dangerouslySetInnerHTML={{ __html: clean }} />
}
```

For Markdown, sanitize after conversion and immediately before rendering, including streamed chunks. Model-generated links and images need protocol and hostname allowlists.

Start CSP strict and loosen only for a documented compatibility need:

```typescript
// next.config.js
const securityHeaders = [
  {
    key: 'Content-Security-Policy',
    value: `
      default-src 'self';
      base-uri 'self';
      object-src 'none';
      frame-ancestors 'none';
      script-src 'self';
      style-src 'self';
      img-src 'self' data: https:;
      font-src 'self';
      connect-src 'self' https://api.example.com;
    `.replace(/\s{2,}/g, ' ').trim()
  }
]
```

For production Next.js, use the nonce-based current configuration in [stack-config.md](stack-config.md). Treat `unsafe-inline` and `unsafe-eval` as compatibility debt, not a passing policy.

## CSRF

For cookie-authenticated state changes, validate the existing CSRF token mechanism at the handler:

```typescript
import { csrf } from '@/lib/csrf'

export async function POST(request: Request) {
  const token = request.headers.get('X-CSRF-Token')

  if (!csrf.verify(token)) {
    return NextResponse.json(
      { error: 'Invalid CSRF token' },
      { status: 403 }
    )
  }

  // Process request
}
```

Set the session cookie securely:

```typescript
res.setHeader('Set-Cookie',
  `session=${sessionId}; HttpOnly; Secure; SameSite=Strict`)
```

Prove a cross-site Origin cannot perform the operation. SameSite and token checks must match the application's real authentication flow.

## Rate limiting

Use the existing server-side limiter. The original Express pattern is:

```typescript
import rateLimit from 'express-rate-limit'

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // 100 requests per window
  message: 'Too many requests'
})

app.use('/api/', limiter)
```

Expensive operations need stricter limits:

```typescript
const searchLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10, // 10 requests per minute
  message: 'Too many search requests'
})

app.use('/api/search', searchLimiter)
```

For serverless or multi-instance deployment, process-local memory alone is insufficient. Enforce principal, IP, concurrency, burst, and cost limits in shared server-side state.

## Errors and logs

Do not log credentials or payment data:

```typescript
console.log('User login:', { email, userId })
console.log('Payment:', { last4: card.last4, userId })
```

Return generic errors and keep detail server-side:

```typescript
catch (error) {
  console.error('Internal error:', error)
  return NextResponse.json(
    { error: 'An error occurred. Please try again.' },
    { status: 500 }
  )
}
```

Redact raw PII, tokens, prompts, model responses, retrieved context, tool arguments, and tool results. Restrict log access and retention.

## Cloud and CI/CD

Apply least privilege to service accounts, deployment tokens, database roles, and outbound network access. Prefer short-lived OIDC credentials over long-lived CI secrets. Keep databases private, encrypt data in transit and at rest, enable audit logs, and test backups.

The supplied GitHub Actions pattern uses minimal repository permission and an OIDC role:

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read

    steps:
      - uses: actions/checkout@v4
      - name: Secret scanning
        uses: trufflesecurity/trufflehog@main
      - name: Audit dependencies
        run: npm audit --audit-level=high
      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789:role/GitHubActionsRole
          aws-region: us-east-1
```

Do not add this workflow during an audit. Use it only as a remediation pattern when AWS is actually in scope, and pin or govern action versions according to the repository's existing policy.

## Verification probes

Choose only probes that reach a traced boundary-to-sink pair. Examples from the reasoning source are:

```text
' OR 1=1--
../../../etc/passwd
<img src=x onerror=alert(1)>
; id
{{7*7}}
another user's ID
a 100MB body
a null byte
```

Run them only in a safe test path. The success condition is a captured safe rejection, not the existence of defensive-looking code. After a confirmed issue, search for the same pattern elsewhere because vulnerabilities often share a root cause.
