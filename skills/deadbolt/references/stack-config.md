# Stack configuration: Supabase, Firebase, Next.js, Vercel, Netlify, and IaC

Use from Phases 1, 4, and 5. Run only the sections Phase 0 detected. Any SQL row is evidence to inspect, not permission to change production data.

## Contents

- Supabase RLS and exposed objects
- Firebase Rules
- Next.js and Vercel entry points
- Verified Next.js CVEs
- Built-bundle secret scan
- IaC selection
- Known-good security headers

## Supabase RLS and exposed objects

Supabase exposes `public` through the Data API by default. Tables created through raw SQL do not automatically get RLS. Any ordinary exposed table with RLS disabled is CRITICAL.

```sql
-- Every ordinary public table with RLS disabled.
select schemaname, tablename, tableowner
from pg_tables
where schemaname = 'public' and rowsecurity = false
order by tablename;
```

Find omitted or literal `USING` expressions that let every row through. `NULL` is included only for commands that use `USING`. Inspect every result because permissive policies combine with `OR`.

```sql
select schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check
from pg_policies
where schemaname = 'public'
  and cmd in ('ALL', 'SELECT', 'UPDATE', 'DELETE')
  and (qual is null or regexp_replace(lower(qual), '[[:space:]()]', '', 'g') in ('true', 'true::boolean'))
order by tablename, policyname;

-- Also review all broad write checks and policies granted to PUBLIC/anon/authenticated.
select schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check
from pg_policies
where schemaname in ('public', 'storage')
  and (roles && array['public','anon','authenticated']::name[]
       or regexp_replace(lower(coalesce(with_check, '')), '[[:space:]()]', '', 'g') in ('true', 'true::boolean'))
order by schemaname, tablename, policyname;
```

Legacy `anon` JWTs and new `sb_publishable_...` keys are public client identifiers. Legacy `service_role` JWTs and new `sb_secret_...` keys are server secrets, have elevated access, and bypass RLS. A client initialized with a service-role Authorization header always bypasses RLS. Rotate immediately after any leak.

Storage public buckets bypass download controls. Uploads, updates, moves, and deletes still depend on `storage.objects` policies. Private buckets need RLS for every allowed operation.

```sql
select id, name, public, file_size_limit, allowed_mime_types
from storage.buckets order by name;

select schemaname, tablename, policyname, roles, cmd, qual, with_check
from pg_policies
where schemaname = 'storage' and tablename in ('buckets', 'objects')
order by tablename, policyname;
```

Functions do not inherit table RLS. Flag callable functions, especially `SECURITY DEFINER`. Views are definer-rights by default. Use `security_invoker=true` on PostgreSQL 15+, revoke client `SELECT`, or move views out of exposed schemas. Materialized views contain copied rows outside base-table RLS.

```sql
select n.nspname as schema_name, p.proname,
       pg_get_function_identity_arguments(p.oid) as arguments,
       p.prosecdef as security_definer,
       has_function_privilege('anon', p.oid, 'execute') as anon_execute,
       has_function_privilege('authenticated', p.oid, 'execute') as authenticated_execute
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.prokind = 'f'
  and (has_function_privilege('anon', p.oid, 'execute')
       or has_function_privilege('authenticated', p.oid, 'execute'))
order by p.proname, arguments;

select n.nspname as schema_name, c.relname, c.relkind, c.reloptions,
       has_table_privilege('anon', c.oid, 'select') as anon_select,
       has_table_privilege('authenticated', c.oid, 'select') as authenticated_select
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('v', 'm')
  and (has_table_privilege('anon', c.oid, 'select')
       or has_table_privilege('authenticated', c.oid, 'select'))
order by c.relname;
```

Supabase `db lint` checks function and schema defects, not RLS coverage. Security Advisor covers RLS and security configuration. Its Management API is deprecated, so a future 404 is INCOMPLETE rather than a pass.

```sh
supabase db lint --linked --schema public --level warning --fail-on warning
curl --fail --silent --show-error \
  --header @<(printf 'Authorization: Bearer %s\n' "$SUPABASE_ACCESS_TOKEN") \
  "https://api.supabase.com/v1/projects/$SUPABASE_PROJECT_REF/advisors/security"
```

## Firebase Rules

Reject these exact production antipatterns. Hiding UI, checking `currentUser` in React, or redirecting in client code is not authorization. A broad matching allow wins because Firebase combines matching allows with `OR`. Firestore server SDKs bypass Rules and require IAM.

```text
Firestore/Storage: allow read, write: if true;   or: allow read, write;
RTDB root:         ".read": true, ".write": true
Still too broad:   request.auth != null / auth != null without resource ownership
```

```sh
grep -RInE 'allow[[:space:]]+(read|write|read,[[:space:]]*write)([[:space:]]*:[[:space:]]*if[[:space:]]+true)?[[:space:]]*;|"\.(read|write)"[[:space:]]*:[[:space:]]*(true|"true")' \
  firestore.rules storage.rules database.rules.json 2>/dev/null
npm install --min-release-age=7 --save-dev firebase-tools @firebase/rules-unit-testing
firebase emulators:exec --project demo-security --only auth,firestore,database,storage \
  'node --test test/*.rules.test.mjs'
```

Do not install these dependencies during the audit. Run the emulator test only when the repository already has the tools. Tests must use `initializeTestEnvironment`, an unauthenticated context, user A, user B, and `assertFails` for anonymous access, cross-user reads and writes, oversized or wrong-type uploads, and forbidden fields. Set every rule path explicitly in `firebase.json`; a missing file can make an emulator open.

## Next.js and Vercel entry points

`NEXT_PUBLIC_*` values are hard-coded into browser JavaScript at build time. Put only deliberately public values there. Mark secret-bearing modules with `import 'server-only'` so a Client Component import fails the build.

Every exported Server Action creates a public HTTP endpoint. Every `app/**/route.ts` handler and `pages/api/**` file is also public. Authenticate and authorize the specific object inside each action or handler, validate input there, and rate-limit expensive or state-changing routes at the sink. Middleware-only auth is insufficient.

```sh
rg -n --glob '*.{js,jsx,ts,tsx}' 'NEXT_PUBLIC_.*(SECRET|TOKEN|KEY|PASSWORD)|process\.env\.(DATABASE_URL|.*SECRET|.*TOKEN|.*PRIVATE.*)' app pages src 2>/dev/null
rg -l --glob '*.{js,jsx,ts,tsx}' "^[[:space:]]*['\"]use server['\"]" app pages src 2>/dev/null
find app -type f \( -name 'route.js' -o -name 'route.ts' \) -print 2>/dev/null
find pages/api -type f \( -name '*.js' -o -name '*.ts' \) -print 2>/dev/null
```

Production browser source maps are off by default. `productionBrowserSourceMaps: true` emits and serves them. A custom 200 page is not proof of exposure, so match content signatures.

```sh
find .next/static dist build -type f -name '*.map' -print 2>/dev/null
SITE='https://example.com'
curl -fsS "$SITE/.env" | grep -Eq '^[A-Za-z_][A-Za-z0-9_]*=' && echo 'LEAK: /.env'
curl -fsS "$SITE/.git/HEAD" | grep -Eq '^ref: refs/heads/' && echo 'LEAK: /.git'
curl -fsS "$SITE/.next/standalone/server.js" | grep -Eq '(next|require|server)' && echo 'LEAK: standalone server'
curl -fsS "$SITE/server.js" | grep -Eq '(next|require|server)' && echo 'REVIEW: /server.js'
```

## Verified Next.js CVEs

These IDs, ranges, and URLs were fetched and verified against NVD in the supplied lane:

- [CVE-2025-29927](https://nvd.nist.gov/vuln/detail/CVE-2025-29927): middleware auth bypass in `>=11.1.4 <12.3.5`, `>=13.0.0 <13.5.9`, `>=14.0.0 <14.2.25`, and `>=15.0.0 <15.2.3`. Upgrade to the corresponding fixed release or later.
- [CVE-2026-44575](https://nvd.nist.gov/vuln/detail/CVE-2026-44575): App Router segment-prefetch bypass in `>=15.2.0 <15.5.16` and `>=16.0.0 <16.2.5`.
- [CVE-2026-45109](https://nvd.nist.gov/vuln/detail/CVE-2026-45109): incomplete Turbopack fix in `>=15.2.0 <15.5.18` and `>=16.0.0 <16.2.6`. The supplied current safe floor for these maintained lines is `15.5.18` or `16.2.6`.

## Built-bundle secret scan

Build first, then scan only browser artifacts. The regex covers OpenAI `sk-`, Anthropic `sk-ant-`, Google legacy `AIza` and 2026 `AQ.`, Supabase `sb_secret_` and legacy service-role JWT or name, GitHub token prefixes, Slack `xox*`, AWS `AKIA` or `ASIA`, Stripe live keys and webhook secrets, SendGrid `SG.`, and JWTs. Prefix matches are candidates, not proof. Never print a token.

```sh
npm run build
BUILD_DIRS=(); for d in .next/static dist build; do [ -d "$d" ] && BUILD_DIRS+=("$d"); done
((${#BUILD_DIRS[@]})) || { echo 'no client build directory found' >&2; exit 2; }
SECRET_RE='sk-(ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|AQ\.[A-Za-z0-9._-]{20,}|sb_secret_[A-Za-z0-9_-]{20,}|SUPABASE_SERVICE_ROLE(_KEY)?|(gh[pousr]|ghs)_[A-Za-z0-9_.-]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[bpars]-[A-Za-z0-9-]{10,}|(AKIA|ASIA)[A-Z0-9]{16}|(sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}'
grep -RIlE --include='*.js' --include='*.map' "$SECRET_RE" "${BUILD_DIRS[@]}"; test $? -eq 1
grep -RahoE --include='*.js' --include='*.map' '[A-Za-z0-9_+/=-]{32,}' "${BUILD_DIRS[@]}" | python3 -c '
import collections, hashlib, math, sys
seen=set()
for s in map(str.strip, sys.stdin):
    if s in seen: continue
    seen.add(s); n=len(s); c=collections.Counter(s)
    h=-sum((v/n)*math.log2(v/n) for v in c.values())
    if h >= 4.5: print(f"candidate length={n} entropy={h:.2f} sha256={hashlib.sha256(s.encode()).hexdigest()[:12]}")
'
```

Decode legacy JWT candidates and fail if any client file contains `role=service_role`:

```sh
python3 - "$PWD" <<'PY'
import base64, json, pathlib, re, sys
roots=[pathlib.Path(d) for d in ('.next/static','dist','build') if pathlib.Path(d).is_dir()]
hits=[]
for root in roots:
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix not in ('.js','.map'): continue
        for token in set(re.findall(rb'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', p.read_bytes())):
            try:
                part=token.split(b'.')[1]; payload=json.loads(base64.urlsafe_b64decode(part+b'='*(-len(part)%4)))
                if payload.get('role') == 'service_role': hits.append(str(p))
            except Exception: pass
for p in sorted(set(hits)): print('SUPABASE service_role JWT:', p)
raise SystemExit(1 if hits else 0)
PY
```

High-entropy hits include harmless chunk hashes, so classify hashed candidates manually. Any real hit requires revoke or rotate, remove, rebuild, and repeat both scans.

## IaC selection

Use Trivy only when Terraform, CloudFormation, Dockerfiles, Kubernetes, or Helm exists:

```sh
trivy config --exit-code 1 --severity HIGH,CRITICAL .
```

Checkov and KICS overlap it. tfsec is still live, but Aqua moved scanning effort into Trivy. Prowler and ScoutSuite are for a real AWS, Azure, or GCP account, not a default Vercel or Supabase audit. None of these scanners understands Supabase RLS or Vercel project settings.

## Known-good security headers

For Next.js 16 on Vercel or Netlify, use `proxy.ts`. On Next.js 15 and older, name it `middleware.ts` and export `middleware`. The strict nonce CSP below supports production Next scripts without `unsafe-inline`. It makes matched pages dynamic and disables static optimization or ISR for them. Add only exact third-party origins the site uses.

```ts
import { NextRequest, NextResponse } from 'next/server'

export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64')
  const isDev = process.env.NODE_ENV === 'development'
  const sb = process.env.NEXT_PUBLIC_SUPABASE_URL
  const origin = sb ? new URL(sb).origin : ''
  const ws = origin ? origin.replace(/^http/, 'ws') : ''
  const csp = `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ''}; style-src 'self' ${isDev ? "'unsafe-inline'" : `'nonce-${nonce}'`}; img-src 'self' data: blob:${origin ? ` ${origin}` : ''}; font-src 'self'; connect-src 'self'${origin ? ` ${origin} ${ws}` : ''}; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests`.replace(/\s{2,}/g, ' ').trim()
  const h = new Headers(request.headers)
  h.set('x-nonce', nonce); h.set('Content-Security-Policy', csp)
  const response = NextResponse.next({ request: { headers: h } })
  response.headers.set('Content-Security-Policy', csp)
  return response
}

export const config = { matcher: [{ source: '/((?!api|_next/static|_next/image|favicon.ico).*)', missing: [{ type: 'header', key: 'next-router-prefetch' }, { type: 'header', key: 'purpose', value: 'prefetch' }] }] }
```

Set non-CSP headers for every Next or Vercel response in `next.config.mjs`:

```js
const headers = [
  { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
]
export default { productionBrowserSourceMaps: false, async headers() { return [{ source: '/(.*)', headers }] } }
```

For Netlify hosting a Next app, keep the nonce proxy and use:

```toml
[[headers]]
for = "/*"
[headers.values]
Strict-Transport-Security = "max-age=63072000"
X-Content-Type-Options = "nosniff"
X-Frame-Options = "DENY"
Referrer-Policy = "strict-origin-when-cross-origin"
Permissions-Policy = "camera=(), microphone=(), geolocation=()"
Cross-Origin-Opener-Policy = "same-origin"
# Content-Security-Policy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
```

For a static Vite site with no inline scripts or styles, uncomment the static CSP. Production does not need `unsafe-eval`. Without per-request nonces, Next's documented static CSP needs `unsafe-inline` for framework inline scripts and styles. Add origins deliberately and test browser violations in Report-Only first.
