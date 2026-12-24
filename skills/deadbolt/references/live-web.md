# Live web, API, authorization, headers, TLS, and CORS

Use from Phases 3 and 5. The operator must own the target, have written permission, and use test accounts for stateful checks. `TARGET` is a full URL, `HOST` is a hostname, `OPENAPI` is a reachable OpenAPI document, and `WORDLIST` is a small local wordlist.

## Contents

- Safety boundary
- Default live stack
- Tool commands and limits
- Header, cookie, and CORS judgment
- AUTHZ PROOF RECIPE

## Safety boundary

The default commands are bounded and read-oriented. They still create traffic and can trigger detection. Run one owned host at a time.

Explicit `--aggressive` opt-in is required for exactly these Lane B cases:

- Dalfox active payload GETs.
- ffuf active discovery GETs.
- Schemathesis methods other than GET, stateful phases, or mutating API sequences.

Never add `-dast`, `-fuzz`, `-itags`, headless mode, code templates, arbitrary templates, POST data, recursion, or unlimited rate to a default run. A badly designed GET can mutate state, so prefer staging even for bounded checks.

## Default live stack

```sh
export TARGET=https://app.example.com HOST=app.example.com OPENAPI=https://app.example.com/openapi.json WORDLIST=./small-wordlist.txt
curl -fsSIL "$TARGET"
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t "$TARGET" -m 1 -T 3 -s -I
katana -u "$TARGET" -d 2 -ct 30s -c 1 -p 1 -rl 2 -retry 0 -timeout 10 -mdp 100 -jc -iqp -dr -duc -silent -o routes.txt
gau --threads 1 --providers wayback,commoncrawl,otx,urlscan --timeout 10 --retries 0 --o historical.txt "$HOST"
nuclei -u "$TARGET" -tags misconfig,exposure,tech -pt http -etags dos,fuzz,intrusive -ni -rl 2 -bs 1 -c 1 -timeout 10 -retries 0 -no-color
st run "$OPENAPI" --url "$TARGET" --workers 1 --include-method GET --phases examples,fuzzing --max-examples 5 --rate-limit 1/s --request-timeout 10 --request-retries 0 --max-redirects 0 --generation-database :memory: --output-sanitize true
testssl.sh --fast --warnings batch --color 0 "$TARGET"
```

Run only commands supported by the target and installed locally. `-I` makes ZAP warnings non-fatal, so retain its output even when the command exits zero. GET-only Schemathesis is a safety boundary, not an authorization oracle.

## Tool commands and limits

### ZAP baseline

```sh
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t "$TARGET" -m 1 -T 3 -s -I
```

This spiders and waits for passive scanning. It does not attack the target. It can find passive header, cookie, mixed-content, debug-disclosure, and CSRF hints, but it cannot prove object authorization.

### Nuclei scoped pass

```sh
nuclei -u "$TARGET" -tags misconfig,exposure,tech -pt http -etags dos,fuzz,intrusive -ni -rl 2 -bs 1 -c 1 -timeout 10 -retries 0 -no-color
```

Keep the template tags and exclusions. `-ni` disables OAST. Review every selected template because behavior can change.

### Katana discovery

```sh
katana -u "$TARGET" -d 2 -ct 30s -c 1 -p 1 -rl 2 -retry 0 -timeout 10 -mdp 100 -jc -iqp -dr -duc -silent -o routes.txt
```

This bounded same-host crawl omits headless mode, form filling, secret validation, and external scope. Treat discovered URLs as untrusted input.

### gau passive history

```sh
gau --threads 1 --providers wayback,commoncrawl,otx,urlscan --timeout 10 --retries 0 --o historical.txt "$HOST"
```

This does not send target traffic, but it sends the hostname to archive providers. Results are stale and incomplete. Deduplicate and scope before any active follow-up.

### TLS

```sh
testssl.sh --fast --warnings batch --color 0 "$TARGET"
python3 -m sslyze --mozilla_config=intermediate --json_out=sslyze.json "$HOST:443"
```

testssl.sh is the default. SSLyze is a structured cross-check. Both are connection-heavy. Skip TLS-only commands for plain HTTP localhost.

### CSP Evaluator

```sh
CSP="$(curl -fsSIL "$TARGET" | awk 'BEGIN{IGNORECASE=1}/^content-security-policy:/{sub(/\r$/,"",$0); sub(/^[^:]*:[[:space:]]*/,""); print; exit}')" CSP="$CSP" node --input-type=module -e 'import {CspEvaluator} from "csp_evaluator/dist/evaluator.js"; import {CspParser} from "csp_evaluator/dist/parser.js"; const c=new CspParser(process.env.CSP||"").csp; console.log(JSON.stringify(new CspEvaluator(c).evaluate(),null,2));'
```

An empty capture means no CSP was captured, not that CSP passed. Also inspect `Content-Security-Policy-Report-Only`, `object-src`, `base-uri`, `frame-ancestors`, and nonce freshness.

### Aggressive-only commands

```sh
dalfox scan "$TARGET" --worker 1 --delay 1000 --rate-limit 1 --timeout 10 --retries 0 --skip-headless --skip-bav
ffuf -w "$WORDLIST" -u "$TARGET/FUZZ" -X GET -t 1 -rate 2 -maxtime 60 -timeout 10 -mc 200,204,301,302,307,401,403 -of json -o ffuf.json
```

Dalfox can trigger a state-changing GET, WAF alerts, logs, or rate limits. ffuf can hit mutating GETs, send email, start jobs, exhaust limits, or ban the source IP. Run only with explicit consent, staging preference, and disposable data.

## Header, cookie, and CORS judgment

- A CSP is weak when `script-src` permits `unsafe-inline`, `unsafe-eval`, a wildcard source, a dangerous scheme, or a broad allowlist bypass. Missing `frame-ancestors` also leaves framing control incomplete.
- Inspect `object-src`, `base-uri`, `form-action`, `img-src`, `connect-src`, and `frame-src`, especially for model-generated links or media.
- HSTS applies on HTTPS. Record the actual `Strict-Transport-Security` value, not presence alone.
- Session cookies need `Secure`, `HttpOnly`, and `SameSite=Lax` or `Strict`, plus narrow host and path scope.
- Send an authenticated request with `Origin: https://evil.example`. Fail when the response reflects it together with `Access-Control-Allow-Credentials: true`.
- Verify that a redirect leads to the expected login page and that a 404 hides an existing object without revealing its existence. Until verified, both are INCOMPLETE. Do not follow them during authorization proof, because the final 200 login page hides the original status.

## AUTHZ PROOF RECIPE

Assumption: `A_TOKEN` and `B_TOKEN` are test-user JWTs, `OWN_ID` belongs to A, `OTHER_ID` belongs to B, `PAGE` requires login, and `OBJECT_ROUTE` contains `%s`, for example `/api/rows/%s`. A correct denial is 401, 403, or a non-enumerating 404. A 200 for the wrong principal is a failure.

```sh
set -eu
: "${BASE:?set BASE=https://app.example.com}"
: "${PAGE:?set PAGE=/dashboard}"
: "${OBJECT_ROUTE:?set OBJECT_ROUTE=/api/rows/%s}"
: "${OWN_ID:?set OWN_ID=object-owned-by-A}"
: "${OTHER_ID:?set OTHER_ID=object-owned-by-B}"
: "${A_TOKEN:?set A_TOKEN=jwt-for-A}"
: "${B_TOKEN:?set B_TOKEN=jwt-for-B}"
url_a=$(printf "$OBJECT_ROUTE" "$OWN_ID")
url_b=$(printf "$OBJECT_ROUTE" "$OTHER_ID")
code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
deny() { c=$(code "$@"); case "$c" in 401|403) ;; 2??) echo "FAIL expected denial, got $c"; exit 1;; *) echo "INCOMPLETE verify HTTP $c"; exit 2;; esac; }
allow() { c=$(code "$@"); [ "$c" = 200 ] || { echo "INCOMPLETE expected 200, got $c"; exit 2; }; }
deny "$BASE$PAGE"
deny "$BASE$url_a"
allow -H "Authorization: Bearer $A_TOKEN" "$BASE$url_a"
deny -H "Authorization: Bearer $A_TOKEN" "$BASE$url_b"
deny -H "Authorization: Bearer $B_TOKEN" "$BASE$url_a"
TAMPERED=$(python3 - "$A_TOKEN" <<'PY'
import base64, json, sys
h, p, s = sys.argv[1].split('.', 2)
claims = json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))
claims['sub'] = 'definitely-not-user-a'
def enc(x): return base64.urlsafe_b64encode(x).rstrip(b'=').decode()
print(h + '.' + enc(json.dumps(claims, separators=(',', ':')).encode()) + '.' + s)
PY
)
deny -H "Authorization: Bearer $TAMPERED" "$BASE$url_a"
```

For cookie sessions, replace each `-H "Authorization: Bearer $TOKEN"` with `-b "$A_COOKIE"` or `-b "$B_COOKIE"`, and test the session cookie with no `-L`. Check `Set-Cookie` flags with `curl -sSI "$BASE$PAGE" | grep -i '^set-cookie:'`: session cookies need `Secure`, `HttpOnly`, and `SameSite=Lax` or `Strict`, plus a narrow host/path scope. Also send `-H 'Origin: https://evil.example'` to an authenticated API route and fail if it reflects that origin together with `Access-Control-Allow-Credentials: true`.

Run this recipe for every protected page, collection, item, nested item, admin function, and alternate API version. A scanner cannot infer which object belongs to A or B.
