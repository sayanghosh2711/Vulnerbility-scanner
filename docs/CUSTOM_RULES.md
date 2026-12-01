# Custom rules and suppressions

Two ways to tune results: **rules** (change what the scanner understands) and **suppressions** (accept a specific finding).

| Goal | Use |
|---|---|
| Missed vulnerability (false negative): your own sink | `rule` with `sink` |
| Missed vulnerability: your own source of untrusted data | `source` |
| False alarm: your helper really cleans the value | `sanitizer` |
| False alarm: a built-in rule is too strict or noisy | same-id `rule` (replaces it), or `suppress` |
| One known finding is acceptable | `# cxsast-ignore` comment or `suppress` |

## Using rule files

    cxsast rules check my-rules\          # catches typos before they silently disable a rule
    cxsast rules list my-rules\           # shows every rule id, built-in and custom
    cxsast scan src\ --rules my-rules\ --html report.html

`--rules` takes a folder of `.cxql` files or a single file and can be repeated. It **adds** to the built-in
rules. A rule, source or sanitizer with the same id as a built-in **replaces** it. `--no-builtin-rules` uses only yours.

Java names look like `com.acme.db.UserRepo` or `*Statement.executeQuery`; C/C++ names use dots for `::`
(`std.ifstream`, `acme.db.run`).

Names are matched with `*` wildcards. `*.run_sql` matches `db.run_sql`, `app.helpers.run_sql` and `obj.run_sql`.
Rules you write can also match calls to functions defined in the code you scan (built-in rules do not).

## Add detection (false negatives)

    # your wrapper is a SQL sink
    rule ACME-SQL-WRAPPER
      lang python
      kind taint
      cwe CWE-89
      severity high
      title SQL injection through run_sql
      sink *.run_sql arg=0            # arg=N is the argument index, arg=* any argument, kw=name a keyword
      message Untrusted data reaches run_sql() as SQL text.
      fix Use bound parameters.

    # data from your queue is untrusted
    source acme-queue
      lang python                     # python | js | java | cpp
      label user-input                # user-input | llm-output | tool-arg
      call-result acme_queue.receive  # also: attr, route-params, decorated-params, param-name, param, out-arg

    # C/C++: a function that fills a buffer argument with untrusted data, and a tainted entry-point parameter
    source acme-net
      lang cpp
      out-arg acme_read_packet:1      # argument index; 2+ means "2 and every later argument"
      param handle_request body       # parameter `body` of function `handle_request`

    # data written through arguments or into the receiver (types block)
    types acme-types
      lang java
      writes *PayloadBuilder.add 0>recv    # sb.add(x) taints sb
      writes acme_copy 1>0                 # acme_copy(dst, src) taints dst

Optional `when=` conditions on a sink: `shell-true`, `html-string`, `sql-like-string`, `yaml-unsafe`,
`lxml-unsafe-parser`, `libxml-noent`, `js-shell-option`, `string-arg`, `weak-hash-name`, `jwt-alg-none`,
`pyjwt-unverified`, `not-usedforsecurity-false`, `sax-external-entities`.
Special matchers: `@return-html`, `@assign-attr <prop>`, `@unescaped-template <callee>`, `@hardcoded-secret`,
`@missing-authz`, `@idor`.

## Remove noise (false positives)

    sanitizer acme-clean
      lang python
      call *.acme_clean_input
      clears sqli xss                 # sqli nosqli xss cmdi code ssrf path xxe deser redirect prompt, or all

    suppress legacy-cache-hash        # accepted risk; the finding stays in reports with this reason
      rule PY-WEAK-HASH               # * wildcards allowed
      path legacy/*                   # optional, relative to the scanned folder
      reason MD5 only builds cache keys here (SEC-123)     # required

Only mark a helper as a sanitizer if it really neutralises that vulnerability class for every caller.

## Inline suppressions

    cursor.execute(q)   # cxsast-ignore: PY-SQLI -- q is a constant table name
    // cxsast-ignore: JS-XSS, JS-REDIRECT -- escaped by the gateway
    # cxsast-ignore                       (every rule on this line; always give a reason)

The comment goes on the finding's line or the line directly above it.

## What suppression does and does not do

- Suppressed findings are **not deleted**. SARIF carries a `suppressions` entry with the reason, Markdown and HTML
  list them separately, and they do not count toward `--fail-on`.
- LLM triage skips suppressed findings.

## Using this safely in CI

Rule files and `cxsast-ignore` comments can hide findings. If CI scans a pull request, its author controls both.

- Keep rule files in a trusted place (the base branch or a separate repo), not in the code under review.
- Use `--no-inline-ignore` for blocking checks on untrusted changes, or review every `cxsast-ignore` in the diff.
- Review the suppressed list in reports from time to time.
