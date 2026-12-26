# Contributing

Bug reports and pull requests are welcome.

## Setup

```sh
npm ci
npm test            # run the tests
npx tsc --noEmit    # typecheck
npm run build       # build dist/
```

CI runs the typecheck, tests and build on Ubuntu and Windows, with Node 20 and 22.

quantumsafe has no runtime dependencies. Please keep it that way.

## Adding a rule

Rules live in the `RULES` list in [`src/rules.ts`](src/rules.ts). A rule has this shape:

```ts
{
  id: 'js-ecdh',            // stable, kebab-case
  langs: ['js'],            // or 'all'
  pattern: /\bcreateECDH\s*\(/g,
  lineFilter: undefined,    // optional
  hit: () => kx('ECDH', 'ECDH key exchange (crypto.createECDH)'),
}
```

- **`id`**: kebab-case. A rule for one language starts with that language (`js-`, `py-`, `go-`,
  `jvm-`, `cs-`, `rs-`, `php-`, `rb-`, `c-`, `swift-`, `tf-`). A rule that covers several is
  named after what it finds (`jwt-alg`, `tls-groups`, `aes-128`).
- **Rule ids are a public, stable interface from 1.0.** People use them in `quantumsafe.json`
  and in baselines. Never rename one. Removing one is a breaking change.
- **`pattern`**: needs the `g` flag. It runs over the whole file, so add `m` if you use `^` or `$`.
- **`lineFilter`**: keeps a match only if the line where it starts also matches. Use it to cut
  noise when the pattern is a short string, as `jwt-alg` does.
- **`hit`**: returns one hit, a list of hits, or `null` to drop the match. Use the helpers
  `kx`, `enc`, `sig`, `key` or `algoHit` where they fit.
- **`category`** decides the priority: `key-exchange` and `encryption` are high, `signature`
  and `key-material` are medium, `symmetric` is low, `post-quantum` is info. The helpers set
  it for you.

Match the place where an algorithm is **chosen**: key generation, an import, an algorithm
name passed to an API, a config line. Do not match every later use of the key.

A new file extension or file name goes in [`src/files.ts`](src/files.ts). A new language also
needs adding to `Lang` in `src/rules.ts`.

Add the new id to the "Rules" table in [README.md](README.md#rules).

## Tests

Every rule needs tests in [`tests/test.ts`](tests/test.ts): at least one case that must be
flagged, and one that must **not** be.

```ts
section('ECDH in node:crypto')
{
  const f = scanOne('src/kx.ts', [
    `const ecdh = createECDH('prime256v1')`,
    `const help = 'createECDH is not used here'`,
  ].join('\n'))
  assert(has(f, x => x.rule === 'js-ecdh' && x.line === 1), 'createECDH found', f)
  assert(!has(f, x => x.line === 2), 'the name alone in a string is not flagged', f)
}
```

The file name given to `scanOne` picks which rules run.

## False positives

A false positive is a bug. Report it with the
[False positive issue form](https://github.com/FGuerreir0/quantumsafe/issues/new?template=false_positive.yml).
If quantumsafe missed something, use the
[Missed detection form](https://github.com/FGuerreir0/quantumsafe/issues/new?template=missed_detection.yml).

Security problems in quantumsafe itself go through [SECURITY.md](SECURITY.md), not a public issue.

## Commits and pull requests

- Keep them small. One concern each.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased" (add the heading if it is not there).
- Make sure `npm test` passes.
