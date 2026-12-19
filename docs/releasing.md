# Releasing

A release is nine npm packages with the same version:

- `@skidy89/signal-protocol`: the JS entry point, the generated loader and the
  types (about 60 KB). Its `optionalDependencies` list the eight below.
- `@skidy89/signal-protocol-<platform>`: one native binary each
  (`linux-x64-gnu`, `linux-arm64-gnu`, `linux-x64-musl`, `linux-arm64-musl`,
  `win32-x64-msvc`, `win32-arm64-msvc`, `darwin-x64`, `darwin-arm64`).

All nine are published by `.github/workflows/ci.yml` when a `v*` tag is
pushed, with npm trusted publishing (OIDC, no token). The platform packages go
first and the root package last.

## One-time setup for the platform packages

npm trusted publishing only works for packages that already exist, and every
package needs its own trusted publisher. So before the first release that uses
this layout, create the eight platform packages once from your machine and
point each one at this workflow. This needs npm 11.15 or newer and 2FA on your
npm account:

```sh
for p in linux-x64-gnu linux-arm64-gnu linux-x64-musl linux-arm64-musl \
         win32-x64-msvc win32-arm64-msvc darwin-x64 darwin-arm64; do
  name="@skidy89/signal-protocol-$p"
  dir="$(mktemp -d)"
  # Empty placeholder: only reserves the name. Real binaries come from CI.
  printf '{"name":"%s","version":"0.0.0","description":"Placeholder. Binaries are published from CI.","license":"MIT","repository":{"type":"git","url":"git+https://github.com/Skidy89/skid-signal.git"}}\n' "$name" > "$dir/package.json"
  (cd "$dir" && npm publish --access public)
  npm trust github "$name" --file ci.yml --repo Skidy89/skid-signal --allow-publish --yes
done
```

The owner in `--repo` must be written `Skidy89`, with the capital S, as on
GitHub. A new trusted publisher expires if it is not used for a publish within
2 days, so push the release tag soon after.

## Every release

```sh
git checkout main && git pull
npm version 0.0.7 -m "chore: release v%s"   # bumps package.json, commits and tags
git push origin main --follow-tags
```

You do not need to touch `npm/*/package.json` or `optionalDependencies`: the
publish job sets every platform package to the tag's version and writes the
`optionalDependencies` itself (`scripts/prepare-publish.mjs`). A version with a
`-` (like `0.1.0-beta.1`) is published under the `next` dist-tag, the rest
under `latest`.

If the publish job fails halfway, re-run it: packages already on npm at that
version are skipped.
