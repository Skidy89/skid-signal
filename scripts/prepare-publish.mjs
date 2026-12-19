// Prepares the per-platform npm packages and the root package for `npm publish`.
// Run by the publish job in .github/workflows/ci.yml after
// `napi artifacts --npm-dir npm` has moved each signal.<platform>.node into
// npm/<platform>/. Not needed for local builds.
//
// - sets every npm/<platform>/package.json to the root version
// - fails if a target in napi.config.json has no package dir or no .node file
// - writes optionalDependencies (one entry per platform, same version) into
//   the root package.json, so npm installs only the matching binary
//
// optionalDependencies are written here and not kept in git on purpose:
// before the first publish of a version those packages do not exist yet, and
// `yarn install --frozen-lockfile` would fail trying to resolve them.

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const root = new URL('..', import.meta.url).pathname
const readJson = (file) => JSON.parse(readFileSync(join(root, file), 'utf8'))
const writeJson = (file, data) => writeFileSync(join(root, file), JSON.stringify(data, null, 2) + '\n')

// Rust target triple -> napi-rs platform suffix, for the targets this repo builds.
const ABI = {
  'x86_64-unknown-linux-gnu': 'linux-x64-gnu',
  'aarch64-unknown-linux-gnu': 'linux-arm64-gnu',
  'x86_64-unknown-linux-musl': 'linux-x64-musl',
  'aarch64-unknown-linux-musl': 'linux-arm64-musl',
  'x86_64-pc-windows-msvc': 'win32-x64-msvc',
  'aarch64-pc-windows-msvc': 'win32-arm64-msvc',
  'x86_64-apple-darwin': 'darwin-x64',
  'aarch64-apple-darwin': 'darwin-arm64',
}

const pkg = readJson('package.json')
const config = readJson('napi.config.json')
const { version } = pkg
const errors = []
const optionalDependencies = {}

for (const target of config.targets) {
  const abi = ABI[target]
  if (!abi) {
    errors.push(`${target}: add it to the ABI table in scripts/prepare-publish.mjs`)
    continue
  }
  const dir = `npm/${abi}`
  if (!existsSync(join(root, dir, 'package.json'))) {
    errors.push(`${dir}/package.json is missing (run \`napi create-npm-dirs -c napi.config.json\`)`)
    continue
  }
  const sub = readJson(`${dir}/package.json`)
  const expectedName = `${config.packageName}-${abi}`
  const binary = `${config.binaryName}.${abi}.node`
  if (sub.name !== expectedName) errors.push(`${dir}: name is ${sub.name}, expected ${expectedName}`)
  if (sub.main !== binary) errors.push(`${dir}: main is ${sub.main}, expected ${binary}`)
  if (!existsSync(join(root, dir, binary))) errors.push(`${dir}/${binary} is missing (build artifact not downloaded?)`)
  sub.version = version
  writeJson(`${dir}/package.json`, sub)
  optionalDependencies[sub.name] = version
}

if (errors.length) {
  console.error(errors.join('\n'))
  process.exit(1)
}

pkg.optionalDependencies = optionalDependencies
writeJson('package.json', pkg)
console.log(`@${version}: ${Object.keys(optionalDependencies).length} platform packages`)
for (const name of Object.keys(optionalDependencies)) console.log(`  ${name}`)
