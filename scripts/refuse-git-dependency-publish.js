'use strict'

// npm publish of a tarball does not run this script. "private": true in
// package.json is what stops that path. This script stops `npm publish`
// from the repo if that flag is removed while Cargo.toml still builds
// russh from a git fork.
const fs = require('fs')
const path = require('path')

if (process.env.npm_command !== 'publish') {
    process.exit(0)
}

const cargo = fs.readFileSync(path.join(__dirname, '..', 'Cargo.toml'), 'utf8')
if (/\bgit\s*=/.test(cargo)) {
    console.error(
        'russh-napi cannot be published while Cargo.toml depends on a git fork. ' +
        'Replace the russh and pageant git dependencies with crates.io releases first.',
    )
    process.exit(1)
}
