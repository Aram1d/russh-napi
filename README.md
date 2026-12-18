# N-API bindings for russh

This library contains neatly wrapped and typed native bindings for the client side of the [russh](https://github.com/warp-tech/russh) SSH protocol library.

Curently I'm only maintaining it as a dependency of [Tabby](https://github.com/eugeny/tabby) and not for general public use. However it is mostly stable, self-documented through type definitions and ready to use.

Run `yarn local:debug` to build a debug binding for your platform. GitHub CI builds bindings for all platforms. The package is `"private": true` until `russh` and `pageant` in `Cargo.toml` are crates.io releases: publishing while those are the unreleased `feat/sk-signer` fork would ship that fork. `npm publish` is also refused if a git dependency is still present.

## Version

The part of the version after the `+` is the russh release the binding is built from, as in `0.1.38+0.63.3`.

## Security keys

`authenticateWithSecurityKey` logs in with an `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com` key. The binding does not talk to the authenticator: it passes each request to a callback, which answers with the assertion.

```ts
const key = await SecurityKey.parse(stubFileContents, passphrase)
const result = await client.authenticateWithSecurityKey(username, key, async request => {
    // ask the authenticator to sign `request.data` for `request.application`
    return { signature, authFlags, counter }
}, { signTimeoutMs: 60_000, signal })
```

- Whatever the callback throws or rejects with is what `authenticateWithSecurityKey` rejects with, unchanged.
- Other failures reject with an `Error` whose message starts with `SkAuth(<kind>)`, for example `SkAuth(Timeout)`, `SkAuth(Cancelled)` or `SkAuth(VerificationFailed)`.
- There is no time limit unless `signTimeoutMs` is given, since waiting for a PIN or a touch can take long. `signal` and `disconnect()` both end the wait.
- The answer is checked against the public key before anything is sent to the server.

## Tests

`yarn test` logs in to an OpenSSH server with security keys implemented in software, so it needs no hardware. Build the binding first.

- With no arguments it starts a throwaway `sshd` as the current user, which needs `sshd` and `ssh-keygen` on the `PATH` (Linux and macOS).
- `node --expose-gc test/sk-e2e.mjs <host:port> <user> <authorized_keys>` uses a server that is already running. The test adds its keys to that file and puts the previous content back when it ends.
- `SK_E2E_ONLY=<text>` runs only the groups whose name contains the text.
