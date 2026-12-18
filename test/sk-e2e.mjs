// End-to-end test of security key (sk-*) authentication against a real OpenSSH
// server, with a software authenticator in place of the hardware.
//
//   node --expose-gc test/sk-e2e.mjs
//       Starts a throwaway sshd for the current user on a free local port.
//       Needs sshd and ssh-keygen (OpenSSH 8.2 or newer). Not on Windows.
//
//   node --expose-gc test/sk-e2e.mjs <host:port> <user> <authorized_keys>
//       Uses a server that is already running and reads <authorized_keys> for
//       <user>. The test keys are added to that file for the run; what it held
//       before is put back at the end.
//
// The exit code is 0 when every check passed. Every step has a time limit, so
// a regression fails the run instead of hanging it. Without --expose-gc the
// check that rejected errors are not leaked is skipped. Set SK_E2E_ONLY to
// run only the groups whose name contains it.
import { execFileSync, spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import { createRequire } from 'node:module'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { SSHClient, SecurityKey, SshTransport, AuthenticatedSSHClient } = require('../lib/index.js')

const ED25519 = 'sk-ssh-ed25519@openssh.com'
const ECDSA = 'sk-ecdsa-sha2-nistp256@openssh.com'
const APPLICATION = 'ssh:'
const USER_PRESENCE = 0x01
const STEP_TIMEOUT_MS = 15_000
const RUN_TIMEOUT_MS = 180_000

// ---- reporting -------------------------------------------------------------

let passed = 0
let failed = 0
function check (name, ok, detail = '') {
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  [${detail}]`}`)
    ok ? passed++ : failed++
}

const messageOf = e => e instanceof Error ? e.message : String(e)
const describe = r => r instanceof AuthenticatedSSHClient
    ? 'AuthenticatedSSHClient'
    : `AuthFailure(remainingMethods=${JSON.stringify(r?.remainingMethods)})`

class StepTimeout extends Error {}

/** `promise`, or a `StepTimeout` rejection when it takes too long. */
function step (promise, what, ms = STEP_TIMEOUT_MS) {
    let timer
    const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new StepTimeout(`timed out after ${ms} ms: ${what}`)), ms)
    })
    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

/** How `promise` ended, without throwing. */
async function outcome (promise, what, ms) {
    try {
        return { value: await step(promise, what, ms) }
    } catch (error) {
        return { error, rejected: !(error instanceof StepTimeout) }
    }
}

/** Checks that `promise` rejects, and gives what it rejected with. */
async function rejection (name, promise) {
    const result = await outcome(promise, name)
    if (!result.rejected) {
        check(name, false, result.error ? messageOf(result.error) : `resolved to ${describe(result.value)}`)
        return undefined
    }
    return result.error
}

/** Checks that `promise` rejects with a `SkAuth(<kind>)` error. */
async function rejectsWith (kind, name, promise) {
    const result = await outcome(promise, name)
    const message = result.error ? messageOf(result.error) : `resolved to ${describe(result.value)}`
    check(name, !!result.rejected && message.includes(`SkAuth(${kind})`), message)
}

/** A group of checks. A throw or a hang in it fails the group, not the run. */
async function group (name, body) {
    if (process.env.SK_E2E_ONLY && !name.includes(process.env.SK_E2E_ONLY)) {
        return
    }
    console.log(`\n${name}`)
    const result = await outcome(body(), name, 4 * STEP_TIMEOUT_MS)
    if (result.error) {
        check(`${name}: runs to the end`, false, messageOf(result.error))
    }
}

// ---- software credentials and their OpenSSH stubs --------------------------

const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
const str = b => { b = Buffer.from(b); return Buffer.concat([u32(b.length), b]) }
const sha256 = data => crypto.createHash('sha256').update(data).digest()
const pem = blob => `-----BEGIN OPENSSH PRIVATE KEY-----\n${blob.toString('base64').match(/.{1,70}/g).join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`

/** An unencrypted `openssh-key-v1` file. */
function opensshKeyFile (publicBlob, privateFields) {
    const checkInt = crypto.randomBytes(4)
    let section = Buffer.concat([checkInt, checkInt, privateFields, str('russh-napi-e2e')])
    for (let i = 1; section.length % 8 !== 0; i++) {
        section = Buffer.concat([section, Buffer.from([i])])
    }
    return pem(Buffer.concat([
        Buffer.from('openssh-key-v1\0'),
        str('none'), str('none'), str(''),
        u32(1), str(publicBlob), str(section),
    ]))
}

let lastCounter = 100

/** A credential whose private key lives here instead of in an authenticator. */
function softwareCredential (algorithm) {
    let keyFields, privateKey, digest
    if (algorithm === ED25519) {
        const pair = crypto.generateKeyPairSync('ed25519')
        privateKey = pair.privateKey
        keyFields = str(Buffer.from(pair.publicKey.export({ format: 'jwk' }).x, 'base64url'))
        digest = null
    } else {
        const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
        privateKey = pair.privateKey
        const jwk = pair.publicKey.export({ format: 'jwk' })
        const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')])
        keyFields = Buffer.concat([str('nistp256'), str(point)])
        digest = 'sha256'
    }
    const keyHandle = crypto.randomBytes(64)
    const publicBlob = Buffer.concat([str(algorithm), keyFields, str(APPLICATION)])
    const stub = opensshKeyFile(publicBlob, Buffer.concat([
        str(algorithm), keyFields, str(APPLICATION),
        Buffer.from([USER_PRESENCE]),   // key flags: touch required
        str(keyHandle), str(''),        // key handle, reserved
    ]))
    return {
        algorithm,
        keyHandle,
        stub,
        authorizedKey: `${algorithm} ${publicBlob.toString('base64')} russh-napi-e2e`,
        /**
         * What the authenticator does. `report` replaces fields of the answer
         * after signing, to return something else than what was signed.
         */
        sign (request, { authFlags = USER_PRESENCE, report = {} } = {}) {
            const counter = ++lastCounter
            const signed = Buffer.concat([
                sha256(request.application),
                Buffer.from([authFlags]),
                u32(counter),
                Buffer.from(request.clientDataHash),
            ])
            // Ed25519: the raw signature. ECDSA: DER, as authenticators return it.
            const signature = new Uint8Array(crypto.sign(digest, signed, privateKey))
            return { signature, authFlags, counter, ...report }
        },
    }
}

/** An ordinary `ssh-ed25519` private key file, which is not a security key. */
function ordinaryKeyFile () {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
    const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url')
    const seed = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url')
    const publicBlob = Buffer.concat([str('ssh-ed25519'), str(pub)])
    return opensshKeyFile(publicBlob, Buffer.concat([str('ssh-ed25519'), str(pub), str(Buffer.concat([seed, pub]))]))
}

// ---- the server ------------------------------------------------------------

function freePort () {
    return new Promise((resolve, reject) => {
        const server = net.createServer()
        server.once('error', reject)
        server.listen(0, '127.0.0.1', () => {
            const { port } = server.address()
            server.close(() => resolve(port))
        })
    })
}

function canConnect (port) {
    return new Promise(resolve => {
        const socket = net.connect(port, '127.0.0.1')
        socket.once('connect', () => { socket.destroy(); resolve(true) })
        socket.once('error', () => resolve(false))
    })
}

/** Starts an sshd that only accepts the current user, with keys from a file of its own. */
async function startSshd () {
    if (process.platform === 'win32') {
        throw new Error('no sshd is started on Windows: give <host:port> <user> <authorized_keys>')
    }
    const sshd = process.env.SSHD ??
        ['/usr/sbin/sshd', '/usr/local/sbin/sshd', '/opt/homebrew/sbin/sshd', '/usr/bin/sshd'].find(p => fs.existsSync(p))
    if (!sshd) {
        throw new Error('sshd not found: set SSHD to its absolute path')
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'russh-sk-e2e-'))
    const hostKey = path.join(dir, 'host_key')
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', hostKey])
    const authorizedKeys = path.join(dir, 'authorized_keys')
    fs.writeFileSync(authorizedKeys, '')
    const port = await freePort()
    const config = path.join(dir, 'sshd_config')
    fs.writeFileSync(config, [
        `Port ${port}`,
        'ListenAddress 127.0.0.1',
        `HostKey ${hostKey}`,
        `PidFile ${path.join(dir, 'sshd.pid')}`,
        `AuthorizedKeysFile ${authorizedKeys}`,
        'StrictModes no',
        'UsePAM no',
        'PubkeyAuthentication yes',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'LogLevel DEBUG1',
    ].join('\n') + '\n')

    // The absolute path is required: sshd runs itself again for each connection
    const child = spawn(sshd, ['-D', '-e', '-f', config], { stdio: ['ignore', 'ignore', 'pipe'] })
    let log = ''
    child.stderr.on('data', data => { log += data })
    const stop = () => {
        child.kill()
        fs.rmSync(dir, { recursive: true, force: true })
    }
    for (let attempt = 0; !await canConnect(port); attempt++) {
        if (child.exitCode !== null || attempt === 100) {
            stop()
            throw new Error(`sshd did not start:\n${log}`)
        }
        await new Promise(resolve => setTimeout(resolve, 100))
    }
    return { addr: `127.0.0.1:${port}`, user: os.userInfo().username, authorizedKeys, stop, log: () => log }
}

/** Adds `lines` to the file. The returned function puts back what was there. */
function addAuthorizedKeys (file, lines) {
    const previous = fs.existsSync(file) ? fs.readFileSync(file) : null
    const newline = previous?.length && previous[previous.length - 1] !== 0x0a ? '\n' : ''
    fs.writeFileSync(file, Buffer.concat([previous ?? Buffer.alloc(0), Buffer.from(`${newline}${lines.join('\n')}\n`)]))
    let restored = false
    return () => {
        if (restored) {
            return
        }
        restored = true
        previous ? fs.writeFileSync(file, previous) : fs.rmSync(file, { force: true })
    }
}

// ---- setup -----------------------------------------------------------------

const args = process.argv.slice(2)
if (args.length !== 0 && args.length !== 3) {
    console.error('usage: node --expose-gc test/sk-e2e.mjs [<host:port> <user> <authorized_keys>]')
    process.exit(2)
}
const server = args.length ? { addr: args[0], user: args[1], authorizedKeys: args[2] } : await startSshd()
const { addr, user } = server

const ed25519 = softwareCredential(ED25519)
const ecdsa = softwareCredential(ECDSA)
const stranger = softwareCredential(ED25519) // never authorized on the server
const restoreAuthorizedKeys = addAuthorizedKeys(server.authorizedKeys, [ed25519.authorizedKey, ecdsa.authorizedKey])

function cleanup () {
    restoreAuthorizedKeys()
    server.stop?.()
}
process.on('exit', cleanup)
setTimeout(() => {
    console.log(`FAIL  the run did not finish in ${RUN_TIMEOUT_MS} ms`)
    process.exit(1)
}, RUN_TIMEOUT_MS).unref()

const connect = () => step(
    (async () => SSHClient.connect(await SshTransport.newSocket(addr), async () => true))(),
    `connecting to ${addr}`,
)
// A promise that stays pending, like a prompt nobody answers. Its resolver is
// kept: a promise that nothing can settle anymore is collected, which ends the wait.
const unanswered = []
const never = () => new Promise(resolve => unanswered.push(resolve))

/** Logs in on `client` with an honest authenticator, runs a command, and disconnects. */
async function checkLogin (name, client, credential, key) {
    const result = await step(
        client.authenticateWithSecurityKey(user, key, async request => credential.sign(request)),
        name,
    )
    check(name, result instanceof AuthenticatedSSHClient, describe(result))
    if (!(result instanceof AuthenticatedSSHClient)) {
        await client.disconnect().catch(() => {})
        return
    }
    const channel = await step(result.openSessionChannel().then(c => result.activateChannel(c)), 'opening a session')
    let output = ''
    channel.data$.subscribe(data => { output += Buffer.from(data).toString() })
    const closed = new Promise(resolve => channel.closed$.subscribe({ complete: resolve, next: resolve }))
    await step(channel.requestExec('echo sk-auth-works; id -un'), 'exec')
    await outcome(closed, 'the command ends', 5000)
    check(`${name}: a command runs`, output.includes('sk-auth-works') && output.includes(user), JSON.stringify(output))
    await step(result.disconnect(), 'disconnect')
}

// ---- checks ----------------------------------------------------------------

const keys = {
    [ED25519]: await SecurityKey.parse(ed25519.stub),
    [ECDSA]: await SecurityKey.parse(ecdsa.stub),
    stranger: await SecurityKey.parse(stranger.stub),
}

await group('Key stubs', async () => {
    for (const credential of [ed25519, ecdsa]) {
        const key = keys[credential.algorithm]
        check(`the ${credential.algorithm} stub is read`,
            key.algorithm === credential.algorithm && key.application === APPLICATION &&
            key.flags === USER_PRESENCE && Buffer.from(key.keyHandle).equals(credential.keyHandle))
    }

    const garbage = await rejection('garbage is rejected',
        SecurityKey.parse('-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'))
    check('garbage is rejected with SkKey(..)', messageOf(garbage).includes('SkKey('), messageOf(garbage))
    const ordinary = await rejection('an ordinary key is rejected', SecurityKey.parse(ordinaryKeyFile()))
    check('an ordinary key is rejected with SkKey(NotSecurityKey(..))',
        messageOf(ordinary).includes('SkKey(NotSecurityKey('), messageOf(ordinary))
})

for (const credential of [ed25519, ecdsa]) {
    const key = keys[credential.algorithm]
    await group(`Login with ${credential.algorithm}`, async () => {
        const client = await connect()
        let request
        const result = await step(client.authenticateWithSecurityKey(user, key, async r => {
            request = r
            return credential.sign(r)
        }), 'authentication')
        check('sshd accepts the signature', result instanceof AuthenticatedSSHClient, describe(result))
        check('the request carries the application, the key handle and the algorithm',
            request?.application === APPLICATION && request.algorithm === credential.algorithm &&
            request.flags === USER_PRESENCE && Buffer.from(request.keyHandle).equals(credential.keyHandle))
        check('clientDataHash is SHA-256(data)',
            !!request && sha256(request.data).equals(Buffer.from(request.clientDataHash)))
        if (result instanceof AuthenticatedSSHClient) {
            await step(result.disconnect(), 'disconnect')
        }
        await checkLogin('a second connection logs in and runs a command', await connect(), credential, key)
    })

    await group(`Answers refused before they are sent (${credential.algorithm})`, async () => {
        const client = await connect()
        const attempt = answer => client.authenticateWithSecurityKey(user, key, async request => answer(request))

        await rejectsWith('VerificationFailed', 'a counter other than the signed one',
            attempt(r => { const a = credential.sign(r); return { ...a, counter: a.counter + 1 } }))
        await rejectsWith('VerificationFailed', 'flags other than the signed ones',
            attempt(r => credential.sign(r, { report: { authFlags: 0x05 } })))
        await rejectsWith('AuthFlagsMissing', 'no user presence, which the key requires',
            attempt(r => credential.sign(r, { authFlags: 0 })))
        await rejectsWith('InvalidSignature', 'a truncated signature',
            attempt(r => { const a = credential.sign(r); return { ...a, signature: a.signature.slice(0, 20) } }))
        await checkLogin('the client still logs in after the refused answers', client, credential, key)
    })
}

await group('Numbers that are not what they should be', async () => {
    const key = keys[ED25519]
    const client = await connect()
    const attempt = report => client.authenticateWithSecurityKey(user, key, async r => ed25519.sign(r, { report }))

    for (const authFlags of [NaN, 256, 1.5, -1, Infinity]) {
        await rejectsWith('InvalidAssertion', `authFlags ${authFlags}`, attempt({ authFlags }))
    }
    for (const counter of [NaN, 2 ** 32, 0.5, -1]) {
        await rejectsWith('InvalidAssertion', `counter ${counter}`, attempt({ counter }))
    }
    // Not coerced either: the native code refuses the answer as a whole
    const notANumber = await outcome(attempt({ authFlags: '1' }), 'authFlags as a string')
    check('authFlags "1" (a string)', !!notANumber.rejected,
        notANumber.error ? messageOf(notANumber.error) : describe(notANumber.value))
    for (const signTimeoutMs of [NaN, 0, -5]) {
        const result = await outcome(
            client.authenticateWithSecurityKey(user, key, async r => ed25519.sign(r), { signTimeoutMs }),
            `signTimeoutMs ${signTimeoutMs}`)
        check(`signTimeoutMs ${signTimeoutMs}`,
            !!result.rejected && messageOf(result.error).includes('signTimeoutMs'),
            result.error ? messageOf(result.error) : describe(result.value))
    }
    await checkLogin('the client still logs in after the refused answers', client, ed25519, key)
})

await group('A key the server does not know', async () => {
    const client = await connect()
    let asked = false
    const result = await step(client.authenticateWithSecurityKey(user, keys.stranger, async r => {
        asked = true
        return stranger.sign(r)
    }), 'authentication')
    check('is refused', !(result instanceof AuthenticatedSSHClient) && Array.isArray(result.remainingMethods), describe(result))
    check('without asking the authenticator', !asked)
    await checkLogin('the client still logs in with a known key', client, ed25519, keys[ED25519])
})

class DeviceError extends Error {
    constructor (code) {
        super(`device error ${code}`)
        this.code = code
    }
}

await group('What the sign callback throws is rethrown unchanged', async () => {
    const key = keys[ED25519]
    const client = await connect()
    const cases = [
        ['an Error subclass with a code, rejected', new DeviceError('no-device'), e => async () => { throw e }],
        ['an Error thrown before any promise is returned', new DeviceError('cancelled'), e => () => { throw e }],
        ['an object that is not an Error', { code: 'pin-required' }, e => () => Promise.reject(e)],
        ['a string', 'cancelled by the user', e => async () => { throw e }],
    ]
    for (const [name, thrown, callback] of cases) {
        const caught = await rejection(name, client.authenticateWithSecurityKey(user, key, callback(thrown)))
        check(name, caught === thrown, messageOf(caught))
    }
    await checkLogin('the client still logs in after the failed attempts', client, ed25519, key)
})

await group('The native binding alone, without the wrapper', async () => {
    const key = keys[ED25519].inner
    const client = await connect()
    const native = client.client
    const attempt = callback => native.authenticatePublickeyWithSigner(user, key, callback)

    const rejected = new DeviceError('no-device')
    let caught = await rejection('a rejected Error', attempt(() => Promise.reject(rejected)))
    check('a rejected Error comes back as the same object', caught === rejected && caught?.code === 'no-device', messageOf(caught))

    const thrown = new DeviceError('cancelled')
    caught = await rejection('a thrown Error', attempt(() => { throw thrown }))
    check('a thrown Error comes back as the same object', caught === thrown, messageOf(caught))

    // Only objects can be handed back as they are: the wrapper is what keeps other values
    caught = await rejection('a thrown string', attempt(() => { throw 'boom' })) // eslint-disable-line no-throw-literal
    check('a thrown string comes back as an Error with a message',
        caught instanceof Error && caught.message.length > 0, JSON.stringify(caught?.message))

    caught = await rejection('a rejected string', attempt(() => Promise.reject('boom'))) // eslint-disable-line prefer-promise-reject-errors
    check('a rejected string comes back as an Error with a message',
        caught instanceof Error && caught.message.length > 0, JSON.stringify(caught?.message))

    await rejectsWith('NoAssertion', 'a callback that resolves to null', attempt(async () => null))

    if (globalThis.gc) {
        // The error is only reachable from here through a WeakRef: if the
        // native code kept a reference to it, it would never be collected
        let reference
        await (async () => {
            const error = new Error('to be collected')
            reference = new WeakRef(error)
            await step(attempt(() => Promise.reject(error)).catch(() => {}), 'a rejected attempt')
        })()
        for (let i = 0; i < 50 && reference.deref(); i++) {
            await new Promise(resolve => setTimeout(resolve, 20))
            globalThis.gc()
        }
        check('a rejected error is not kept alive by the native code', reference.deref() === undefined)
    } else {
        console.log('SKIP  a rejected error is not kept alive by the native code (run with --expose-gc)')
    }

    await checkLogin('the client still logs in after the failed attempts', client, ed25519, keys[ED25519])
})

await group('A sign callback that never answers', async () => {
    const key = keys[ED25519]
    let client = await connect()

    let started = Date.now()
    await rejectsWith('Timeout', 'ends after signTimeoutMs',
        client.authenticateWithSecurityKey(user, key, never, { signTimeoutMs: 300 }))
    const elapsed = Date.now() - started
    check('ends after signTimeoutMs, not before or much later', elapsed >= 290 && elapsed < 5000, `${elapsed} ms`)

    const controller = new AbortController()
    const reason = new DeviceError('aborted')
    setTimeout(() => controller.abort(reason), 200)
    let caught = await rejection('ends when the signal is aborted',
        client.authenticateWithSecurityKey(user, key, never, { signal: controller.signal }))
    check('ends when the signal is aborted, with its reason', caught === reason, messageOf(caught))

    let asked = false
    caught = await rejection('a signal that is already aborted',
        client.authenticateWithSecurityKey(user, key, async r => { asked = true; return ed25519.sign(r) }, { signal: controller.signal }))
    check('a signal that is already aborted ends the attempt, without asking the authenticator',
        caught === reason && !asked, messageOf(caught))

    await checkLogin('the client still logs in after the abandoned attempts', client, ed25519, key)

    // disconnect() needs the lock the pending authentication holds
    client = await connect()
    let signCalled
    const called = new Promise(resolve => { signCalled = resolve })
    const pending = outcome(
        client.authenticateWithSecurityKey(user, key, () => { signCalled(); return never() }),
        'the authentication ends')
    await step(called, 'the sign callback is called')
    started = Date.now()
    const disconnected = await outcome(client.disconnect(), 'disconnect() while the sign callback is pending')
    check('disconnect() does not wait for the sign callback', !disconnected.error,
        disconnected.error ? messageOf(disconnected.error) : '')
    const ended = await pending
    check('and the authentication ends with SkAuth(Cancelled)',
        !!ended.rejected && messageOf(ended.error).includes('SkAuth(Cancelled)'),
        ended.error ? messageOf(ended.error) : describe(ended.value))
    check('promptly', Date.now() - started < 5000, `${Date.now() - started} ms`)
})

// ---- result ----------------------------------------------------------------

if (failed && server.log) {
    console.log(`\n---- sshd log ----\n${server.log()}`)
}
console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
