// End-to-end test of authenticateWithSecurityKey against a real OpenSSH server,
// using a software "authenticator" (no hardware needed).
//
//   node test/sk-e2e.mjs <host:port> <user> <authorized_keys_out>
//
// It writes the public key line to <authorized_keys_out>; the server must accept
// it for <user>. Exit code 0 = all checks passed.
import crypto from 'node:crypto'
import fs from 'node:fs'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { SSHClient, SecurityKey, SshTransport, AuthenticatedSSHClient } = require('../lib/index.js')

const [addr, user, authorizedKeysOut] = process.argv.slice(2)
const ALGORITHM = 'sk-ssh-ed25519@openssh.com'
const APPLICATION = 'ssh:'

// ---- build a software sk-ssh-ed25519 credential and its OpenSSH stub -------

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
const rawPublic = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url')

const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
const str = b => { b = Buffer.from(b); return Buffer.concat([u32(b.length), b]) }

const keyHandle = crypto.randomBytes(64)
const publicBlob = Buffer.concat([str(ALGORITHM), str(rawPublic), str(APPLICATION)])
const check = crypto.randomBytes(4)
let priv = Buffer.concat([
    check, check,
    str(ALGORITHM), str(rawPublic), str(APPLICATION),
    Buffer.from([0x01]),           // flags: user presence required
    str(keyHandle), str(''),       // key handle, reserved
    str('russh-napi-e2e'),         // comment
])
for (let i = 1; priv.length % 8 !== 0; i++) priv = Buffer.concat([priv, Buffer.from([i])])

const container = Buffer.concat([
    Buffer.from('openssh-key-v1\0'),
    str('none'), str('none'), str(''),
    u32(1), str(publicBlob), str(priv),
])
const b64 = container.toString('base64').match(/.{1,70}/g).join('\n')
const stub = `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`

fs.writeFileSync(authorizedKeysOut, `${ALGORITHM} ${publicBlob.toString('base64')} russh-napi-e2e\n`)

// ---- the software authenticator --------------------------------------------

let counter = 100
function softwareAuthenticator ({ corrupt = false } = {}) {
    return async request => {
        counter++
        const authFlags = 0x01
        const signed = Buffer.concat([
            crypto.createHash('sha256').update(request.application).digest(),
            Buffer.from([authFlags]),
            u32(counter),
            Buffer.from(request.clientDataHash),
        ])
        const signature = crypto.sign(null, signed, privateKey)
        if (corrupt) signature[0] ^= 0xff
        return { signature: new Uint8Array(signature), authFlags, counter }
    }
}

// ---- checks ----------------------------------------------------------------

const describe = r => r instanceof AuthenticatedSSHClient
    ? 'AuthenticatedSSHClient'
    : `AuthFailure(remainingMethods=${JSON.stringify(r?.remainingMethods)})`

let failures = 0
function check_ (name, ok, detail = '') {
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`)
    if (!ok) failures++
}

const sk = await SecurityKey.parse(stub)
check_('stub parses', sk.algorithm === ALGORITHM && sk.application === APPLICATION && sk.flags === 1 &&
    Buffer.from(sk.keyHandle).equals(keyHandle))

let notSk
try { await SecurityKey.parse('-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n') } catch (e) { notSk = String(e) }
check_('garbage is rejected with SkKey(...)', notSk?.includes('SkKey('), notSk)

async function connect () {
    return await SSHClient.connect(await SshTransport.newSocket(addr), async () => true)
}

// 1. correct signature
{
    const client = await connect()
    let request
    const sign = softwareAuthenticator()
    const result = await client.authenticateWithSecurityKey(user, sk, async r => { request = r; return sign(r) })
    check_('real sshd accepts the sk signature', result instanceof AuthenticatedSSHClient, describe(result))
    check_('request carries rpId, handle and a 32-byte clientDataHash',
        request?.application === APPLICATION &&
        Buffer.from(request.keyHandle).equals(keyHandle) &&
        request.clientDataHash.length === 32 &&
        request.algorithm === ALGORITHM)
    check_('clientDataHash == sha256(data)',
        crypto.createHash('sha256').update(request.data).digest().equals(Buffer.from(request.clientDataHash)))

    if (result instanceof AuthenticatedSSHClient) {
        const channel = await result.activateChannel(await result.openSessionChannel())
        let out = ''
        channel.data$.subscribe(d => { out += Buffer.from(d).toString() })
        const closed = new Promise(resolve => channel.closed$.subscribe({ complete: resolve, next: resolve }))
        await channel.requestExec('echo sk-auth-works; id -un')
        await Promise.race([closed, new Promise(r => setTimeout(r, 5000))])
        check_('can run a command after sk login', out.includes('sk-auth-works') && out.includes(user), JSON.stringify(out))
        await result.disconnect()
    }
}

// 2. corrupted signature is rejected by the server
{
    const client = await connect()
    const result = await client.authenticateWithSecurityKey(user, sk, softwareAuthenticator({ corrupt: true }))
    check_('corrupted signature is rejected', !(result instanceof AuthenticatedSSHClient), describe(result))
    await client.disconnect().catch(() => {})
}

// 3. the callback throws (user cancelled / key removed): error surfaces, client stays usable
{
    const client = await connect()
    let error
    try {
        await client.authenticateWithSecurityKey(user, sk, async () => { throw new Error('user cancelled') })
    } catch (e) { error = String(e) }
    check_('callback error surfaces', error?.includes('user cancelled'), error)
    const again = await client.authenticateWithSecurityKey(user, sk, softwareAuthenticator())
    check_('client still usable after a cancelled attempt', again instanceof AuthenticatedSSHClient, describe(again))
    if (again instanceof AuthenticatedSSHClient) await again.disconnect()
}

console.log(failures ? `\n${failures} check(s) FAILED` : '\nall checks passed')
process.exit(failures ? 1 : 0)
