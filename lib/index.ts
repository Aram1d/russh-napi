import { Observable, map } from 'rxjs'
import { Destructible } from './helpers'
import { SFTP } from './sftp'
import { Channel, NewChannel } from './channel'
import { ClientEventInterface } from './events'

import russh, { SshKeyPair, SshSkKey, SkSignRequest, SkAssertion, KeyboardInteractiveAuthenticationPrompt, SshClient, SshChannel, SshPublicKey, SshTransport, HashAlgorithm } from './native'
import { AgentConnectionSpec, makeRusshAgentConnection } from './agent'

export class KeyPair {
    private constructor(protected inner: SshKeyPair) { }

    get algorithm () {
        return this.inner.publicKey().algorithm()
    }

    static async parse(data: string, passphrase?: string): Promise<KeyPair> {
        return new KeyPair(await russh.parseKey(data, passphrase))
    }
}

/**
 * A FIDO/U2F security key stub (`sk-ssh-ed25519@openssh.com` /
 * `sk-ecdsa-sha2-nistp256@openssh.com`), as written by `ssh-keygen -t ed25519-sk`
 * or `ssh-keygen -K`. It contains no private key: the authenticator holds it.
 */
export class SecurityKey {
    private constructor(protected inner: SshSkKey) { }

    get algorithm (): string {
        return this.inner.algorithm()
    }

    get publicKey (): SshPublicKey {
        return this.inner.publicKey()
    }

    /** FIDO relying party id, normally `ssh:` */
    get application (): string {
        return this.inner.application()
    }

    /** Key flags from the stub (0x04 = verify-required, 0x20 = resident) */
    get flags (): number {
        return this.inner.flags()
    }

    get keyHandle (): Uint8Array {
        return this.inner.keyHandle()
    }

    /**
     * Throws `SkKey(NotSecurityKey(..))` for other key types,
     * `SkKey(PassphraseRequired)` for an encrypted stub without passphrase.
     */
    static async parse (data: string, passphrase?: string): Promise<SecurityKey> {
        return new SecurityKey(await russh.parseSkKey(data, passphrase))
    }
}

export type SecurityKeySignCallback = (request: SkSignRequest) => Promise<SkAssertion>

export interface SecurityKeyAuthOptions {
    /**
     * How long `sign` may take, in milliseconds. Past that the attempt is abandoned and
     * `authenticateWithSecurityKey` rejects with `SkAuth(Timeout)`.
     * No limit by default, as `sign` usually waits for the user (touch, PIN).
     */
    signTimeoutMs?: number
    /**
     * Aborting abandons the attempt if `sign` is pending or about to be called:
     * `authenticateWithSecurityKey` then rejects with `signal.reason`.
     * `sign` itself is not interrupted, it has to watch the signal too for that.
     */
    signal?: AbortSignal
}

/** `promise`, or a rejection with `signal.reason` as soon as `signal` is aborted. */
function abortable<T> (promise: Promise<T>, signal?: AbortSignal): Promise<T> {
    if (!signal) {
        return promise
    }
    return new Promise<T>((resolve, reject) => {
        const onAbort = () => reject(signal.reason)
        signal.addEventListener('abort', onAbort, { once: true })
        promise.then(resolve, reject).then(() => signal.removeEventListener('abort', onAbort))
    })
}

export interface X11ChannelOpenEvent {
    readonly channel: NewChannel
    readonly clientAddress: string
    readonly clientPort: number
}

export interface TCPChannelOpenEvent {
    readonly channel: NewChannel
    readonly targetAddress: string
    readonly targetPort: number
    readonly clientAddress: string
    readonly clientPort: number
}


export type KeyboardInteractiveAuthenticationState = {
    state: 'failure'
    remainingMethods: string[]
} | {
    state: 'infoRequest'
    name: string
    instructions: string
    prompts: () => KeyboardInteractiveAuthenticationPrompt[]
}

export interface AuthFailure {
    remainingMethods: string[]
}

export interface Config {
    preferred?: {
        ciphers?: string[]
        kex?: string[],
        key?: string[],
        mac?: string[],
        compression?: string[],
    },
    connectionTimeoutSeconds?: number,
    keepaliveIntervalSeconds?: number,
    keepaliveCountMax?: number,
}

export class SSHClient extends Destructible {
    readonly disconnect$ = this.events.disconnect$.asObservable()
    readonly banner$ = this.events.banner$.asObservable()

    private constructor(
        private client: SshClient,
        private events: ClientEventInterface,
    ) { super() }

    static async connect(
        transport: SshTransport,
        serverKeyCallback: (key: SshPublicKey) => Promise<boolean>,
        config?: Config,
    ): Promise<SSHClient> {
        const eventInterface = new ClientEventInterface()
        const russhClient = await russh.connect(
            transport,
            config?.preferred?.ciphers,
            config?.preferred?.kex,
            config?.preferred?.key,
            config?.preferred?.mac,
            config?.preferred?.compression,
            config?.connectionTimeoutSeconds,
            config?.keepaliveIntervalSeconds,
            config?.keepaliveCountMax ?? 3,
            (_, k) => serverKeyCallback(k),
            eventInterface.dataCallback,
            eventInterface.extendedDataCallback,
            eventInterface.eofCallback,
            eventInterface.closeCallback,
            eventInterface.disconnectCallback,
            eventInterface.x11ChannelOpenCallback,
            eventInterface.tcpChannelOpenCallback,
            eventInterface.agentChannelOpenCallback,
            eventInterface.bannerCallback,
        )

        eventInterface.disconnect$.subscribe(() => {
            setTimeout(() => eventInterface.complete())
        })

        return new SSHClient(russhClient, eventInterface)
    }

    protected override destruct(): void {
        super.destruct()
    }

    async authenticateNone(username: string): Promise<AuthenticatedSSHClient | AuthFailure> {
        this.assertNotDestructed()
        const result = await this.client.authenticateNone(username)
        if (result.success) {
            return this.intoAuthenticated()
        }
        return result
    }

    async authenticateWithPassword(username: string, password: string): Promise<AuthenticatedSSHClient | AuthFailure> {
        this.assertNotDestructed()
        const result = await this.client.authenticatePassword(username, password)
        if (result.success) {
            return this.intoAuthenticated()
        }
        return result
    }

    private _hashAlg (hashAlgorithm: 'sha1' | 'sha256' | 'sha512' | null): HashAlgorithm | null {
        return hashAlgorithm ? {
            sha1: HashAlgorithm.Sha1,
            sha256: HashAlgorithm.Sha256,
            sha512: HashAlgorithm.Sha512,
        }[hashAlgorithm] : null
    }

    async authenticateWithKeyPair(username: string, keyPair: KeyPair, hashAlgorithm: 'sha1' | 'sha256' | 'sha512' | null): Promise<AuthenticatedSSHClient | AuthFailure> {
        this.assertNotDestructed()
        const result = await this.client.authenticatePublickey(username, keyPair['inner'], this._hashAlg(hashAlgorithm))
        if (result.success) {
            return this.intoAuthenticated()
        }
        return result
    }

    /**
     * Authenticate with a FIDO/U2F security key, without an SSH agent.
     * `sign` receives what the authenticator must sign (rpId = `request.application`,
     * clientDataHash = `request.clientDataHash`, allow list = `request.keyHandle`)
     * and returns the assertion.
     *
     * Whatever `sign` throws or rejects with is rethrown here unchanged (the same object).
     * Other failures reject with an `Error` whose message is `SkAuth(<kind>): <details>`:
     * `Timeout` and `Cancelled` (see below), `InvalidAssertion` (`authFlags` or `counter`
     * is not an integer in range), `AuthFlagsMissing`, `InvalidSignature` and
     * `VerificationFailed` (the assertion is checked before it is sent), and `Disconnected`.
     * In all these cases the attempt is abandoned and the client stays usable.
     *
     * `sign` is waited for until it settles, `options.signal` is aborted,
     * `options.signTimeoutMs` has elapsed, or `disconnect()` is called (`SkAuth(Cancelled)`).
     */
    async authenticateWithSecurityKey(
        username: string,
        key: SecurityKey,
        sign: SecurityKeySignCallback,
        options?: SecurityKeyAuthOptions,
    ): Promise<AuthenticatedSSHClient | AuthFailure> {
        this.assertNotDestructed()
        const signal = options?.signal
        // What `sign` failed with. It is kept on this side and rethrown as it is, instead
        // of going through the native code, which could only give back a copy of it.
        let failure: { error: unknown } | undefined
        const callback = async (error: Error | null, request: SkSignRequest): Promise<SkAssertion | null> => {
            try {
                if (error) {
                    throw error
                }
                if (signal?.aborted) {
                    throw signal.reason
                }
                // In the `try`, as `sign` may also throw before it returns a promise
                return await abortable(sign(request), signal)
            } catch (e) {
                failure ??= { error: e }
                return null
            }
        }
        let result
        try {
            result = await this.client.authenticatePublickeyWithSigner(
                username,
                key['inner'],
                callback,
                options?.signTimeoutMs,
            )
        } catch (e) {
            throw failure ? failure.error : e
        }
        if (result.success) {
            return this.intoAuthenticated()
        }
        return result
    }

    async startKeyboardInteractiveAuthentication(username: string): Promise<KeyboardInteractiveAuthenticationState> {
        this.assertNotDestructed()
        return await this.client.startKeyboardInteractiveAuthentication(username) as KeyboardInteractiveAuthenticationState
    }

    async continueKeyboardInteractiveAuthentication(responses: string[]): Promise<AuthenticatedSSHClient | KeyboardInteractiveAuthenticationState> {
        this.assertNotDestructed()
        const result = await this.client.respondToKeyboardInteractiveAuthentication(responses)
        if (result.state === 'success') {
            return this.intoAuthenticated()
        }
        return result as KeyboardInteractiveAuthenticationState
    }

    async authenticateWithAgent(
        username: string,
        connection: AgentConnectionSpec,
    ): Promise<AuthenticatedSSHClient | AuthFailure> {
        this.assertNotDestructed()
        const result = await this.client.authenticateAgent(
            username,
            makeRusshAgentConnection(connection),
            null,
        )
        if (result.success) {
            return this.intoAuthenticated()
        }
        return result
    }

    /**
     * Authenticate using SSH agent with a specific public key identity.
     * This is useful when you have multiple keys in the agent and want to use a specific one,
     * avoiding the server's authentication attempt limit.
     * @param username SSH username
     * @param connection Agent connection specification
     * @param publicKey The specific public key to use for authentication
     */
    async authenticateWithAgentIdentity(
        username: string,
        connection: AgentConnectionSpec,
        publicKey: SshPublicKey,
    ): Promise<AuthenticatedSSHClient | AuthFailure> {
        this.assertNotDestructed()
        const result = await this.client.authenticateAgent(
            username,
            makeRusshAgentConnection(connection),
            publicKey,
        )
        if (result.success) {
            return this.intoAuthenticated()
        }
        return result
    }

    async disconnect(): Promise<void> {
        this.destruct()
        await this.client.disconnect()
    }

    private intoAuthenticated(): AuthenticatedSSHClient {
        this.destruct()
        return new AuthenticatedSSHClient(this.client, this.events)
    }
}

export class AuthenticatedSSHClient extends Destructible {
    readonly disconnect$: Observable<void> = this.events.disconnect$
    readonly x11ChannelOpen$: Observable<X11ChannelOpenEvent> =
        this.events.x11ChannelOpen$.pipe(map(([ch, address, port]) => ({
            channel: new NewChannel(ch),
            clientAddress: address,
            clientPort: port,
        })))

    readonly tcpChannelOpen$: Observable<TCPChannelOpenEvent> = this.events.tcpChannelOpen$.pipe(map(([
        ch,
        targetAddress,
        targetPort,
        clientAddress,
        clientPort,
    ]) => ({
        channel: new NewChannel(ch),
        targetAddress,
        targetPort,
        clientAddress,
        clientPort,
    })))

    readonly agentChannelOpen$: Observable<NewChannel> = this.events.agentChannelOpen$.pipe(map(([ch]) => new NewChannel(ch)))

    constructor(
        private client: SshClient,
        private events: ClientEventInterface,
    ) { super() }

    async openSessionChannel(): Promise<NewChannel> {
        return await new NewChannel(await this.client.channelOpenSession())
    }

    async openTCPForwardChannel(options: {
        addressToConnectTo: string,
        portToConnectTo: number,
        originatorAddress: string,
        originatorPort: number,
    }): Promise<NewChannel> {
        return new NewChannel(await this.client.channelOpenDirectTcpip(
            options.addressToConnectTo,
            options.portToConnectTo,
            options.originatorAddress,
            options.originatorPort,
        ))
    }

    async forwardTCPPort(
        addressToBind: string,
        portToBind: number,
    ): Promise<number> {
        return await this.client.tcpipForward(
            addressToBind,
            portToBind,
        )
    }

    async stopForwardingTCPPort(
        addressToBind: string,
        portToBind: number,
    ): Promise<void> {
        await this.client.cancelTcpipForward(
            addressToBind,
            portToBind,
        )
    }

    async disconnect(): Promise<void> {
        this.destruct()
        await this.client.disconnect()
    }

    async activateChannel (ch: NewChannel): Promise<Channel> {
        let channel = await ch.take().activate()
        return this.wrapChannel(channel)
    }

    async activateSFTP (ch: NewChannel): Promise<SFTP> {
        let channel = await ch.take().activateSftp()
        return new SFTP(channel, this.events)
    }

    private async wrapChannel(channel: SshChannel): Promise<Channel> {
        let id = await channel.id()
        return new Channel(id, channel, this.events)
    }
}

export {
    KeyboardInteractiveAuthenticationPrompt,
    SshPublicKey,
    SshTransport,
    SshChannel,
    NewSshChannel,
    SftpFileType as SFTPFileType,
    supportedCiphers as getSupportedCiphers,
    supportedKexAlgorithms as getSupportedKexAlgorithms,
    supportedMacs as getSupportedMACs,
    supportedCompressionAlgorithms as getSupportedCompressionAlgorithms,
    supportedKeyTypes as getSupportedKeyTypes,
    OPEN_APPEND, OPEN_CREATE, OPEN_READ, OPEN_TRUNCATE, OPEN_WRITE,
    SftpFile as SFTPFile,
    isPageantRunning,
    HashAlgorithm,
    parsePublicKey,
    SkSignRequest,
    SkAssertion,
} from './native'
export {
    SFTP, SFTPDirectoryEntry, SFTPMetadata,
} from './sftp'
export { AgentConnectionSpec, SSHAgentStream } from './agent'
export { Channel, NewChannel }
