import {requireCleanDocument, type DocumentFileScanner} from './document-file-scanner.js'
import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'

export type LinkedDocumentSource = Readonly<{tenantId: string; organizationReference: string}>
export type LinkedDocumentBindingScope = LinkedDocumentSource & Readonly<{section?: string}>
type Original = Awaited<ReturnType<ConfidentialArtifactRepository['get']>>
type ProviderDocumentReference = Readonly<{providerReference: string; documentReference: string}>
type RegisterLinkedDocument = ProviderDocumentReference & Readonly<{artifactId: string}>
type RegisteredLinkedDocument = Readonly<Omit<Original, 'bytes'> & {artifactId: string}>
type ValidateLinkedOriginal = (original: Readonly<Original & {artifactId: string}>) => void | Promise<void>
export type LinkedDocumentBinding = Readonly<RegisterLinkedDocument & RegisteredLinkedDocument>

export interface LinkedDocumentRepository {
  get(source: LinkedDocumentBindingScope, artifactId: string): Promise<LinkedDocumentBinding | undefined>
  /** Atomically create an immutable association or recognize an exact replay. */
  bind(source: LinkedDocumentBindingScope, binding: LinkedDocumentBinding): Promise<boolean>
}

export class InMemoryLinkedDocumentRepository implements LinkedDocumentRepository {
  readonly #bindings = new Map<string, LinkedDocumentBinding>()

  async get(source: LinkedDocumentBindingScope, artifactId: string): Promise<LinkedDocumentBinding | undefined> {
    return this.#bindings.get(bindingKey(source, artifactId))
  }

  async bind(source: LinkedDocumentBindingScope, binding: LinkedDocumentBinding): Promise<boolean> {
    const key = bindingKey(source, binding.artifactId)
    const existing = this.#bindings.get(key)
    if (existing) return sameLinkedDocumentBinding(existing, binding)
    this.#bindings.set(key, Object.freeze({...binding}))
    return true
  }
}

function bindingKey(source: LinkedDocumentBindingScope, artifactId: string): string {
  return JSON.stringify([source.tenantId, source.organizationReference, source.section ?? null, artifactId])
}

export function sameLinkedDocumentBinding(first: LinkedDocumentBinding, second: LinkedDocumentBinding): boolean {
  return first.artifactId === second.artifactId && first.providerReference === second.providerReference
    && first.documentReference === second.documentReference && first.mediaType === second.mediaType
    && first.fileName === second.fileName
}

export class LinkedDocumentError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid linked document request.',
      forbidden: 'Linked document registration is not authorized.',
      unavailable: 'Linked document unavailable.',
      conflict: 'The original already has a different linked document binding.',
    }[code])
  }
}

export type LinkedDocumentProvider = Readonly<{
  /** Governed deployments supply a fresh opaque value whenever this authorization is replaced. */
  authorizationRevision?: string
  read(documentReference: string): Promise<Original>
}>

type LinkedDocumentDependencies = Readonly<{
  repository: LinkedDocumentRepository
  scan?: DocumentFileScanner
  /** Resolve current authority for this source, section and exact provider document reference. */
  resolveProvider(source: LinkedDocumentSource, providerReference: string, section: string | undefined,
    documentReference: string): Promise<LinkedDocumentProvider | undefined>
}>

const providerReferenceShape = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const scopeReferenceShape = /^[^\s\p{Cc}]{1,256}$/u
const mediaTypeShape = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/u
const safeFileName = /^[A-Za-z0-9_(). -]{1,160}$/u
export const maximumLinkedDocumentBytes = 8 * 1024 * 1024

export class LinkedDocumentManager {
  constructor(private readonly dependencies: LinkedDocumentDependencies) {}

  withFileScan(scan: DocumentFileScanner): LinkedDocumentManager {
    return new LinkedDocumentManager({...this.dependencies, scan})
  }

  async register(actor: WorkforceActor, command: RegisterLinkedDocument, validate?: ValidateLinkedOriginal): Promise<RegisteredLinkedDocument> {
    if (typeof command.artifactId !== 'string' || command.artifactId.length > 80) throw new LinkedDocumentError('invalid')
    try {
      assertSha3_384EvidenceContentId(command.artifactId)
    } catch {
      throw new LinkedDocumentError('invalid')
    }
    return this.#register(actor, command, command.artifactId, validate)
  }

  /** Capture the version currently returned by a governed connection. */
  registerFromProvider(actor: WorkforceActor, reference: ProviderDocumentReference,
    validate?: ValidateLinkedOriginal): Promise<RegisteredLinkedDocument> {
    return this.#register(actor, reference, undefined, validate)
  }

  registerInSection(actor: WorkforceActor, reference: ProviderDocumentReference, section: string,
    validate: (receipt: RegisteredLinkedDocument) => void | Promise<void>,
    expectedId?: string,
  ): Promise<RegisteredLinkedDocument> {
    return this.#register(actor, reference, expectedId, validate, section)
  }

  previewInSection(actor: WorkforceActor, reference: ProviderDocumentReference,
    section: string): Promise<RegisteredLinkedDocument> {
    return this.previewRegistration(actor, reference, undefined, section)
  }

  async previewRegistration(actor: WorkforceActor, reference: ProviderDocumentReference,
    validate?: ValidateLinkedOriginal, section?: string): Promise<RegisteredLinkedDocument> {
    const source = this.#registrationSource(actor, reference)
    const original = await this.#recover(source, reference, undefined, section)
    await validate?.(original)
    const {artifactId, mediaType, fileName} = original
    return {artifactId, mediaType, fileName}
  }

  confirmInSection(actor: WorkforceActor, reference: ProviderDocumentReference,
    section: string, artifactId: string): Promise<RegisteredLinkedDocument> {
    return this.confirmRegistration(actor, reference, artifactId, section)
  }

  async confirmRegistration(actor: WorkforceActor, reference: ProviderDocumentReference,
    artifactId: string, section?: string): Promise<RegisteredLinkedDocument> {
    const source = this.#registrationSource(actor, reference)
    const binding = await this.dependencies.repository.get({...source, section}, artifactId)
    if (!binding || binding.providerReference !== reference.providerReference || binding.documentReference !== reference.documentReference) {
      throw new LinkedDocumentError('unavailable')
    }
    const original = await this.#recover(source, reference, artifactId, section)
    if (original.mediaType !== binding.mediaType) throw new LinkedDocumentError('unavailable')
    return {artifactId, mediaType: binding.mediaType, fileName: binding.fileName}
  }

  #registrationSource(actor: WorkforceActor, reference: ProviderDocumentReference): LinkedDocumentSource {
    if (!actor.active || !actor.groupReferences.length || !actor.capabilities.includes('linked-document:register')
      || typeof actor.tenantId !== 'string' || !scopeReferenceShape.test(actor.tenantId)
      || typeof actor.organizationReference !== 'string' || !scopeReferenceShape.test(actor.organizationReference)) {
      throw new LinkedDocumentError('forbidden')
    }
    const {providerReference, documentReference} = reference
    if (typeof providerReference !== 'string' || !providerReferenceShape.test(providerReference)
      || typeof documentReference !== 'string' || !providerReferenceShape.test(documentReference)) {
      throw new LinkedDocumentError('invalid')
    }

    return {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
  }

  async #register(
    actor: WorkforceActor, reference: ProviderDocumentReference, expectedId?: string,
    validate?: ValidateLinkedOriginal, section?: string,
  ): Promise<RegisteredLinkedDocument> {
    const source = this.#registrationSource(actor, reference)
    const candidate = {providerReference: reference.providerReference, documentReference: reference.documentReference}
    const original = await this.#recover(source, candidate, expectedId, section)
    if (validate) await validate(original)
    const {artifactId, mediaType, fileName} = original
    const receipt = Object.freeze({artifactId, mediaType, fileName})
    const bindingScope = section ? {...source, section} : source
    if (!await this.dependencies.repository.bind(bindingScope, {...candidate, ...receipt})) {
      throw new LinkedDocumentError('conflict')
    }
    return receipt
  }

  /** Returns undefined only when no governed link is registered for this source and content identifier. */
  async read(source: LinkedDocumentSource, artifactId: string, section?: string): Promise<Original | undefined> {
    const binding = await this.dependencies.repository.get({...source, section}, artifactId)
    if (!binding) return undefined
    const current = await this.#recover(source, binding, artifactId, section)
    if (current.mediaType !== binding.mediaType) throw new LinkedDocumentError('unavailable')
    return Object.freeze({bytes: current.bytes, mediaType: current.mediaType, fileName: binding.fileName})
  }

  async #recover(
    source: LinkedDocumentSource, candidate: ProviderDocumentReference, expectedId?: string, section?: string,
  ): Promise<Original & {artifactId: string}> {
    try {
      const resolveProvider = () => this.dependencies.resolveProvider(
        source, candidate.providerReference, section, candidate.documentReference,
      )
      const provider = await resolveProvider()
      if (!provider) throw new LinkedDocumentError('unavailable')
      const revision = provider.authorizationRevision
      if (revision !== undefined && (typeof revision !== 'string' || !scopeReferenceShape.test(revision))) {
        throw new LinkedDocumentError('unavailable')
      }
      const original = await provider.read(candidate.documentReference)
      if (!(original.bytes instanceof Uint8Array) || !original.bytes.byteLength
        || original.bytes.byteLength > maximumLinkedDocumentBytes || !mediaTypeShape.test(original.mediaType)
        || !safeFileName.test(original.fileName) || !original.fileName.trim()) throw new LinkedDocumentError('unavailable')
      const bytes = new Uint8Array(original.bytes)
      const computed = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
      if (expectedId !== undefined && computed !== expectedId) throw new LinkedDocumentError('unavailable')
      if (this.dependencies.scan) await requireCleanDocument(this.dependencies.scan, bytes)
      const current = await resolveProvider()
      if (!current || current.authorizationRevision !== revision) throw new LinkedDocumentError('unavailable')
      return Object.freeze({artifactId: computed, bytes, mediaType: original.mediaType, fileName: original.fileName})
    } catch {
      // Provider failures and mismatched versions share one safe response.
      throw new LinkedDocumentError('unavailable')
    }
  }
}

type HttpLinkedDocumentProviderConfig = Readonly<{
  endpoint: string
  resolveBearer(): Promise<string>
  maxBytes?: number
  timeoutMs?: number
  /** Intended only for a test fixture using an explicitly selected loopback address. */
  allowLoopbackTest?: boolean
}>

/** Build an adapter for a configured provider document API. Only opaque document references reach the adapter. */
export function createHttpLinkedDocumentProvider(config: HttpLinkedDocumentProviderConfig): Pick<LinkedDocumentProvider, 'read'> {
  return createHttpDocumentReader(config)
}

type QuickBooksInvoicePdfProviderConfig = Pick<HttpLinkedDocumentProviderConfig, 'resolveBearer' | 'maxBytes' | 'timeoutMs'> & Readonly<{
  environment: 'sandbox' | 'production'
  /** Selected by the approved provider installation. */
  realmId: string
  /** Allows a fixture only on an explicit loopback origin in sandbox mode. */
  loopbackTestOrigin?: string
}>

/** Reads the PDF for one admitted QuickBooks company using its server-owned OAuth credential. */
export function createQuickBooksInvoicePdfProvider(config: QuickBooksInvoicePdfProviderConfig): Pick<LinkedDocumentProvider, 'read'> {
  const {environment, realmId, loopbackTestOrigin} = config
  if ((environment !== 'sandbox' && environment !== 'production') || !quickBooksId(realmId)) {
    throw new TypeError('A configured QuickBooks environment and company ID are required.')
  }
  let origin = environment === 'sandbox' ? 'https://sandbox-quickbooks.api.intuit.com' : 'https://quickbooks.api.intuit.com'
  if (loopbackTestOrigin !== undefined) {
    const testOrigin = new URL(loopbackTestOrigin)
    if (environment !== 'sandbox' || testOrigin.protocol !== 'http:'
      || !['127.0.0.1', '[::1]'].includes(testOrigin.hostname) || testOrigin.href !== testOrigin.origin + '/') {
      throw new TypeError('The QuickBooks fixture requires a loopback sandbox origin.')
    }
    origin = testOrigin.origin
  }
  return createHttpDocumentReader({...config, endpoint: origin + '/v3/company/' + realmId + '/invoice/',
    allowLoopbackTest: loopbackTestOrigin !== undefined}, true)
}

function quickBooksId(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9]{1,32}$/u.test(value)
}

function createHttpDocumentReader(config: HttpLinkedDocumentProviderConfig, quickBooksPdf = false): Pick<LinkedDocumentProvider, 'read'> {
  const endpoint = new URL(config.endpoint)
  const loopback = config.allowLoopbackTest && endpoint.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(endpoint.hostname)
  if ((endpoint.protocol !== 'https:' && !loopback) || endpoint.username || endpoint.password
    || endpoint.search || endpoint.hash || !endpoint.pathname.endsWith('/')) {
    throw new TypeError('A configured HTTPS document collection endpoint is required.')
  }
  const maxBytes = config.maxBytes ?? maximumLinkedDocumentBytes
  const timeoutMs = config.timeoutMs ?? 8000
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > maximumLinkedDocumentBytes
    || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) {
    throw new TypeError('Linked document provider limits are invalid.')
  }
  const resolveBearer = config.resolveBearer
  return Object.freeze({
    async read(documentReference: string): Promise<Original> {
      if (quickBooksPdf ? !quickBooksId(documentReference) : typeof documentReference !== 'string' || !providerReferenceShape.test(documentReference)) {
        throw new LinkedDocumentError('invalid')
      }
      const token = await resolveBearer()
      if (typeof token !== 'string' || !/^[!-~]+$/u.test(token)) throw new LinkedDocumentError('unavailable')
      const path = encodeURIComponent(documentReference) + (quickBooksPdf ? '/pdf' : '')
      const response = await fetch(new URL(path, endpoint), {
        method: 'GET',
        headers: {authorization: `Bearer ${token}`, ...(quickBooksPdf ? {accept: 'application/pdf'} : {})},
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      })
      const mediaType = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() ?? ''
      const declaredLength = Number(response.headers.get('content-length'))
      if (response.status !== 200 || !response.body || declaredLength > maxBytes || !mediaTypeShape.test(mediaType)
        || (quickBooksPdf && mediaType !== 'application/pdf')) {
        await response.body?.cancel().catch(() => undefined)
        throw new LinkedDocumentError('unavailable')
      }
      const chunks: Uint8Array[] = []
      const reader = response.body.getReader()
      let received = 0
      try {
        while (true) {
          const chunk = await reader.read()
          if (chunk.done) break
          received += chunk.value.byteLength
          if (received > maxBytes) throw new LinkedDocumentError('unavailable')
          chunks.push(chunk.value)
        }
      } catch (error) {
        await reader.cancel().catch(() => undefined)
        throw error
      } finally {
        reader.releaseLock()
      }
      if (!received) throw new LinkedDocumentError('unavailable')
      const extension = mediaType === 'application/pdf' ? '.pdf' : mediaType === 'application/xml' || mediaType === 'text/xml' ? '.xml' : ''
      const fileName = documentReference.replaceAll(':', '_') + extension
      const bytes = Buffer.concat(chunks, received)
      if (quickBooksPdf && bytes.subarray(0, 5).toString('ascii') !== '%PDF-') throw new LinkedDocumentError('unavailable')
      return Object.freeze({bytes, mediaType, fileName})
    },
  })
}
