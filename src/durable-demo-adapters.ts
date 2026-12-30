import {createHash, randomUUID} from 'node:crypto'

import type {
  ControllerAdministrationStore,
  ControllerWorkspacePersistenceState,
} from './controller-administration.js'
import type {
  AddressedReference,
  AddressedReferenceIndex,
  ConfidentialEvidenceVault,
  IdentityEvidenceAnchor,
  IdentityEvidenceLedger,
  QualificationAnchor,
  QualificationLedger,
} from './index.js'
import type {GatewayObjectBackend, NamespacedGatewayDocumentStore} from './demo-persistence.js'

import {assertQualificationDecision} from './qualification-lifecycle.js'

function key(...parts: string[]): string {
  return Buffer.from(parts.join('\u0000')).toString('base64url')
}

function transactionId(kind: string): string {
  return `tx:${kind}:${randomUUID()}`
}

type AdapterDelayOptions = Readonly<{
  operationDelayMs?: number
  wait?: (milliseconds: number) => Promise<void>
}>

function adapterDelay(options: AdapterDelayOptions): () => Promise<void> {
  const milliseconds = options.operationDelayMs ?? 0
  if (!Number.isSafeInteger(milliseconds) || milliseconds < 0) {
    throw new Error('operationDelayMs must be a non-negative safe integer.')
  }
  const wait = options.wait ?? (value => new Promise(resolve => setTimeout(resolve, value)))
  return milliseconds ? () => wait(milliseconds) : async () => undefined
}

export class GatewayDocumentQualificationLedger implements QualificationLedger {
  readonly #delay: () => Promise<void>

  constructor(
    private readonly documents: NamespacedGatewayDocumentStore,
    options: AdapterDelayOptions = {},
  ) {
    this.#delay = adapterDelay(options)
  }

  async create(channel: string, anchor: QualificationAnchor) {
    await this.#delay()
    await this.documents.create('qualification_anchors', key(channel, anchor.evidenceId), {channel, anchor})
    return {transactionId: transactionId('demo'), anchor: structuredClone(anchor)}
  }

  async update(
    channel: string,
    evidenceId: string,
    update: Pick<QualificationAnchor, 'status' | 'updatedAt' | 'issuerProofReference'>,
  ) {
    await this.#delay()
    type StoredQualification = {channel: string; anchor: QualificationAnchor}
    const {anchor} = await this.documents.update<StoredQualification>(
      'qualification_anchors', key(channel, evidenceId), current => {
        if (!current) throw new Error('Evidence was not found on the derived channel.')
        assertQualificationDecision(current.anchor.status, update.status)
        return {channel, anchor: {...current.anchor, ...update}}
      },
    )
    return {transactionId: transactionId('demo'), anchor}
  }

  async read(channel: string, evidenceId: string): Promise<QualificationAnchor | undefined> {
    await this.#delay()
    const stored = await this.documents.read('qualification_anchors', key(channel, evidenceId)) as {anchor: QualificationAnchor} | undefined
    return stored ? structuredClone(stored.anchor) : undefined
  }
}

export class GatewayDocumentIdentityEvidenceLedger implements IdentityEvidenceLedger {
  readonly #delay: () => Promise<void>

  constructor(
    private readonly documents: NamespacedGatewayDocumentStore,
    options: AdapterDelayOptions = {},
  ) {
    this.#delay = adapterDelay(options)
  }

  async create(channel: 'identity-global', anchor: IdentityEvidenceAnchor) {
    await this.#delay()
    await this.documents.create('identity_anchors', key(channel, anchor.evidenceId), {channel, anchor})
    return {transactionId: transactionId('identity-demo'), anchor: structuredClone(anchor)}
  }

  async read(channel: 'identity-global', evidenceId: string): Promise<IdentityEvidenceAnchor | undefined> {
    await this.#delay()
    const stored = await this.documents.read('identity_anchors', key(channel, evidenceId)) as {anchor: IdentityEvidenceAnchor} | undefined
    return stored ? structuredClone(stored.anchor) : undefined
  }
}

type StoredAddressedReference = Readonly<{
  reference: AddressedReference
  routing: Readonly<{channel: string}>
}>

export class GatewayDocumentAddressedReferenceIndex implements AddressedReferenceIndex {
  constructor(private readonly documents: NamespacedGatewayDocumentStore) {}

  async put(reference: AddressedReference, routing: {channel: string}): Promise<void> {
    await this.documents.create('addressed_references', key(reference.evidenceLocator), {reference, routing})
  }

  async update(reference: AddressedReference): Promise<void> {
    const id = key(reference.evidenceLocator)
    const stored = await this.documents.read('addressed_references', id) as StoredAddressedReference | undefined
    if (!stored) throw new Error('Addressed reference was not found.')
    await this.documents.write('addressed_references', id, {reference, routing: stored.routing})
  }

  async listForDestination(destinationOrganizationReference: string): Promise<readonly AddressedReference[]> {
    const entries = await this.documents.list('addressed_references')
    return entries
      .map(entry => entry.value as StoredAddressedReference)
      .filter(entry => entry.reference.destinationOrganizationReference === destinationOrganizationReference)
      .map(entry => structuredClone(entry.reference))
  }

  async findByEvidenceLocator(evidenceLocator: string): Promise<AddressedReference | undefined> {
    const stored = await this.documents.read('addressed_references', key(evidenceLocator)) as StoredAddressedReference | undefined
    return stored ? structuredClone(stored.reference) : undefined
  }

  async routingFor(evidenceLocator: string): Promise<{channel: string} | undefined> {
    const stored = await this.documents.read('addressed_references', key(evidenceLocator)) as StoredAddressedReference | undefined
    return stored ? structuredClone(stored.routing) : undefined
  }
}

export class GatewayDocumentConfidentialEvidenceVault implements ConfidentialEvidenceVault {
  constructor(
    private readonly documents: NamespacedGatewayDocumentStore,
    private readonly wallet: Readonly<{
      protectArtifact(owner: string, bytes: Uint8Array): Promise<string>
      unprotectArtifact(owner: string, sealed: string): Promise<Uint8Array>
    }>,
    private readonly walletOwner: string,
  ) {}

  async put(evidenceId: string, confidentialClaims: Readonly<Record<string, unknown>>): Promise<void> {
    const sealedClaims = await this.wallet.protectArtifact(
      this.walletOwner,
      Buffer.from(JSON.stringify(confidentialClaims), 'utf8'),
    )
    await this.documents.create('confidential_evidence', key(evidenceId), {sealedClaims})
  }

  async get(evidenceId: string): Promise<Readonly<Record<string, unknown>> | undefined> {
    const stored = await this.documents.read('confidential_evidence', key(evidenceId)) as {sealedClaims?: string} | undefined
    if (!stored?.sealedClaims) return undefined
    const bytes = await this.wallet.unprotectArtifact(this.walletOwner, stored.sealedClaims)
    const parsed: unknown = JSON.parse(Buffer.from(bytes).toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Confidential evidence payload is not a claims object.')
    }
    return Object.freeze(structuredClone(parsed as Record<string, unknown>))
  }

  async has(evidenceId: string): Promise<boolean> {
    return Boolean(await this.documents.read('confidential_evidence', key(evidenceId)))
  }
}

export class GatewayDocumentControllerAdministrationStore implements ControllerAdministrationStore {
  constructor(private readonly documents: NamespacedGatewayDocumentStore) {}

  async read(organizationReference: string): Promise<ControllerWorkspacePersistenceState | undefined> {
    const value = await this.documents.read('controller_workspaces', key(organizationReference))
    return value ? structuredClone(value as ControllerWorkspacePersistenceState) : undefined
  }

  write(organizationReference: string, state: ControllerWorkspacePersistenceState): Promise<void> {
    return this.documents.write('controller_workspaces', key(organizationReference), state)
  }
}

const sealedObjectChunkBytes = 512 * 1024
const maximumChunkedObjectBytes = 6 * 1024 * 1024

type ChunkedSealedObject = Readonly<{format: 'chunks-v1'; byteCount: number; digest: string}>

export class GatewayDocumentObjectBackend implements GatewayObjectBackend {
  constructor(private readonly documents: Pick<NamespacedGatewayDocumentStore, 'create' | 'createBatch' | 'read'>) {}

  async put(name: string, value: string): Promise<void> {
    const id = key(name)
    const bytes = Buffer.from(value)
    if (bytes.length <= sealedObjectChunkBytes) return this.documents.create('sealed_objects', id, {value})
    if (bytes.length > maximumChunkedObjectBytes) throw new Error('Sealed object exceeds the storage limit.')

    const manifest: ChunkedSealedObject = {
      format: 'chunks-v1', byteCount: bytes.length, digest: createHash('sha256').update(bytes).digest('hex'),
    }
    const batch: Array<{collection: string; id: string; value: object}> = [{collection: 'sealed_objects', id, value: manifest}]
    for (let start = 0; start < bytes.length; start += sealedObjectChunkBytes) {
      const encoded = bytes.subarray(start, start + sealedObjectChunkBytes).toString('base64')
      batch.push({collection: 'sealed_object_chunks', id: key(id, String(start)), value: {encoded}})
    }
    await this.documents.createBatch(batch)
  }

  async get(name: string): Promise<string | undefined> {
    const id = key(name)
    const stored = await this.documents.read('sealed_objects', id) as {value: string} | ChunkedSealedObject | undefined
    if (!stored) return undefined
    if ('value' in stored && typeof stored.value === 'string') return stored.value
    if (!('format' in stored) || stored.format !== 'chunks-v1' || !Number.isSafeInteger(stored.byteCount)
      || stored.byteCount <= sealedObjectChunkBytes || stored.byteCount > maximumChunkedObjectBytes
      || typeof stored.digest !== 'string' || !/^[a-f0-9]{64}$/u.test(stored.digest)) {
      throw new Error('Invalid sealed object metadata.')
    }

    const {byteCount, digest} = stored
    const count = Math.ceil(byteCount / sealedObjectChunkBytes)
    const chunks = await Promise.all(Array.from({length: count}, async (_, index) => {
      const start = index * sealedObjectChunkBytes
      const part = await this.documents.read('sealed_object_chunks', key(id, String(start))) as {encoded?: unknown} | undefined
      const length = Math.min(sealedObjectChunkBytes, byteCount - start)
      if (typeof part?.encoded !== 'string' || part.encoded.length !== 4 * Math.ceil(length / 3)) {
        throw new Error('Invalid sealed object part.')
      }
      const decoded = Buffer.from(part.encoded, 'base64')
      if (decoded.length !== length || decoded.toString('base64') !== part.encoded) throw new Error('Invalid sealed object part.')
      return decoded
    }))
    const bytes = Buffer.concat(chunks, byteCount)
    if (createHash('sha256').update(bytes).digest('hex') !== digest) throw new Error('Invalid sealed object digest.')
    return new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes)
  }
}
