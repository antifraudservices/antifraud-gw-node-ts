import { createHash } from 'node:crypto'
import type {ConfidentialArtifactRepository} from './index.js'

export type GatewayPersistenceEnvironment = 'demo' | 'test-network' | 'production'
export type DocumentIndexProfile = 'personal' | 'professional'
const hostScopePattern = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u
const scopedVaultPrefix = /^(?:dev|staging|prod)_(?:test|test-network|network)_[a-z0-9]+(?:-[a-z0-9]+)*__$/u

export function isScopedVaultPrefix(value: string): boolean {
  return scopedVaultPrefix.test(value)
}

export type GatewayPersistenceProfile = Readonly<{
  environment: GatewayPersistenceEnvironment
  collectionPrefix: string
  vaultScope?: string
  documentIndexProfile?: DocumentIndexProfile
  documentFirestore?: Readonly<{projectId: string; databaseId: string}>
  enabled: boolean
  disposable: boolean
  retentionDays: number | null
}>

function demoRetentionDays(value: string | undefined): number {
  const retentionDays = Number.parseInt(value ?? '7', 10)
  if (!Number.isSafeInteger(retentionDays) || retentionDays < 1 || retentionDays > 90) {
    throw new Error('ANTIFRAUD_DEMO_RETENTION_DAYS must be an integer from 1 through 90.')
  }
  return retentionDays
}

export function resolveGatewayPersistenceProfile(
  environment: Readonly<Record<string, string | undefined>>,
): GatewayPersistenceProfile {
  const networkKind = environment.ANTIFRAUD_NETWORK_KIND ?? 'demo'
  const configuredProfile = environment.ANTIFRAUD_DOCUMENT_INDEX_PROFILE
  const documentIndexProfile = configuredProfile === 'personal' || configuredProfile === 'professional'
    ? configuredProfile : undefined
  if (configuredProfile !== undefined && (
    documentIndexProfile === undefined
    || environment.ANTIFRAUD_RUNTIME !== 'documents' || networkKind === 'demo' || networkKind === 'test'
  )) {
    throw new Error('Unsupported document index profile for the configured runtime.')
  }
  const projectId = environment.ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID
  const databaseId = environment.ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID
  let documentFirestore: GatewayPersistenceProfile['documentFirestore']
  if (projectId !== undefined || databaseId !== undefined) {
    if (!documentIndexProfile || !projectId || !databaseId || !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/u.test(projectId)
      || !/^[a-z][a-z0-9-]{2,61}[a-z0-9]$/u.test(databaseId)) {
      throw new Error('A named Firestore project and database are required for the configured document profile.')
    }
    documentFirestore = {projectId, databaseId}
  }
  const scope: Pick<GatewayPersistenceProfile, 'documentIndexProfile' | 'documentFirestore'> = {
    ...(documentIndexProfile ? {documentIndexProfile} : {}),
    ...(documentFirestore ? {documentFirestore} : {}),
  }
  if (environment.ANTIFRAUD_RUNTIME === 'documents') {
    const deployment = environment.DEPLOYMENT_ENV?.trim().toLowerCase() ?? ''
    const network = environment.NETWORK_MODE?.trim().toLowerCase() ?? ''
    const host = environment.HOST_STORAGE_SCOPE?.trim().toLowerCase() ?? ''
    const collectionPrefix = `${deployment}_${network}_${host}__`
    if (environment.STORAGE_LAYOUT?.trim().toLowerCase() !== 'scoped-v2'
      || !hostScopePattern.test(host) || !isScopedVaultPrefix(collectionPrefix)) {
      throw new Error('Document vault storage requires scoped-v2, DEPLOYMENT_ENV, NETWORK_MODE and HOST_STORAGE_SCOPE.')
    }
    const production = networkKind === 'production' || networkKind === 'network'
    if (!(networkKind === 'local-network' ? network === 'test' || network === 'test-network'
      : production ? network === 'network' : networkKind === 'test-network' && network === 'test-network')) {
      throw new Error('The document vault storage network must match the Gateway network.')
    }
    return {environment: production ? 'production' : 'test-network', collectionPrefix,
      vaultScope: `${deployment}_${network}_${host}`, ...scope,
      enabled: production ? environment.ANTIFRAUD_PRODUCTION_ENABLED === 'true' : environment.ANTIFRAUD_TEST_NETWORK_ENABLED === 'true',
      disposable: false, retentionDays: null}
  }
  if (networkKind === 'demo' || networkKind === 'test') {
    return {
      environment: 'demo', collectionPrefix: 'antifraud_demo_', enabled: true,
      disposable: true, retentionDays: demoRetentionDays(environment.ANTIFRAUD_DEMO_RETENTION_DAYS),
    }
  }
  if (networkKind === 'test-network' || networkKind === 'local-network') {
    return {
      environment: 'test-network',
      collectionPrefix: 'antifraud_test_network_',
      ...scope,
      enabled: environment.ANTIFRAUD_TEST_NETWORK_ENABLED === 'true',
      disposable: false,
      retentionDays: null,
    }
  }
  if (networkKind === 'network' || networkKind === 'production') {
    return {
      environment: 'production',
      collectionPrefix: 'antifraud_production_',
      ...scope,
      enabled: environment.ANTIFRAUD_PRODUCTION_ENABLED === 'true',
      disposable: false,
      retentionDays: null,
    }
  }
  throw new Error(`Unsupported server-owned persistence environment: ${networkKind}`)
}

type DocumentCreate = Readonly<{collection: string; id: string; value: object}>

export interface GatewayDocumentBackend {
  createBatch?(documents: readonly DocumentCreate[]): Promise<void>
  /** Returning the current value leaves the record untouched. */
  update?<T extends object>(collection: string, id: string, apply: (current: Readonly<T> | undefined) => T): Promise<T>
  create(collection: string, id: string, value: object): Promise<void>
  read(collection: string, id: string): Promise<object | undefined>
  list(collection: string): Promise<readonly Readonly<{id: string; value: object}>[]>
  write(collection: string, id: string, value: object): Promise<void>
  purgePrefix(prefix: string): Promise<number>
}

export class InMemoryGatewayDocumentBackend implements GatewayDocumentBackend {
  readonly #collections = new Map<string, Map<string, object>>()

  async createBatch(documents: readonly DocumentCreate[]): Promise<void> {
    const staged = new Map<string, DocumentCreate>()
    for (const document of documents) {
      const key = JSON.stringify([document.collection, document.id])
      if (staged.has(key) || this.#collections.get(document.collection)?.has(document.id)) {
        throw new Error('Document already exists.')
      }
      staged.set(key, {...document, value: structuredClone(document.value)})
    }
    for (const {collection, id, value} of staged.values()) this.#collection(collection).set(id, value)
  }

  async create(collection: string, id: string, value: object): Promise<void> {
    const target = this.#collection(collection)
    if (target.has(id)) throw new Error('Document already exists.')
    target.set(id, structuredClone(value))
  }

  async update<T extends object>(collection: string, id: string, apply: (current: Readonly<T> | undefined) => T): Promise<T> {
    const target = this.#collection(collection)
    const current = structuredClone(target.get(id) as T | undefined)
    const next = apply(current)
    if (next !== current) target.set(id, structuredClone(next))
    return next
  }

  async read(collection: string, id: string): Promise<object | undefined> {
    const value = this.#collections.get(collection)?.get(id)
    return value ? structuredClone(value) : undefined
  }

  async write(collection: string, id: string, value: object): Promise<void> {
    this.#collection(collection).set(id, structuredClone(value))
  }

  async list(collection: string): Promise<readonly Readonly<{id: string; value: object}>[]> {
    return [...(this.#collections.get(collection)?.entries() ?? [])]
      .map(([id, value]) => ({id, value: structuredClone(value)}))
  }

  async purgePrefix(prefix: string): Promise<number> {
    let deleted = 0
    for (const collection of [...this.#collections.keys()]) {
      if (!collection.startsWith(prefix)) continue
      deleted += this.#collections.get(collection)?.size ?? 0
      this.#collections.delete(collection)
    }
    return deleted
  }

  collectionNames(): string[] {
    return [...this.#collections.keys()].sort()
  }

  #collection(name: string): Map<string, object> {
    const existing = this.#collections.get(name)
    if (existing) return existing
    const created = new Map<string, object>()
    this.#collections.set(name, created)
    return created
  }
}

type FirestoreDocumentSnapshotLike = Readonly<{
  exists: boolean
  data(): object | undefined
}>

type FirestoreDocumentReferenceLike = Readonly<{
  create(value: object): Promise<unknown>
  get(): Promise<FirestoreDocumentSnapshotLike>
  set(value: object): Promise<unknown>
  delete(): Promise<unknown>
}>

type FirestoreQueryDocumentSnapshotLike = Readonly<{
  id: string
  data(): object
  ref: FirestoreDocumentReferenceLike
}>

type FirestoreCollectionReferenceLike = Readonly<{
  id: string
  doc(id: string): FirestoreDocumentReferenceLike
  get(): Promise<Readonly<{docs: readonly FirestoreQueryDocumentSnapshotLike[]}>>
}>

type FirestoreWriteBatchLike = Readonly<{
  create(reference: FirestoreDocumentReferenceLike, value: object): unknown
  commit(): Promise<unknown>
}>

type FirestoreTransactionLike = Readonly<{
  get(reference: FirestoreDocumentReferenceLike): Promise<FirestoreDocumentSnapshotLike>
  set(reference: FirestoreDocumentReferenceLike, value: object): unknown
}>

export type FirestoreGatewayClient = Readonly<{
  batch?(): FirestoreWriteBatchLike
  runTransaction?<T>(operation: (transaction: FirestoreTransactionLike) => Promise<T>): Promise<T>
  collection(name: string): FirestoreCollectionReferenceLike
  listCollections(): Promise<readonly FirestoreCollectionReferenceLike[]>
}>

export class FirestoreGatewayDocumentBackend implements GatewayDocumentBackend {
  constructor(private readonly firestore: FirestoreGatewayClient) {}

  async createBatch(documents: readonly DocumentCreate[]): Promise<void> {
    const batch = this.firestore.batch?.()
    if (!batch) throw new Error('Document storage requires atomic batch support.')
    for (const {collection, id, value} of documents) {
      batch.create(this.firestore.collection(collection).doc(id), structuredClone(value))
    }
    await batch.commit()
  }

  async create(collection: string, id: string, value: object): Promise<void> {
    try {
      await this.firestore.collection(collection).doc(id).create(structuredClone(value))
    } catch (error) {
      if ((error as {code?: number | string})?.code === 6
        || (error as {code?: number | string})?.code === 'already-exists') {
        throw new Error('Document already exists.')
      }
      throw error
    }
  }

  async update<T extends object>(collection: string, id: string, apply: (current: Readonly<T> | undefined) => T): Promise<T> {
    if (!this.firestore.runTransaction) throw new Error('Document storage requires transaction support.')
    const reference = this.firestore.collection(collection).doc(id)
    return this.firestore.runTransaction(async transaction => {
      const snapshot = await transaction.get(reference)
      const current = structuredClone(snapshot.exists ? snapshot.data() as T | undefined : undefined)
      const next = apply(current)
      if (next !== current) transaction.set(reference, structuredClone(next))
      return next
    })
  }

  async read(collection: string, id: string): Promise<object | undefined> {
    const snapshot = await this.firestore.collection(collection).doc(id).get()
    const value = snapshot.data()
    return snapshot.exists && value ? structuredClone(value) : undefined
  }

  async list(collection: string): Promise<readonly Readonly<{id: string; value: object}>[]> {
    const snapshot = await this.firestore.collection(collection).get()
    return snapshot.docs.map(document => ({id: document.id, value: structuredClone(document.data())}))
  }

  async write(collection: string, id: string, value: object): Promise<void> {
    await this.firestore.collection(collection).doc(id).set(structuredClone(value))
  }

  async purgePrefix(prefix: string): Promise<number> {
    let deleted = 0
    const collections = await this.firestore.listCollections()
    for (const collection of collections) {
      if (!collection.id.startsWith(prefix)) continue
      const snapshot = await collection.get()
      for (const document of snapshot.docs) {
        await document.ref.delete()
        deleted += 1
      }
    }
    return deleted
  }
}

export class NamespacedGatewayDocumentStore {
  constructor(
    readonly backend: GatewayDocumentBackend,
    readonly collectionPrefix: string,
  ) {
    if (!/^antifraud_(?:demo|test_network|production)_$/u.test(collectionPrefix) && !isScopedVaultPrefix(collectionPrefix)) {
      throw new Error('A governed Antifraud collection prefix is required.')
    }
  }

  createBatch(documents: readonly DocumentCreate[]): Promise<void> {
    if (!this.backend.createBatch) throw new Error('Document storage requires atomic batch support.')
    return this.backend.createBatch(documents.map(document => ({...document, collection: this.#collection(document.collection)})))
  }

  create(collection: string, id: string, value: object): Promise<void> {
    return this.backend.create(this.#collection(collection), id, value)
  }

  update<T extends object>(collection: string, id: string, apply: (current: Readonly<T> | undefined) => T): Promise<T> {
    if (!this.backend.update) throw new Error('Document storage requires transaction support.')
    return this.backend.update(this.#collection(collection), id, apply)
  }

  read(collection: string, id: string): Promise<object | undefined> {
    return this.backend.read(this.#collection(collection), id)
  }

  write(collection: string, id: string, value: object): Promise<void> {
    return this.backend.write(this.#collection(collection), id, value)
  }

  list(collection: string): Promise<readonly Readonly<{id: string; value: object}>[]> {
    return this.backend.list(this.#collection(collection))
  }

  purgeEnvironment(): Promise<number> {
    if (this.collectionPrefix !== 'antifraud_demo_') {
      throw new Error('Only the disposable Demo namespace may be purged through this operation.')
    }
    return this.backend.purgePrefix(this.collectionPrefix)
  }

  #collection(name: string): string {
    if (!/^[a-z][a-z0-9_]*$/u.test(name)) throw new Error('Invalid collection name.')
    return `${this.collectionPrefix}${name}`
  }
}

export interface GatewayObjectBackend {
  put(name: string, value: string): Promise<void>
  get(name: string): Promise<string | undefined>
}

export class InMemoryGatewayObjectBackend implements GatewayObjectBackend {
  readonly #objects = new Map<string, string>()

  async put(name: string, value: string): Promise<void> {
    if (this.#objects.has(name)) throw new Error('Object already exists.')
    this.#objects.set(name, value)
  }

  async get(name: string): Promise<string | undefined> {
    return this.#objects.get(name)
  }

  async raw(name: string): Promise<string> {
    const value = this.#objects.get(name)
    if (value === undefined) throw new Error('Object was not found.')
    return value
  }
}

export interface ConfidentialArtifactWallet {
  protectArtifact(owner: string, bytes: Uint8Array): Promise<string>
  unprotectArtifact(owner: string, sealed: string): Promise<Uint8Array>
}

type ArtifactMetadata = Readonly<{
  artifactId: string
  organizationReference: string
  mediaType: string
  fileName: string
  byteCount: number
}>
type StoredArtifact = ArtifactMetadata & Readonly<{sealed: string}>
type ScopedArtifact = ArtifactMetadata & Readonly<{tenantId: string; bytes: string}>

export class ConfidentialArtifactMissingError extends Error {
  constructor() { super('Artifact was not found.') }
}

export class ConfidentialArtifactStore {
  readonly #objects: GatewayObjectBackend
  readonly #wallet: ConfidentialArtifactWallet
  readonly #objectPrefix: string

  constructor(input: Readonly<{
    objects: GatewayObjectBackend
    wallet: ConfidentialArtifactWallet
    objectPrefix: string
  }>) {
    this.#objects = input.objects
    this.#wallet = input.wallet
    this.#objectPrefix = input.objectPrefix
  }

  forTenant(tenantId: string): ConfidentialArtifactRepository {
    if (!/^[^\s\p{Cc}]{1,256}$/u.test(tenantId)) throw new TypeError('A governed tenant is required.')
    return {
      put: input => this.#put(input, tenantId),
      get: (artifactId, organizationReference) => this.#get(artifactId, organizationReference, tenantId),
    }
  }

  forSectionDocuments(tenantId: string): ConfidentialArtifactRepository {
    const sections = new ConfidentialArtifactStore({
      objects: this.#objects, wallet: this.#wallet, objectPrefix: this.#objectPrefix + 'section-',
    })
    return sections.forTenant(tenantId)
  }

  put(input: Parameters<ConfidentialArtifactRepository['put']>[0]) {
    return this.#put(input)
  }

  async #put(input: Parameters<ConfidentialArtifactRepository['put']>[0], tenantId?: string) {
    if (!input.bytes.byteLength) throw new Error('Artifact bytes are required.')
    const legacyName = this.#legacyObjectName(input.artifactId)
    const legacy = tenantId === undefined ? await this.#objects.get(legacyName) : undefined
    if (legacy !== undefined &&
      (JSON.parse(legacy) as StoredArtifact).organizationReference === input.organizationReference) {
      if (input.retryExact) return this.#confirmRetry(input, legacyName)
      throw new Error('Object already exists.')
    }
    const objectName = this.#objectName(input.artifactId, input.organizationReference, tenantId)
    const metadata: ArtifactMetadata = {
      artifactId: input.artifactId,
      organizationReference: input.organizationReference,
      mediaType: input.mediaType,
      fileName: input.fileName,
      byteCount: input.bytes.byteLength,
    }
    const payload = tenantId === undefined ? input.bytes
      : Buffer.from(JSON.stringify({...metadata, tenantId, bytes: Buffer.from(input.bytes).toString('base64')}))
    const sealed = await this.#wallet.protectArtifact(input.organizationReference, payload)
    const stored = tenantId === undefined ? {...metadata, sealed} : {sealed}
    try {
      await this.#objects.put(objectName, JSON.stringify(stored))
    } catch (error) {
      if (!input.retryExact) throw error
      return this.#confirmRetry(input, objectName, tenantId)
    }
    return Object.freeze({artifactId: input.artifactId, objectName, byteCount: input.bytes.byteLength})
  }

  async #confirmRetry(
    request: {artifactId: string; organizationReference: string; bytes: Uint8Array; mediaType: string},
    objectName: string,
    tenantId?: string,
  ) {
    const original = await this.#get(request.artifactId, request.organizationReference, tenantId)
    if (original.mediaType !== request.mediaType || !Buffer.from(original.bytes).equals(request.bytes)) {
      throw new Error('Artifact retry does not match the original.')
    }
    return Object.freeze({artifactId: request.artifactId, objectName, byteCount: original.bytes.byteLength})
  }

  get(artifactId: string, authorizedOrganizationReference: string) {
    return this.#get(artifactId, authorizedOrganizationReference)
  }

  async #get(
    artifactId: string,
    authorizedOrganizationReference: string,
    tenantId?: string,
  ): Promise<Readonly<{mediaType: string; fileName: string; bytes: Uint8Array}>> {
    const serialized = await this.#objects.get(this.#objectName(artifactId, authorizedOrganizationReference, tenantId))
      ?? (tenantId === undefined ? await this.#objects.get(this.#legacyObjectName(artifactId)) : undefined)
    if (!serialized) throw new ConfidentialArtifactMissingError()
    const stored = JSON.parse(serialized) as StoredArtifact
    if (tenantId === undefined) {
      assertArtifactOwner(stored, authorizedOrganizationReference, artifactId)
      const bytes = await this.#wallet.unprotectArtifact(authorizedOrganizationReference, stored.sealed)
      return artifactOriginal(stored, bytes)
    }

    const payload = await this.#wallet.unprotectArtifact(authorizedOrganizationReference, stored.sealed)
    const scoped = JSON.parse(Buffer.from(payload).toString('utf8')) as ScopedArtifact
    if (scoped.tenantId !== tenantId) throw new Error('Artifact was not found.')
    assertArtifactOwner(scoped, authorizedOrganizationReference, artifactId)
    return artifactOriginal(scoped, Buffer.from(scoped.bytes, 'base64'))
  }

  #objectName(artifactId: string, organizationReference: string, tenantId?: string): string {
    const scope = tenantId === undefined ? [organizationReference, artifactId] : [tenantId, organizationReference, artifactId]
    const key = createHash('sha256')
      .update(JSON.stringify(scope))
      .digest('hex')
    const version = tenantId === undefined ? 'v2' : 'v3'
    return `${this.#objectPrefix}${version}-${key}.jwe.json`
  }

  #legacyObjectName(artifactId: string): string {
    return `${this.#objectPrefix}${Buffer.from(artifactId).toString('base64url')}.jwe.json`
  }
}


function assertArtifactOwner(metadata: ArtifactMetadata, organizationReference: string, artifactId: string): void {
  if (metadata.organizationReference !== organizationReference || metadata.artifactId !== artifactId) {
    throw new Error('Artifact was not found.')
  }
}

function artifactOriginal(metadata: ArtifactMetadata, bytes: Uint8Array) {
  if (bytes.byteLength !== metadata.byteCount) throw new Error('Unsealed artifact byte count does not match.')
  return Object.freeze({mediaType: metadata.mediaType, fileName: metadata.fileName, bytes})
}
