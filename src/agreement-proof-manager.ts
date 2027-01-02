import {renderAgreementProofAnnex, type ProofAnnexPaper} from './document-proof-annex.js'
import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest, decodeOfflineAgreementPackage} from 'antifraud-data-utils-ts'
import {canonicalRequestDigest, verifyPinnedDetachedJws, type PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {Content, encodePostQuantumDetachedProofQr, type ICryptography} from 'antifraud-data-utils-ts/cryptography'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import type {WorkforceActor} from './index.js'

export type AgreementParticipant = Readonly<Required<Pick<WorkforceActor,
  'tenantId' | 'organizationReference' | 'employeeReference' | 'assignmentReference'>>>
type AgreementOwner = Pick<AgreementParticipant, 'tenantId' | 'organizationReference'>
type AgreementManifest = Readonly<{
  agreementReference: string
  documentContentId: string
  signing: 'ordered' | 'independent'
  requiredSigners: readonly string[]
}>

export type AgreementProofRecord = Readonly<{
  participant: AgreementParticipant
  keyThumbprint: string
  proof: string
  recordedAt: number
}>

export interface AgreementProofRepository {
  read(version: string): Promise<readonly AgreementProofRecord[]>
  /** Commit only if the record count is unchanged. Proof records are append-only. */
  append(version: string, expectedCount: number, proof: AgreementProofRecord): Promise<boolean>
}

export interface AgreementInvitationRepository {
  address(version: string, participants: readonly AgreementParticipant[]): Promise<void>
  hasAddressed?(version: string, participants: readonly AgreementParticipant[]): Promise<boolean>
  list(participant: AgreementParticipant, after?: string): Promise<Readonly<{versions: readonly string[]; nextCursor?: string}>>
}

export const agreementInvitationPageSize = 25

export type AgreementOfflineEvidence = Readonly<{
  agreementReference: string
  manifestVersion: string
  signing: AgreementManifest['signing']
  requiredSigners: readonly string[]
  manifestBytes: Uint8Array
  original: Uint8Array
  qrSets: readonly (readonly string[])[]
}>

export type AgreementProofDependencies = Readonly<{
  /** The trusted approval workflow resolves one immutable version and enrolled participant bindings. */
  resolveAgreement(version: string): Promise<Readonly<{
    manifestBytes: Uint8Array
    participants: readonly AgreementParticipant[]
    original: AgreementOwner
  }> | undefined>
  readOriginal(owner: AgreementOwner, documentContentId: string, manifestVersion: string): Promise<Uint8Array | undefined>
  /** Delegate canonical encoding and countersignature mechanics to the owning data contract. */
  decodeManifest(bytes: Uint8Array): AgreementManifest
  buildCountersignaturePayload(manifest: Uint8Array, predecessor: string): Uint8Array
  resolveSignerKey(version: string, participant: AgreementParticipant): Promise<PinnedVerificationKey | undefined>
  cryptography: ICryptography
  repository: AgreementProofRepository
  invitations?: AgreementInvitationRepository
  /** Verify the filing owner's current approval to address this exact version. */
  authorizeInvitationPublication?(actor: AgreementParticipant, version: string): Promise<boolean>
  /** Atomically match the current publication approval and write the approved roster. */
  commitInvitationPublication?(actor: AgreementParticipant, version: string, roster: readonly AgreementParticipant[],
    confirmPublisher: () => Promise<void>): Promise<boolean>
  /** Supply current, independently governed signer status and verify the exact evidence before encoding the package. */
  buildVerifiedOfflinePackage?(evidence: AgreementOfflineEvidence): Promise<Uint8Array | undefined>
}>

type SigningMetadata = Readonly<{
  manifest: AgreementManifest
  manifestBytes: Uint8Array
  participant: AgreementParticipant
  position: number
  records: readonly AgreementProofRecord[]
  key: PinnedVerificationKey
  original: AgreementOwner
}>
type SigningContext = SigningMetadata & Readonly<{originalBytes: Uint8Array}>

export class AgreementProofError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid agreement proof.',
      forbidden: 'Agreement signing is not authorized.',
      unavailable: 'The agreement is unavailable.',
      conflict: 'The agreement is not ready for this signing action.',
    }[code])
  }
}

const identifier = /^[^\s\p{Cc}]{1,256}$/u
const allowedAlgorithms = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
const maximumBytes = 8 * 1024 * 1024
export const agreementSignCapability = 'agreement:sign'
export const agreementInviteCapability = 'agreement:invite'
export const agreementOfflineExportCapability = 'agreement:export-offline'
export const agreementOfflineMediaType = 'application/vnd.antifraud.agreement-offline+json'

export class AgreementProofManager {
  constructor(private readonly deps: AgreementProofDependencies) {}

  /** Called by trusted approval intake after the original and roster have been approved. */
  async publishInvitations(version: string, authorize?: (owner: AgreementOwner) => Promise<void>): Promise<void> {
    if (!this.deps.invitations) throw new AgreementProofError('unavailable')
    const roster = await this.#authorizedRoster(version, authorize)
    await this.deps.invitations.address(version, roster)
  }

  async #authorizedRoster(version: string, authorize?: (owner: AgreementOwner) => Promise<void>) {
    const agreement = await this.#resolve(version)
    await authorize?.(agreement.original)
    await this.#readOriginal(agreement.original, agreement.manifest.documentContentId, version)
    const keys = await Promise.all(agreement.roster.map(participant => this.deps.resolveSignerKey(version, participant)))
    if (!keys.every(eligibleKey)) throw new AgreementProofError('unavailable')
    await authorize?.(agreement.original)
    return agreement.roster
  }

  publishApprovedInvitations(actor: WorkforceActor, version: string,
    reauthenticate?: () => Promise<WorkforceActor | undefined>) {
    return this.#publishApprovedInvitations(actor, version, reauthenticate)
  }

  publishRegisteredInvitations(actor: WorkforceActor, version: string, phase: 'submit' | 'retrieve',
    reauthenticate: () => Promise<WorkforceActor | undefined>) {
    return this.#publishApprovedInvitations(actor, version, reauthenticate, phase)
  }

  async #publishApprovedInvitations(actor: WorkforceActor, version: string,
    reauthenticate?: () => Promise<WorkforceActor | undefined>, phase?: 'submit' | 'retrieve') {
    const authorize = this.deps.authorizeInvitationPublication
    const {invitations, commitInvitationPublication} = this.deps
    if (!invitations || !authorize || !this.#canPublish(actor)) throw new AgreementProofError('forbidden')
    const publisher = requireAgreementParticipant(actor, agreementInviteCapability)
    if (phase && !invitations.hasAddressed) throw new AgreementProofError('unavailable')
    const requireApproval = async (owner: AgreementOwner) => {
      if (owner.tenantId !== publisher.tenantId || owner.organizationReference !== publisher.organizationReference) {
        throw new AgreementProofError('unavailable')
      }
      await this.#requireCurrentPublisher(actor, publisher, reauthenticate)
      if (!await authorize({...publisher}, version)) throw new AgreementProofError('unavailable')
      await this.#requireCurrentPublisher(actor, publisher, reauthenticate)
    }
    const roster = await this.#authorizedRoster(version, requireApproval)
    if (phase === 'retrieve') {
      if (!await invitations.hasAddressed?.(version, roster)) throw new AgreementProofError('unavailable')
      await requireApproval(publisher)
    } else if (commitInvitationPublication) {
      if (!await commitInvitationPublication(publisher, version, roster,
        () => this.#requireCurrentPublisher(actor, publisher, reauthenticate))) throw new AgreementProofError('unavailable')
    } else {
      await invitations.address(version, roster)
    }
    return {manifestVersion: version, status: 'published' as const}
  }

  #canPublish(actor: WorkforceActor): boolean {
    return !!this.deps.invitations && !!this.deps.authorizeInvitationPublication && actor.active
      && !!actor.groupReferences.length && !!actor.assignmentReference && actor.capabilities.includes(agreementInviteCapability)
  }

  async #requireCurrentPublisher(actor: WorkforceActor, publisher: AgreementParticipant,
    reauthenticate?: () => Promise<WorkforceActor | undefined>) {
    const live = reauthenticate ? await reauthenticate() : actor
    if (!live || !this.#canPublish(live) || !sameParticipant(live, publisher)) throw new AgreementProofError('unavailable')
  }

  async listInvitations(
    actor: WorkforceActor, after?: string, reauthenticate?: () => Promise<WorkforceActor | undefined>,
  ) {
    if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw new AgreementProofError('invalid')
    if (!actor.capabilities.includes(agreementSignCapability) && this.#canPublish(actor)) {
      if (after !== undefined) throw new AgreementProofError('invalid')
      const publisher = requireAgreementParticipant(actor, agreementInviteCapability)
      await this.#requireCurrentPublisher(actor, publisher, reauthenticate)
      return {entries: [], canPublishInvitations: true as const}
    }
    const participant = requireAgreementParticipant(actor, agreementSignCapability)
    if (!this.deps.invitations) throw new AgreementProofError('unavailable')
    const page = await this.deps.invitations.list(participant, after)
    if (page.versions.length > agreementInvitationPageSize) throw new AgreementProofError('unavailable')
    const entries = []
    for (const version of page.versions) {
      try {
        const agreement = await this.#metadata(actor, version)
        const signedCount = agreement.records.length
        const requiredCount = agreement.manifest.requiredSigners.length
        const signed = agreement.records.some(record => sameParticipant(record.participant, participant))
        const ready = agreement.manifest.signing === 'independent' || signedCount === agreement.position
        entries.push({agreementReference: agreement.manifest.agreementReference, manifestVersion: version,
          signing: agreement.manifest.signing,
          status: signedCount === requiredCount ? 'complete' : signed ? 'signed' : ready ? 'ready' : 'waiting',
          signedCount, requiredCount})
      } catch (error) {
        if (!(error instanceof AgreementProofError) || error.code !== 'unavailable') throw error
      }
    }
    const live = reauthenticate ? await reauthenticate() : actor
    if (!live?.active || !live.groupReferences.length || !live.capabilities.includes(agreementSignCapability)
      || !sameParticipant(live, participant)) throw new AgreementProofError('unavailable')
    const canExportOffline = !!this.deps.buildVerifiedOfflinePackage && live.capabilities.includes(agreementOfflineExportCapability)
    return {
      entries: entries.map(entry => canExportOffline && entry.status === 'complete'
        ? {...entry, canExportOffline: true as const, canExportProofAnnex: true as const} : entry),
      ...(page.nextCursor ? {nextCursor: page.nextCursor} : {}),
      ...(this.#canPublish(live) ? {canPublishInvitations: true as const} : {}),
    }
  }

  async prepare(actor: WorkforceActor, version: string, reauthenticate?: () => Promise<WorkforceActor | undefined>) {
    const context = await this.#context(actor, version)
    const current = await this.#metadata(actor, version)
    requireSameSigningAuthority(context, current)
    if (current.records.some(record => sameParticipant(record.participant, current.participant))) {
      throw new AgreementProofError('conflict')
    }
    const signingPayload = this.#signingPayload(current)
    await requireCurrentAgreementSession(actor, current.participant, reauthenticate)
    return {manifestVersion: version, documentContentId: current.manifest.documentContentId,
      originalBytes: context.originalBytes, signingPayload, keyId: current.key.kid!, signing: current.manifest.signing}
  }

  submit(
    actor: WorkforceActor, version: string, proof: string,
    reauthenticate?: () => Promise<WorkforceActor | undefined>,
  ) {
    return this.#submit(actor, version, proof, false, reauthenticate)
  }

  confirmSubmission(
    actor: WorkforceActor, version: string, proof: string,
    reauthenticate?: () => Promise<WorkforceActor | undefined>,
  ) {
    return this.#submit(actor, version, proof, true, reauthenticate)
  }

  async #submit(
    actor: WorkforceActor, version: string, proof: string, confirmationOnly: boolean,
    reauthenticate?: () => Promise<WorkforceActor | undefined>,
  ) {
    if (typeof proof !== 'string' || !proof || proof.length > 16384) throw new AgreementProofError('invalid')
    const context = await this.#context(actor, version)
    const previous = context.records.find(record => sameParticipant(record.participant, context.participant))
    if (previous) {
      const current = await this.#metadata(actor, version)
      requireSameSigningAuthority(context, current)
      const recorded = current.records.find(record => sameParticipant(record.participant, current.participant))
      await requireCurrentAgreementSession(actor, current.participant, reauthenticate)
      if (recorded?.proof !== proof) throw new AgreementProofError('conflict')
      return this.#receipt(current, version, current.records.length)
    }
    if (confirmationOnly) throw new AgreementProofError('unavailable')

    try {
      const header = protectedHeader(proof)
      if (header.kid !== context.key.kid || header.b64 !== false) throw new Error('Wrong signer or encoding.')
      await verifyPinnedDetachedJws(this.#signingPayload(context), proof, context.key, this.deps.cryptography)
    } catch (error) {
      if (error instanceof AgreementProofError) throw error
      throw new AgreementProofError('invalid')
    }

    const live = await requireCurrentAgreementSession(actor, context.participant, reauthenticate)
    const current = await this.#context(live, version)
    requireSameSigningAuthority(context, current)
    const fingerprint = computeRfc7638JwkThumbprint(current.key)
    await requireCurrentAgreementSession(actor, current.participant, reauthenticate)
    const received = current.records.find(record => sameParticipant(record.participant, current.participant))
    if (received?.proof === proof) return this.#receipt(current, version, current.records.length)
    if (current.records.length !== context.records.length) throw new AgreementProofError('conflict')
    const record = {participant: current.participant, keyThumbprint: fingerprint, proof, recordedAt: Date.now()}
    if (!await this.deps.repository.append(version, current.records.length, record)) throw new AgreementProofError('conflict')
    const saved = await this.deps.repository.read(version)
    if (!saved.some(row => sameParticipant(row.participant, current.participant) && row.proof === proof
      && row.keyThumbprint === fingerprint)) throw new AgreementProofError('unavailable')
    await requireCurrentAgreementSession(actor, current.participant, reauthenticate)
    return this.#receipt(current, version, saved.length)
  }

  async exportOffline(actor: WorkforceActor, version: string,
    reauthenticate?: () => Promise<WorkforceActor | undefined>, format?: 'proof-annex', paper?: ProofAnnexPaper) {
    return (await this.#offlineExport(actor, version, reauthenticate, format, paper)).attachment
  }

  async buildRegisteredOfflineExport(actor: WorkforceActor, version: string,
    reauthenticate: () => Promise<WorkforceActor | undefined>, clock: () => number, format?: 'proof-annex', paper?: ProofAnnexPaper) {
    const {attachment, bytes, originalId, qrSets} = await this.#offlineExport(actor, version, reauthenticate, format, paper)
    try {
      const now = clock()
      const evidence = decodeOfflineAgreementPackage(bytes)
      if (contentId(evidence.manifestBytes) !== version || contentId(evidence.original) !== originalId
        || canonicalRequestDigest(evidence.qrSets) !== canonicalRequestDigest(qrSets)) throw new Error('Agreement export changed.')
      let validUntil = Infinity
      const authorities = evidence.signerStatus.map(snapshot => {
        const {issuedAt, validUntil: deadline, ...claims} = JSON.parse(Buffer.from(snapshot.bytes).toString('utf8'))
        const header = protectedHeader(snapshot.proof)
        if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(deadline) || issuedAt < 0 || issuedAt > now * 1000 + 999
          || deadline <= Math.max(issuedAt, now * 1000) || claims.status !== 'active'
          || typeof claims.scope !== 'string' || !Number.isSafeInteger(claims.revision)
          || typeof header.kid !== 'string' || typeof header.alg !== 'string') {
          throw new Error('Agreement export authority is unavailable.')
        }
        validUntil = Math.min(validUntil, Math.floor(deadline / 1000))
        return {claims, kid: header.kid, algorithm: header.alg}
      })
      const authorityDigest = contentId(Buffer.from(canonicalRequestDigest({version, originalId, qrSets, authorities}), 'hex'))
      return {bytes: attachment, authorityDigest, validUntil}
    } catch {
      throw new AgreementProofError('unavailable')
    }
  }

  async #offlineExport(actor: WorkforceActor, version: string,
    reauthenticate?: () => Promise<WorkforceActor | undefined>, format?: 'proof-annex', paper?: ProofAnnexPaper) {
    if (!actor.capabilities.includes(agreementOfflineExportCapability)) throw new AgreementProofError('forbidden')
    const build = this.deps.buildVerifiedOfflinePackage
    if (!build) throw new AgreementProofError('unavailable')
    const state = await this.#metadata(actor, version)
    const {manifest, manifestBytes, records, participant, original} = state
    if (records.length !== manifest.requiredSigners.length) throw new AgreementProofError('conflict')
    const originalBytes = await this.#readOriginal(original, manifest.documentContentId, version)
    const savedProofs = records.map(({proof}) => proof)
    const qrSets = savedProofs.map(proof => encodePostQuantumDetachedProofQr(proof))
    const bytes = await build({
      agreementReference: manifest.agreementReference, manifestVersion: version, signing: manifest.signing,
      requiredSigners: [...manifest.requiredSigners], manifestBytes,
      original: originalBytes, qrSets,
    })
    if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > 12 * 1024 * 1024) {
      throw new AgreementProofError('unavailable')
    }
    const attachment = format === 'proof-annex'
      ? await renderAgreementProofAnnex(version, manifest.signing, qrSets, paper).catch(() => {
        throw new AgreementProofError('unavailable')
      }) : new Uint8Array(bytes)
    const live = await requireCurrentAgreementSession(actor, participant, reauthenticate, agreementOfflineExportCapability)
    await this.#readOriginal(original, manifest.documentContentId, version)
    const current = await this.#metadata(live, version)
    requireSameSigningAuthority(state, current)
    if (current.records.length !== savedProofs.length || current.records.some((record, index) => record.proof !== savedProofs[index])) {
      throw new AgreementProofError('unavailable')
    }
    await requireCurrentAgreementSession(actor, participant, reauthenticate, agreementOfflineExportCapability)
    return {attachment, bytes, originalId: manifest.documentContentId, qrSets}
  }

  async #context(actor: WorkforceActor, version: string): Promise<SigningContext> {
    const state = await this.#metadata(actor, version)
    const originalBytes = await this.#readOriginal(state.original, state.manifest.documentContentId, version)
    return {...state, originalBytes}
  }

  async #resolve(version: string) {
    try {assertSha3_384EvidenceContentId(version)} catch {throw new AgreementProofError('invalid')}
    const agreement = await this.deps.resolveAgreement(version)
    if (!agreement?.participants || agreement.participants.length > 16) throw new AgreementProofError('unavailable')
    const roster = agreement.participants.map(participant => ({
      tenantId: participant.tenantId, organizationReference: participant.organizationReference,
      employeeReference: participant.employeeReference, assignmentReference: participant.assignmentReference,
    }))
    if (!roster.every(participant => Object.values(participant).every(value =>
      typeof value === 'string' && identifier.test(value)))) throw new AgreementProofError('unavailable')

    const {manifestBytes: supplied, original} = agreement
    if (!(supplied instanceof Uint8Array) || !supplied.length || supplied.length > 16384) throw new AgreementProofError('unavailable')
    const manifestBytes = new Uint8Array(supplied)
    if (contentId(manifestBytes) !== version) throw new AgreementProofError('unavailable')
    let manifest: AgreementManifest
    try {manifest = this.deps.decodeManifest(manifestBytes)} catch {throw new AgreementProofError('unavailable')}
    if (manifest.requiredSigners.length !== roster.length
      || !roster.every((row, index) => row.organizationReference === manifest.requiredSigners[index])) {
      throw new AgreementProofError('unavailable')
    }
    return {manifest, manifestBytes, roster, original}
  }

  async #metadata(actor: WorkforceActor, version: string): Promise<SigningMetadata> {
    const addressedTo = requireAgreementParticipant(actor, agreementSignCapability)
    const {manifest, manifestBytes, roster, original} = await this.#resolve(version)
    const position = roster.findIndex(participant => sameParticipant(addressedTo, participant))
    if (position < 0) throw new AgreementProofError('unavailable')
    const participant = roster[position]
    const records = await this.deps.repository.read(version)
    const enrolled = await this.deps.resolveSignerKey(version, participant)
    if (!eligibleKey(enrolled)) throw new AgreementProofError('unavailable')
    const key = structuredClone(enrolled)
    const visited = new Set<number>()
    for (const record of records) {
      const index = roster.findIndex(row => sameParticipant(row, record.participant))
      if (index < 0 || visited.has(index) || (manifest.signing === 'ordered' && index !== visited.size)) {
        throw new AgreementProofError('unavailable')
      }
      visited.add(index)
      const current = index === position ? key : await this.deps.resolveSignerKey(version, roster[index])
      if (!eligibleKey(current) || protectedHeader(record.proof).kid !== current.kid
        || computeRfc7638JwkThumbprint(current) !== record.keyThumbprint) throw new AgreementProofError('unavailable')
    }

    return {manifest, manifestBytes, participant, position, records, original, key}
  }

  async #readOriginal(original: AgreementOwner, documentContentId: string, version: string): Promise<Uint8Array> {
    const originalBytes = await this.deps.readOriginal(original, documentContentId, version)
    if (!(originalBytes instanceof Uint8Array) || !originalBytes.length || originalBytes.length > maximumBytes) {
      throw new AgreementProofError('unavailable')
    }
    const copy = new Uint8Array(originalBytes)
    if (contentId(copy) !== documentContentId) throw new AgreementProofError('unavailable')
    return copy
  }

  #signingPayload(context: SigningMetadata): Uint8Array {
    if (context.manifest.signing === 'independent') return context.manifestBytes
    if (context.records.length !== context.position) throw new AgreementProofError('conflict')
    const predecessor = context.records.at(-1)
    return predecessor ? this.deps.buildCountersignaturePayload(context.manifestBytes, predecessor.proof) : context.manifestBytes
  }

  #receipt(context: SigningMetadata, manifestVersion: string, signedCount: number) {
    const requiredCount = context.manifest.requiredSigners.length
    return {manifestVersion, status: signedCount === requiredCount ? 'complete' : 'awaiting-signatures',
      signedCount, requiredCount}
  }
}

async function requireCurrentAgreementSession(
  actor: WorkforceActor, participant: AgreementParticipant, reauthenticate: (() => Promise<WorkforceActor | undefined>) | undefined,
  extraCapability?: string,
): Promise<WorkforceActor> {
  const live = reauthenticate ? await reauthenticate() : actor
  if (!live?.active || !live.groupReferences.length || !live.capabilities.includes(agreementSignCapability)
    || (extraCapability && !live.capabilities.includes(extraCapability)) || !sameParticipant(live, participant)) {
    throw new AgreementProofError('unavailable')
  }
  return live
}

function requireSameSigningAuthority(initial: SigningMetadata, current: SigningMetadata): void {
  if (current.original.tenantId !== initial.original.tenantId
    || current.original.organizationReference !== initial.original.organizationReference
    || current.key.kid !== initial.key.kid
    || computeRfc7638JwkThumbprint(current.key) !== computeRfc7638JwkThumbprint(initial.key)) {
    throw new AgreementProofError('unavailable')
  }
}

function requireAgreementParticipant(actor: WorkforceActor, capability: string): AgreementParticipant {
  if (!actor.active || !actor.capabilities.includes(capability) || !actor.groupReferences.length
    || !actor.assignmentReference) throw new AgreementProofError('forbidden')
  return {tenantId: actor.tenantId, organizationReference: actor.organizationReference,
    employeeReference: actor.employeeReference, assignmentReference: actor.assignmentReference}
}

function sameParticipant(a: Pick<WorkforceActor, keyof AgreementParticipant>, b: AgreementParticipant): boolean {
  return a.tenantId === b.tenantId && a.organizationReference === b.organizationReference
    && a.employeeReference === b.employeeReference && a.assignmentReference === b.assignmentReference
}

function protectedHeader(proof: string): {kid?: string; b64?: boolean; alg?: string} {
  const header = /^([A-Za-z0-9_-]+)\.\.[A-Za-z0-9_-]+$/u.exec(proof)?.[1]
  if (!header) throw new AgreementProofError('invalid')
  return Content.base64UrlSafeToJSON(header)
}

function eligibleKey(key: PinnedVerificationKey | undefined): key is PinnedVerificationKey & {kid: string} {
  return !!key && key.kty === 'AKP' && typeof key.kid === 'string' && identifier.test(key.kid)
    && allowedAlgorithms.includes(key.alg ?? '')
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
}
