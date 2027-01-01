import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {renderEducationBookletAnnex, type ProofAnnexPaper} from './document-proof-annex.js'
import type {WorkforceActor} from './index.js'

export type EducationBookletHolder = Readonly<{
  tenantId: string
  organizationReference: string
  subjectReference: string
}>
export type EducationBookletItem = Readonly<{credentialVersion: string; qualificationReference: string; type: string; label?: string}>
type CredentialEvidence = Readonly<{
  manifest: Uint8Array
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[]
  qrParts: readonly string[]
  snapshot: Readonly<{bytes: Uint8Array; proof: string}>
}>

export type EducationBookletExportDependencies = Readonly<{
  /** Resolve a verified holder binding from the live source assignment, never from request fields. */
  resolveHolder(actor: WorkforceActor): Promise<EducationBookletHolder | undefined>
  list(holder: EducationBookletHolder, after?: string): Promise<Readonly<{entries: readonly EducationBookletItem[]; nextCursor?: string}>>
  /** Check that this exact source is currently exportable to this holder. */
  authorize(holder: EducationBookletHolder, version: string): Promise<boolean>
  readCredential(holder: EducationBookletHolder, version: string): Promise<CredentialEvidence | undefined>
  encodeIndex(selection: {subjectReference: string; credentialVersions: readonly string[]}): Uint8Array
  /** Invoke the shared booklet verifier with independently governed issuer status trust. */
  verify(input: {holder: EducationBookletHolder; index: Uint8Array; bookletVersion: string; credentials: readonly CredentialEvidence[]}):
    Promise<Readonly<{status: string; bookletVersion?: string; entries?: readonly {credentialVersion: string; status: string}[]}>>
}>

export const educationExportCapability = 'education:export-booklet'
export const educationBookletMediaType = 'application/vnd.antifraud.education-booklet+json'
const reference = /^[^\s\p{Cc}]{1,256}$/u
const cursor = /^[0-9a-f]{64}$/u
export const educationBookletPageSize = 25
const qualifications = ['degree', 'certificate', 'licence', 'accreditation', 'training']
const maxOriginalBytes = 32 * 1024 * 1024

export class EducationBookletExportError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable') {
    super({
      invalid: 'Invalid education booklet request.',
      forbidden: 'Education booklet export is not authorized.',
      unavailable: 'The selected education evidence is unavailable.',
    }[code])
  }
}

export function requireEducationBookletSelection(value: unknown): readonly string[] {
  if (!Array.isArray(value) || !value.length || value.length > 16 || new Set(value).size !== value.length) {
    throw new EducationBookletExportError('invalid')
  }
  try {
    for (const version of value) {
      if (typeof version !== 'string') throw new TypeError('An exact credential version is required.')
      assertSha3_384EvidenceContentId(version)
    }
  } catch {throw new EducationBookletExportError('invalid')}
  return [...value]
}

export function projectEducationBookletItem(item: EducationBookletItem): EducationBookletItem {
  const {credentialVersion, qualificationReference, type, label} = item
  try {
    assertSha3_384EvidenceContentId(credentialVersion)
  } catch {
    throw new EducationBookletExportError('unavailable')
  }
  if (typeof qualificationReference !== 'string' || !reference.test(qualificationReference)
    || !qualifications.includes(type) || (label !== undefined && (typeof label !== 'string' || !label.trim() || label.length > 180))) {
    throw new EducationBookletExportError('unavailable')
  }
  return {credentialVersion, qualificationReference, type, ...(label ? {label} : {})}
}

export class EducationBookletExportManager {
  constructor(private readonly deps: EducationBookletExportDependencies) {}

  async list(actor: WorkforceActor, after?: string, refresh?: () => Promise<WorkforceActor | undefined>) {
    if (after !== undefined && !cursor.test(after)) throw new EducationBookletExportError('invalid')
    const holder = await this.#holder(actor)
    const page = await this.deps.list(holder, after)
    if (page.entries.length > educationBookletPageSize || (page.nextCursor !== undefined && !cursor.test(page.nextCursor))) {
      throw new EducationBookletExportError('unavailable')
    }
    const entries = []
    for (const candidate of page.entries) {
      const entry = projectEducationBookletItem(candidate)
      if (await this.deps.authorize(holder, entry.credentialVersion)) entries.push(entry)
    }
    await this.#assertCurrent(actor, holder, refresh)
    return {entries, ...(page.nextCursor ? {nextCursor: page.nextCursor} : {})}
  }

  async export(actor: WorkforceActor, credentialVersions: readonly string[], refresh?: () => Promise<WorkforceActor | undefined>) {
    const {holder, selected, credentials, index, bookletVersion} = await this.#prepare(actor, credentialVersions)
    await this.#authorizeSelection(holder, selected)
    await this.#assertCurrent(actor, holder, refresh)
    return {profile: 'offline-education-booklet-v1', bookletVersion, index: encode(index),
      credentials: credentials.map(evidence => ({
        manifest: encode(evidence.manifest), qrParts: evidence.qrParts,
        snapshot: {bytes: encode(evidence.snapshot.bytes), proof: evidence.snapshot.proof},
        originals: evidence.originals.map(original => ({contentId: original.contentId, bytes: encode(original.bytes)})),
      }))}
  }

  async authorizePackage(actor: WorkforceActor, credentialVersions: readonly string[], refresh: () => Promise<WorkforceActor>) {
    const selected = requireEducationBookletSelection(credentialVersions)
    const holder = await this.#holder(actor)
    await this.#authorizeSelection(holder, selected)
    await this.#assertCurrent(actor, holder, refresh)
    const index = this.deps.encodeIndex({subjectReference: holder.subjectReference, credentialVersions: selected})
    if (!isBytes(index, 16384)) throw new EducationBookletExportError('unavailable')
    return contentId(index)
  }

  async exportAnnex(actor: WorkforceActor, credentialVersions: readonly string[],
    refresh?: () => Promise<WorkforceActor | undefined>, paper?: ProofAnnexPaper) {
    const {holder, selected, credentials, bookletVersion} = await this.#prepare(actor, credentialVersions)
    const pdf = await renderEducationBookletAnnex(bookletVersion, credentials.map((credential, position) => ({
      credentialVersion: selected[position], qrParts: credential.qrParts,
    })), paper).catch(() => { throw new EducationBookletExportError('unavailable') })
    await this.#authorizeSelection(holder, selected)
    await this.#assertCurrent(actor, holder, refresh)
    return pdf
  }

  async #prepare(actor: WorkforceActor, credentialVersions: readonly string[]) {
    const selected = requireEducationBookletSelection(credentialVersions)
    const holder = await this.#holder(actor)
    await this.#authorizeSelection(holder, selected)
    const credentials: CredentialEvidence[] = []
    let originalBytes = 0
    for (const version of selected) {
      const evidence = await this.deps.readCredential(holder, version)
      if (!evidence || !isBytes(evidence.manifest, 16384) || contentId(evidence.manifest) !== version
        || !Array.isArray(evidence.originals) || !evidence.originals.length || evidence.originals.length > 2
        || !Array.isArray(evidence.qrParts) || evidence.qrParts.length !== 2
        || evidence.qrParts.some(part => typeof part !== 'string' || !part.length || part.length > 16384)
        || !evidence.snapshot || !isBytes(evidence.snapshot.bytes, 16384)
        || typeof evidence.snapshot.proof !== 'string' || !evidence.snapshot.proof.length || evidence.snapshot.proof.length > 16384) {
        throw new EducationBookletExportError('unavailable')
      }
      const originals = evidence.originals.map(({contentId: id, bytes}) => {
        if (!isBytes(bytes, maxOriginalBytes)) throw new EducationBookletExportError('unavailable')
        originalBytes += bytes.byteLength
        if (originalBytes > maxOriginalBytes || contentId(bytes) !== id) throw new EducationBookletExportError('unavailable')
        return {contentId: id, bytes: new Uint8Array(bytes)}
      })
      credentials.push({manifest: new Uint8Array(evidence.manifest), originals, qrParts: [...evidence.qrParts],
        snapshot: {bytes: new Uint8Array(evidence.snapshot.bytes), proof: evidence.snapshot.proof}})
    }
    const {index, bookletVersion} = await verifyEducationBookletSelection(this.deps, holder, selected, credentials)

    return {holder, selected, credentials, index, bookletVersion}
  }

  async #holder(actor: WorkforceActor): Promise<EducationBookletHolder> {
    if (!actor.active || !actor.groupReferences.length || !actor.assignmentReference
      || !actor.capabilities.includes(educationExportCapability)) throw new EducationBookletExportError('forbidden')
    const holder = await this.deps.resolveHolder(actor)
    if (!holder || holder.tenantId !== actor.tenantId || holder.organizationReference !== actor.organizationReference
      || typeof holder.subjectReference !== 'string' || !reference.test(holder.subjectReference)) throw new EducationBookletExportError('unavailable')
    return {tenantId: holder.tenantId, organizationReference: holder.organizationReference, subjectReference: holder.subjectReference}
  }

  async #assertCurrent(actor: WorkforceActor, holder: EducationBookletHolder, refresh?: () => Promise<WorkforceActor | undefined>) {
    const current = refresh ? await refresh() : actor
    if (!current || current.tenantId !== actor.tenantId || current.organizationReference !== actor.organizationReference
      || current.employeeReference !== actor.employeeReference || current.assignmentReference !== actor.assignmentReference
      || (await this.#holder(current)).subjectReference !== holder.subjectReference) throw new EducationBookletExportError('unavailable')
  }

  async #authorizeSelection(holder: EducationBookletHolder, selected: readonly string[]) {
    for (const version of selected) {
      if (!await this.deps.authorize(holder, version)) throw new EducationBookletExportError('unavailable')
    }
  }
}

export async function verifyEducationBookletSelection(
  deps: Pick<EducationBookletExportDependencies, 'encodeIndex' | 'verify'>,
  holder: EducationBookletHolder, credentialVersions: readonly string[], credentials: readonly CredentialEvidence[],
) {
  const index = deps.encodeIndex({subjectReference: holder.subjectReference, credentialVersions})
  if (!isBytes(index, 16384)) throw new EducationBookletExportError('unavailable')
  const bookletVersion = contentId(index)
  const result = await deps.verify({holder, index, bookletVersion, credentials})
  if (result.status !== 'verified' || result.bookletVersion !== bookletVersion
    || result.entries?.length !== credentialVersions.length
    || !result.entries.every((entry, position) => entry.status === 'verified' && entry.credentialVersion === credentialVersions[position])) {
    throw new EducationBookletExportError('unavailable')
  }
  return {index, bookletVersion}
}

function isBytes(value: unknown, maximum: number): value is Uint8Array {
  return value instanceof Uint8Array && value.length > 0 && value.length <= maximum
}

function contentId(bytes: Uint8Array) {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
}

function encode(bytes: Uint8Array) {
  return Buffer.from(bytes).toString('base64')
}
