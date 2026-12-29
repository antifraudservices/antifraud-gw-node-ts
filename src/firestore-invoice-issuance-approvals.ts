import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import {participantKey} from './fulfillment-request-manager.js'
import {filingReference, matches} from './governed-section-original.js'
import {InvoiceIssuingError, type InvoiceIssuingDependencies, type InvoiceIssuingRequest} from './invoice-issuing-manager.js'
import {createFirestoreInvoiceIssuanceRequestRepository} from './firestore-invoice-issuance-request-repository.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

type ApprovedInvoice = InvoiceIssuingRequest & Readonly<{invoiceReference: string}>
type Approval = Readonly<{decisionReference: string; request: ApprovedInvoice}>
type StoredApproval = Readonly<Omit<ApprovedInvoice, 'manifestBytes'> & {
  decisionReference: string
  manifest: string
  withdrawalReference?: string
}>
type ApprovalAuthority = Pick<InvoiceIssuingDependencies, 'decodeManifest' | 'now'> & Readonly<{
  authorizeApproval(decisionReference: string, invoice: ApprovedInvoice): Promise<boolean>
  authorizeWithdrawal(decisionReference: string, invoice: ApprovedInvoice): Promise<boolean>
}>

const invoiceReferenceShape = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u

/** Trusted issuer intake records approvals. Gateway requests only read the matching active approval. */
export function createFirestoreInvoiceIssuanceApprovals(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  authority: ApprovalAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<AgreementParticipant, StoredApproval>(firestore, prefix, keys, {
    collection: 'invoice_issuance_approvals', domain: 'antifraud.invoice-issuance-approval.v1',
    scope: participantKey, entryId: row => row.invoiceReference, pageSize: 1,
    invalidCursor: () => new InvoiceIssuingError('invalid'),
  })
  const now = authority.now ?? Date.now

  async function resolveInvoice(participant: AgreementParticipant, invoiceReference: string) {
    if (!validParticipant(participant) || !matches(invoiceReferenceShape, invoiceReference)) return undefined
    const row = await index.get(participant, invoiceReference)
    if (!row || row.withdrawalReference || row.expiresAt <= now()) return undefined
    if (!await authority.authorizeApproval(row.decisionReference, openApproval(row))) return undefined
    const current = await index.get(participant, invoiceReference)
    if (isDeepStrictEqual(current, row) && row.expiresAt > now()) return openApproval(row)
  }

  return {
    requests: {
      repository: createFirestoreInvoiceIssuanceRequestRepository(firestore, prefix, keys),
      resolveInvoice,
    },
    async approve(input: Approval): Promise<boolean> {
      const row = prepareApproval(input, authority.decodeManifest)
      if (row.expiresAt <= now() || !await authority.authorizeApproval(row.decisionReference, openApproval(row))) return false
      return isDeepStrictEqual(await index.record(row.participant, row), row)
        && !!await resolveInvoice(row.participant, row.invoiceReference)
    },
    async withdraw(input: Readonly<{decisionReference: string; participant: AgreementParticipant; invoiceReference: string}>): Promise<boolean> {
      const {decisionReference, participant, invoiceReference} = structuredClone(input)
      if (!matches(filingReference, decisionReference) || !validParticipant(participant)
        || !matches(invoiceReferenceShape, invoiceReference)) throw new InvoiceIssuingError('invalid')
      const snapshot = await index.get(participant, invoiceReference)
      if (!snapshot || !await authority.authorizeWithdrawal(decisionReference, openApproval(snapshot))) return false
      if (snapshot.withdrawalReference) return true
      const retired = {...snapshot, withdrawalReference: decisionReference}
      const updated = await index.replaceIf(participant, retired, current => isDeepStrictEqual(current, snapshot))
      return !!updated || !!(await index.get(participant, invoiceReference))?.withdrawalReference
    },
  }
}

function validParticipant(participant: AgreementParticipant): boolean {
  return !!participant && participantKey(participant).every(value => matches(filingReference, value))
}

function openApproval(row: StoredApproval): ApprovedInvoice {
  const {participant, recipient, issuerReference, invoiceReference, expiresAt, originals, manifest} = row
  return structuredClone({participant, recipient, issuerReference, invoiceReference, expiresAt, originals,
    manifestBytes: new Uint8Array(Buffer.from(manifest, 'base64'))})
}

function prepareApproval({decisionReference, request}: Approval, decode: ApprovalAuthority['decodeManifest']): StoredApproval {
  const {participant, recipient, issuerReference, invoiceReference, expiresAt, originals, manifestBytes} = structuredClone(request)
  if (!matches(filingReference, decisionReference) || !validParticipant(participant)
    || !recipient || ![recipient.tenantId, recipient.organizationReference].every(value => matches(filingReference, value))
    || issuerReference !== participant.organizationReference || recipient.organizationReference === issuerReference
    || !matches(invoiceReferenceShape, invoiceReference) || !Number.isSafeInteger(expiresAt)
    || !(manifestBytes instanceof Uint8Array) || !manifestBytes.byteLength || manifestBytes.byteLength > 65536
    || !Array.isArray(originals) || originals.length < 2 || originals.length > 64) throw new InvoiceIssuingError('invalid')
  let manifest: ReturnType<typeof decode>
  try { manifest = decode(new Uint8Array(manifestBytes)) } catch { throw new InvoiceIssuingError('invalid') }
  if (!manifest || !Array.isArray(manifest.documents)) throw new InvoiceIssuingError('invalid')
  const exact = new Set(manifest.documents.map(document => document.contentId))
  try { for (const id of exact) assertSha3_384EvidenceContentId(id) } catch { throw new InvoiceIssuingError('invalid') }
  if (manifest.invoiceReference !== invoiceReference || manifest.issuerReference !== issuerReference
    || manifest.documents.length !== originals.length || exact.size !== originals.length
    || originals.some(original => (original?.origin !== 'uploaded' && original?.origin !== 'linked')
      || !exact.delete(original.artifactId))) throw new InvoiceIssuingError('invalid')
  const {tenantId, organizationReference, employeeReference, assignmentReference} = participant
  return {
    decisionReference, invoiceReference, issuerReference, expiresAt, manifest: Buffer.from(manifestBytes).toString('base64'),
    participant: {tenantId, organizationReference, employeeReference, assignmentReference},
    recipient: {tenantId: recipient.tenantId, organizationReference: recipient.organizationReference},
    originals: originals.map(({artifactId, origin}) => ({artifactId, origin})).sort((a, b) => a.artifactId.localeCompare(b.artifactId)),
  }
}
