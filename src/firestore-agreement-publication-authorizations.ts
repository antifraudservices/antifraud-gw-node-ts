import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import {createFirestoreAgreementInvitationRepository} from './firestore-agreement-invitation-repository.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {filingReference, matches, sameFilingOwner} from './governed-section-original.js'

type Owner = Pick<AgreementParticipant, 'tenantId' | 'organizationReference'>

type Decision = Readonly<{
  expectedRevision: string | null
  decisionReference: string
  approved: boolean
}>

export type AgreementPublicationChange = Decision & Readonly<{
  publisher: AgreementParticipant
  manifestVersion: string
}>

export type AgreementPublicationAuthority = Readonly<{
  /** Resolve the existing immutable agreement and its exact filing owner. */
  resolveAgreement(version: string): Promise<Readonly<{original: Owner}> | undefined>
  /** Verify the designated controller's approval or withdrawal for the exact publisher and version. */
  authorizeChange(command: AgreementPublicationChange): Promise<boolean>
  /** Confirm the stored approval still applies to the exact version and workforce assignment. */
  isApprovalCurrent(command: AgreementPublicationChange): Promise<boolean>
}>

type Authorization = Readonly<{version: string; revision: string; decision: Decision}>

function readPublisher(publisher: AgreementParticipant): AgreementParticipant | undefined {
  if (!publisher) return undefined
  const {tenantId, organizationReference, employeeReference, assignmentReference} = publisher
  if (![tenantId, organizationReference, employeeReference, assignmentReference].every(value => matches(filingReference, value))) {
    return undefined
  }
  return {tenantId, organizationReference, employeeReference, assignmentReference}
}

function validVersion(version: string): boolean {
  try {
    assertSha3_384EvidenceContentId(version)
    return true
  } catch {
    return false
  }
}

/** The trusted enrollment service writes decisions. The Gateway uses the read-only authorization method. */
export function createFirestoreAgreementPublicationAuthorizations(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: AgreementPublicationAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<AgreementParticipant, Authorization>(firestore, prefix, keys, {
    collection: 'agreement_publication_authorizations',
    domain: 'antifraud.agreement-publication-authorization.v1',
    scope: actor => [actor.tenantId, actor.organizationReference, actor.employeeReference, actor.assignmentReference],
    entryId: row => row.version,
    pageSize: 1,
    invalidCursor: () => new Error('Invalid agreement publication authorization cursor.'),
  })

  const invitations = createFirestoreAgreementInvitationRepository(firestore, prefix, keys)

  async function isCurrent(actor: AgreementParticipant, version: string, decision: Decision): Promise<boolean> {
    const agreement = await authority.resolveAgreement(version)
    return !!agreement && sameFilingOwner(agreement.original, actor)
      && await authority.isApprovalCurrent({...decision, publisher: {...actor}, manifestVersion: version})
  }

  return {
    invitations,
    async commitInvitationPublication(publisher: AgreementParticipant, version: string, roster: readonly AgreementParticipant[],
      confirmPublisher?: () => Promise<void>) {
      const actor = readPublisher(publisher)
      if (!actor || !validVersion(version)) return false
      const authorization = await index.get(actor, version)
      if (!authorization?.decision.approved || !await isCurrent(actor, version, authorization.decision)) return false
      await confirmPublisher?.()
      return invitations.addressIf(version, roster, async transaction =>
        (await index.get(actor, version, transaction))?.revision === authorization.revision)
    },

    async authorizeInvitationPublication(publisher: AgreementParticipant, version: string): Promise<boolean> {
      const actor = readPublisher(publisher)
      if (!actor || !validVersion(version)) return false
      const stored = await index.get(actor, version)
      if (!stored?.decision.approved || !await isCurrent(actor, version, stored.decision)) return false
      return (await index.get(actor, version))?.revision === stored.revision
    },

    async readRevision(publisher: AgreementParticipant, version: string): Promise<string | undefined> {
      const actor = readPublisher(publisher)
      if (!actor || !validVersion(version)) return undefined
      return (await index.get(actor, version))?.revision
    },

    async change(command: AgreementPublicationChange): Promise<string | undefined> {
      const actor = readPublisher(command.publisher)
      const {manifestVersion: version, approved, expectedRevision, decisionReference} = command
      if (!actor || !validVersion(version) || typeof approved !== 'boolean' || !matches(filingReference, decisionReference)
        || (expectedRevision === null ? !approved : !matches(filingReference, expectedRevision))) {
        throw new TypeError('Invalid agreement publication decision.')
      }

      const decision = {expectedRevision, decisionReference, approved}
      if (!await authority.authorizeChange({...decision, publisher: {...actor}, manifestVersion: version})) return undefined
      const current = await index.get(actor, version)
      if (current && isDeepStrictEqual(current.decision, decision)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision) return undefined
      if (approved && !await isCurrent(actor, version, decision)) return undefined

      const next = {version, revision: randomUUID(), decision}
      const stored = await index.replaceIf(actor, next, row => (row?.revision ?? null) === expectedRevision)
      if (stored) return stored.revision
      const winner = await index.get(actor, version)
      return winner && isDeepStrictEqual(winner.decision, decision) ? winner.revision : undefined
    },
  }
}
