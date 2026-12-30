import type {Firestore} from '@google-cloud/firestore'
import type {DocumentServiceSource} from './configured-server.js'
import {
  ConfidentialArtifactStore, FirestoreGatewayDocumentBackend, NamespacedGatewayDocumentStore,
  type ConfidentialArtifactWallet, type GatewayPersistenceProfile,
} from './demo-persistence.js'
import {createFirestoreDocumentUploadQuota} from './document-upload-quota.js'
import {GatewayDocumentObjectBackend} from './durable-demo-adapters.js'
import {createFirestoreDocumentDisclosureRepository} from './firestore-document-disclosure-repository.js'
import {createFirestoreInvoiceIntakeProfile, type FirestoreInvoiceIntakeConfiguration} from './firestore-invoice-intake-profile.js'
import {createFirestoreInvoiceProofRepository} from './firestore-invoice-proof-repository.js'
import {createFirestoreInvoiceWorkloadAudit} from './firestore-invoice-workload-audit.js'
import {createFirestoreLinkedDocumentRepository} from './firestore-linked-document-repository.js'
import {createFirestoreLinkedProviderAdmissions} from './firestore-linked-provider-admissions.js'

export type FirestoreDocumentServiceConfiguration = Omit<FirestoreInvoiceIntakeConfiguration, 'firestore' | 'prefix'> & Readonly<{
  firestore: Firestore
  persistence: GatewayPersistenceProfile
  wallet: ConfidentialArtifactWallet
  limitsFor: Parameters<typeof createFirestoreDocumentUploadQuota>[3]
  openLinkedReader: NonNullable<DocumentServiceSource['linkedProviderAuthority']>['openReader']
  invoiceProofs: Omit<NonNullable<DocumentServiceSource['invoiceProofs']>, 'resolveEvidence'>
  invoiceCommunications: Omit<NonNullable<DocumentServiceSource['invoiceCommunications']>, 'firestore' | 'prefix' | 'indexReads'>
}>

/** Compose the durable document adapters under the Gateway's named deployment profile. */
export function createFirestoreDocumentServiceSource({
  firestore, persistence, keys, trust, authority, wallet, limitsFor, openLinkedReader, invoiceProofs, invoiceCommunications,
}: FirestoreDocumentServiceConfiguration) {
  const {collectionPrefix: prefix, documentIndexProfile: profile, environment} = persistence
  const namespace = environment === 'test-network' ? 'test_network' : environment
  if (!persistence.enabled || persistence.disposable || environment === 'demo'
    || (profile !== 'personal' && profile !== 'professional') || prefix !== `antifraud_${namespace}_${profile}_`) {
    throw new Error('Document service storage requires a named, enabled deployment profile.')
  }
  const intake = createFirestoreInvoiceIntakeProfile({firestore, prefix, keys, trust, authority})
  const proofRepository = createFirestoreInvoiceProofRepository(firestore, prefix, keys)
  const providers = createFirestoreLinkedProviderAdmissions(firestore, prefix, keys)
  const documents = new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(firestore), prefix)
  const source = {
    ...intake.source,
    artifacts: new ConfidentialArtifactStore({objects: new GatewayDocumentObjectBackend(documents), objectPrefix: prefix, wallet}),
    disclosureRepository: createFirestoreDocumentDisclosureRepository(firestore, prefix, keys),
    reserveDocumentUpload: createFirestoreDocumentUploadQuota(firestore, prefix, keys, limitsFor),
    recordWorkloadAccess: createFirestoreInvoiceWorkloadAudit(firestore, prefix, keys),
    resolveDisclosureRecipient: authority.tokenAdmissions.resolveDisclosureRecipient.bind(authority.tokenAdmissions),
    linkedProviderAuthority: {
      repository: createFirestoreLinkedDocumentRepository(firestore, prefix, keys),
      admissions: providers,
      openReader: openLinkedReader,
    },
    invoiceProofs: {...invoiceProofs, resolveEvidence: proofRepository.get},
    invoiceCommunications: {...invoiceCommunications, firestore, prefix, indexReads: true},
    close: () => firestore.terminate(),
  } satisfies DocumentServiceSource
  return {source, enrollment: {...intake.enrollment, providers}, proofRepository}
}
