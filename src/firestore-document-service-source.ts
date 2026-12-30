import type {Firestore} from '@google-cloud/firestore'
import {decodeInvoiceDocumentManifest, verifyInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import type {ICryptography} from 'antifraud-data-utils-ts/cryptography'
import type {DocumentServiceSource} from './configured-server.js'
import {
  ConfidentialArtifactStore, FirestoreGatewayDocumentBackend, NamespacedGatewayDocumentStore,
  type ConfidentialArtifactWallet, type GatewayPersistenceProfile,
} from './demo-persistence.js'
import {createFirestoreDocumentUploadQuota} from './document-upload-quota.js'
import {GatewayDocumentObjectBackend} from './durable-demo-adapters.js'
import {createFirestoreDocumentDisclosureRepository} from './firestore-document-disclosure-repository.js'
import {createFirestoreInvoiceCommunicationAdmissions, type InvoiceCommunicationAdmissionAuthority} from './firestore-invoice-communication-admissions.js'
import {firestoreInvoiceDocumentIndexCollection} from './firestore-invoice-document-index.js'
import {createFirestoreInvoiceIntakeProfile, type FirestoreInvoiceIntakeConfiguration} from './firestore-invoice-intake-profile.js'
import {createFirestoreInvoiceIssuanceApprovals} from './firestore-invoice-issuance-approvals.js'
import {createFirestoreInvoiceIssuerTrust, type InvoiceIssuerEnrollmentAuthority} from './firestore-invoice-issuer-trust.js'
import {createFirestoreInvoiceProofRepository} from './firestore-invoice-proof-repository.js'
import type {InvoiceSettlementAuthority} from './firestore-invoice-settlement.js'
import {createFirestoreInvoiceWorkloadAudit} from './firestore-invoice-workload-audit.js'
import {createFirestoreLinkedDocumentRepository} from './firestore-linked-document-repository.js'
import {createAdmittedLinkedProviderResolver, createFirestoreLinkedProviderAdmissions} from './firestore-linked-provider-admissions.js'
import type {InvoiceIssuingDependencies} from './invoice-issuing-manager.js'
import type {InvoiceProofAuthority} from './invoice-proof-verification.js'
import {LinkedDocumentManager} from './linked-document-manager.js'

type InvoiceProofOptions = Pick<NonNullable<DocumentServiceSource['invoiceProofs']>,
  'fulfillmentAcceptance' | 'accountingSupplierIdentity' | 'readOfflineStatus' | 'readOfflineFulfillmentStatus'>
type InvoiceIssuanceAuthority = Pick<Parameters<typeof createFirestoreInvoiceIssuanceApprovals>[3],
  'authorizeApproval' | 'authorizeWithdrawal'> & Pick<InvoiceIssuingDependencies, 'resolveSignerKey'>

export type FirestoreDocumentServiceConfiguration = Omit<FirestoreInvoiceIntakeConfiguration, 'firestore' | 'prefix'> & Readonly<{
  firestore: Firestore
  persistence: GatewayPersistenceProfile
  wallet: ConfidentialArtifactWallet
  limitsFor: Parameters<typeof createFirestoreDocumentUploadQuota>[3]
  openLinkedReader: NonNullable<DocumentServiceSource['linkedProviderAuthority']>['openReader']
  cryptography: ICryptography
  invoiceIssuerEnrollment: InvoiceIssuerEnrollmentAuthority
  invoiceProofs?: InvoiceProofOptions
  resolveInvoiceIntakeCustody?: DocumentServiceSource['resolveInvoiceIntakeCustody']
  invoiceIssuanceAuthority?: InvoiceIssuanceAuthority
  invoiceSettlementAuthority?: InvoiceSettlementAuthority
  communicationAuthority: InvoiceCommunicationAdmissionAuthority
  invoiceCommunications?: Omit<NonNullable<DocumentServiceSource['invoiceCommunications']>,
    'firestore' | 'prefix' | 'indexReads' | 'invoiceGrants' | 'invoiceIssuance' | 'settlements' | 'receiptRecording' | 'resolveEnrollment' | 'resolveDisclosureEnrollment'>
}>

/** Compose the durable document adapters under the Gateway's named deployment profile. */
export function createFirestoreDocumentServiceSource({
  firestore, persistence, keys, trust, authority, wallet, limitsFor, openLinkedReader, cryptography, invoiceIssuerEnrollment,
  invoiceProofs, resolveInvoiceIntakeCustody, invoiceIssuanceAuthority, invoiceSettlementAuthority, communicationAuthority, invoiceCommunications,
}: FirestoreDocumentServiceConfiguration) {
  const {collectionPrefix: prefix, documentIndexProfile: profile, environment} = persistence
  const namespace = environment === 'test-network' ? 'test_network' : environment
  if (!persistence.enabled || persistence.disposable || environment === 'demo'
    || (profile !== 'personal' && profile !== 'professional') || prefix !== `antifraud_${namespace}_${profile}_`) {
    throw new Error('Document service storage requires a named, enabled deployment profile.')
  }
  if (typeof cryptography?.verifyDetachedJws !== 'function'
    || typeof invoiceIssuerEnrollment?.resolveVerifiedIssuer !== 'function'
    || typeof invoiceIssuerEnrollment?.readEnrolledKey !== 'function'
    || typeof invoiceIssuerEnrollment?.authorizeChange !== 'function') {
    throw new Error('Document invoice proof requires a configured issuer enrollment and detached verifier.')
  }
  if (typeof communicationAuthority?.authorizeChange !== 'function' || typeof communicationAuthority?.openCustody !== 'function') {
    throw new Error('Document invoices require a registered Communication authority.')
  }
  const fulfillment = invoiceProofs?.fulfillmentAcceptance
  if (trust.workload && (typeof fulfillment?.resolveRequirements !== 'function'
    || typeof fulfillment.resolveProof !== 'function' || typeof fulfillment.resolveTrustedReceiver !== 'function'
    || typeof fulfillment.verify !== 'function')) {
    throw new Error('Invoice accounting workloads require an authoritative fulfillment policy.')
  }
  const intake = createFirestoreInvoiceIntakeProfile({firestore, prefix, keys, trust, authority})
  const communications = createFirestoreInvoiceCommunicationAdmissions(firestore, prefix, keys, communicationAuthority)
  const proofRepository = createFirestoreInvoiceProofRepository(firestore, prefix, keys)
  const invoiceIssuers = createFirestoreInvoiceIssuerTrust(firestore, prefix, keys, invoiceIssuerEnrollment)
  const providers = createFirestoreLinkedProviderAdmissions(firestore, prefix, keys)
  const linkedDocuments = new LinkedDocumentManager({
    repository: createFirestoreLinkedDocumentRepository(firestore, prefix, keys),
    resolveProvider: createAdmittedLinkedProviderResolver(providers, openLinkedReader),
  })
  const documents = new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(firestore), prefix)
  const artifacts = new ConfidentialArtifactStore({objects: new GatewayDocumentObjectBackend(documents), objectPrefix: prefix, wallet})
  const proofAuthority = {
    resolveTrustedIssuer: invoiceIssuers.resolveTrustedIssuer,
    verify: input => verifyInvoiceDocumentManifest(input, cryptography),
    async readOriginal(scope, original) {
      if (original.origin === 'linked') return (await linkedDocuments.read(scope, original.artifactId))?.bytes
      return (await artifacts.forTenant(scope.tenantId).get(original.artifactId, scope.organizationReference)).bytes
    },
  } satisfies InvoiceProofAuthority
  const decodeManifest: InvoiceIssuingDependencies['decodeManifest'] = bytes => decodeInvoiceDocumentManifest(bytes).manifest
  const invoiceIssuanceApprovals = invoiceIssuanceAuthority && createFirestoreInvoiceIssuanceApprovals(firestore, prefix, keys, {
    decodeManifest,
    authorizeApproval: invoiceIssuanceAuthority.authorizeApproval.bind(invoiceIssuanceAuthority),
    authorizeWithdrawal: invoiceIssuanceAuthority.authorizeWithdrawal.bind(invoiceIssuanceAuthority),
  })
  const source = {
    ...intake.source,
    documentFirestore: firestore,
    resolveInvoiceIntakeCustody,
    artifacts,
    disclosureRepository: createFirestoreDocumentDisclosureRepository(firestore, prefix, keys),
    reserveDocumentUpload: createFirestoreDocumentUploadQuota(firestore, prefix, keys, limitsFor),
    recordWorkloadAccess: createFirestoreInvoiceWorkloadAudit(firestore, prefix, keys),
    resolveDisclosureRecipient: authority.tokenAdmissions.resolveDisclosureRecipient.bind(authority.tokenAdmissions),
    linkedDocuments,
    invoiceProofs: {
      ...invoiceProofs, ...proofAuthority,
      resolveEvidence: proofRepository.get,
      resolveTrustedIssuerKey: invoiceIssuers.resolveTrustedIssuerKey,
    },
    invoiceIssuing: invoiceIssuanceAuthority && invoiceIssuanceApprovals ? {
      ...proofAuthority, decodeManifest,
      requests: invoiceIssuanceApprovals.requests,
      repository: proofRepository,
      resolveSignerKey: invoiceIssuanceAuthority.resolveSignerKey.bind(invoiceIssuanceAuthority),
    } : undefined,
    invoiceSettlements: invoiceSettlementAuthority
      ? {firestore, prefix, keys, authority: invoiceSettlementAuthority}
      : undefined,
    invoiceCommunications: {
      ...invoiceCommunications, firestore, prefix, indexReads: true, invoiceGrants: true,
      invoiceIssuance: invoiceIssuanceApprovals ? true : undefined,
      settlements: invoiceSettlementAuthority ? true : undefined,
      receiptRecording: invoiceSettlementAuthority ? true : undefined,
      resolveEnrollment: communications.resolveEnrollment,
      resolveDisclosureEnrollment: communications.resolveDisclosureEnrollment,
    },
    async checkStorageReadiness() {
      await firestore.collection(prefix + firestoreInvoiceDocumentIndexCollection).select().limit(1).get()
    },
    close: () => firestore.terminate(),
  } satisfies DocumentServiceSource
  return {source, enrollment: {...intake.enrollment, providers, invoiceIssuers, invoiceIssuanceApprovals, communications}, proofRepository}
}
