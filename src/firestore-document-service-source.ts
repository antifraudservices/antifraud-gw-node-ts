import {Firestore} from '@google-cloud/firestore'
import {decodeInvoiceDocumentManifest, verifyInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import type {ICryptography} from 'antifraud-data-utils-ts/cryptography'
import type {DocumentServiceSource} from './configured-server.js'
import {
  ConfidentialArtifactStore, FirestoreGatewayDocumentBackend, NamespacedGatewayDocumentStore, isScopedVaultPrefix,
  type ConfidentialArtifactWallet, type GatewayPersistenceProfile,
} from './demo-persistence.js'
import {createFirestoreDocumentUploadQuota} from './document-upload-quota.js'
import {GatewayDocumentObjectBackend} from './durable-demo-adapters.js'
import {createFirestoreDocumentDisclosureRepository} from './firestore-document-disclosure-repository.js'
import {createFirestoreInvoiceCommunicationAdmissions, type InvoiceCommunicationAdmissionAuthority} from './firestore-invoice-communication-admissions.js'
import {FirestoreInvoiceCommunicationJobs} from './firestore-invoice-communication-jobs.js'
import {createInvoiceOfflineExports} from './invoice-offline-exports.js'
import {firestoreInvoiceDocumentIndexCollection} from './firestore-invoice-document-index.js'
import {createFirestoreInvoiceIntakeProfile, type FirestoreInvoiceIntakeConfiguration} from './firestore-invoice-intake-profile.js'
import {createFirestoreInvoiceIssuanceApprovals} from './firestore-invoice-issuance-approvals.js'
import {createFirestoreInvoiceIssuerTrust, type InvoiceIssuerEnrollmentAuthority} from './firestore-invoice-issuer-trust.js'
import {createFirestoreInvoiceProofRepository} from './firestore-invoice-proof-repository.js'
import {createFirestoreInvoiceSettlements, type InvoiceSettlementAuthority} from './firestore-invoice-settlement.js'
import {createFirestoreInvoiceWorkloadAudit} from './firestore-invoice-workload-audit.js'
import {createFirestoreLinkedDocumentRepository} from './firestore-linked-document-repository.js'
import {createAdmittedLinkedProviderResolver, createFirestoreLinkedProviderAdmissions} from './firestore-linked-provider-admissions.js'
import type {InvoiceIssuingDependencies} from './invoice-issuing-manager.js'
import type {InvoiceProofAuthority} from './invoice-proof-verification.js'
import {LinkedDocumentManager} from './linked-document-manager.js'
import {createStripeSandboxProfessionalLicenceInvoiceAuthority} from './professional-licence-invoice-authority.js'

type InvoiceProofOptions = Pick<NonNullable<DocumentServiceSource['invoiceProofs']>,
  'fulfillmentAcceptance' | 'accountingSupplierIdentity' | 'readOfflineStatus' | 'readOfflineFulfillmentStatus'>
type InvoiceIssuanceAuthority = Pick<Parameters<typeof createFirestoreInvoiceIssuanceApprovals>[3],
  'authorizeApproval' | 'authorizeWithdrawal'> & Pick<InvoiceIssuingDependencies, 'resolveSignerKey'>

type ProfessionalLicenceAuthorityOptions = Omit<Parameters<typeof createStripeSandboxProfessionalLicenceInvoiceAuthority>[0],
  'approve' | 'readApprovedInvoice'> & Readonly<{buyerGatewayOrigin: string}>

type FirestoreDocumentStorage = Readonly<{client: Firestore; target: NonNullable<GatewayPersistenceProfile['documentFirestore']>}>

export function openFirestoreDocumentStorage(target: NonNullable<GatewayPersistenceProfile['documentFirestore']>): FirestoreDocumentStorage {
  const settings = Object.freeze({...target})
  return Object.freeze({client: new Firestore(settings), target: settings})
}

export type FirestoreDocumentServiceConfiguration = Omit<FirestoreInvoiceIntakeConfiguration, 'firestore' | 'prefix'> & Readonly<{
  firestore?: Firestore
  storage?: FirestoreDocumentStorage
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
    'jobs' | 'prefix' | 'invoiceOfflinePackages' | 'indexReads' | 'invoiceGrants' | 'invoiceIssuance' | 'settlements' | 'receiptRecording' | 'resolveEnrollment' | 'resolveDisclosureEnrollment'> & Readonly<{invoiceOfflinePackages?: {keys: Parameters<typeof createInvoiceOfflineExports>[1]}}>
}>

/** Compose the durable document adapters under the Gateway's named deployment profile. */
export function createFirestoreDocumentServiceSource({
  firestore: injectedFirestore, storage, persistence, keys, trust, authority, wallet, limitsFor, openLinkedReader, cryptography, invoiceIssuerEnrollment,
  invoiceProofs, resolveInvoiceIntakeCustody, invoiceIssuanceAuthority, invoiceSettlementAuthority, communicationAuthority, invoiceCommunications,
}: FirestoreDocumentServiceConfiguration) {
  const {collectionPrefix: prefix, documentIndexProfile: profile, environment, documentFirestore: target} = persistence
  if (!persistence.enabled || persistence.disposable || environment === 'demo' || prefix !== persistence.vaultScope + '__'
    || (profile !== 'personal' && profile !== 'professional') || !isScopedVaultPrefix(prefix)) {
    throw new Error('Document service storage requires a named, enabled deployment profile.')
  }
  const firestore = storage?.client ?? injectedFirestore
  if (!firestore || (storage && injectedFirestore)
    || (target && (storage?.target.projectId !== target.projectId || storage.target.databaseId !== target.databaseId
      || firestore.databaseId !== target.databaseId))) {
    throw new Error('The Firestore storage adapter requires the configured database for the document profile.')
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
  if (invoiceSettlementAuthority && (typeof invoiceSettlementAuthority.resolveAuthorizedInvoice !== 'function'
    || typeof invoiceSettlementAuthority.readVerifiedReceipt !== 'function')) {
    throw new Error('Invoice settlements require authoritative adjudication and receipt readback.')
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
    documentStorageTarget: storage?.target,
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
      ? {prefix, open: evidence => createFirestoreInvoiceSettlements(firestore, prefix, keys, invoiceSettlementAuthority, evidence)}
      : undefined,
    invoiceCommunications: {
      ...invoiceCommunications, jobs: new FirestoreInvoiceCommunicationJobs(firestore, prefix), prefix, indexReads: true, invoiceGrants: true,
      invoiceOfflinePackages: invoiceCommunications?.invoiceOfflinePackages
        ? createInvoiceOfflineExports(documents, invoiceCommunications.invoiceOfflinePackages.keys)
        : undefined,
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
  function openProfessionalLicenceInvoiceAuthority({
    buyerGatewayOrigin, readActiveEnrollment, ...paymentAuthority
  }: ProfessionalLicenceAuthorityOptions) {
    const origin = URL.parse(buyerGatewayOrigin)
    if (profile !== 'professional' || !invoiceIssuanceApprovals
      || !origin || origin.protocol !== 'https:' || origin.origin !== buyerGatewayOrigin) {
      throw new Error('Licence invoice authority requires the professional issuance profile and its HTTPS buyer Gateway origin.')
    }
    const intakeEndpoint = origin.origin + '/v1/didcomm/invoice-intake'
    return createStripeSandboxProfessionalLicenceInvoiceAuthority({
      ...paymentAuthority,
      approve: invoiceIssuanceApprovals.approve,
      readApprovedInvoice: invoiceIssuanceApprovals.requests.resolveInvoice,
      async readActiveEnrollment(parties) {
        const registered = await readActiveEnrollment(parties)
        if (!registered || registered.destination?.serviceReference !== intakeEndpoint) return
        const indexReference = registered.indexRecipientReference
        const filed = await intake.enrollment.destinations.resolveVerifiedRecipient(indexReference)
        if (registered.indexRecipientReference === indexReference && registered.destination?.serviceReference === intakeEndpoint
          && filed?.actor.tenantId === registered.recipient.tenantId
          && filed.actor.organizationReference === registered.recipient.organizationReference
          && filed.actor.capabilities.includes('confidential-artifact:write')) return registered
      },
    })
  }

  return {source, enrollment: {...intake.enrollment, providers, invoiceIssuers, invoiceIssuanceApprovals, communications,
    openProfessionalLicenceInvoiceAuthority}, proofRepository}
}
