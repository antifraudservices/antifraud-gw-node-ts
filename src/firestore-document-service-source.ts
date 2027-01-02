import {createVaultAddressedInvoiceReceiptRepository} from './addressed-invoice-intake.js'
import {Firestore} from '@google-cloud/firestore'
import {decodeInvoiceDocumentManifest, verifyInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import type {ICryptography} from 'antifraud-data-utils-ts/cryptography'
import type {DocumentServiceSource} from './configured-server.js'
import {
  isScopedVaultPrefix,
  type ConfidentialArtifactWallet, type GatewayPersistenceProfile,
} from './demo-persistence.js'
import {createVaultDisclosureRevocations} from './vault-disclosure-revocations.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'
import {createFirestoreDocumentUploadQuota} from './document-upload-quota.js'
import {createVaultDocumentDisclosureRepository} from './vault-document-disclosure-repository.js'
import {createFirestoreInvoiceCommunicationAdmissions, type InvoiceCommunicationAdmissionAuthority} from './firestore-invoice-communication-admissions.js'
import {createInvoiceCommunicationJobRetention, createVaultInvoiceCommunicationJobs,
  type InvoiceCommunicationJobVault} from './vault-invoice-communication-jobs.js'
import {createInvoiceOfflineExports} from './invoice-offline-exports.js'
import {createVaultOfflineExportDocuments} from './vault-invoice-offline-exports.js'
import {createVaultDocumentPortalSourceSessions} from './firestore-document-portal-source-sessions.js'
import {createFirestoreInvoiceIntakeProfile, type FirestoreInvoiceIntakeConfiguration} from './firestore-invoice-intake-profile.js'
import {createFirestoreInvoiceIssuerTrust, type InvoiceIssuerEnrollmentAuthority} from './firestore-invoice-issuer-trust.js'
import type {InvoiceSettlementAuthority} from './invoice-settlement.js'
import {createVaultInvoiceSettlements} from './vault-invoice-settlement.js'
import {createFirestoreInvoiceWorkloadAudit} from './firestore-invoice-workload-audit.js'
import {createFirestoreLinkedDocumentRepository} from './firestore-linked-document-repository.js'
import {createAdmittedLinkedProviderResolver, createFirestoreLinkedProviderAdmissions} from './firestore-linked-provider-admissions.js'
import type {InvoiceIssuanceApprovalAuthority} from './invoice-issuance-approvals.js'
import type {InvoiceIssuingDependencies} from './invoice-issuing-manager.js'
import type {InvoiceProofAuthority} from './invoice-proof-verification.js'
import {LinkedDocumentManager} from './linked-document-manager.js'
import {createStripeSandboxProfessionalLicenceInvoiceAuthority} from './professional-licence-invoice-authority.js'
import {createVaultConfidentialArtifactStore} from './vault-confidential-artifacts.js'
import {createVaultInvoiceDocumentIndexRepository} from './vault-invoice-document-index.js'
import {createVaultInvoiceIssuanceApprovals} from './vault-invoice-issuance-approvals.js'
import {createVaultInvoiceProofRepository} from './vault-invoice-proof-repository.js'
import type {AgreementProofDependencies} from './agreement-proof-manager.js'
import type {SectionDocumentIndex} from './section-document-index.js'
import {createVaultAgreementProofRepository} from './vault-agreement-proof-repository.js'
import type {FulfillmentRequestDependencies} from './fulfillment-request-manager.js'
import type {FulfillmentSigningDependencies} from './fulfillment-signing-manager.js'
import type {InvoiceFulfillmentAuthority} from './invoice-fulfillment-verification.js'
import {createFulfillmentAcceptanceRepository, fulfillmentAcceptancePolicy, fulfillmentRequestPolicy} from './fulfillment-storage.js'
import {createVaultProtectedDocumentIndex, type ProtectedIndexVault} from './vault-protected-document-index.js'
import {createDocumentSectionCatalog, createDocumentSectionCatalogApprovals, createDocumentSectionPolicyResolver,
  documentSectionApprovalPolicy, documentSectionCatalogPolicy, type DocumentSectionCatalogAuthority} from './document-section-catalog.js'
import {sectionDocumentIndexPolicy} from './section-index-storage-policy.js'

type InvoiceProofOptions = Pick<NonNullable<DocumentServiceSource['invoiceProofs']>,
  'fulfillmentAcceptance' | 'accountingSupplierIdentity' | 'readOfflineStatus' | 'readOfflineFulfillmentStatus'>
type AgreementProofAuthority = Omit<AgreementProofDependencies, 'repository'>
type FulfillmentAuthority = Pick<FulfillmentRequestDependencies, 'resolveOrder'>
  & Pick<FulfillmentSigningDependencies, 'encode' | 'resolveSignerKey' | 'verify'>
  & Pick<InvoiceFulfillmentAuthority, 'resolveRequirements' | 'resolveTrustedReceiver'>
type InvoiceIssuanceAuthority = Pick<InvoiceIssuanceApprovalAuthority,
  'authorizeApproval' | 'authorizeWithdrawal'> & Pick<InvoiceIssuingDependencies, 'resolveSignerKey'>

type ProfessionalLicenceAuthorityOptions = Omit<Parameters<typeof createStripeSandboxProfessionalLicenceInvoiceAuthority>[0],
  'approve' | 'readApprovedInvoice'> & Readonly<{buyerGatewayOrigin: string}>

type FirestoreDocumentStorage = Readonly<{client: Firestore; target: NonNullable<GatewayPersistenceProfile['documentFirestore']>}>
type PortalSessionStorage = Readonly<{
  vault: ProtectedIndexVault
  keys: FirestoreInvoiceIntakeConfiguration['keys']
}>

export function openFirestoreDocumentStorage(target: NonNullable<GatewayPersistenceProfile['documentFirestore']>): FirestoreDocumentStorage {
  const settings = Object.freeze({...target})
  return Object.freeze({client: new Firestore(settings), target: settings})
}

export type FirestoreDocumentServiceConfiguration = Omit<FirestoreInvoiceIntakeConfiguration, 'firestore' | 'prefix' | 'invoiceIndexRepository' | 'receiptRepository' | 'openPortalSourceSessions'> & Readonly<{
  firestore?: Firestore
  storage?: FirestoreDocumentStorage
  persistence: GatewayPersistenceProfile
  invoiceVault: ProtectedIndexVault & InvoiceCommunicationJobVault
  closeInvoiceVault?: () => Promise<void>
  portalSessionStorage?: PortalSessionStorage
  disclosureRevocationVault?: SectionalDocumentVault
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
  documentSectionCatalogAuthority?: DocumentSectionCatalogAuthority
  agreementProofAuthority?: AgreementProofAuthority | ((sections: SectionDocumentIndex) => AgreementProofAuthority)
  fulfillmentAuthority?: FulfillmentAuthority
  invoiceCommunications?: Omit<NonNullable<DocumentServiceSource['invoiceCommunications']>,
    'jobs' | 'prefix' | 'employmentEvidence' | 'invoiceOfflinePackages' | 'educationBookletPackages' | 'agreementOfflinePackages' | 'indexReads' | 'invoiceGrants' | 'invoiceIssuance' | 'settlements' | 'receiptRecording' | 'resolveEnrollment' | 'resolveDisclosureEnrollment' | 'sectionReads' | 'sectionUploads'> & Readonly<{
      invoiceOfflinePackages?: {keys: Parameters<typeof createInvoiceOfflineExports>[1]}
      educationBookletPackages?: {keys: Parameters<typeof createInvoiceOfflineExports>[1]}
      agreementOfflinePackages?: {keys: Parameters<typeof createInvoiceOfflineExports>[1]}
      employmentEvidence?: Omit<import('./employment-evidence-communication.js').RegisteredEmploymentEvidence, 'store'>
        & {keys: Parameters<typeof createInvoiceOfflineExports>[1]}
    }>
}>

/** Compose the durable document adapters under the Gateway's named deployment profile. */
export function createFirestoreDocumentServiceSource({
  firestore: injectedFirestore, storage, persistence, invoiceVault, closeInvoiceVault, portalSessionStorage, disclosureRevocationVault, keys, trust, authority, wallet, limitsFor, openLinkedReader, cryptography, invoiceIssuerEnrollment,
  invoiceProofs, resolveInvoiceIntakeCustody, invoiceIssuanceAuthority, invoiceSettlementAuthority, communicationAuthority, invoiceCommunications, documentSectionCatalogAuthority, agreementProofAuthority, fulfillmentAuthority,
}: FirestoreDocumentServiceConfiguration) {
  const {collectionPrefix: prefix, documentIndexProfile: profile, environment, documentFirestore: target, vaultScope} = persistence
  if (!persistence.enabled || persistence.disposable || environment === 'demo' || !vaultScope || prefix !== vaultScope + '__'
    || (profile !== 'personal' && profile !== 'professional') || !isScopedVaultPrefix(prefix)) {
    throw new Error('Document service storage requires a named, enabled deployment profile.')
  }
  if (!invoiceVault || typeof invoiceVault.get !== 'function' || typeof invoiceVault.query !== 'function'
    || typeof invoiceVault.transactVaultDocuments !== 'function') {
    throw new Error('Document service storage requires the configured invoice Vault repository.')
  }
  if (portalSessionStorage && (!authority.portalSourceSessions || typeof portalSessionStorage.vault?.get !== 'function'
    || typeof portalSessionStorage.vault.transactVaultDocuments !== 'function')) {
    throw new Error('Separate portal session storage requires an authoritative portal session Vault.')
  }
  const revocationVault = disclosureRevocationVault ?? portalSessionStorage?.vault
  if (revocationVault && (revocationVault === invoiceVault || typeof revocationVault.get !== 'function'
    || typeof revocationVault.transactVaultDocuments !== 'function')) {
    throw new Error('Disclosure withdrawals require an independent authority Vault.')
  }
  const sessionStorage = portalSessionStorage ?? {vault: invoiceVault, keys}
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
  if (fulfillmentAuthority && invoiceProofs?.fulfillmentAcceptance) {
    throw new Error('Select one authoritative fulfillment policy for this document profile.')
  }
  const fulfillmentRepository = fulfillmentAuthority && createFulfillmentAcceptanceRepository(
    createVaultProtectedDocumentIndex(invoiceVault, vaultScope, keys, fulfillmentAcceptancePolicy))
  const fulfillment = fulfillmentAuthority && fulfillmentRepository ? {
    resolveRequirements: fulfillmentAuthority.resolveRequirements.bind(fulfillmentAuthority),
    resolveTrustedReceiver: fulfillmentAuthority.resolveTrustedReceiver.bind(fulfillmentAuthority),
    resolveProof: fulfillmentRepository.get,
    verify: fulfillmentAuthority.verify.bind(fulfillmentAuthority),
  } : invoiceProofs?.fulfillmentAcceptance
  if (trust.workload && (typeof fulfillment?.resolveRequirements !== 'function'
    || typeof fulfillment.resolveProof !== 'function' || typeof fulfillment.resolveTrustedReceiver !== 'function'
    || typeof fulfillment.verify !== 'function')) {
    throw new Error('Invoice accounting workloads require an authoritative fulfillment policy.')
  }
  if (invoiceSettlementAuthority && (typeof invoiceSettlementAuthority.resolveAuthorizedInvoice !== 'function'
    || typeof invoiceSettlementAuthority.readVerifiedReceipt !== 'function')) {
    throw new Error('Invoice settlements require authoritative adjudication and receipt readback.')
  }
  const purgeJobs = createInvoiceCommunicationJobRetention(invoiceVault, vaultScope)
  const offlineDocuments = invoiceCommunications?.invoiceOfflinePackages || invoiceCommunications?.educationBookletPackages
    || invoiceCommunications?.agreementOfflinePackages || invoiceCommunications?.employmentEvidence
    ? createVaultOfflineExportDocuments(invoiceVault, vaultScope) : undefined
  const purgeOffline = offlineDocuments?.purgeExpired
  const purgeExpiredInvoiceCommunicationJobs = purgeJobs && (async (atSeconds?: number) =>
    await purgeJobs(atSeconds) + (await purgeOffline?.(atSeconds) ?? 0))
  const documentSectionCatalog = documentSectionCatalogAuthority && (() => {
    const {authorizeChange, isApprovalCurrent} = documentSectionCatalogAuthority
    if (typeof authorizeChange !== 'function' || typeof isApprovalCurrent !== 'function') {
      throw new Error('Document sections require a current catalog approval authority.')
    }
    const catalog = createDocumentSectionCatalog(createVaultProtectedDocumentIndex(invoiceVault, vaultScope, keys, documentSectionCatalogPolicy))
    const approvals = createDocumentSectionCatalogApprovals(
      createVaultProtectedDocumentIndex(invoiceVault, vaultScope, keys, documentSectionApprovalPolicy), {
        catalog, authorizeChange: authorizeChange.bind(documentSectionCatalogAuthority),
        isApprovalCurrent: isApprovalCurrent.bind(documentSectionCatalogAuthority),
      },
    )
    return {catalog, approvals}
  })()
  const invoiceIndexRepository = createVaultInvoiceDocumentIndexRepository(invoiceVault, vaultScope, keys)
  const receiptRepository = createVaultAddressedInvoiceReceiptRepository(invoiceVault, vaultScope, keys)
  const intake = createFirestoreInvoiceIntakeProfile({
    firestore, prefix, keys, trust, authority, invoiceIndexRepository, receiptRepository,
    openPortalSourceSessions: sessionAuthority =>
      createVaultDocumentPortalSourceSessions(sessionStorage.vault, vaultScope, sessionStorage.keys, sessionAuthority, trust.now),
  })
  const communications = createFirestoreInvoiceCommunicationAdmissions(firestore, prefix, keys, communicationAuthority)
  const proofRepository = createVaultInvoiceProofRepository(invoiceVault, vaultScope, keys)
  const invoiceIssuers = createFirestoreInvoiceIssuerTrust(firestore, prefix, keys, invoiceIssuerEnrollment)
  const providers = createFirestoreLinkedProviderAdmissions(firestore, prefix, keys)
  const linkedDocuments = new LinkedDocumentManager({
    repository: createFirestoreLinkedDocumentRepository(firestore, prefix, keys),
    resolveProvider: createAdmittedLinkedProviderResolver(providers, openLinkedReader),
  })
  const artifacts = createVaultConfidentialArtifactStore({vault: invoiceVault, vaultScope, wallet})
  let agreementProofs: DocumentServiceSource['agreementProofs']
  if (agreementProofAuthority) {
    const repository = createVaultAgreementProofRepository(invoiceVault, vaultScope, keys)
    agreementProofs = typeof agreementProofAuthority === 'function'
      ? sections => ({...agreementProofAuthority(sections), repository})
      : {...agreementProofAuthority, repository}
  }
  const proofAuthority = {
    resolveTrustedIssuer: invoiceIssuers.resolveTrustedIssuer,
    verify: input => verifyInvoiceDocumentManifest(input, cryptography),
    async readOriginal(scope, original) {
      if (original.origin === 'linked') return (await linkedDocuments.read(scope, original.artifactId))?.bytes
      return (await artifacts.forTenant(scope.tenantId).get(original.artifactId, scope.organizationReference)).bytes
    },
  } satisfies InvoiceProofAuthority
  const decodeManifest: InvoiceIssuingDependencies['decodeManifest'] = bytes => decodeInvoiceDocumentManifest(bytes).manifest
  const invoiceIssuanceApprovals = invoiceIssuanceAuthority && createVaultInvoiceIssuanceApprovals(invoiceVault, vaultScope, keys, {
    decodeManifest,
    authorizeApproval: invoiceIssuanceAuthority.authorizeApproval.bind(invoiceIssuanceAuthority),
    authorizeWithdrawal: invoiceIssuanceAuthority.authorizeWithdrawal.bind(invoiceIssuanceAuthority),
  })
  const source = {
    ...intake.source,
    documentStorageTarget: storage?.target,
    resolveInvoiceIntakeCustody,
    artifacts,
    disclosureRepository: createVaultDocumentDisclosureRepository(invoiceVault, vaultScope, keys,
      revocationVault && createVaultDisclosureRevocations(revocationVault, vaultScope)),
    reserveDocumentUpload: createFirestoreDocumentUploadQuota(firestore, prefix, keys, limitsFor),
    recordWorkloadAccess: createFirestoreInvoiceWorkloadAudit(firestore, prefix, keys),
    resolveDisclosureRecipient: authority.tokenAdmissions.resolveDisclosureRecipient.bind(authority.tokenAdmissions),
    linkedDocuments,
    agreementProofs,
    fulfillmentRequests: fulfillmentAuthority && {
      resolveOrder: fulfillmentAuthority.resolveOrder.bind(fulfillmentAuthority),
      repository: createVaultProtectedDocumentIndex(invoiceVault, vaultScope, keys, fulfillmentRequestPolicy),
    },
    fulfillmentSigning: fulfillmentAuthority && fulfillmentRepository && {
      readOriginal: proofAuthority.readOriginal,
      resolveSignerKey: fulfillmentAuthority.resolveSignerKey.bind(fulfillmentAuthority),
      encode: fulfillmentAuthority.encode.bind(fulfillmentAuthority),
      verify: fulfillmentAuthority.verify.bind(fulfillmentAuthority),
      repository: fulfillmentRepository,
    },
    sectionDocuments: documentSectionCatalog ? {
      repository: createVaultProtectedDocumentIndex(invoiceVault, vaultScope, keys, sectionDocumentIndexPolicy),
      resolvePolicy: createDocumentSectionPolicyResolver(documentSectionCatalog.catalog, documentSectionCatalog.approvals.resolveApprovedRevision),
    } : undefined,
    invoiceProofs: {
      ...invoiceProofs, ...proofAuthority,
      fulfillmentAcceptance: fulfillment,
      resolveEvidence: proofRepository.get,
      resolveTrustedIssuerKey: invoiceIssuers.resolveTrustedIssuerKey,
    },
    standingInvoiceDisclosures: invoiceIssuanceAuthority && invoiceIssuanceApprovals ? true : undefined,
    invoiceIssuing: invoiceIssuanceAuthority && invoiceIssuanceApprovals ? {
      ...proofAuthority, decodeManifest,
      requests: invoiceIssuanceApprovals.requests,
      repository: proofRepository,
      resolveSignerKey: invoiceIssuanceAuthority.resolveSignerKey.bind(invoiceIssuanceAuthority),
    } : undefined,
    invoiceSettlements: invoiceSettlementAuthority
      ? {prefix, open: evidence => createVaultInvoiceSettlements(invoiceVault, vaultScope, keys, invoiceSettlementAuthority, evidence)}
      : undefined,
    invoiceCommunications: {
      ...invoiceCommunications,
      ...(documentSectionCatalog && {sectionReads: true as const, sectionUploads: true as const}),
      jobs: createVaultInvoiceCommunicationJobs(invoiceVault, vaultScope), prefix, indexReads: true, invoiceGrants: true,
      invoiceOfflinePackages: offlineDocuments && invoiceCommunications?.invoiceOfflinePackages
        ? createInvoiceOfflineExports(offlineDocuments, invoiceCommunications.invoiceOfflinePackages.keys)
        : undefined,
      educationBookletPackages: offlineDocuments && invoiceCommunications?.educationBookletPackages
        ? createInvoiceOfflineExports(offlineDocuments, invoiceCommunications.educationBookletPackages.keys, 'education_booklet')
        : undefined,
      agreementOfflinePackages: offlineDocuments && invoiceCommunications?.agreementOfflinePackages
        ? createInvoiceOfflineExports(offlineDocuments, invoiceCommunications.agreementOfflinePackages.keys, 'agreement')
        : undefined,
      employmentEvidence: offlineDocuments && invoiceCommunications?.employmentEvidence ? {
        resolveSelection: invoiceCommunications.employmentEvidence.resolveSelection,
        store: createInvoiceOfflineExports(offlineDocuments, invoiceCommunications.employmentEvidence.keys, 'employment'),
      } : undefined,
      invoiceIssuance: invoiceIssuanceApprovals ? true : undefined,
      settlements: invoiceSettlementAuthority ? true : undefined,
      receiptRecording: invoiceSettlementAuthority ? true : undefined,
      resolveEnrollment: communications.resolveEnrollment,
      resolveDisclosureEnrollment: communications.resolveDisclosureEnrollment,
    },
    purgeExpiredInvoiceCommunicationJobs,
    async checkStorageReadiness() {
      await Promise.all([
        invoiceVault.get(prefix + 'documents', 'storage-readiness', 'invoice_document_index'),
        portalSessionStorage?.vault.get(prefix + 'documents', 'storage-readiness', 'document_portal_source_sessions'),
        revocationVault?.get(prefix + 'documents', 'storage-readiness', 'document_disclosure_revocations'),
        firestore.collection(prefix + 'invoice_communication_admissions').select().limit(1).get(),
      ])
    },
    async close() {
      try {
        await closeInvoiceVault?.()
      } finally {
        await firestore.terminate()
      }
    },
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

  return {source, enrollment: {...intake.enrollment, providers, invoiceIssuers, invoiceIssuanceApprovals, communications, documentSectionCatalog,
    openProfessionalLicenceInvoiceAuthority}, proofRepository}
}
