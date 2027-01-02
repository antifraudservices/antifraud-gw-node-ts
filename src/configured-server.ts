import {RegisteredAddressedInvoiceIntake, type ResolveInvoiceIntakeCustody} from './registered-addressed-invoice-intake.js'
import {AddressedInvoiceIntake, type AddressedInvoiceIntakeSource, type InvoiceDeliveryDirectory} from './addressed-invoice-intake.js'
import type {AdmitDocumentUpload, ReserveDocumentUpload} from './document-upload-quota.js'
import {createClamdDocumentScanner, requireCleanDocument, withDocumentFileScan} from './document-file-scanner.js'
import {canUseRegisteredInvoiceSource, EncryptedInvoiceCommunicationExchange, type RegisteredInvoiceCommunicationEnrollment} from './encrypted-invoice-communication-exchange.js'
import type {RegisteredOfflinePackages} from './invoice-offline-package-communication.js'
import {InvoiceIssuingManager, type InvoiceIssuingDependencies} from './invoice-issuing-manager.js'
import {FulfillmentRequestManager, type FulfillmentRequestDependencies} from './fulfillment-request-manager.js'
import {FulfillmentSigningManager, type FulfillmentSigningDependencies} from './fulfillment-signing-manager.js'
import {SectionDocumentIndex, type SectionIndexDependencies} from './section-document-index.js'
import {EducationBookletExportManager, type EducationBookletExportDependencies} from './education-booklet-export.js'
import {AgreementProofManager, type AgreementProofDependencies} from './agreement-proof-manager.js'
import {InvoiceProofVerification, type InvoiceProofDependencies} from './invoice-proof-verification.js'
import {InvoiceDocumentIndex, type InvoiceDocumentIndexRepository} from './invoice-document-index.js'
import {createServer, type Server} from 'node:http'
import {isAbsolute} from 'node:path'
import {pathToFileURL} from 'node:url'
import {Firestore} from '@google-cloud/firestore'
import {createGatewayDemoServer} from './demo-server.js'
import {ConfidentialArtifactMissingError, ConfidentialArtifactStore, resolveGatewayPersistenceProfile, type GatewayPersistenceProfile} from './demo-persistence.js'
import {FirestorePresentationReplayStore} from './firestore-presentation-replay-store.js'
import {createKmsReviewedWalletReceiptSigner} from './kms-reviewed-wallet-receipt.js'
import {
  createAntifraudGatewayHttpHandler, handleReviewedWalletApprovalRequest, resolveGatewayNetworkProfile,
  type ConfidentialArtifactRepository, type WorkforceActor,
} from './index.js'
import {createDocumentAccessTokenResolvers, type DocumentAccessTokenBinding} from './document-access-token-resolver.js'
import {DocumentDisclosureManager, type DocumentDisclosureRecipient, type DocumentDisclosureRepository} from './document-disclosure-manager.js'
import {LinkedDocumentManager, type LinkedDocumentRepository} from './linked-document-manager.js'
import {createAdmittedLinkedProviderResolver} from './firestore-linked-provider-admissions.js'
import {ReviewedWalletApprovalManager, reviewedWalletApprovalPath} from './reviewed-wallet-approval.js'

type Environment = Readonly<Record<string, string | undefined>>
export type AuthorityNetwork = 'local-network' | 'test-network' | 'network'
type ApprovalDependencies = ConstructorParameters<typeof ReviewedWalletApprovalManager>[0]
type SignerConfig = Parameters<typeof createKmsReviewedWalletReceiptSigner>[0]

/** A trusted deployment module owns the authoritative evidence and enrollment records. */
export type ReviewedWalletSource = Pick<ApprovalDependencies, 'authority' | 'evidence' | 'cryptography'> & {
  close(): Promise<void>
}

type OpenSource = (modulePath: string, networkKind: AuthorityNetwork) => Promise<ReviewedWalletSource>
type OpenManaged = (config: SignerConfig, collectionPrefix: string, projectId?: string) => Promise<
  Pick<ApprovalDependencies, 'signReceipt' | 'replay'> & {close(): Promise<void>}>
type ConfiguredServer = {server: Server; runtime: 'demo' | 'reviewed-wallet-authority' | 'documents'; close(): Promise<void>}

type LinkedProviderAuthority = Readonly<{
  repository: LinkedDocumentRepository
  admissions: Parameters<typeof createAdmittedLinkedProviderResolver>[0]
  openReader: Parameters<typeof createAdmittedLinkedProviderResolver>[1]
}>

type LinkedDocumentSourceConfiguration =
  | Readonly<{linkedDocuments: LinkedDocumentManager; linkedProviderAuthority?: never}>
  | Readonly<{linkedProviderAuthority: LinkedProviderAuthority; linkedDocuments?: never}>

/** Server-owned adapters for enrollment, disclosure storage, and approved original retrieval. */
type InvoiceCommunicationJobs = ConstructorParameters<typeof EncryptedInvoiceCommunicationExchange>[0]['jobs']
type InvoiceSettlements = NonNullable<Parameters<typeof createAntifraudGatewayHttpHandler>[0]['invoiceSettlements']>

export type DocumentServiceSource = Readonly<{
  documentStorageTarget?: GatewayPersistenceProfile['documentFirestore']
  authentication: Parameters<typeof createDocumentAccessTokenResolvers>[0]
  artifacts: ConfidentialArtifactRepository
  artifactsForTenant?(tenantId: string): ConfidentialArtifactRepository
  /** Authoritative, exact legacy ownership for originals without a trusted uploaded invoice index entry. */
  authorizeLegacyOriginal?(owner: {tenantId: string; organizationReference: string}, artifactId: string): Promise<boolean>
  disclosureRepository: DocumentDisclosureRepository
  reserveDocumentUpload?: ReserveDocumentUpload
  invoiceIndexRepository?: InvoiceDocumentIndexRepository
  resolveInvoiceIntakeCustody?: ResolveInvoiceIntakeCustody
  addressableInvoiceIntake?: AddressedInvoiceIntakeSource | ManagedInvoiceDeliverySource
  sectionDocuments?: Omit<SectionIndexDependencies, 'linkedDocuments' | 'admitDocumentUpload' | 'artifactsForTenant'>
    & Partial<Pick<SectionIndexDependencies, 'artifactsForTenant'>>
  invoiceProofs?: InvoiceProofDependencies
  invoiceCommunications?: Readonly<{
    employmentEvidence?: import('./employment-evidence-communication.js').RegisteredEmploymentEvidence
    jobs: InvoiceCommunicationJobs
    prefix: string
    settlements?: true
    receiptRecording?: true
    indexReads?: true
    invoiceUploads?: true
    invoiceLinks?: true
    invoiceGrants?: true
    invoiceIssuance?: true
    agreementSigning?: true
    fulfillment?: true
    agreementOfflinePackages?: ReturnType<typeof import('./invoice-offline-exports.js').createInvoiceOfflineExports>
    invoiceAnnex?: true
    educationBookletList?: true
    educationBookletAnnex?: true
    educationBookletPackages?: RegisteredOfflinePackages['store']
    invoiceOfflinePackages?: RegisteredOfflinePackages['store']
    sectionReads?: true
    sectionUploads?: true
    resolveEnrollment(binding: DocumentAccessTokenBinding, actor: WorkforceActor): Promise<RegisteredInvoiceCommunicationEnrollment | undefined>
    resolveDisclosureEnrollment?(binding: DocumentAccessTokenBinding,
      recipient: DocumentDisclosureRecipient): Promise<RegisteredInvoiceCommunicationEnrollment | undefined>
  }>
  invoiceIssuing?: InvoiceIssuingDependencies
  invoiceSettlements?: Readonly<{
    prefix: string
    open(evidence: {invoiceIndexRepository: InvoiceDocumentIndexRepository; verification: InvoiceProofVerification}): InvoiceSettlements
  }>
  standingInvoiceDisclosures?: true
  recordWorkloadAccess?: ConstructorParameters<typeof DocumentDisclosureManager>[0]['recordWorkloadAccess']
  agreementProofs?: AgreementProofDependencies | ((sections: SectionDocumentIndex) => AgreementProofDependencies)
  fulfillmentSigning?: Omit<FulfillmentSigningDependencies, 'resolveRequest'> & Partial<Pick<FulfillmentSigningDependencies, 'resolveRequest'>>
  fulfillmentRequests?: Omit<FulfillmentRequestDependencies, 'readOriginal'>
  educationBooklets?: EducationBookletExportDependencies | ((sections: SectionDocumentIndex) => EducationBookletExportDependencies)
  resolveDisclosureRecipient(reference: string): Promise<DocumentDisclosureRecipient | undefined>
  checkStorageReadiness?(): Promise<void>
  purgeExpiredInvoiceCommunicationJobs?(atSeconds?: number): Promise<number>
  close(): Promise<void>
}> & LinkedDocumentSourceConfiguration

type ManagedInvoiceDeliverySource = Omit<Extract<AddressedInvoiceIntakeSource, {directory: InvoiceDeliveryDirectory}>, 'directory'>
  & Readonly<{directory: Pick<InvoiceDeliveryDirectory, 'resolveVerifiedRecipient'> & {
    authenticateVerifiedSender?: never
  }}>

type OpenDocuments = (
  modulePath: string, networkKind: AuthorityNetwork, persistence: GatewayPersistenceProfile,
) => Promise<DocumentServiceSource>

async function openDocuments(modulePath: string, networkKind: AuthorityNetwork, persistence: GatewayPersistenceProfile) {
  const module: {createDocumentServiceSource?: (
    networkKind: AuthorityNetwork, persistence: GatewayPersistenceProfile,
  ) => Promise<DocumentServiceSource>} = await import(pathToFileURL(modulePath).href)
  if (typeof module.createDocumentServiceSource !== 'function') {
    throw new Error('Configured document source must export createDocumentServiceSource.')
  }
  return module.createDocumentServiceSource(networkKind, persistence)
}

function configureLinkedDocuments(source: LinkedDocumentSourceConfiguration): LinkedDocumentManager {
  const {linkedDocuments, linkedProviderAuthority: authority} = source
  if (authority) {
    if (linkedDocuments || typeof authority.repository?.get !== 'function' || typeof authority.repository?.bind !== 'function'
      || typeof authority.admissions?.get !== 'function' || typeof authority.openReader !== 'function') {
      throw new Error('Configured linked provider authority is invalid or ambiguous.')
    }
    return new LinkedDocumentManager({repository: authority.repository,
      resolveProvider: createAdmittedLinkedProviderResolver(authority.admissions, authority.openReader.bind(authority)),
    })
  }
  if (typeof linkedDocuments?.read !== 'function' || typeof linkedDocuments.register !== 'function') {
    throw new Error('Configured document source requires linked document authority.')
  }
  return linkedDocuments
}

async function createDocumentServer(environment: Environment, open: OpenDocuments): Promise<ConfiguredServer> {
  const network = resolveGatewayNetworkProfile(environment as NodeJS.ProcessEnv)
  if (network.networkKind === 'test' || network.networkKind === 'demo') {
    throw new Error('The document Gateway requires a governed network and an absolute source module.')
  }
  const persistence = resolveGatewayPersistenceProfile(environment)
  const modulePath = environment.ANTIFRAUD_DOCUMENT_SOURCE_MODULE
  if (!persistence.enabled
    || persistence.disposable || !modulePath || !isAbsolute(modulePath) || !/\.m?js$/u.test(modulePath)) {
    throw new Error('The document Gateway requires a governed network and an absolute source module.')
  }
  if (network.networkKind !== 'local-network' && (environment.FIRESTORE_EMULATOR_HOST || process.env.FIRESTORE_EMULATOR_HOST)) {
    throw new Error('A hosted document Gateway requires managed persistence.')
  }
  const source = await open(modulePath, network.networkKind, persistence)
  try {
    const storageScopes = [source?.invoiceCommunications, source?.invoiceSettlements]
    const target = persistence.documentFirestore
    if (target && (source?.documentStorageTarget?.projectId !== target.projectId
      || source?.documentStorageTarget?.databaseId !== target.databaseId)) {
      throw new Error('The document storage adapter must use its configured database.')
    }
    if (persistence.documentIndexProfile
      && storageScopes.some(scope => scope && scope.prefix !== persistence.collectionPrefix)) {
      throw new Error('Configured document storage belongs to a different document index profile.')
    }
    if (typeof source?.close !== 'function' || typeof source.resolveDisclosureRecipient !== 'function'
      || typeof source.authentication?.resolveSource !== 'function' || typeof source.authentication?.resolveRecipient !== 'function'
      || typeof source.artifacts?.put !== 'function' || typeof source.artifacts?.get !== 'function'
      || typeof source.disclosureRepository?.create !== 'function' || typeof source.disclosureRepository?.get !== 'function'
      || typeof source.disclosureRepository?.listForInstallation !== 'function'
      || typeof source.disclosureRepository?.revoke !== 'function'
      || (source.invoiceIndexRepository && typeof source.disclosureRepository?.listForInvoice !== 'function')) {
      throw new Error('Configured document source does not supply authoritative enrollment and document adapters.')
    }
    const socketPath = environment.ANTIFRAUD_DOCUMENT_SCAN_SOCKET
    const scan = socketPath === undefined ? undefined : createClamdDocumentScanner({socketPath})
    const linkManager = configureLinkedDocuments(source)
    const linkedDocuments = scan ? linkManager.withFileScan(scan) : linkManager
    const reserveUpload = source.reserveDocumentUpload
    if (reserveUpload !== undefined && typeof reserveUpload !== 'function') {
      throw new Error('Configured document upload quota is invalid.')
    }
    const admitDocumentUpload: AdmitDocumentUpload | undefined = scan || reserveUpload
      ? async (actor, placement, file) => {
        if (scan) await requireCleanDocument(scan, file.bytes)
        if (reserveUpload) await reserveUpload(actor, {placement, artifactId: file.artifactId, byteCount: file.bytes.byteLength})
      }
      : undefined
    const artifacts = scan ? withDocumentFileScan(source.artifacts, scan, false) : source.artifacts
    const tenantStorage = source.artifactsForTenant?.bind(source) ?? source.artifacts.forTenant?.bind(source.artifacts)
    if (!tenantStorage && network.networkKind !== 'local-network') {
      throw new Error('Hosted document originals require tenant-scoped storage.')
    }
    if (!scan && network.networkKind !== 'local-network') {
      throw new Error('Hosted document processing requires an explicitly configured scanner.')
    }
    if (!reserveUpload && network.networkKind !== 'local-network') {
      throw new Error('Hosted document processing requires a configured upload quota.')
    }
    if (network.networkKind !== 'local-network' && typeof source.checkStorageReadiness !== 'function') {
      throw new Error('Hosted document processing requires a scoped storage readiness check.')
    }
    const communicationSource = source.invoiceCommunications
    if (communicationSource?.employmentEvidence && (!source.invoiceProofs
      || typeof communicationSource.employmentEvidence.resolveSelection !== 'function'
      || typeof communicationSource.employmentEvidence.store?.prepare !== 'function'
      || typeof communicationSource.employmentEvidence.store?.describe !== 'function'
      || typeof communicationSource.employmentEvidence.store?.readChunk !== 'function'
      || (network.networkKind !== 'local-network' && persistence.documentIndexProfile !== 'personal'))) {
      throw new Error('Registered employment evidence requires the Personal document Gateway and an authority-bound export store.')
    }
    if (network.networkKind !== 'local-network') {
      if (source.invoiceIndexRepository && communicationSource?.indexReads !== true) {
        throw new Error('Hosted invoice indices require registered Communications with invoice index reads.')
      }
      if (source.invoiceSettlements
        && (communicationSource?.settlements !== true || communicationSource.receiptRecording !== true)) {
        throw new Error('Hosted invoice settlements require registered reads and receipt recording.')
      }
      if (source.sectionDocuments && (communicationSource?.sectionReads !== true || communicationSource.sectionUploads !== true)) {
        throw new Error('Hosted document sections require registered reads and uploads.')
      }
      if (source.authentication.workload && typeof communicationSource?.resolveDisclosureEnrollment !== 'function') {
        throw new Error('Hosted accounting workloads require registered disclosure custody.')
      }
    }
    const inspectSourceOriginal = async (original: Uint8Array | undefined) => {
      if (!scan || original === undefined) return original
      if (!(original instanceof Uint8Array)) return undefined
      const bytes = new Uint8Array(original)
      try {
        await requireCleanDocument(scan, bytes)
      } catch {
        return undefined
      }
      return bytes
    }
    const artifactsForTenant = tenantStorage && ((tenantId: string) => {
      const scoped = tenantStorage(tenantId)
      const admitted: ConfidentialArtifactRepository = {
        put: scoped.put.bind(scoped),
        async get(artifactId, organizationReference) {
          try {
            return await scoped.get(artifactId, organizationReference)
          } catch (error) {
            if (!(error instanceof ConfidentialArtifactMissingError)) throw error
          }
          const owner = {tenantId, organizationReference}
          const legacyAllowed = async () => {
            const indexed = await source.invoiceIndexRepository?.get(owner, artifactId)
            if (indexed?.tenantScopedUpload) return false
            return indexed?.origin === 'uploaded' || await source.authorizeLegacyOriginal?.(owner, artifactId)
          }
          if (!await legacyAllowed()) throw new ConfidentialArtifactMissingError()
          const original = await source.artifacts.get(artifactId, organizationReference)
          if (!await legacyAllowed()) throw new ConfidentialArtifactMissingError()
          return original
        },
      }
      return scan ? withDocumentFileScan(admitted, scan, false) : admitted
    })
    const sections = source.sectionDocuments
    const sectionStorage = sections?.artifactsForTenant?.bind(sections)
      ?? (source.artifacts instanceof ConfidentialArtifactStore
        ? source.artifacts.forSectionDocuments.bind(source.artifacts) : undefined)
    if (sections && (typeof linkedDocuments.registerInSection !== 'function'
      || !sectionStorage
      || typeof sections.resolvePolicy !== 'function' || typeof sections.repository?.record !== 'function'
      || typeof sections.repository?.get !== 'function' || typeof sections.repository?.list !== 'function')) {
      throw new Error('Document sections require scoped storage, links and an authoritative policy.')
    }
    const sectionIndex = sections && sectionStorage && new SectionDocumentIndex({...sections, linkedDocuments, admitDocumentUpload,
      artifactsForTenant: tenantId => {
        const scoped = sectionStorage(tenantId)
        return scan ? withDocumentFileScan(scoped, scan, false) : scoped
      },
    })
    const auth = createDocumentAccessTokenResolvers(source.authentication)
    const invoiceIndex = source.invoiceIndexRepository && new InvoiceDocumentIndex({
      repository: source.invoiceIndexRepository, artifacts, artifactsForTenant, linkedDocuments,
    })
    const intake = source.addressableInvoiceIntake
    const directory = intake?.directory
    const managedSender = source.authentication.invoiceSender !== undefined
    if (managedSender && (!directory || directory.authenticateVerifiedSender !== undefined || intake.authenticate !== undefined)) {
      throw new Error('Managed invoice sender tokens require a recipient directory and exclusive sender authentication.')
    }
    const authenticateVerifiedSender = managedSender ? auth.authenticateInvoiceSender : directory?.authenticateVerifiedSender?.bind(directory)
    const intakeAuthority = directory
      ? authenticateVerifiedSender && typeof directory.resolveVerifiedRecipient === 'function' && intake.authenticate === undefined
        ? {directory: {authenticateVerifiedSender, resolveVerifiedRecipient: directory.resolveVerifiedRecipient.bind(directory)}} : undefined
      : typeof intake?.authenticate === 'function' ? {authenticate: intake.authenticate.bind(intake)} : undefined
    if (intake && (!invoiceIndex || !artifactsForTenant || !intakeAuthority
      || typeof intake.repository?.reserve !== 'function' || typeof intake.repository?.finish !== 'function')) {
      throw new Error('Addressed invoice intake requires enrolled senders, protected continuity and scoped invoice storage.')
    }
    const addressedInvoiceIntake = intake && intakeAuthority && invoiceIndex && artifactsForTenant && new AddressedInvoiceIntake({
      repository: intake.repository, resolveProviderLink: intake.resolveProviderLink?.bind(intake),
      ...intakeAuthority, index: invoiceIndex, linkedDocuments, artifactsForTenant, admitUpload: admitDocumentUpload,
    })
    const resolveInvoiceIntakeCustody = source.resolveInvoiceIntakeCustody?.bind(source)
    if (resolveInvoiceIntakeCustody && (!managedSender || !addressedInvoiceIntake)) {
      throw new Error('Registered invoice intake requires an admitted sending service and authoritative filing.')
    }
    if (resolveInvoiceIntakeCustody && typeof intake?.repository.readReceipt !== 'function') {
      throw new Error('Registered invoice intake requires durable receipt readback.')
    }
    if (addressedInvoiceIntake && network.networkKind !== 'local-network' && !resolveInvoiceIntakeCustody) {
      throw new Error('Hosted invoice intake requires registered encrypted Communications.')
    }
    const registeredInvoiceIntake = addressedInvoiceIntake && resolveInvoiceIntakeCustody
      ? new RegisteredAddressedInvoiceIntake(addressedInvoiceIntake, auth.resolveInvoiceSenderAuthorization, resolveInvoiceIntakeCustody)
      : undefined
    const scopedInvoiceOriginals = <T extends Pick<InvoiceProofDependencies, 'readOriginal'>>(authority: T): T => ({
      ...authority,
      async readOriginal(scope: Parameters<T['readOriginal']>[0], original: Parameters<T['readOriginal']>[1]) {
        if (!artifactsForTenant || original.origin !== 'uploaded') {
          return inspectSourceOriginal(await authority.readOriginal(scope, original))
        }
        return (await artifactsForTenant(scope.tenantId).get(original.artifactId, scope.organizationReference)).bytes
      },
    })
    const invoiceProofs = source.invoiceProofs && scopedInvoiceOriginals(source.invoiceProofs)
    const invoiceIssuing = source.invoiceIssuing && scopedInvoiceOriginals(source.invoiceIssuing)
    const invoiceProofVerification = invoiceIndex && invoiceProofs
      ? new InvoiceProofVerification({...invoiceProofs, index: invoiceIndex,
        findCheckoutReceipt: intake?.repository.findCheckoutReceipt?.bind(intake.repository),
      })
      : undefined
    if (communicationSource?.invoiceUploads && (!invoiceIndex || !artifactsForTenant)) {
      throw new Error('Registered invoice uploads require a tenant-scoped invoice index and original store.')
    }
    if (communicationSource?.sectionUploads && !communicationSource.sectionReads) {
      throw new Error('Registered section uploads require the registered section profile.')
    }
    if (communicationSource?.sectionReads && !sectionIndex) {
      throw new Error('Registered section reads require the authoritative document section index.')
    }
    if (communicationSource && (typeof communicationSource.prefix !== 'string'
      || !/^[a-z][a-z0-9_-]{0,127}$/u.test(communicationSource.prefix))) {
      throw new Error('Invoice Communication jobs require a server-owned collection prefix.')
    }
    if (communicationSource !== undefined && (!invoiceProofVerification
      || typeof communicationSource?.resolveEnrollment !== 'function'
      || (communicationSource.resolveDisclosureEnrollment !== undefined
        && typeof communicationSource.resolveDisclosureEnrollment !== 'function')
      || typeof communicationSource.jobs?.admit !== 'function'
      || typeof communicationSource.jobs.claim !== 'function'
      || typeof communicationSource.jobs.complete !== 'function'
      || typeof communicationSource.jobs.readReply !== 'function')) {
      throw new Error('Configured invoice Communications require protected invoice verification, durable jobs and registered custody.')
    }
    const settlementSource = source.invoiceSettlements
    if (settlementSource && (!source.invoiceIndexRepository || !invoiceProofVerification
      || typeof settlementSource.open !== 'function')) {
      throw new Error('Invoice settlements require a protected invoice index, proof verification and authoritative adjudication and receipt readback.')
    }
    const invoiceSettlements = settlementSource && source.invoiceIndexRepository && invoiceProofVerification
      ? settlementSource.open({invoiceIndexRepository: source.invoiceIndexRepository, verification: invoiceProofVerification})
      : undefined
    if ((communicationSource?.settlements || communicationSource?.receiptRecording) && !invoiceSettlements) {
      throw new Error('Registered settlement Communications require the authoritative settlement manager.')
    }
    if (source.standingInvoiceDisclosures && (!communicationSource?.invoiceGrants || !source.invoiceIndexRepository || !invoiceProofVerification
      || !source.invoiceIssuing || !source.disclosureRepository.createStandingInvoiceRule || !source.disclosureRepository.listStandingInvoiceRules
      || !source.disclosureRepository.createStandingInvoicePair)) {
      throw new Error('Standing invoice access requires registered Communications, proof, protected rule storage and trusted issuance.')
    }
    if (source.authentication.workload && (!invoiceProofVerification || typeof source.recordWorkloadAccess !== 'function')) {
      throw new Error('Invoice workload access requires current proof verification and protected audit.')
    }
    const indexedInvoiceRepository = source.invoiceIndexRepository
    const manager = new DocumentDisclosureManager({
      artifacts, artifactsForTenant, linkedDocuments, repository: source.disclosureRepository,
      findCheckoutReceipt: intake?.repository.findCheckoutReceipt?.bind(intake.repository),
      ...(indexedInvoiceRepository && communicationSource?.resolveDisclosureEnrollment ? {
        async isIndexedInvoice(scope, artifactId) {
          return (await indexedInvoiceRepository.get(scope, artifactId)) !== undefined
        },
      } : {}),
      resolveRecipient: reference => source.resolveDisclosureRecipient(reference),
      ...(source.authentication.workload && invoiceProofVerification && source.recordWorkloadAccess ? {
        verifyWorkloadInvoice: invoiceProofVerification.checkForGrant.bind(invoiceProofVerification),
        recordWorkloadAccess: source.recordWorkloadAccess,
      } : {}),
      ...(source.standingInvoiceDisclosures && source.invoiceIndexRepository && invoiceProofVerification && invoiceProofs ? {
        standingInvoices: {
          getIndexedInvoice: source.invoiceIndexRepository.get.bind(source.invoiceIndexRepository),
          verifyForGrant: invoiceProofVerification.checkForGrant.bind(invoiceProofVerification),
          getRegisteredIssuer: async (owner, artifactId) => (await invoiceProofs.resolveEvidence(owner, artifactId))?.issuerReference,
        },
      } : {}),
    })
    const invoiceIssuingManager = invoiceIssuing && new InvoiceIssuingManager(invoiceIssuing,
      source.standingInvoiceDisclosures ? manager.applyStandingInvoiceRules.bind(manager) : undefined)
    if (communicationSource?.invoiceIssuance && !invoiceIssuingManager?.hasAddressedRequests) {
      throw new Error('Registered invoice issuance requires the addressed approval workflow.')
    }
    let educationBooklets = source.educationBooklets
    if (typeof educationBooklets === 'function') {
      if (!sectionIndex) throw new Error('Indexed education booklets require governed document sections.')
      educationBooklets = educationBooklets(sectionIndex)
    }
    const educationSource = educationBooklets
    const scannedEducation = educationSource && scan ? {
      ...educationSource,
      async readCredential(...args: Parameters<EducationBookletExportDependencies['readCredential']>) {
        const evidence = await educationSource.readCredential(...args)
        if (!evidence || !Array.isArray(evidence.originals) || evidence.originals.length > 2) return undefined
        const originals = []
        for (const original of evidence.originals) {
          const bytes = await inspectSourceOriginal(original?.bytes)
          if (!bytes) return undefined
          originals.push({contentId: original.contentId, bytes})
        }
        return {...evidence, originals}
      },
    } : educationSource
    const educationBookletManager = scannedEducation && new EducationBookletExportManager(scannedEducation)
    if (educationBookletManager && network.networkKind !== 'local-network'
      && (communicationSource?.educationBookletList !== true || communicationSource.educationBookletAnnex !== true
        || !communicationSource.educationBookletPackages)) {
      throw new Error('Hosted education booklets require registered listing, downloads and printable annexes.')
    }
    if ((communicationSource?.educationBookletList || communicationSource?.educationBookletAnnex || communicationSource?.educationBookletPackages)
      && (!invoiceProofVerification || !educationBookletManager)) {
      throw new Error('Registered education booklets require the configured booklet and Communication source.')
    }
    let agreementProofs = source.agreementProofs
    if (typeof agreementProofs === 'function') {
      if (!sectionIndex) throw new Error('Indexed agreement proofs require governed document sections.')
      agreementProofs = agreementProofs(sectionIndex)
    }
    const agreementSource = agreementProofs
    const scannedAgreement = agreementSource && scan ? {
      ...agreementSource,
      async readOriginal(...args: Parameters<AgreementProofDependencies['readOriginal']>) {
        return inspectSourceOriginal(await agreementSource.readOriginal(...args))
      },
    } : agreementSource
    if (scannedAgreement && network.networkKind !== 'local-network') {
      if (communicationSource?.agreementSigning !== true) {
        throw new Error('Hosted agreements require registered signing and invitations.')
      }
      if (scannedAgreement.buildVerifiedOfflinePackage && !communicationSource.agreementOfflinePackages) {
        throw new Error('Hosted agreement exports require registered downloads.')
      }
    }
    const agreementProofManager = scannedAgreement && new AgreementProofManager(scannedAgreement)
    if ((communicationSource?.agreementSigning || communicationSource?.agreementOfflinePackages) && !agreementProofManager) {
      throw new Error('Registered agreement signing requires an authoritative agreement source.')
    }
    if (communicationSource?.agreementOfflinePackages && !scannedAgreement?.buildVerifiedOfflinePackage) {
      throw new Error('Registered agreement exports require a verified offline evidence source.')
    }
    const configuredSigning = source.fulfillmentSigning
    const signing = configuredSigning && scan ? {
      ...configuredSigning,
      async readOriginal(...args: Parameters<FulfillmentSigningDependencies['readOriginal']>) {
        return inspectSourceOriginal(await configuredSigning.readOriginal(...args))
      },
    } : configuredSigning
    const orderSource = source.fulfillmentRequests
    if (orderSource && (!signing || typeof signing.readOriginal !== 'function' || typeof orderSource.resolveOrder !== 'function'
      || typeof orderSource.repository?.record !== 'function' || typeof orderSource.repository?.get !== 'function'
      || typeof orderSource.repository?.list !== 'function')) {
      throw new Error('Fulfillment requests require signing, an authoritative order source and protected request storage.')
    }
    const requests = orderSource && signing && new FulfillmentRequestManager({
      ...orderSource, readOriginal: signing.readOriginal,
    })
    const resolveRequest = requests ? requests.resolveRequest.bind(requests) : signing?.resolveRequest
    if (signing && !resolveRequest) throw new Error('Fulfillment signing requires an authoritative request source.')
    const fulfillmentSigning = signing && resolveRequest && new FulfillmentSigningManager({...signing, resolveRequest})
    if (fulfillmentSigning && network.networkKind !== 'local-network' && communicationSource?.fulfillment !== true) {
      throw new Error('Hosted fulfillment requires registered encrypted Communications.')
    }
    if (communicationSource?.fulfillment && !fulfillmentSigning) {
      throw new Error('Registered fulfillment requires an authoritative acceptance source.')
    }
    const invoiceCommunications = communicationSource && invoiceProofVerification && new EncryptedInvoiceCommunicationExchange({
      jobs: communicationSource.jobs,
      employmentEvidence: communicationSource.employmentEvidence,
      verification: invoiceProofVerification,
      invoiceIndex: communicationSource.indexReads ? invoiceIndex : undefined,
      invoiceOfflinePackages: communicationSource.invoiceOfflinePackages && invoiceIndex ? {
        index: invoiceIndex, proofs: invoiceProofVerification,
        store: communicationSource.invoiceOfflinePackages,
      } : undefined,
      educationBooklets: communicationSource.educationBookletList ? educationBookletManager : undefined,
      educationBookletAnnex: communicationSource.educationBookletAnnex ? educationBookletManager : undefined,
      educationBookletPackages: communicationSource.educationBookletPackages && educationBookletManager
        ? {manager: educationBookletManager, store: communicationSource.educationBookletPackages} : undefined,
      invoiceAnnex: communicationSource.invoiceAnnex && invoiceIndex ? {index: invoiceIndex, proofs: invoiceProofVerification} : undefined,
      invoiceIssuance: communicationSource.invoiceIssuance ? invoiceIssuingManager : undefined,
      agreementSigning: communicationSource.agreementSigning ? agreementProofManager : undefined,
      fulfillment: communicationSource.fulfillment && fulfillmentSigning ? {requests, signing: fulfillmentSigning} : undefined,
      agreementOfflinePackages: communicationSource.agreementOfflinePackages && agreementProofManager
        ? {manager: agreementProofManager, store: communicationSource.agreementOfflinePackages} : undefined,
      invoiceGrants: communicationSource.invoiceGrants && invoiceIndex ? {index: invoiceIndex, manager} : undefined,
      invoiceLinks: communicationSource.invoiceLinks && invoiceIndex ? {index: invoiceIndex, linkedDocuments} : undefined,
      invoiceUploads: communicationSource.invoiceUploads && invoiceIndex && artifactsForTenant
        ? {index: invoiceIndex, artifactsForTenant, admitDocumentUpload} : undefined,
      settlements: communicationSource.settlements ? invoiceSettlements : undefined,
      settlementRecording: communicationSource.receiptRecording ? invoiceSettlements : undefined,
      sections: communicationSource.sectionReads ? sectionIndex : undefined,
      sectionUploads: communicationSource.sectionUploads ? sectionIndex : undefined,
      async authenticate(credential) {
        const authorization = await auth.resolveSourceAuthorization(credential)
        if (!authorization || !canUseRegisteredInvoiceSource(authorization.actor,
          communicationSource.settlements === true, communicationSource.receiptRecording === true,
          communicationSource.sectionReads === true, communicationSource.sectionUploads === true, communicationSource.invoiceUploads === true,
          communicationSource.invoiceLinks === true, communicationSource.invoiceGrants === true, communicationSource.invoiceIssuance === true,
          communicationSource.educationBookletList === true || communicationSource.educationBookletAnnex === true
          || communicationSource.educationBookletPackages !== undefined, communicationSource.agreementSigning === true,
          communicationSource.agreementOfflinePackages !== undefined, communicationSource.fulfillment === true,
          communicationSource.employmentEvidence !== undefined)) {
          return undefined
        }
        const {actor, binding} = authorization
        const enrollment = await communicationSource.resolveEnrollment(binding, actor)
        if (!enrollment || typeof enrollment.open !== 'function' || typeof enrollment.seal !== 'function') return undefined
        return {actor, clientId: binding.clientId, enrollmentVersion: enrollment.enrollmentVersion,
          open: enrollment.open.bind(enrollment), seal: enrollment.seal.bind(enrollment)}
      },
      ...(communicationSource.resolveDisclosureEnrollment ? {disclosures: {
        manager, verifier: invoiceProofVerification,
        async authenticate(credential: string) {
          const authorization = await auth.resolveRecipientAuthorization(credential, 'verify')
          if (!authorization) return undefined
          const {recipient, binding} = authorization
          const enrollment = await communicationSource.resolveDisclosureEnrollment?.(binding, recipient)
          if (!enrollment || typeof enrollment.open !== 'function' || typeof enrollment.seal !== 'function') return undefined
          return {recipient, clientId: binding.clientId, enrollmentVersion: enrollment.enrollmentVersion,
            open: enrollment.open.bind(enrollment), seal: enrollment.seal.bind(enrollment)}
        },
      }} : {}),
    })
    let scannerReadiness: Promise<boolean> | undefined
    const readinessSample = Buffer.from('Antifraud document scanner readiness probe')
    let storageReadiness: Promise<boolean> | undefined
    async function checkStorageReadiness() {
      const probe = source.checkStorageReadiness
      if (!probe) return true
      storageReadiness ??= Promise.resolve().then(() => probe.call(source))
        .then(() => true, () => false)
        .finally(() => { storageReadiness = undefined })
      // Finish before the pod probe deadline and reuse a pending Firestore read.
      let timeout: ReturnType<typeof setTimeout> | undefined
      try {
        return await Promise.race([
          storageReadiness,
          new Promise<boolean>(resolve => { timeout = setTimeout(() => resolve(false), 4000).unref() }),
        ])
      } finally {
        clearTimeout(timeout)
      }
    }
    async function checkDocumentReadiness() {
      if (scan) {
        scannerReadiness ??= requireCleanDocument(scan, readinessSample)
          .then(() => true, () => false)
          .finally(() => { scannerReadiness = undefined })
      }
      const [scannerReady, storageReady] = await Promise.all([scannerReadiness ?? true, checkStorageReadiness()])
      return scannerReady && storageReady
    }
    const server = createServer(createAntifraudGatewayHttpHandler({
      artifacts, artifactsForTenant, linkedDocuments, invoiceIndex, registeredInvoiceIntake,
      addressedInvoiceIntake: registeredInvoiceIntake ? undefined : addressedInvoiceIntake, invoiceProofVerification, admitDocumentUpload, sectionIndex,
      invoiceIssuing: invoiceIssuingManager,
      invoiceSettlements, invoiceCommunications,
      fulfillmentRequests: requests,
      fulfillmentSigning,
      agreementProofs: agreementProofManager,
      educationBooklets: network.networkKind === 'local-network' ? educationBookletManager : undefined,
      registeredDocumentIndexOnly: network.networkKind === 'local-network' ? undefined : true,
      checkDocumentReadiness,
      resolveActor: auth.resolveActor, disclosures: {manager, authenticateRecipient: auth.authenticateRecipient},
    }))
    const stopRetention = scheduleInvoiceCommunicationRetention(server, source)
    return {server, runtime: 'documents', close: closeRuntime(server, async () => {
      await stopRetention()
      await source.close()
    }, async () => undefined)}
  } catch (error) {
    if (typeof source?.close === 'function') await source.close()
    throw error
  }
}


async function openSource(modulePath: string, networkKind: AuthorityNetwork) {
  const module: {createReviewedWalletSource?: (networkKind: AuthorityNetwork) => Promise<ReviewedWalletSource>} =
    await import(pathToFileURL(modulePath).href)
  if (typeof module.createReviewedWalletSource !== 'function') {
    throw new Error('Configured wallet source must export createReviewedWalletSource.')
  }
  return module.createReviewedWalletSource(networkKind)
}

async function openManaged(config: SignerConfig, collectionPrefix: string, projectId?: string) {
  const signer = await createKmsReviewedWalletReceiptSigner(config)
  const firestore = new Firestore(projectId ? {projectId} : {})
  return {
    replay: new FirestorePresentationReplayStore(firestore, collectionPrefix),
    signReceipt: signer.signReceipt,
    close: () => firestore.terminate(),
  }
}

function scheduleInvoiceCommunicationRetention(server: Server, source: DocumentServiceSource) {
  let pending: Promise<unknown> | undefined
  let timer: NodeJS.Timeout | undefined
  const purge = source.purgeExpiredInvoiceCommunicationJobs?.bind(source)
  const start = () => {
    const run = () => {
      pending ??= Promise.resolve().then(() => purge?.()).catch(() => {
        process.stderr.write('Invoice Communication Vault retention pass failed.\n')
      }).finally(() => {pending = undefined})
    }
    run()
    timer = setInterval(run, 60_000)
    timer.unref()
  }
  if (purge) server.once('listening', start)
  return async () => {
    server.off('listening', start)
    clearInterval(timer)
    await pending
  }
}

function closeServer(server: Server): Promise<void> {
  return server.listening ? new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())) : Promise.resolve()
}

function closeRuntime(server: Server, sourceClose: () => Promise<void>, managedClose: () => Promise<void>) {
  let closing: Promise<void> | undefined
  return () => closing ??= (async () => {
    try { await closeServer(server) }
    finally { await Promise.all([sourceClose(), managedClose()]) }
  })()
}

export async function createConfiguredAntifraudServer(environment: Environment, dependencies: {
  openSource?: OpenSource
  openManaged?: OpenManaged
  openDocuments?: OpenDocuments
} = {}): Promise<ConfiguredServer> {
  const runtime = environment.ANTIFRAUD_RUNTIME ?? 'demo'
  if (runtime === 'demo') {
    const server = createGatewayDemoServer(environment)
    return {server, runtime, close: () => closeServer(server)}
  }
  if (runtime === 'documents') return createDocumentServer(environment, dependencies.openDocuments ?? openDocuments)
  if (runtime !== 'reviewed-wallet-authority') throw new Error('Unsupported Antifraud runtime.')
  const network = resolveGatewayNetworkProfile(environment as NodeJS.ProcessEnv)
  const persistence = resolveGatewayPersistenceProfile(environment)
  const endpoint = environment.ANTIFRAUD_REVIEWED_WALLET_ENDPOINT
  const modulePath = environment.ANTIFRAUD_REVIEWED_WALLET_SOURCE_MODULE
  const signerJson = environment.ANTIFRAUD_REVIEWED_WALLET_SIGNER_JSON
  if (network.networkKind === 'test' || network.networkKind === 'demo' || !persistence.enabled
    || persistence.disposable || !endpoint || !modulePath || !isAbsolute(modulePath)
    || !/\.m?js$/u.test(modulePath) || !signerJson) {
    throw new Error('Reviewed wallet authority requires a governed network, source module, endpoint and managed signer.')
  }
  if (network.networkKind !== 'local-network' && process.env.FIRESTORE_EMULATOR_HOST) {
    throw new Error('Hosted wallet authority requires managed Firestore replay storage.')
  }
  let signer: SignerConfig
  try { signer = JSON.parse(signerJson) as SignerConfig }
  catch { throw new Error('Invalid managed wallet receipt signer configuration.') }
  if (!signer?.issuer) throw new Error('Managed wallet receipt issuer is required.')
  const source = await (dependencies.openSource ?? openSource)(modulePath, network.networkKind)
  try {
    if (source.authority?.kind !== 'fabric' || typeof source.authority.readTenant !== 'function'
      || typeof source.authority.readWallet !== 'function' || typeof source.evidence?.bindReviewedIdentityEvidence !== 'function'
      || typeof source.evidence.readReviewedIdentityEvidence !== 'function'
      || typeof source.evidence.bindReviewedQualificationEvidence !== 'function'
      || typeof source.evidence.readReviewedQualificationEvidence !== 'function') {
      throw new Error('Configured wallet source does not supply current Fabric authority and review readers.')
    }
    const managed = await (dependencies.openManaged ?? openManaged)(signer, persistence.collectionPrefix, environment.GOOGLE_CLOUD_PROJECT)
    try {
      const manager = new ReviewedWalletApprovalManager({
        ...source, ...managed, issuer: signer.issuer, endpoint, networkKind: network.networkKind,
      })
      const server = createServer((request, response) => {
        if (request.method === 'GET' && request.url === '/healthz') {
          response.writeHead(200, {'content-type': 'application/json'}).end('{"status":"ok"}')
        } else if (request.method === 'POST' && request.url === reviewedWalletApprovalPath) {
          void handleReviewedWalletApprovalRequest(request, response, manager)
        } else {
          response.writeHead(404).end()
        }
      })
      return {server, runtime, close: closeRuntime(server, () => source.close(), () => managed.close())}
    } catch (error) {
      await managed.close()
      throw error
    }
  } catch (error) {
    if (typeof source?.close === 'function') await source.close()
    throw error
  }
}
