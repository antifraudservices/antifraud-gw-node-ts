import {addressedInvoiceIntakeResultPath, maximumAddressedInvoiceEnvelopeBytes,
  type RegisteredAddressedInvoiceIntake} from './registered-addressed-invoice-intake.js'
import {commitManualInvoiceOriginal} from './manual-invoice-upload-communication.js'
import {renderInvoiceProofAnnex, type ProofAnnexPaper} from './document-proof-annex.js'
import {AddressedInvoiceIntakeError, addressedInvoiceIntakePath, isSandboxCheckoutReceipt, type AddressedInvoiceIntake} from './addressed-invoice-intake.js'
import {parseConfidentialArtifactInput} from './confidential-artifact-input.js'
import {ConfidentialArtifactMissingError} from './demo-persistence.js'
import {DocumentUploadQuotaError, type AdmitDocumentUpload} from './document-upload-quota.js'
import {DocumentFileScanError} from './document-file-scanner.js'
import {InvoiceSettlementConflictError, invoiceSettlementReadCapability, invoiceSettlementRecordCapability,
  type InvoiceSettlements} from './invoice-settlement.js'
import {InvoiceIssuingError, type InvoiceIssuingManager} from './invoice-issuing-manager.js'
import type {FulfillmentRequestManager} from './fulfillment-request-manager.js'
import {FulfillmentSigningError, type FulfillmentSigningManager} from './fulfillment-signing-manager.js'
import {SectionDocumentError, type SectionDocumentIndex} from './section-document-index.js'
import {EducationBookletExportError, educationBookletMediaType, type EducationBookletExportManager} from './education-booklet-export.js'
import {AgreementProofError, agreementOfflineMediaType, type AgreementProofManager} from './agreement-proof-manager.js'
import {invoiceOfflineCapability, invoiceOfflineMediaType, type InvoiceProofVerification} from './invoice-proof-verification.js'
import {invoiceCommunicationPath, invoiceCommunicationResultPath, type EncryptedInvoiceCommunicationExchange} from './encrypted-invoice-communication-exchange.js'
import {InvoiceIndexError, invoiceClassification, invoicePdfLimit, validateInvoiceOriginal, type InvoiceDocumentIndex} from './invoice-document-index.js'
import {LinkedDocumentError, type LinkedDocumentManager} from './linked-document-manager.js'
import {
  DocumentDisclosureError, type DocumentDisclosureManager, type DocumentDisclosureRecipient, type InvoiceWorkloadOperation,
} from './document-disclosure-manager.js'
import { GatewayRequestError } from './gateway-request-error.js'
import { CONTROLLER_READ_RESOURCES, ControllerAccessDenied } from './controller-administration.js'
import type {GaiaXComplianceVerifier} from './gaia-x-compliance-verification.js'
import type {CredentialPresentationVerifier, CredentialPresentationRequest} from './credential-presentation-verification.js'
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http'
import { isPublicOrganizationCredentialRoute, type PublicOrganizationCredentials } from './public-organization-credentials.js'
import { createHash, randomUUID } from 'node:crypto'
import { verifyPdfDocumentSignatures, type PdfSignatureTrust } from 'antifraud-data-utils-ts/pdf-document-evidence'
import type { OrganizationControllerGateway } from './controller-administration.js'
import {
  IdentityAttestationCapability,
  assertSha3_384EvidenceContentId,
  buildSha3_384EvidenceContentIdFromDigest,
  defineAuthorizedWorkforceIdentityEvidenceStatement,
  type IdentityAttestationCapabilityValue,
  type IdentityEvidenceInput,
  type IdentityEvidenceTarget,
  type ManagedSignatureProof,
  type SocialPublicationContent,
} from 'antifraud-data-utils-ts'
import type {SocialPublicationDemoGateway} from './social-publication-demo.js'
import {createReviewedIdentityEvidenceReader, type ReviewedIdentityAuthority, type ReviewedIdentityEvidenceBinding,
  type ReviewedIdentityEvidenceProjection, type ReviewedIdentityEvidenceRequest} from './reviewed-workforce-identity.js'
import {assertQualificationDecision} from './qualification-lifecycle.js'
import {createReviewedQualificationEvidenceReader, type ReviewedQualificationAuthority, type ReviewedQualificationEvidenceBinding,
  type ReviewedQualificationEvidenceProjection} from './reviewed-workforce-qualification.js'
import {reviewedWalletApprovalPath, ReviewedWalletRequestDenied, type ReviewedWalletApprovalManager} from './reviewed-wallet-approval.js'
import {
  BookingDecisionError, createBookingDecisionManager,
  type BookingDecisionCommand, type BookingDecisionRepository, type ResolveBookingDecisionAuthority,
} from './booking-decision-manager.js'
import {getBookingDecisionPolicy, type BookingDecision} from 'antifraud-data-utils-ts/booking-transitions'
/** Null denotes the default JSON export. Undefined denotes an invalid query. */
function proofAnnexPaper(url: URL): ProofAnnexPaper | null | undefined {
  const entries = [...url.searchParams]
  if (!url.search) return null
  if (url.searchParams.get('format') !== 'proof-annex') return undefined
  if (entries.length === 1) return 'a4'
  const paper = url.searchParams.get('paper')
  if (entries.length === 2 && (paper === 'a4' || paper === 'letter')) return paper
  return undefined
}

export * from './reviewed-wallet-approval.js'
export * from './configured-server.js'
export * from './gaia-x-compliance-verification.js'
export * from './public-organization-credentials.js'
export * from './credential-presentation-verification.js'
export * from './firestore-presentation-replay-store.js'
export * from './firestore-invoice-communication-jobs.js'
export * from './encrypted-invoice-communication-exchange.js'
export * from './firestore-wallet-offer-repository.js'
export * from './kms-reviewed-wallet-receipt.js'
export * from './controller-administration.js'
export * from './booking-decision-manager.js'
export * from './in-memory-booking-repository.js'
export * from './firestore-booking-repository.js'
export * from './addressed-invoice-intake.js'
export * from './demo-persistence.js'
export * from './document-disclosure-manager.js'
export * from './document-access-token-resolver.js'
export * from './firestore-document-access-admissions.js'
export * from './firestore-document-portal-source-sessions.js'
export * from './firebase-document-portal-login.js'
export * from './firestore-firebase-document-assignments.js'
export * from './firestore-invoice-communication-admissions.js'
export * from './firestore-invoice-delivery-services.js'
export * from './firestore-invoice-destinations.js'
export * from './firestore-invoice-intake-profile.js'
export * from './firestore-document-service-source.js'
export * from './document-authority-runtime.js'
export * from './firestore-accounting-connections.js'
export * from './firestore-invoice-workload-audit.js'
export * from './linked-document-manager.js'
export * from './invoice-document-index.js'
export * from './section-document-index.js'

export * from './invoice-proof-verification.js'
export * from './invoice-offline-status-authority.js'
export * from './openbao-offline-invoice-signer.js'
export * from './agreement-proof-manager.js'
export * from './education-booklet-export.js'
export * from './firestore-education-booklet-index.js'
export * from './firestore-indexed-education-booklet-source.js'
export * from './firestore-agreement-proof-repository.js'
export * from './vault-agreement-proof-repository.js'
export * from './firestore-indexed-agreement-source.js'
export * from './firestore-agreement-invitation-repository.js'
export * from './firestore-agreement-publication-authorizations.js'
export * from './firestore-invoice-proof-repository.js'
export * from './vault-invoice-proof-repository.js'
export * from './vault-invoice-communication-jobs.js'
export * from './firestore-invoice-issuer-trust.js'
export * from './firestore-accounting-supplier-admissions.js'
export * from './ica-accounting-supplier-verifier.js'
export * from './firestore-fulfillment-acceptance-repository.js'
export * from './fulfillment-signing-manager.js'
export * from './invoice-issuing-manager.js'
export * from './firestore-invoice-issuance-request-repository.js'
export * from './firestore-invoice-issuance-approvals.js'
export {createProfessionalLicenceInvoicePreparer, type LicenceInvoiceEnrollment, type LicenceInvoicePayment} from './invoice-issuance-approvals.js'
export * from './vault-invoice-issuance-approvals.js'
export * from './stripe-sandbox-licence-payment.js'
export * from './professional-licence-invoice-authority.js'
export * from './vault-confidential-artifacts.js'
export * from './vault-invoice-document-index.js'
export {createFirestoreInvoiceSettlements} from './firestore-invoice-settlement.js'
export {createVaultInvoiceSettlements} from './vault-invoice-settlement.js'
export {InvoiceSettlementConflictError, invoiceSettlementReadCapability, invoiceSettlementRecordCapability,
  type InvoiceSettlementAuthority, type InvoiceSettlementBinding, type SettledInvoiceReceipt} from './invoice-settlement.js'
export * from './fulfillment-request-manager.js'
export * from './firestore-fulfillment-request-repository.js'
export type {FulfillmentProofSubject, InvoiceFulfillmentAuthority} from './invoice-fulfillment-verification.js'

export * from './firestore-invoice-document-index.js'
export * from './firestore-section-document-index.js'
export * from './firestore-document-section-catalog.js'

export * from './firestore-linked-document-repository.js'
export * from './firestore-linked-provider-admissions.js'
export * from './document-file-scanner.js'
export * from './document-upload-quota.js'
export * from './firestore-document-disclosure-repository.js'
export {createVaultDocumentDisclosureRepository} from './vault-document-disclosure-repository.js'
export * from './demo-runtime.js'
export * from './demo-server.js'
export * from './durable-demo-adapters.js'
export * from './fabric-qualification-ledger.js'
export * from './fabric-gateway-connection.js'
export * from './fabric-identity-evidence-ledger.js'
export * from './social-publication-demo.js'
export {digestReviewedIdentityEvidenceSource, type ReviewedIdentityAuthority, type ReviewedIdentityEvidenceBinding,
  type ReviewedIdentityEvidenceProjection, type ReviewedIdentityEvidenceRequest} from './reviewed-workforce-identity.js'

export {digestReviewedQualificationEvidenceSource, type ReviewedQualificationAuthority, type ReviewedQualificationEvidenceBinding,
  type ReviewedQualificationEvidenceProjection} from './reviewed-workforce-qualification.js'

export type EvidenceStatus =
  | 'pending-issuer-confirmation'
  | 'awaiting-issuer-onboarding'
  | 'confirmed'
  | 'rejected'
  | 'revoked'

export type WorkforceActor = Readonly<{
  tenantId: string
  organizationReference: string
  employeeReference: string
  active: boolean
  groupReferences: readonly string[]
  capabilities: readonly string[]
  assignmentReference?: string
  groupAuthorization?: Readonly<{
    groupReference: string
    authorizationReference: string
    controllerReference: string
    status: 'active' | 'inactive'
    capabilities: readonly IdentityAttestationCapabilityValue[]
  }>
}>

export type IdentityEvidenceAnchor = Readonly<{
  evidenceId: string
  subjectReference: string
  employerOrganizationReference: string
  employeeReference: string
  groupAuthorizationReference: string
  targetKinds: readonly IdentityEvidenceTarget['kind'][]
  status: 'recorded'
  employerProofReference: string
  recordedAt: string
}>

export type ParticipantResolvedIssuer = Readonly<{
  organizationReference: string
  tenantId: string
  confirmationService: string
}>

export type IssuerResolution =
  | Readonly<{
      kind: 'participant-resolved'
      issuer: ParticipantResolvedIssuer
    }>
  | Readonly<{
      kind: 'identity-resolved'
      organizationReference: string
    }>
  | Readonly<{
      kind: 'not-resolved'
    }>

export type QualificationAnchor = Readonly<{
  evidenceId: string
  subjectReference: string
  employerOrganizationReference: string
  issuerOrganizationReference: string
  qualificationReference: string
  documentCid: string
  status: EvidenceStatus
  employerProofReference: string
  issuerProofReference?: string
  recordedAt: string
  updatedAt: string
}>

export type AddressedReference = Readonly<{
  destinationOrganizationReference: string
  evidenceLocator: string
  sourceHostReference: string
  channelFamily: 'qualification-education'
  lifecycleStatus: EvidenceStatus
  deliveryState: 'queued' | 'awaiting-onboarding' | 'delivered'
  attemptCount: number
  queuedAt: string
  receiptReference?: string
}>

type IssuerDirectoryEntry = Readonly<{
  legalIdentifier: string
  jurisdiction: string
  organizationReference: string
  tenantId?: string
  confirmationService?: string
}>

export interface IssuerDirectory {
  resolve(input: { legalIdentifier: string; jurisdiction: string }): Promise<IssuerResolution>
}

export interface QualificationLedger {
  create(channel: string, anchor: QualificationAnchor): Promise<{ transactionId: string; anchor: QualificationAnchor }>
  update(channel: string, evidenceId: string, update: Pick<QualificationAnchor, 'status' | 'updatedAt' | 'issuerProofReference'>): Promise<{ transactionId: string; anchor: QualificationAnchor }>
  read(channel: string, evidenceId: string): Promise<QualificationAnchor | undefined>
}

export interface IdentityEvidenceLedger {
  create(channel: 'identity-global', anchor: IdentityEvidenceAnchor): Promise<{ transactionId: string; anchor: IdentityEvidenceAnchor }>
  read(channel: 'identity-global', evidenceId: string): Promise<IdentityEvidenceAnchor | undefined>
}

export interface ConfidentialArtifactRepository {
  forTenant?(tenantId: string): ConfidentialArtifactRepository
  put(input: Readonly<{
    artifactId: string
    organizationReference: string
    mediaType: string
    fileName: string
    bytes: Uint8Array
    retryExact?: boolean
  }>): Promise<Readonly<{artifactId: string; objectName: string; byteCount: number}>>
  get(
    artifactId: string,
    authorizedOrganizationReference: string,
  ): Promise<Readonly<{mediaType: string; fileName: string; bytes: Uint8Array}>>
}

export interface AddressedReferenceIndex {
  put(reference: AddressedReference, routing: { channel: string }): Promise<void>
  listForDestination(destinationOrganizationReference: string): Promise<readonly AddressedReference[]>
  findByEvidenceLocator(evidenceLocator: string): Promise<AddressedReference | undefined>
  routingFor(evidenceLocator: string): Promise<{ channel: string } | undefined>
  update(reference: AddressedReference): Promise<void>
}

export interface ConfidentialEvidenceVault {
  put(evidenceId: string, confidentialClaims: Readonly<Record<string, unknown>>): Promise<void>
  get(evidenceId: string): Promise<Readonly<Record<string, unknown>> | undefined>
  has(evidenceId: string): Promise<boolean>
}

type WaitFunction = (milliseconds: number) => Promise<void>

type InMemoryLedgerOptions = Readonly<{
  operationDelayMs?: number
  wait?: WaitFunction
}>

export type GatewayNetworkProfile = Readonly<{
  networkKind: 'test' | 'demo' | 'local-network' | 'test-network' | 'network'
  adapter: 'memory' | 'fabric'
  operationDelayMs: number
}>

export function resolveGatewayNetworkProfile(environment: NodeJS.ProcessEnv): GatewayNetworkProfile {
  const demoMode = environment.ANTIFRAUD_DEMO_MODE === 'true'
  if (demoMode) {
    const deploymentStage = environment.ANTIFRAUD_DEPLOYMENT_STAGE ?? 'local'
    if (!['local', 'beta', 'staging'].includes(deploymentStage)) {
      throw new Error('The in-memory demo profile is allowed for local, Beta or staging only.')
    }
    return { networkKind: 'demo', adapter: 'memory', operationDelayMs: 6000 }
  }

  const networkKind = environment.ANTIFRAUD_NETWORK_KIND ?? 'test'
  if (networkKind === 'test') return { networkKind, adapter: 'memory', operationDelayMs: 0 }
  if (networkKind === 'local-network' || networkKind === 'test-network' || networkKind === 'network') {
    return { networkKind, adapter: 'fabric', operationDelayMs: 0 }
  }
  throw new Error(`Unsupported ANTIFRAUD_NETWORK_KIND: ${networkKind}`)
}

function defaultWait(milliseconds: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, milliseconds))
}

function ledgerDelay(options: InMemoryLedgerOptions): () => Promise<void> {
  const milliseconds = options.operationDelayMs ?? 0
  if (!Number.isSafeInteger(milliseconds) || milliseconds < 0) {
    throw new TypeError('operationDelayMs must be a non-negative safe integer.')
  }
  const wait = options.wait ?? defaultWait
  return milliseconds === 0 ? async () => undefined : async () => wait(milliseconds)
}

export class StaticIssuerDirectory implements IssuerDirectory {
  readonly #entries: readonly IssuerDirectoryEntry[]

  constructor(entries: readonly IssuerDirectoryEntry[]) {
    for (const entry of entries) {
      if (Boolean(entry.tenantId) !== Boolean(entry.confirmationService)) {
        throw new TypeError('A participating issuer requires both tenantId and confirmationService.')
      }
    }
    this.#entries = entries.map(entry => ({
      ...entry,
      legalIdentifier: normalize(entry.legalIdentifier),
      jurisdiction: normalizeJurisdiction(entry.jurisdiction),
    }))
  }

  async resolve(input: { legalIdentifier: string; jurisdiction: string }): Promise<IssuerResolution> {
    const legalIdentifier = normalize(input.legalIdentifier)
    const jurisdiction = normalizeJurisdiction(input.jurisdiction)
    const entry = this.#entries.find(candidate =>
      candidate.legalIdentifier === legalIdentifier && candidate.jurisdiction === jurisdiction)
    if (!entry) return { kind: 'not-resolved' }
    if (!entry.tenantId || !entry.confirmationService) {
      return { kind: 'identity-resolved', organizationReference: entry.organizationReference }
    }
    return {
      kind: 'participant-resolved',
      issuer: {
        organizationReference: entry.organizationReference,
        tenantId: entry.tenantId,
        confirmationService: entry.confirmationService,
      },
    }
  }
}

export class InMemoryQualificationLedger implements QualificationLedger {
  readonly #records = new Map<string, QualificationAnchor>()
  readonly #delay: () => Promise<void>
  #sequence = 0

  constructor(options: InMemoryLedgerOptions = {}) {
    this.#delay = ledgerDelay(options)
  }

  async create(channel: string, anchor: QualificationAnchor): Promise<{ transactionId: string; anchor: QualificationAnchor }> {
    await this.#delay()
    const key = ledgerKey(channel, anchor.evidenceId)
    if (this.#records.has(key)) throw new Error('Evidence already exists on the derived channel.')
    this.#records.set(key, structuredClone(anchor))
    return { transactionId: this.#nextTransactionId(), anchor: structuredClone(anchor) }
  }

  async update(channel: string, evidenceId: string, update: Pick<QualificationAnchor, 'status' | 'updatedAt' | 'issuerProofReference'>): Promise<{ transactionId: string; anchor: QualificationAnchor }> {
    await this.#delay()
    const key = ledgerKey(channel, evidenceId)
    const current = this.#records.get(key)
    if (!current) throw new Error('Evidence was not found on the derived channel.')
    assertQualificationDecision(current.status, update.status)
    const anchor = { ...current, ...update }
    this.#records.set(key, anchor)
    return { transactionId: this.#nextTransactionId(), anchor: structuredClone(anchor) }
  }

  async read(channel: string, evidenceId: string): Promise<QualificationAnchor | undefined> {
    await this.#delay()
    const anchor = this.#records.get(ledgerKey(channel, evidenceId))
    return anchor ? structuredClone(anchor) : undefined
  }

  #nextTransactionId(): string {
    this.#sequence += 1
    return `tx:${this.#sequence.toString(16).padStart(16, '0')}`
  }
}

export class InMemoryIdentityEvidenceLedger implements IdentityEvidenceLedger {
  readonly #records = new Map<string, IdentityEvidenceAnchor>()
  readonly #delay: () => Promise<void>
  #sequence = 0

  constructor(options: InMemoryLedgerOptions = {}) {
    this.#delay = ledgerDelay(options)
  }

  async create(channel: 'identity-global', anchor: IdentityEvidenceAnchor): Promise<{ transactionId: string; anchor: IdentityEvidenceAnchor }> {
    await this.#delay()
    const key = ledgerKey(channel, anchor.evidenceId)
    if (this.#records.has(key)) throw new Error('Identity evidence already exists.')
    this.#records.set(key, structuredClone(anchor))
    this.#sequence += 1
    return {
      transactionId: `tx:identity:${this.#sequence.toString(16).padStart(16, '0')}`,
      anchor: structuredClone(anchor),
    }
  }

  async read(channel: 'identity-global', evidenceId: string): Promise<IdentityEvidenceAnchor | undefined> {
    await this.#delay()
    const anchor = this.#records.get(ledgerKey(channel, evidenceId))
    return anchor ? structuredClone(anchor) : undefined
  }
}

export class InMemoryAddressedReferenceIndex implements AddressedReferenceIndex {
  readonly #references = new Map<string, AddressedReference>()
  readonly #routing = new Map<string, { channel: string }>()

  async put(reference: AddressedReference, routing: { channel: string }): Promise<void> {
    if (this.#references.has(reference.evidenceLocator)) throw new Error('Addressed reference already exists.')
    this.#references.set(reference.evidenceLocator, structuredClone(reference))
    this.#routing.set(reference.evidenceLocator, structuredClone(routing))
  }

  async update(reference: AddressedReference): Promise<void> {
    if (!this.#references.has(reference.evidenceLocator)) throw new Error('Addressed reference was not found.')
    this.#references.set(reference.evidenceLocator, structuredClone(reference))
  }

  async listForDestination(destinationOrganizationReference: string): Promise<readonly AddressedReference[]> {
    return [...this.#references.values()]
      .filter(reference => reference.destinationOrganizationReference === destinationOrganizationReference)
      .map(reference => structuredClone(reference))
  }

  async findByEvidenceLocator(evidenceLocator: string): Promise<AddressedReference | undefined> {
    const reference = this.#references.get(evidenceLocator)
    return reference ? structuredClone(reference) : undefined
  }

  async routingFor(evidenceLocator: string): Promise<{ channel: string } | undefined> {
    const routing = this.#routing.get(evidenceLocator)
    return routing ? structuredClone(routing) : undefined
  }
}

export class InMemoryConfidentialEvidenceVault implements ConfidentialEvidenceVault {
  readonly #claims = new Map<string, Readonly<Record<string, unknown>>>()

  async put(evidenceId: string, confidentialClaims: Readonly<Record<string, unknown>>): Promise<void> {
    if (this.#claims.has(evidenceId)) throw new Error('Confidential evidence already exists.')
    this.#claims.set(evidenceId, structuredClone(confidentialClaims))
  }

  async get(evidenceId: string): Promise<Readonly<Record<string, unknown>> | undefined> {
    const claims = this.#claims.get(evidenceId)
    return claims ? structuredClone(claims) : undefined
  }

  async has(evidenceId: string): Promise<boolean> {
    return this.#claims.has(evidenceId)
  }
}

type RecordEmployerEvidenceInput = Readonly<{
  actor: WorkforceActor
  evidenceId: string
  subjectReference: string
  issuer: { legalIdentifier: string; jurisdiction: string }
  qualificationReference: string
  documentCid: string
  confidentialClaims?: Readonly<Record<string, unknown>>
  encryptedClaims?: string
  channel?: unknown
  zone?: unknown
  smartContract?: unknown
}>

type RecordIssuerDecisionInput = Readonly<{
  actor: WorkforceActor
  evidenceLocator: string
  decision: 'confirmed' | 'rejected' | 'revoked'
  issuerProofReference: string
}>

function normalizeConfidentialClaims(input: Pick<RecordEmployerEvidenceInput, 'confidentialClaims' | 'encryptedClaims'>): Readonly<Record<string, unknown>> {
  if (input.confidentialClaims && typeof input.confidentialClaims === 'object' && !Array.isArray(input.confidentialClaims)) {
    if (input.encryptedClaims !== undefined) throw new Error('Supply confidentialClaims without the legacy encryptedClaims field.')
    return structuredClone(input.confidentialClaims)
  }
  if (typeof input.encryptedClaims === 'string' && input.encryptedClaims.trim()) {
    return Object.freeze({legacyEncryptedClaims: input.encryptedClaims})
  }
  throw new Error('Confidential claims are required.')
}

type RecordIdentityEvidenceInput = Readonly<{
  actor: WorkforceActor
  operationId: string
  subjectReference: string
  targets: readonly [IdentityEvidenceTarget, ...IdentityEvidenceTarget[]]
  evidence: readonly [IdentityEvidenceInput, ...IdentityEvidenceInput[]]
  encryptedClaims: string
  channel?: unknown
  zone?: unknown
  smartContract?: unknown
}>

export class EducationQualificationGateway {
  readonly #ledger: QualificationLedger
  readonly #identityLedger: IdentityEvidenceLedger
  readonly #index: AddressedReferenceIndex
  readonly #directory: IssuerDirectory
  readonly #vault: ConfidentialEvidenceVault
  readonly #clock: () => string
  readonly #sourceHostReference: string
  readonly #reviewedIdentityEvidence?: ReturnType<typeof createReviewedIdentityEvidenceReader>
  readonly #reviewedQualificationEvidence?: ReturnType<typeof createReviewedQualificationEvidenceReader>

  constructor(input: {
    ledger: QualificationLedger
    identityLedger?: IdentityEvidenceLedger
    index: AddressedReferenceIndex
    directory: IssuerDirectory
    vault?: ConfidentialEvidenceVault
    clock?: () => string
    sourceHostReference?: string
    reviewedIdentityAuthority?: ReviewedIdentityAuthority
    reviewedQualificationAuthority?: ReviewedQualificationAuthority
  }) {
    this.#ledger = input.ledger
    this.#identityLedger = input.identityLedger ?? new InMemoryIdentityEvidenceLedger()
    this.#index = input.index
    this.#directory = input.directory
    this.#vault = input.vault ?? new InMemoryConfidentialEvidenceVault()
    this.#clock = input.clock ?? (() => new Date().toISOString())
    this.#sourceHostReference = input.sourceHostReference ?? 'host:local'
    if (input.reviewedIdentityAuthority) {
      this.#reviewedIdentityEvidence = createReviewedIdentityEvidenceReader(this.#identityLedger, this.#vault, input.reviewedIdentityAuthority)
    }
    if (input.reviewedQualificationAuthority) {
      this.#reviewedQualificationEvidence = createReviewedQualificationEvidenceReader(
        this.#ledger, this.#index, this.#vault, input.reviewedQualificationAuthority,
      )
    }
  }

  /** Pins the exact protected source and approved review for a server-owned issuance authorization. */
  async bindReviewedIdentityEvidence(input: ReviewedIdentityEvidenceRequest): Promise<ReviewedIdentityEvidenceBinding | undefined> {
    return this.#reviewedIdentityEvidence?.bind(input)
  }

  /** Rereads the authoritative review using the stored issuance binding. */
  async readReviewedIdentityEvidence(binding: ReviewedIdentityEvidenceBinding): Promise<ReviewedIdentityEvidenceProjection | undefined> {
    return this.#reviewedIdentityEvidence?.read(binding)
  }

  /** Binds a wallet authorization to the exact confirmed qualification and current source proof. */
  async bindReviewedQualificationEvidence(input: ReviewedIdentityEvidenceRequest): Promise<ReviewedQualificationEvidenceBinding | undefined> {
    return this.#reviewedQualificationEvidence?.bind(input)
  }

  /** Rechecks the protected issuance binding against current employment and issuer proof. */
  async readReviewedQualificationEvidence(binding: ReviewedQualificationEvidenceBinding): Promise<ReviewedQualificationEvidenceProjection | undefined> {
    return this.#reviewedQualificationEvidence?.read(binding)
  }

  async recordEmployerEvidence(input: RecordEmployerEvidenceInput): Promise<{
    channel: string
    transactionId: string
    status: EvidenceStatus
    anchor: QualificationAnchor
  }> {
    rejectInfrastructureSelection(input)
    requireActor(input.actor, 'qualification-evidence:create')
    requireOpaqueReference(input.evidenceId, 'evidenceId')
    requireOpaqueReference(input.subjectReference, 'subjectReference')
    requireOpaqueReference(input.qualificationReference, 'qualificationReference')
    requireOpaqueReference(input.documentCid, 'documentCid')
    try {
      assertSha3_384EvidenceContentId(input.documentCid)
    } catch {
      throw new GatewayRequestError('Document content ID must be CIDv1 raw with a SHA3-384 multihash.')
    }
    const confidentialClaims = normalizeConfidentialClaims(input)

    const jurisdiction = normalizeJurisdiction(input.issuer.jurisdiction)
    const channel = `qualification-education-${zoneForJurisdiction(jurisdiction)}`
    const resolution = await this.#directory.resolve({
      legalIdentifier: input.issuer.legalIdentifier,
      jurisdiction,
    })
    if (resolution.kind === 'not-resolved') {
      throw new Error('Issuer could not be resolved under the governed directory policy.')
    }

    const now = this.#clock()
    const status: EvidenceStatus = resolution.kind === 'participant-resolved'
      ? 'pending-issuer-confirmation'
      : 'awaiting-issuer-onboarding'
    const issuerOrganizationReference = resolution.kind === 'participant-resolved'
      ? resolution.issuer.organizationReference
      : resolution.organizationReference
    const anchor: QualificationAnchor = {
      evidenceId: input.evidenceId,
      subjectReference: input.subjectReference,
      employerOrganizationReference: input.actor.organizationReference,
      issuerOrganizationReference,
      qualificationReference: input.qualificationReference,
      documentCid: input.documentCid,
      status,
      employerProofReference: `proof:employer:${input.evidenceId}`,
      recordedAt: now,
      updatedAt: now,
    }

    await this.#vault.put(input.evidenceId, confidentialClaims)
    const recorded = await this.#ledger.create(channel, anchor)
    await this.#index.put({
      destinationOrganizationReference: issuerOrganizationReference,
      evidenceLocator: input.evidenceId,
      sourceHostReference: this.#sourceHostReference,
      channelFamily: 'qualification-education',
      lifecycleStatus: status,
      deliveryState: status === 'pending-issuer-confirmation' ? 'queued' : 'awaiting-onboarding',
      attemptCount: 0,
      queuedAt: now,
    }, { channel })
    return { channel, transactionId: recorded.transactionId, status, anchor: recorded.anchor }
  }

  async recordIdentityEvidence(
    input: RecordIdentityEvidenceInput,
    employeeDirectory?: Pick<OrganizationControllerGateway, 'assertActiveEmployeeForEvidence'>,
    artifacts?: Pick<ConfidentialArtifactRepository, 'get'>,
  ): Promise<{
    channel: 'identity-global'
    transactionId: string
    anchor: IdentityEvidenceAnchor
  }> {
    rejectInfrastructureSelection(input)
    requireActor(input.actor, IdentityAttestationCapability.RecordEvidence)
    requireOpaqueReference(input.operationId, 'operationId')
    requireOpaqueReference(input.subjectReference, 'subjectReference')
    if (!input.encryptedClaims.trim()) throw new Error('Encrypted claims are required.')
    const groupAuthorization = input.actor.groupAuthorization
    if (!groupAuthorization) throw new Error('A trusted group authorization is required.')
    if (!input.actor.assignmentReference) throw new Error('A trusted workforce assignment is required.')

    const statement = defineAuthorizedWorkforceIdentityEvidenceStatement({
      context: {
        actorReference: input.actor.employeeReference,
        assignmentReference: input.actor.assignmentReference,
        organizationReference: input.actor.organizationReference,
        groupMembership: {
          groupReference: groupAuthorization.groupReference,
          status: input.actor.active && input.actor.groupReferences.includes(groupAuthorization.groupReference) ? 'active' : 'inactive',
        },
        groupAuthorization,
      },
      request: {
        operationId: input.operationId,
        subjectReference: input.subjectReference,
        targets: input.targets,
        evidence: input.evidence,
      },
    })
    const attachments = statement.targets.some(target => target.kind === 'subject')
      ? statement.evidence.flatMap(item => item.attachments ?? [])
      : []
    const verifiedAttachmentContentIds: string[] = []
    if (attachments.length) {
      if (!employeeDirectory) throw new Error('An authoritative employee directory is required for an attached identity document.')
      await employeeDirectory.assertActiveEmployeeForEvidence({
        organizationReference: statement.createdBy.organizationReference,
        employeeReference: statement.subjectReference,
      })
      if (!artifacts) throw new Error('Protected artifact storage is required for an attached identity document.')
      for (const attachment of attachments) {
        const contentId = attachment.contentId
        if (!contentId) throw new Error('A canonical content identifier is required for an attached identity document.')
        const artifact = await artifacts.get(contentId, statement.createdBy.organizationReference).catch(() => undefined)
        if (!artifact || artifact.mediaType !== attachment.mediaType || artifact.bytes.byteLength !== attachment.contentSize
          || !createHash('sha3-384').update(artifact.bytes).digest().equals(Buffer.from(attachment.digest, 'base64'))) {
          throw new Error('The identity attachment must match an exact protected artifact in the authenticated organization.')
        }
        verifiedAttachmentContentIds.push(contentId)
      }
    }
    const recordedAt = this.#clock()
    const anchor: IdentityEvidenceAnchor = {
      evidenceId: statement.operationId,
      subjectReference: statement.subjectReference,
      employerOrganizationReference: statement.createdBy.organizationReference,
      employeeReference: statement.createdBy.actorReference,
      groupAuthorizationReference: statement.authorization.groupAuthorizationReference,
      targetKinds: statement.targets.map(target => target.kind),
      status: 'recorded',
      employerProofReference: `proof:employer:${statement.operationId}`,
      recordedAt,
    }
    await this.#vault.put(statement.operationId, {
      legacyEncryptedClaims: input.encryptedClaims,
      ...(verifiedAttachmentContentIds.length ? {verifiedAttachmentContentIds} : {}),
    })
    const recorded = await this.#identityLedger.create('identity-global', anchor)
    return { channel: 'identity-global', transactionId: recorded.transactionId, anchor: recorded.anchor }
  }

  async listIssuerInbox(input: { actor: WorkforceActor }): Promise<readonly AddressedReference[]> {
    requireActor(input.actor, 'qualification-inbox:list')
    return this.#index.listForDestination(input.actor.organizationReference)
  }

  async readIssuerEvidence(input: { actor: WorkforceActor; evidenceLocator: string }): Promise<Readonly<{
    evidenceLocator: string
    confidentialClaims: Readonly<Record<string, unknown>>
  }>> {
    requireActor(input.actor, 'qualification-inbox:list')
    const addressed = await this.#index.findByEvidenceLocator(input.evidenceLocator)
    if (!addressed || addressed.destinationOrganizationReference !== input.actor.organizationReference) {
      throw new Error('Evidence is not addressed to the authenticated organization.')
    }
    const confidentialClaims = await this.#vault.get(input.evidenceLocator)
    if (!confidentialClaims) throw new Error('Confidential evidence was not found.')
    return Object.freeze({evidenceLocator: input.evidenceLocator, confidentialClaims})
  }

  async recordIssuerDecision(input: RecordIssuerDecisionInput): Promise<{
    channel: string
    transactionId: string
    status: EvidenceStatus
    anchor: QualificationAnchor
  }> {
    requireActor(input.actor, 'qualification-evidence:decide')
    requireOpaqueReference(input.issuerProofReference, 'issuerProofReference')
    const addressed = await this.#index.findByEvidenceLocator(input.evidenceLocator)
    if (!addressed || addressed.destinationOrganizationReference !== input.actor.organizationReference) {
      throw new Error('Only the addressed issuer may decide this evidence.')
    }
    const routing = await this.#index.routingFor(input.evidenceLocator)
    if (!routing) throw new Error('Trusted routing metadata was not found for this evidence.')
    const channel = routing.channel
    const now = this.#clock()
    const updated = await this.#ledger.update(channel, input.evidenceLocator, {
      status: input.decision,
      updatedAt: now,
      issuerProofReference: input.issuerProofReference,
    })
    await this.#index.update({
      ...addressed,
      lifecycleStatus: input.decision,
      deliveryState: 'delivered',
      receiptReference: `receipt:${input.evidenceLocator}:${input.decision}`,
    })
    return { channel, transactionId: updated.transactionId, status: input.decision, anchor: updated.anchor }
  }
}

type BookingHttpDependencies = Readonly<{
  repository: BookingDecisionRepository
  /** Verify a bearer session and provide a decision-specific authority resolver for its principal. */
  authenticate(bearer: string): Promise<ResolveBookingDecisionAuthority | undefined>
  now?: () => number
}>

type DocumentDisclosureHttpDependencies = Readonly<{
  manager: DocumentDisclosureManager
  /** Authenticate the ERP credential for the requested operation and current connection. */
  authenticateRecipient(bearer: string, operation: InvoiceWorkloadOperation): Promise<DocumentDisclosureRecipient | undefined>
}>

type AntifraudGatewayHttpDependencies = {
  gateway?: EducationQualificationGateway
  controller?: OrganizationControllerGateway
  artifacts?: ConfidentialArtifactRepository
  artifactsForTenant?(tenantId: string): ConfidentialArtifactRepository
  admitDocumentUpload?: AdmitDocumentUpload
  pdfSignatureTrust?: PdfSignatureTrust
  publications?: SocialPublicationDemoGateway
  presentationVerifier?: CredentialPresentationVerifier
  reviewedWalletAuthority?: ReviewedWalletApprovalManager
  gaiaXVerifier?: GaiaXComplianceVerifier
  publicOrganizationCredentials?: PublicOrganizationCredentials
  booking?: BookingHttpDependencies
  disclosures?: DocumentDisclosureHttpDependencies
  linkedDocuments?: LinkedDocumentManager
  invoiceIndex?: InvoiceDocumentIndex
  registeredInvoiceIntake?: RegisteredAddressedInvoiceIntake
  addressedInvoiceIntake?: AddressedInvoiceIntake
  sectionIndex?: SectionDocumentIndex
  invoiceIssuing?: InvoiceIssuingManager
  invoiceSettlements?: InvoiceSettlements
  invoiceProofVerification?: InvoiceProofVerification
  invoiceCommunications?: EncryptedInvoiceCommunicationExchange
  agreementProofs?: AgreementProofManager
  fulfillmentSigning?: FulfillmentSigningManager
  fulfillmentRequests?: FulfillmentRequestManager
  educationBooklets?: EducationBookletExportManager
  checkDocumentReadiness?(): Promise<boolean>
  resolveActor: (bearerCredential: string) => Promise<WorkforceActor | undefined>
}

export function createAntifraudGatewayHttpHandler(input: AntifraudGatewayHttpDependencies): RequestListener {
  return (request, response) => {
    void handleGatewayRequest(input, request, response)
  }
}

async function handleGatewayRequest(
  input: AntifraudGatewayHttpDependencies,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  try {
    const url = new URL(request.url ?? '/', 'http://gateway.invalid')
    if (request.method === 'GET' && (url.pathname === '/healthz' || url.pathname === '/health')) {
      writeJson(response, 200, { status: 'ok' })
      return
    }
    if (request.method === 'GET' && request.url === '/readyz' && input.checkDocumentReadiness) {
      response.setHeader('cache-control', 'no-store')
      const ready = await input.checkDocumentReadiness()
      writeJson(response, ready ? 200 : 503, {status: ready ? 'ok' : 'unavailable'})
      return
    }
    if (request.method === 'GET' && isPublicOrganizationCredentialRoute(url.pathname)) {
      const credential = input.publicOrganizationCredentials?.read(url.pathname)
      writeJson(response, credential ? 200 : 404, credential ?? { error: 'Credential unavailable.' })
      return
    }
    const publicServiceCatalogMatch = request.method === 'GET'
      ? url.pathname.match(/^\/v1\/public\/organization-service-catalog\/([^/]+)$/u)
      : undefined
    if (publicServiceCatalogMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      writeJson(response, 200, await input.controller.readPublicServiceCatalog(
        decodeURIComponent(publicServiceCatalogMatch[1]),
      ))
      return
    }
    if (request.method === 'POST' && url.pathname === reviewedWalletApprovalPath && input.reviewedWalletAuthority) {
      await handleReviewedWalletApprovalRequest(request, response, input.reviewedWalletAuthority)
      return
    }
    if (request.method === 'POST' && url.pathname === '/v1/service-bookings/decisions') {
      await handleBookingDecision(request, response, url, input.booking)
      return
    }
    if (request.method === 'POST' && input.registeredInvoiceIntake
      && (url.pathname === addressedInvoiceIntakePath || url.pathname === addressedInvoiceIntakeResultPath)) {
      response.setHeader('cache-control', 'no-store')
      if (url.search) throw new AddressedInvoiceIntakeError('invalid')
      const credential = readBearerCredential(request)
      if (!credential) throw new AddressedInvoiceIntakeError('forbidden')
      const authority = await input.registeredInvoiceIntake.authorize(credential)
      const body = await readJsonObject(request, maximumAddressedInvoiceEnvelopeBytes + 32)
      const result = await input.registeredInvoiceIntake.receive(credential, authority, body,
        url.pathname === addressedInvoiceIntakeResultPath ? 'result' : 'submit')
      writeJson(response, result ? 200 : 202, result ?? {status: 'accepted'})
      return
    }
    if (url.pathname === addressedInvoiceIntakePath && request.method === 'POST' && input.addressedInvoiceIntake) {
      response.setHeader('cache-control', 'no-store')
      if (url.search) throw new AddressedInvoiceIntakeError('invalid')
      const credential = readBearerCredential(request)
      if (!credential) throw new AddressedInvoiceIntakeError('forbidden')
      const authority = await input.addressedInvoiceIntake.authorize(credential)
      const {body, byteLength} = await readBoundedJsonObject(request, invoicePdfJsonLimit)
      const receipt = await input.addressedInvoiceIntake.receive(credential, authority, body, byteLength > defaultJsonLimit).catch(error => {
        if (error instanceof AddressedInvoiceIntakeError || error instanceof InvoiceIndexError || error instanceof LinkedDocumentError
          || error instanceof DocumentUploadQuotaError || error instanceof DocumentFileScanError) throw error
        return undefined
      })
      writeJson(response, receipt ? 200 : 503, receipt ?? {error: 'Addressed invoice delivery is unavailable.'})
      return
    }
    if (request.method === 'POST' && input.invoiceCommunications
      && (url.pathname === invoiceCommunicationPath || url.pathname === invoiceCommunicationResultPath)) {
      response.setHeader('cache-control', 'no-store')
      const credential = readBearerCredential(request)
      if (!credential) {
        writeAuthRejection(response, 401, 'protected_request', 'bearer_required', 'Authentication is required.')
        return
      }
      const readRequest = async (maximumEnvelopeBytes: number) => {
        if (url.search || request.headers['content-type']?.split(';')[0].trim() !== 'application/json') throw new InvoiceIndexError('invalid')
        const body = await readJsonObject(request, maximumEnvelopeBytes + 32)
        if (Object.keys(body).length !== 1 || typeof body.request !== 'string'
          || body.request.length > maximumEnvelopeBytes) throw new InvoiceIndexError('invalid')
        return body.request
      }
      if (url.pathname === invoiceCommunicationResultPath) {
        writeJson(response, 200, {response: await input.invoiceCommunications.retrieve(credential, readRequest)})
      } else {
        await input.invoiceCommunications.submit(credential, readRequest)
        response.writeHead(202).end()
      }
      return
    }
    const disclosurePath = url.pathname.match(/^\/v1\/document-disclosures(?:\/([a-f0-9-]{36})(\/(?:file|verification|checkout-receipt))?)?$/u)
    if (disclosurePath && input.disclosures) {
      await handleDocumentDisclosure(input, input.disclosures, request, response, url, disclosurePath)
      return
    }
    const bearerCredential = readBearerCredential(request)
    const actor = bearerCredential ? await input.resolveActor(bearerCredential) : undefined
    if (!actor) {
      writeAuthRejection(response, 401, 'protected_request',
        bearerCredential ? 'bearer_unrecognized' : 'bearer_required', 'Authentication is required.')
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/clearing-house/gaia-x/verify') {
      if (!input.gaiaXVerifier) throw new Error('GXDCH result verification is not configured.')
      const body = await readJsonObject(request)
      if (Object.keys(body).some(key => key !== 'presentation')) {
        throw new GatewayRequestError('Only the tenant presentation is accepted; GXDCH trust is server-owned.')
      }
      writeJson(response, 200, await input.gaiaXVerifier.verify({actor, presentation: body.presentation as string}))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/clearing-house/presentations/verify') {
      if (!input.presentationVerifier) throw new Error('Presentation verification is not configured.')
      const body = await readJsonObject(request)
      if (Object.keys(body).some(key => !['request', 'presentation'].includes(key))) {
        throw new GatewayRequestError('Only presentation and its exact request are accepted; authority is server-owned.')
      }
      writeJson(response, 200, await input.presentationVerifier.verify({
        actor, request: body.request as CredentialPresentationRequest, presentation: body.presentation as string,
      }))
      return
    }

    if (request.method === 'GET') {
      const resource = CONTROLLER_READ_RESOURCES.find(value => url.pathname === `/v1/controller/${value}`)
      if (resource) {
        if (!input.controller) {
          writeJson(response, 501, { error: 'Controller administration is not configured.' })
          return
        }
        const allowedFilters = resource === 'employees' ? ['email', 'role', 'reference'] : resource === 'devices' ? ['reference'] : []
        if ([...url.searchParams.keys()].some(key => !allowedFilters.includes(key) || url.searchParams.getAll(key).length !== 1 || !url.searchParams.get(key)?.trim())) {
          writeJson(response, 400, { error: 'Invalid controller resource filter.' })
          return
        }
        try {
          const data = await input.controller.readResource({ actor, resource, filters: Object.fromEntries(url.searchParams) })
          response.setHeader('Cache-Control', 'no-store')
          writeJson(response, 200, data)
        } catch (error) {
          if (!(error instanceof ControllerAccessDenied)) throw error
          writeAuthRejection(response, 403, 'controller_resource', 'controller_access_required', 'Controller access is required.')
        }
        return
      }
    }

    if (request.method === 'GET' && url.pathname === '/v1/controller/workspace') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      writeJson(response, 200, await input.controller.readWorkspace({ actor }))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/controller/departments') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 201, await input.controller.createDepartment({
        actor, name: body.name as string, organizationReference: body.organizationReference,
      }))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/controller/groups') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 201, await input.controller.createGroup({
        actor, name: body.name as string, capabilities: body.capabilities as string[], organizationReference: body.organizationReference,
      }))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/controller/places') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 201, await input.controller.createPlace({
        actor,
        name: body.name as string,
        departmentReference: body.departmentReference as string,
        containedInPlaceReference: body.containedInPlaceReference as string | undefined,
        geo: body.geo as { latitude: number; longitude: number; elevation?: number } | undefined,
        organizationReference: body.organizationReference,
      }))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/controller/services') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 201, await input.controller.createClientService({
        actor,
        name: body.name as string,
        description: body.description as string | undefined,
        serviceType: body.serviceType as string,
        departmentReference: body.departmentReference as string,
        placeReferences: body.placeReferences as string[],
        organizationReference: body.organizationReference,
      }))
      return
    }

    const placePublicationMatch = request.method === 'PUT'
      ? url.pathname.match(/^\/v1\/controller\/places\/([^/]+)\/catalog-publication$/u)
      : undefined
    if (placePublicationMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 200, await input.controller.setPlaceCatalogPublication({
        actor,
        placeReference: decodeURIComponent(placePublicationMatch[1]),
        publishInCatalog: body.publishInCatalog as boolean,
        organizationReference: body.organizationReference,
      }))
      return
    }

    const servicePublicationMatch = request.method === 'PUT'
      ? url.pathname.match(/^\/v1\/controller\/services\/([^/]+)\/catalog-publication$/u)
      : undefined
    if (servicePublicationMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 200, await input.controller.setClientServiceCatalogPublication({
        actor,
        serviceReference: decodeURIComponent(servicePublicationMatch[1]),
        publishInCatalog: body.publishInCatalog as boolean,
        organizationReference: body.organizationReference,
      }))
      return
    }

    if (request.method === 'GET' && url.pathname === '/v1/controller/service-catalog') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      writeJson(response, 200, await input.controller.readPublishedServiceCatalog({ actor }))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/controller/invitations') {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 201, await input.controller.createInvitation({
        actor, email: body.email as string, role: body.role as string,
        groupReferences: body.groupReferences as string[], departmentReferences: body.departmentReferences as string[],
        organizationReference: body.organizationReference,
      }))
      return
    }

    const invitationAcceptMatch = request.method === 'POST'
      ? url.pathname.match(/^\/v1\/controller\/invitations\/([^/]+)\/accept$/u)
      : undefined
    if (invitationAcceptMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 200, await input.controller.acceptInvitation({
        actor, invitationReference: decodeURIComponent(invitationAcceptMatch[1]),
        deviceReference: body.deviceReference as string, organizationReference: body.organizationReference,
      }))
      return
    }

    const employeeMembershipMatch = request.method === 'PUT'
      ? url.pathname.match(/^\/v1\/controller\/employees\/([^/]+)\/memberships$/u)
      : undefined
    if (employeeMembershipMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 200, await input.controller.setEmployeeMemberships({
        actor, employeeReference: decodeURIComponent(employeeMembershipMatch[1]),
        groupReferences: body.groupReferences as string[], departmentReferences: body.departmentReferences as string[],
        organizationReference: body.organizationReference,
      }))
      return
    }

    const employeeStatusMatch = request.method === 'PUT'
      ? url.pathname.match(/^\/v1\/controller\/employees\/([^/]+)\/status$/u)
      : undefined
    if (employeeStatusMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 200, await input.controller.setEmployeeStatus({
        actor, employeeReference: decodeURIComponent(employeeStatusMatch[1]),
        status: body.status as 'active' | 'inactive', organizationReference: body.organizationReference,
      }))
      return
    }

    const employeeDeleteMatch = request.method === 'DELETE'
      ? url.pathname.match(/^\/v1\/controller\/employees\/([^/]+)$/u)
      : undefined
    if (employeeDeleteMatch) {
      if (!input.controller) throw new Error('Controller administration is not configured.')
      const body = await readOptionalJsonObject(request)
      rejectServerOwnedAuthority(body)
      writeJson(response, 200, await input.controller.purgeEmployee({
        actor, employeeReference: decodeURIComponent(employeeDeleteMatch[1]), organizationReference: body.organizationReference,
      }))
      return
    }

    if (input.gateway && request.method === 'POST' && url.pathname === '/v1/identity/evidence') {
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      const result = await input.gateway.recordIdentityEvidence({
        ...(body as Omit<RecordIdentityEvidenceInput, 'actor'>),
        actor,
      }, input.controller, input.artifacts)
      writeJson(response, 201, result)
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/linked-documents' && input.linkedDocuments) {
      response.setHeader('cache-control', 'no-store')
      const body = await readJsonObject(request, 4096)
      const {artifactId, providerReference, documentReference} = body
      if (url.search || Object.keys(body).length !== 3 || typeof artifactId !== 'string'
        || typeof providerReference !== 'string' || typeof documentReference !== 'string') {
        throw new LinkedDocumentError('invalid')
      }
      writeJson(response, 201, await input.linkedDocuments.register(actor, {artifactId, providerReference, documentReference}))
      return
    }

    const sectionPath = url.pathname.match(/^\/v1\/document-index\/sections(?:\/([a-z][a-z0-9-]{0,63})(?:\/(uploads|links|[0-9a-f]{64}\/file))?)?$/u)
    if (input.sectionIndex && sectionPath) {
      if (input.invoiceCommunications?.servesDocumentSectionReads) {
        response.setHeader('cache-control', 'no-store')
        writeJson(response, 404, {error: 'Not found.'})
        return
      }
      await handleSectionDocumentIndex(input.sectionIndex, input.resolveActor, actor, bearerCredential, request, response, url, sectionPath)
      return
    }

    const refreshInvoiceActor = async (capability?: string) => {
      const current = await resolveCurrentDocumentActor(input.resolveActor, bearerCredential, actor)
      if (!current || (capability && (!current.active || !current.groupReferences.length
        || !current.capabilities.includes(capability)))) throw new InvoiceIndexError('unavailable')
      return current
    }
    if (input.invoiceIndex && url.pathname === '/v1/document-index/invoices') {
      response.setHeader('cache-control', 'no-store')
      if (request.method === 'GET') {
        if (input.invoiceCommunications?.servesInvoiceIndexReads) throw new InvoiceIndexError('unavailable')
        if ([...url.searchParams.keys()].some(key => key !== 'cursor') || url.searchParams.getAll('cursor').length > 1) {
          throw new InvoiceIndexError('invalid')
        }
        writeJson(response, 200, await input.invoiceIndex.list(actor, url.searchParams.get('cursor') ?? undefined, refreshInvoiceActor))
        return
      }
      if (request.method === 'POST') {
        if (input.invoiceCommunications?.servesInvoiceLinks) throw new InvoiceIndexError('unavailable')
        const body = await readJsonObject(request, 4096)
        if (url.search) throw new InvoiceIndexError('invalid')
        const {artifactId, providerReference, documentReference} = body
        const current = await refreshInvoiceActor()
        const checkLinkAuthority = async () => { await refreshInvoiceActor('linked-document:register') }
        let selectedArtifactId: string
        if (Object.keys(body).length === 1 && typeof artifactId === 'string') {
          selectedArtifactId = artifactId
        } else if (input.linkedDocuments && Object.keys(body).length === 2
          && typeof providerReference === 'string' && typeof documentReference === 'string') {
          const original = await input.linkedDocuments.registerFromProvider(current, {providerReference, documentReference},
            async original => {
              validateInvoiceOriginal(original)
              await checkLinkAuthority()
            })
          selectedArtifactId = original.artifactId
        } else {
          throw new InvoiceIndexError('invalid')
        }
        const entry = await input.invoiceIndex.recordLinked(current, selectedArtifactId, checkLinkAuthority)
        await checkLinkAuthority()
        writeJson(response, 201, entry)
        return
      }
    }

    const standingDisclosure = url.pathname.match(/^\/v1\/document-index\/invoices\/([^/]+)\/standing-disclosures(?:\/([a-f0-9-]{36}))?$/u)
    if (input.invoiceIndex && input.disclosures && standingDisclosure) {
      response.setHeader('cache-control', 'no-store')
      if (url.search) throw new DocumentDisclosureError('invalid')
      const artifactId = decodeURIComponent(standingDisclosure[1])
      const ruleId = standingDisclosure[2]
      const manager = input.disclosures.manager
      if (request.method === 'GET' && !ruleId) {
        writeJson(response, 200, {entries: await manager.listStandingInvoiceRules(actor, artifactId)})
        return
      }
      if (request.method === 'DELETE' && ruleId) {
        await manager.revokeStandingInvoiceRule(actor, artifactId, ruleId)
        response.writeHead(204).end()
        return
      }
      if (request.method === 'POST' && !ruleId) {
        const body = await readJsonObject(request, 4096)
        const {recipientReference, expiresAt} = body
        if (Object.keys(body).length !== 2 || typeof recipientReference !== 'string' || typeof expiresAt !== 'number') {
          throw new DocumentDisclosureError('invalid')
        }
        writeJson(response, 201, await manager.createStandingInvoiceRule(actor, {artifactId, recipientReference, expiresAt},
          () => resolveCurrentDocumentActor(input.resolveActor, bearerCredential, actor)))
        return
      }
    }

    const indexedDisclosure = url.pathname.match(/^\/v1\/document-index\/invoices\/([^/]+)\/disclosures(?:\/([a-f0-9-]{36}))?$/u)
    if (input.invoiceIndex && input.disclosures && indexedDisclosure) {
      response.setHeader('cache-control', 'no-store')
      if (input.invoiceCommunications?.servesInvoiceGrants) throw new DocumentDisclosureError('unavailable')
      const artifactId = decodeURIComponent(indexedDisclosure[1])
      const disclosureId = indexedDisclosure[2]
      const invoice = await input.invoiceIndex.exactEntry(actor, artifactId)
      const manager = input.disclosures.manager
      if (request.method === 'GET' && !disclosureId) {
        const cursor = url.searchParams.get('cursor')
        if ([...url.searchParams].length > 1 || (url.search && (cursor === null || !/^[A-Za-z0-9_-]{1,100}$/u.test(cursor)))) {
          throw new DocumentDisclosureError('invalid')
        }
        writeJson(response, 200, await manager.listForInvoice(actor, artifactId, cursor ?? undefined))
        return
      }
      if (url.search) throw new DocumentDisclosureError('invalid')
      if (request.method === 'POST' && !disclosureId) {
        const body = await readJsonObject(request, 4096)
        const {recipientReference, expiresAt} = body
        if (Object.keys(body).length !== 2 || typeof recipientReference !== 'string' || typeof expiresAt !== 'number') {
          throw new DocumentDisclosureError('invalid')
        }
        writeJson(response, 201, await manager.createForInvoice(actor, {artifactId, recipientReference, expiresAt}, invoice.origin,
          () => resolveCurrentDocumentActor(input.resolveActor, bearerCredential, actor)))
        return
      }
      if (request.method === 'DELETE' && disclosureId) {
        await manager.revokeForInvoice(actor, artifactId, disclosureId)
        response.writeHead(204).end()
        return
      }
    }

    const invoiceVerification = request.method === 'GET'
      ? url.pathname.match(/^\/v1\/document-index\/invoices\/([^/]+)\/verification$/u)
      : undefined
    if (invoiceVerification && input.invoiceIndex) {
      response.setHeader('cache-control', 'no-store')
      if (input.invoiceCommunications) {
        writeJson(response, 404, {error: 'Route not found.'})
        return
      }
      const includeOriginals = url.search === '?originals=1'
      if (url.search && !includeOriginals) throw new InvoiceIndexError('invalid')
      const artifactId = decodeURIComponent(invoiceVerification[1])
      if (!input.invoiceProofVerification) {
        await input.invoiceIndex.exactEntry(actor, artifactId)
        await input.invoiceIndex.exactEntry(await refreshInvoiceActor(), artifactId)
        writeJson(response, 200, {status: 'unavailable', artifactId})
        return
      }
      writeJson(response, 200, await input.invoiceProofVerification.check(actor, artifactId, refreshInvoiceActor, includeOriginals))
      return
    }

    const invoiceOffline = request.method === 'GET'
      ? url.pathname.match(/^\/v1\/document-index\/invoices\/([^/]+)\/offline-package$/u)
      : undefined
    if (invoiceOffline && input.invoiceIndex) {
      response.setHeader('cache-control', 'no-store')
      const paper = proofAnnexPaper(url)
      const printable = paper !== null
      if (paper === undefined) throw new InvoiceIndexError('invalid')
      if (printable && input.invoiceCommunications?.servesInvoiceAnnex) throw new InvoiceIndexError('unavailable')
      if (!printable && input.invoiceCommunications?.servesInvoiceOfflinePackages) throw new InvoiceIndexError('unavailable')
      const artifactId = decodeURIComponent(invoiceOffline[1])
      if (!actor.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('forbidden')
      if (!input.invoiceProofVerification) {
        await input.invoiceIndex.exactEntry(actor, artifactId)
        throw new InvoiceIndexError('unavailable')
      }
      const bundle = await input.invoiceProofVerification.exportOffline(actor, artifactId)
      const body = paper ? await renderInvoiceProofAnnex(bundle, paper).catch(() => {
        throw new InvoiceIndexError('unavailable')
      }) : JSON.stringify(bundle)
      const current = await refreshInvoiceActor()
      if (!current.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('unavailable')
      await input.invoiceIndex.exactEntry(current, artifactId)
      const filename = printable ? 'invoice-signature-annex.pdf' : 'invoice-offline.json'
      response.writeHead(200, {'content-type': printable ? 'application/pdf' : invoiceOfflineMediaType,
        'content-length': Buffer.byteLength(body), 'content-disposition': 'attachment; filename="' + filename + '"',
        'x-content-type-options': 'nosniff'})
      response.end(body)
      return
    }

    if (url.pathname === '/v1/document-index/education-booklets' && input.educationBooklets) {
      response.setHeader('cache-control', 'no-store')
      const refresh = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      if (request.method === 'GET') {
        if (input.invoiceCommunications?.servesEducationBookletList) throw new EducationBookletExportError('unavailable')
        const after = url.searchParams.get('after')
        if ([...url.searchParams].length !== (after ? 1 : 0)) throw new EducationBookletExportError('invalid')
        writeJson(response, 200, await input.educationBooklets.list(actor, after ?? undefined, refresh))
        return
      }
      if (request.method === 'POST') {
        const paper = proofAnnexPaper(url)
        const printable = paper !== null
        if (paper === undefined) throw new EducationBookletExportError('invalid')
        if (printable && input.invoiceCommunications?.servesEducationBookletAnnex) throw new EducationBookletExportError('unavailable')
        if (!printable && input.invoiceCommunications?.servesEducationBookletPackages) throw new EducationBookletExportError('unavailable')
        const body = await readJsonObject(request, 4096)
        if (Object.keys(body).length !== 1 || !Array.isArray(body.credentialVersions)) throw new EducationBookletExportError('invalid')
        const bytes = paper ? await input.educationBooklets.exportAnnex(actor, body.credentialVersions, refresh, paper)
          : JSON.stringify(await input.educationBooklets.export(actor, body.credentialVersions, refresh))
        const filename = printable ? 'education-booklet-annex.pdf' : 'education-booklet.json'
        response.writeHead(200, {'content-type': printable ? 'application/pdf' : educationBookletMediaType,
          'content-length': Buffer.byteLength(bytes), 'content-disposition': 'attachment; filename="' + filename + '"',
          'x-content-type-options': 'nosniff'})
        response.end(bytes)
        return
      }
    }

    if (request.method === 'POST' && url.pathname === '/v1/document-index/agreements/invitations' && input.agreementProofs) {
      if (input.invoiceCommunications?.servesAgreementSigning) throw new AgreementProofError('unavailable')
      response.setHeader('cache-control', 'no-store')
      if (url.search) throw new AgreementProofError('invalid')
      const body = await readJsonObject(request, 512)
      if (Object.keys(body).length !== 1 || typeof body.manifestVersion !== 'string') throw new AgreementProofError('invalid')
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      writeJson(response, 200, await input.agreementProofs.publishApprovedInvitations(actor, body.manifestVersion, reauthenticate))
      return
    }

    if (request.method === 'GET' && url.pathname === '/v1/document-index/agreements/invitations' && input.agreementProofs) {
      if (input.invoiceCommunications?.servesAgreementSigning) throw new AgreementProofError('unavailable')
      response.setHeader('cache-control', 'no-store')
      const after = url.searchParams.get('after')
      if ([...url.searchParams].length !== (after ? 1 : 0)) throw new AgreementProofError('invalid')
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      writeJson(response, 200, await input.agreementProofs.listInvitations(actor, after ?? undefined, reauthenticate))
      return
    }

    if (input.fulfillmentRequests && url.pathname === '/v1/document-index/fulfillment/requests') {
      response.setHeader('cache-control', 'no-store')
      if (input.invoiceCommunications?.servesFulfillment) throw new FulfillmentSigningError('unavailable')
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      if (request.method === 'GET') {
        const after = url.searchParams.get('after')
        if ([...url.searchParams].length !== (after ? 1 : 0)) throw new FulfillmentSigningError('invalid')
        writeJson(response, 200, await input.fulfillmentRequests.list(actor, after ?? undefined, reauthenticate))
        return
      }
      if (request.method === 'POST') {
        if (url.search) throw new FulfillmentSigningError('invalid')
        const body = await readJsonObject(request, 512)
        if (Object.keys(body).length !== 1 || typeof body.orderReference !== 'string') throw new FulfillmentSigningError('invalid')
        writeJson(response, 201, await input.fulfillmentRequests.issue(actor, body.orderReference, reauthenticate))
        return
      }
    }

    const settlement = url.pathname.match(/^\/v1\/document-index\/invoice-settlements\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$/u)
    if (settlement && input.invoiceSettlements && (request.method === 'GET' || request.method === 'POST')) {
      response.setHeader('cache-control', 'no-store')
      if ((request.method === 'GET' && input.invoiceCommunications?.servesInvoiceSettlements)
        || (request.method === 'POST' && input.invoiceCommunications?.servesInvoiceSettlementRecording)) {
        writeJson(response, 404, {error: 'Invoice settlement is unavailable.'})
        return
      }
      const capability = request.method === 'GET' ? invoiceSettlementReadCapability : invoiceSettlementRecordCapability
      if (!actor.active || !actor.capabilities.includes(capability)) {
        writeAuthRejection(response, 403, 'protected_request', 'source_not_authorized', 'Invoice settlement access is required.')
        return
      }
      const version = url.searchParams.get('version') ?? undefined
      if (url.searchParams.size !== (version === undefined ? 0 : 1)) {
        throw new GatewayRequestError('Only one settlement version is accepted.')
      }
      if (version !== undefined) {
        try {
          assertSha3_384EvidenceContentId(version)
        } catch {
          throw new GatewayRequestError('The settlement version is invalid.')
        }
      }
      const refresh = () => resolveCurrentDocumentActor(input.resolveActor, bearerCredential, actor)
      const [, invoiceReference] = settlement
      let result
      if (request.method === 'GET') {
        result = await input.invoiceSettlements.read(actor, invoiceReference, refresh, version)
      } else {
        const body = await readJsonObject(request, 1024)
        if (Object.keys(body).length !== 1 || typeof body.receiptReference !== 'string') {
          throw new GatewayRequestError('Only the receipt reference is accepted.')
        }
        try {
          result = await input.invoiceSettlements.record(actor, invoiceReference, body.receiptReference, refresh, version)
        } catch (error) {
          if (!(error instanceof InvoiceSettlementConflictError)) throw error
          writeJson(response, 409, {error: 'The receipt conflicts with the authorized invoice settlement.'})
          return
        }
      }
      if (!result) writeJson(response, 404, {error: 'Invoice settlement is unavailable.'})
      else writeJson(response, 200, result)
      return
    }

    if (url.pathname === '/v1/document-index/invoice-issuance/requests' && input.invoiceIssuing?.hasAddressedRequests) {
      if (input.invoiceCommunications?.servesInvoiceIssuance) throw new InvoiceIssuingError('unavailable')
      response.setHeader('cache-control', 'no-store')
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      if (request.method === 'GET') {
        const after = url.searchParams.get('after')
        if (url.searchParams.size !== (after ? 1 : 0)) throw new InvoiceIssuingError('invalid')
        writeJson(response, 200, await input.invoiceIssuing.list(actor, after ?? undefined, reauthenticate))
        return
      }
      if (request.method === 'POST') {
        if (url.search) throw new InvoiceIssuingError('invalid')
        const body = await readJsonObject(request, 512)
        if (Object.keys(body).length !== 1 || typeof body.invoiceReference !== 'string') throw new InvoiceIssuingError('invalid')
        writeJson(response, 201, await input.invoiceIssuing.stage(actor, body.invoiceReference, reauthenticate))
        return
      }
    }

    const issuance = url.pathname.match(/^\/v1\/document-index\/invoice-issuance\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})\/(signing-request|proofs)$/u)
    if (issuance && input.invoiceIssuing) {
      if (input.invoiceCommunications?.servesInvoiceIssuance) throw new InvoiceIssuingError('unavailable')
      const [, requestId, action] = issuance
      response.setHeader('cache-control', 'no-store')
      if (url.search) throw new InvoiceIssuingError('invalid')
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      if (request.method === 'GET' && action === 'signing-request') {
        const {payload, originals, ...summary} = await input.invoiceIssuing.prepare(actor, requestId, reauthenticate)
        writeJson(response, 200, {...summary, payload: Buffer.from(payload).toString('base64'),
          originals: originals.map(({bytes, ...document}) => ({...document, original: Buffer.from(bytes).toString('base64')}))})
        return
      }
      if (request.method === 'POST' && action === 'proofs') {
        const body = await readJsonObject(request, 17600)
        if (Object.keys(body).length !== 2 || typeof body.proof !== 'string' || typeof body.manifestVersion !== 'string') {
          throw new InvoiceIssuingError('invalid')
        }
        writeJson(response, 200, await input.invoiceIssuing.submit(actor, requestId, body.manifestVersion, body.proof, reauthenticate))
        return
      }
      writeJson(response, 404, {error: 'Route not found.'})
      return
    }

    const fulfillmentAction = url.pathname.match(/^\/v1\/document-index\/fulfillment\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})\/(signing-request|proofs)$/u)
    if (fulfillmentAction && input.fulfillmentSigning) {
      const [, requestId, action] = fulfillmentAction
      response.setHeader('cache-control', 'no-store')
      if (input.invoiceCommunications?.servesFulfillment) throw new FulfillmentSigningError('unavailable')
      if (url.search) throw new FulfillmentSigningError('invalid')
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      if (request.method === 'GET' && action === 'signing-request') {
        const {originalBytes, signingPayload, ...summary} = await input.fulfillmentSigning.prepare(actor, requestId, reauthenticate)
        writeJson(response, 200, {...summary, original: Buffer.from(originalBytes).toString('base64'),
          payload: Buffer.from(signingPayload).toString('base64')})
        return
      }
      if (request.method === 'POST' && action === 'proofs') {
        const body = await readJsonObject(request, 17000)
        if (Object.keys(body).length !== 1 || typeof body.proof !== 'string') throw new FulfillmentSigningError('invalid')
        writeJson(response, 200, await input.fulfillmentSigning.submit(actor, requestId, body.proof, reauthenticate))
        return
      }
      writeJson(response, 404, {error: 'Route not found.'})
      return
    }

    const agreementAction = url.pathname.match(/^\/v1\/document-index\/agreements\/([^/]+)\/(signing-request|proofs|offline-package)$/u)
    if (agreementAction && input.agreementProofs) {
      const [, version, action] = agreementAction
      response.setHeader('cache-control', 'no-store')
      if (input.invoiceCommunications?.servesAgreementSigning && (action === 'signing-request' || action === 'proofs')) {
        throw new AgreementProofError('unavailable')
      }
      const offlineDownload = request.method === 'GET' && action === 'offline-package'
      if (offlineDownload && input.invoiceCommunications?.servesAgreementOfflinePackages) throw new AgreementProofError('unavailable')
      const paper = offlineDownload ? proofAnnexPaper(url) : null
      if (paper === undefined || (!offlineDownload && url.search)) throw new AgreementProofError('invalid')
      const printable = paper !== null
      const reauthenticate = () => bearerCredential ? input.resolveActor(bearerCredential) : Promise.resolve(undefined)
      if (request.method === 'GET' && action === 'offline-package') {
        const bytes = await input.agreementProofs.exportOffline(actor, version, reauthenticate, printable ? 'proof-annex' : undefined, paper ?? undefined)
        const filename = printable ? 'agreement-signature-annex.pdf' : 'agreement-offline.json'
        response.writeHead(200, {'content-type': printable ? 'application/pdf' : agreementOfflineMediaType,
          'content-length': bytes.byteLength,
          'content-disposition': 'attachment; filename="' + filename + '"', 'x-content-type-options': 'nosniff'})
        response.end(bytes)
        return
      }
      if (request.method === 'GET' && action === 'signing-request') {
        const {originalBytes, signingPayload, ...summary} = await input.agreementProofs.prepare(actor, version, reauthenticate)
        writeJson(response, 200, {...summary, original: Buffer.from(originalBytes).toString('base64'),
          payload: Buffer.from(signingPayload).toString('base64')})
        return
      }
      if (request.method === 'POST' && action === 'proofs') {
        const body = await readJsonObject(request, 17000)
        if (Object.keys(body).length !== 1 || typeof body.proof !== 'string') throw new AgreementProofError('invalid')
        writeJson(response, 200, await input.agreementProofs.submit(actor, version, body.proof, reauthenticate))
        return
      }
      writeJson(response, 404, {error: 'Route not found.'})
      return
    }

    const indexedFile = request.method === 'GET' ? url.pathname.match(/^\/v1\/document-index\/invoices\/([^/]+)\/file$/u) : undefined
    if (input.invoiceIndex && indexedFile) {
      response.setHeader('cache-control', 'no-store')
      if (input.invoiceCommunications) {
        writeJson(response, 404, {error: 'Route not found.'})
        return
      }
      if (url.search) throw new InvoiceIndexError('invalid')
      const original = await input.invoiceIndex.read(actor, decodeURIComponent(indexedFile[1]), refreshInvoiceActor)
      response.writeHead(200, {
        'content-type': original.mediaType,
        'content-length': String(original.bytes.byteLength),
        'content-disposition': `attachment; filename="${safeAttachmentFileName(original.fileName)}"`,
        'x-content-type-options': 'nosniff',
      })
      response.end(Buffer.from(original.bytes))
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/confidential-artifacts') {
      if (!input.artifacts) throw new Error('Confidential artifact storage is not configured.')
      requireActor(actor, 'confidential-artifact:write')
      const {body, byteLength} = await readBoundedJsonObject(
        request, input.invoiceIndex ? invoicePdfJsonLimit : defaultJsonLimit,
      )
      rejectServerOwnedAuthority(body)
      if (Object.hasOwn(body, 'pdfSignatureTrust') || Object.hasOwn(body, 'pdfVerification')) {
        throw new GatewayRequestError('PDF verification is computed by the server.')
      }
      const parsed = parseConfidentialArtifactInput(body)
      const invoiceIndex = parsed.classification === invoiceClassification ? input.invoiceIndex : undefined
      if (invoiceIndex && input.invoiceCommunications?.servesInvoiceUploads) {
        response.setHeader('cache-control', 'no-store')
        throw new InvoiceIndexError('unavailable')
      }
      if (invoiceIndex && parsed.mediaType === 'application/pdf') {
        if (parsed.bytes.byteLength > invoicePdfLimit) throw new GatewayRequestError('Invoice PDF exceeds the upload limit.')
      } else if (byteLength > defaultJsonLimit) {
        throw new GatewayRequestError('JSON request body exceeds the one-megabyte limit.')
      }
      const uploadActor = invoiceIndex ? await refreshInvoiceActor() : actor
      invoiceIndex?.validateUpload(uploadActor, parsed)
      await input.admitDocumentUpload?.(uploadActor, 'organization', parsed)
      const pdfVerification = parsed.mediaType === 'application/pdf' && input.pdfSignatureTrust
        ? await verifyPdfDocumentSignatures(parsed.bytes, input.pdfSignatureTrust)
        : undefined
      if (invoiceIndex) await refreshInvoiceActor('confidential-artifact:write')
      const artifacts = input.artifactsForTenant?.(actor.tenantId) ?? input.artifacts
      const filed = invoiceIndex
        ? await commitManualInvoiceOriginal(parsed, uploadActor, artifacts, invoiceIndex,
          () => refreshInvoiceActor('confidential-artifact:write'))
        : {artifact: await artifacts.put({
          artifactId: parsed.artifactId,
          organizationReference: actor.organizationReference,
          mediaType: parsed.mediaType,
          fileName: parsed.fileName,
          bytes: parsed.bytes,
        })}
      writeJson(response, 201, {document: parsed.document, ...filed, ...(pdfVerification ? {pdfVerification} : {})})
      return
    }

    const artifactMatch = request.method === 'GET'
      ? url.pathname.match(/^\/v1\/confidential-artifacts\/([^/]+)$/u)
      : undefined
    if (artifactMatch) {
      if (!input.artifacts) throw new Error('Confidential artifact storage is not configured.')
      requireActor(actor, 'confidential-artifact:read')
      const artifacts = input.artifactsForTenant?.(actor.tenantId) ?? input.artifacts
      const artifactId = decodeURIComponent(artifactMatch[1])
      response.setHeader('cache-control', 'no-store')
      const artifact = await artifacts.get(artifactId, actor.organizationReference).catch(error => {
        if (!(error instanceof ConfidentialArtifactMissingError) || !input.artifactsForTenant) throw error
        return undefined
      })
      const privateInvoiceFile = input.invoiceCommunications && artifact && (isSandboxCheckoutReceipt(artifact)
        || await input.invoiceIndex?.contains(actor, artifactId))
      const current = await resolveCurrentDocumentActor(input.resolveActor, bearerCredential, actor)
      if (!artifact || privateInvoiceFile || !current?.active || !current.groupReferences.length || !current.capabilities.includes('confidential-artifact:read')) {
        writeJson(response, 404, {error: 'Document original is unavailable.'})
        return
      }
      response.writeHead(200, {
        'content-type': artifact.mediaType,
        'content-length': String(artifact.bytes.byteLength),
        'content-disposition': `attachment; filename="${safeAttachmentFileName(artifact.fileName)}"`,
        'cache-control': 'no-store',
      })
      response.end(Buffer.from(artifact.bytes))
      return
    }

    if (input.gateway && request.method === 'POST' && url.pathname === '/v1/education/qualification-evidence') {
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      const result = await input.gateway.recordEmployerEvidence({
        ...(body as Omit<RecordEmployerEvidenceInput, 'actor'>),
        actor,
      })
      writeJson(response, 201, result)
      return
    }

    if (request.method === 'POST' && url.pathname === '/v1/social/publications') {
      if (!input.publications) throw new Error('Social publication Demo storage is not configured.')
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      const result = await input.publications.record({
        actor,
        content: body.content as SocialPublicationContent,
        proof: body.proof as ManagedSignatureProof,
      })
      writeJson(response, 201, result)
      return
    }

    const publicationMatch = request.method === 'GET'
      ? url.pathname.match(/^\/v1\/social\/publications\/([^/]+)$/u)
      : undefined
    if (publicationMatch) {
      if (!input.publications) throw new Error('Social publication Demo storage is not configured.')
      const result = await input.publications.read({
        actor,
        publicationId: decodeURIComponent(publicationMatch[1]),
      })
      writeJson(response, 200, result)
      return
    }

    if (input.gateway && request.method === 'GET' && url.pathname === '/v1/clearing-house/inbox') {
      const items = await input.gateway.listIssuerInbox({ actor })
      writeJson(response, 200, { items })
      return
    }

    const evidenceDetailMatch = request.method === 'GET'
      ? url.pathname.match(/^\/v1\/clearing-house\/evidence\/([^/]+)$/u)
      : undefined
    if (input.gateway && evidenceDetailMatch) {
      const result = await input.gateway.readIssuerEvidence({
        actor,
        evidenceLocator: decodeURIComponent(evidenceDetailMatch[1]),
      })
      writeJson(response, 200, result)
      return
    }

    const decisionMatch = request.method === 'POST'
      ? url.pathname.match(/^\/v1\/clearing-house\/evidence\/([^/]+)\/decision$/)
      : undefined
    if (input.gateway && decisionMatch) {
      const body = await readJsonObject(request)
      rejectServerOwnedAuthority(body)
      const result = await input.gateway.recordIssuerDecision({
        actor,
        evidenceLocator: decodeURIComponent(decisionMatch[1]),
        decision: body.decision as RecordIssuerDecisionInput['decision'],
        issuerProofReference: body.issuerProofReference as string,
      })
      writeJson(response, 200, result)
      return
    }

    writeJson(response, 404, { error: 'Route not found.' })
  } catch (error) {
    if (error instanceof AddressedInvoiceIntakeError) {
      writeJson(response, {invalid: 400, forbidden: 401, unavailable: 404, conflict: 409}[error.code], {error: error.message})
      return
    }
    if (error instanceof DocumentUploadQuotaError) {
      if (error.code !== 'invalid') response.setHeader('x-antifraud-upload-reason', 'quota-' + error.code)
      writeJson(response, {invalid: 400, limit: 409, unavailable: 503}[error.code], {error: error.message})
      return
    }
    if (error instanceof DocumentFileScanError) {
      const rejected = error.code === 'rejected'
      if (request.method === 'POST') {
        response.setHeader('x-antifraud-upload-reason', rejected ? 'file-rejected' : 'file-check-unavailable')
      }
      writeJson(response, rejected ? 422 : 503, {error: error.message})
      return
    }
    if (error instanceof DocumentDisclosureError) {
      writeJson(response, {invalid: 400, forbidden: 403, unavailable: 404}[error.code], {error: error.message})
      return
    }
    if (error instanceof LinkedDocumentError || error instanceof InvoiceIndexError || error instanceof AgreementProofError || error instanceof InvoiceIssuingError || error instanceof FulfillmentSigningError || error instanceof EducationBookletExportError || error instanceof SectionDocumentError) {
      const {code, message} = error
      writeJson(response, {invalid: 400, forbidden: 403, unavailable: 404, conflict: 409}[code], {error: message})
      return
    }
    const message = error instanceof GatewayRequestError ? error.message : 'Invalid request.'
    writeJson(response, 400, { error: message })
  }
}

async function resolveCurrentDocumentActor(
  resolveActor: AntifraudGatewayHttpDependencies['resolveActor'], credential: string | undefined, actor: WorkforceActor,
): Promise<WorkforceActor | undefined> {
  const current = credential ? await resolveActor(credential) : undefined
  if (current?.tenantId === actor.tenantId && current.organizationReference === actor.organizationReference
    && current.employeeReference === actor.employeeReference && current.assignmentReference === actor.assignmentReference) return current
}

async function handleSectionDocumentIndex(
  index: SectionDocumentIndex,
  resolveActor: AntifraudGatewayHttpDependencies['resolveActor'],
  actor: WorkforceActor,
  credential: string | undefined,
  request: IncomingMessage,
  response: ServerResponse,
  url: URL,
  route: RegExpMatchArray,
): Promise<void> {
  const [, section, action] = route
  const refreshActor = async () => {
    const current = await resolveCurrentDocumentActor(resolveActor, credential, actor)
    if (!current) throw new SectionDocumentError('unavailable')
    return current
  }
  response.setHeader('cache-control', 'no-store')
  if (request.method === 'GET' && section && !action) {
    if ([...url.searchParams.keys()].some(key => key !== 'cursor') || url.searchParams.getAll('cursor').length > 1) {
      throw new SectionDocumentError('invalid')
    }
    writeJson(response, 200, await index.list(actor, section, url.searchParams.get('cursor') ?? undefined, refreshActor))
    return
  }
  if (url.search) throw new SectionDocumentError('invalid')
  if (request.method === 'GET' && !section) {
    writeJson(response, 200, {sections: await index.catalog(actor, refreshActor)})
    return
  }
  if (request.method === 'POST' && section && action === 'uploads') {
    const body = await readJsonObject(request)
    if (Object.keys(body).length !== 3 || !Object.hasOwn(body, 'document')
      || !Object.hasOwn(body, 'attachment') || !Object.hasOwn(body, 'fileName')) throw new SectionDocumentError('invalid')
    rejectServerOwnedAuthority(body)
    const {document, ...file} = parseConfidentialArtifactInput(body)
    writeJson(response, 201, await index.upload(actor, section, file, refreshActor))
    return
  }
  if (request.method === 'POST' && section && action === 'links') {
    const body = await readJsonObject(request, 4096)
    const {documentReference, classification, providerReference, providerDocumentReference} = body
    if (Object.keys(body).length !== 4 || typeof documentReference !== 'string' || typeof classification !== 'string'
      || typeof providerReference !== 'string' || typeof providerDocumentReference !== 'string') throw new SectionDocumentError('invalid')
    writeJson(response, 201, await index.link(actor, section, {documentReference, classification, providerReference, providerDocumentReference}, refreshActor))
    return
  }
  if (request.method === 'GET' && section && action?.endsWith('/file')) {
    const entryId = action.slice(0, -'/file'.length)
    const original = await index.read(actor, section, entryId)
    await index.exactEntry(await refreshActor(), section, entryId)
    response.writeHead(200, {'content-type': original.mediaType, 'content-length': original.bytes.byteLength,
      'content-disposition': `attachment; filename="${safeAttachmentFileName(original.fileName)}"`, 'x-content-type-options': 'nosniff'})
    response.end(Buffer.from(original.bytes))
    return
  }
  writeJson(response, 404, {error: 'Route not found.'})
}

async function handleDocumentDisclosure(
  gateway: AntifraudGatewayHttpDependencies,
  disclosures: DocumentDisclosureHttpDependencies,
  request: IncomingMessage,
  response: ServerResponse,
  url: URL,
  path: RegExpMatchArray,
): Promise<void> {
  response.setHeader('cache-control', 'no-store')
  const [, id, action] = path
  const registeredInvoices = gateway.invoiceCommunications?.servesDisclosedInvoices === true
  if (registeredInvoices && request.method === 'GET' && (action === '/verification' || action === '/checkout-receipt')) {
    writeJson(response, 404, {error: 'Route not found.'})
    return
  }
  try {
    const includeRepresentation = request.method === 'GET' && action === '/verification' && url.search === '?representation=1'
    const paged = request.method === 'GET' && !id && url.searchParams.getAll('page').length === 1
      && url.searchParams.get('page') === '1' && url.searchParams.getAll('cursor').length <= 1
      && [...url.searchParams.keys()].every(key => key === 'page' || key === 'cursor')
    const checkout = request.method === 'GET' && action === '/checkout-receipt'
    const ubl = checkout && url.searchParams.size === 1 && url.searchParams.get('ubl')
    if (checkout && !ubl) throw new DocumentDisclosureError('invalid')
    if (url.search && !includeRepresentation && !paged && !checkout) throw new DocumentDisclosureError('invalid')
    const bearer = readBearerCredential(request)
    const {manager} = disclosures

    if (request.method === 'GET' && (!id || action)) {
      const operation = id ? (action === '/verification' ? 'verify' : 'download') : 'discover'
      const reauthenticate = () => bearer ? disclosures.authenticateRecipient(bearer, operation) : Promise.resolve(undefined)
      const recipient = await reauthenticate()
      if (!recipient) {
        writeAuthRejection(response, 401, 'document_disclosure', 'recipient_authentication_required', 'Authentication is required.')
        return
      }
      if (id && action === '/verification') {
        const proof = await manager.checkInvoiceProof(recipient, id, reauthenticate, gateway.invoiceProofVerification)
        const {status, artifactId} = proof
        writeJson(response, 200, {status, artifactId, ...(status === 'verified' ? {
          manifestVersion: proof.manifestVersion, ...(includeRepresentation ? {representation: proof.representation} : {}),
          ...(proof.acceptedFulfillmentOriginals === undefined ? {}
            : {acceptedFulfillmentOriginals: proof.acceptedFulfillmentOriginals}),
        } : {})})
        return
      }
      if (id) {
        const artifact = ubl
          ? await manager.readCheckoutReceipt(recipient, id, ubl, reauthenticate, gateway.invoiceProofVerification)
          : registeredInvoices
            ? await manager.readUnindexed(recipient, id, reauthenticate)
            : await manager.read(recipient, id, reauthenticate)
        response.writeHead(200, {
          'content-type': artifact.mediaType,
          'content-length': String(artifact.bytes.byteLength),
          'content-disposition': `attachment; filename="${safeAttachmentFileName(artifact.fileName)}"`,
          'x-content-type-options': 'nosniff',
          ...(ubl ? {'x-antifraud-content-id': buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(artifact.bytes).digest())} : {}),
        })
        response.end(Buffer.from(artifact.bytes))
        return
      }
      const page = paged
        ? await manager.listPage(recipient, url.searchParams.get('cursor') ?? undefined, reauthenticate)
        : {items: await manager.list(recipient, reauthenticate)}
      writeJson(response, 200, page)
      return
    }

    if ((request.method === 'POST' && !id) || (request.method === 'DELETE' && id && !action)) {
      const actor = bearer ? await gateway.resolveActor(bearer) : undefined
      if (!actor) {
        writeAuthRejection(response, 401, 'document_disclosure', 'source_authentication_required', 'Authentication is required.')
        return
      }
      if (id) {
        await manager.revoke(actor, id)
        response.writeHead(204).end()
        return
      }
      const body = await readJsonObject(request, 4096)
      const {artifactId, recipientReference, expiresAt} = body
      if (Object.keys(body).length !== 3 || typeof artifactId !== 'string'
        || typeof recipientReference !== 'string' || typeof expiresAt !== 'number') {
        throw new DocumentDisclosureError('invalid')
      }
      writeJson(response, 201, await manager.create(actor, {artifactId, recipientReference, expiresAt},
        () => resolveCurrentDocumentActor(gateway.resolveActor, bearer, actor)))
      return
    }
    writeJson(response, 404, {error: 'Route not found.'})
  } catch (error) {
    if (error instanceof DocumentDisclosureError) {
      if (error.code === 'forbidden') {
        writeAuthRejection(response, 403, 'document_disclosure', 'source_not_authorized', error.message)
      } else {
        writeJson(response, error.code === 'unavailable' ? 404 : 400, {error: error.message})
      }
      return
    }
    if (error instanceof GatewayRequestError || error instanceof SyntaxError) {
      writeJson(response, 400, {error: 'Invalid document disclosure request.'})
      return
    }
    writeJson(response, 503, {error: 'Document disclosure service unavailable.'})
  }
}

async function handleBookingDecision(
  request: IncomingMessage, response: ServerResponse, url: URL, booking: BookingHttpDependencies | undefined,
): Promise<void> {
  response.setHeader('cache-control', 'no-store')
  if (!booking) {
    writeJson(response, 404, {error: 'Route not found.'})
    return
  }
  const bearer = readBearerCredential(request)
  if (!bearer) {
    writeAuthRejection(response, 401, 'booking_decision', 'bearer_required', 'Authentication is required.')
    return
  }

  try {
    const authorize = await booking.authenticate(bearer)
    if (!authorize) {
      writeAuthRejection(response, 401, 'booking_decision', 'bearer_unrecognized', 'Authentication is required.')
      return
    }
    let command: BookingDecisionCommand
    try {
      if (url.search || request.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
        throw new BookingDecisionError('invalid')
      }
      command = parseBookingDecision(await readJsonObject(request, 4096))
    } catch {
      writeJson(response, 400, {error: 'The booking decision is invalid.'})
      return
    }
    const decide = createBookingDecisionManager({repository: booking.repository, authorize, now: booking.now})
    writeJson(response, 200, await decide(command))
  } catch (error) {
    if (error instanceof BookingDecisionError) {
      if (error.code === 'forbidden') {
        writeAuthRejection(response, 403, 'booking_decision', 'booking_decision_denied', error.message)
      } else {
        writeJson(response, error.code === 'conflict' ? 409 : 400, {error: error.message})
      }
      return
    }
    writeJson(response, 503, {error: 'Booking decisions are unavailable.'})
  }
}

function parseBookingDecision(body: Record<string, unknown>): BookingDecisionCommand {
  const {bookingReference, slotReference, expectedRevision, action} = body
  const opaqueReference = /^[^\s\p{Cc}]{1,256}$/u
  if (Object.keys(body).some(key => !['bookingReference', 'slotReference', 'expectedRevision', 'action'].includes(key))
    || typeof bookingReference !== 'string' || !opaqueReference.test(bookingReference)
    || typeof slotReference !== 'string' || !opaqueReference.test(slotReference)
    || typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1
    || typeof action !== 'string') throw new BookingDecisionError('invalid')
  const decision = action as BookingDecision
  if (!getBookingDecisionPolicy('provider', decision) && !getBookingDecisionPolicy('recipient', decision)) {
    throw new BookingDecisionError('invalid')
  }
  return {bookingReference, slotReference, expectedRevision, action: decision}
}

export async function handleReviewedWalletApprovalRequest(
  request: IncomingMessage, response: ServerResponse, authority: ReviewedWalletApprovalManager,
): Promise<void> {
  const url = new URL(request.url ?? '/', 'http://gateway.invalid')
  response.setHeader('cache-control', 'no-store')
  const assertion = readBearerCredential(request)
  if (!assertion) {
    writeAuthRejection(response, 401, 'reviewed_wallet_approval', 'bearer_required', 'Authentication is required.')
    return
  }
  let body: Record<string, unknown>
  try {
    if (url.search || request.headers['content-type']?.split(';')[0].trim() !== 'application/json') throw new Error()
    body = await readJsonObject(request, 4096)
  } catch {
    writeJson(response, 400, {error: 'Invalid reviewed wallet lookup.'})
    return
  }
  try {
    const receipt = await authority.issue(body, assertion)
    if (!receipt) { writeJson(response, 404, {error: 'Reviewed approval unavailable.'}); return }
    response.writeHead(200, {'content-type': 'application/jwt'})
    response.end(receipt)
  } catch (error) {
    const denied = error instanceof ReviewedWalletRequestDenied
    if (denied) {
      writeAuthRejection(response, 403, 'reviewed_wallet_approval', 'reviewed_wallet_request_denied', 'Reviewed wallet request denied.')
      return
    }
    writeJson(response, 503, {error: 'Reviewed authority unavailable.'})
  }
}

function safeAttachmentFileName(value: string): string {
  return value.replace(/["\\/]/gu, '_')
}

function readBearerCredential(request: IncomingMessage): string | undefined {
  const authorization = request.headers.authorization
  const match = authorization?.match(/^Bearer\s+(.+)$/i)
  return match?.[1]?.trim() || undefined
}

const defaultJsonLimit = 1024 * 1024
// The transport includes the base64 original and its DIDComm document metadata.
const invoicePdfJsonLimit = Math.ceil(invoicePdfLimit / 3) * 4 + 16 * 1024

async function readJsonObject(request: IncomingMessage, maxBytes = defaultJsonLimit): Promise<Record<string, unknown>> {
  return (await readBoundedJsonObject(request, maxBytes)).body
}

async function readBoundedJsonObject(
  request: IncomingMessage, maxBytes: number,
): Promise<{body: Record<string, unknown>; byteLength: number}> {
  const chunks: Buffer[] = []
  let length = 0
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    length += buffer.length
    if (length > maxBytes) throw new GatewayRequestError('JSON request body exceeds the configured size limit.')
    chunks.push(buffer)
  }
  if (chunks.length === 0) throw new GatewayRequestError('A JSON request body is required.')
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new GatewayRequestError('A JSON object is required.')
  return {body: parsed as Record<string, unknown>, byteLength: length}
}

async function readOptionalJsonObject(request: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  if (!chunks.length) return {}
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new GatewayRequestError('A JSON object is required.')
  return parsed as Record<string, unknown>
}

function rejectServerOwnedAuthority(body: Record<string, unknown>): void {
  if (body.actor !== undefined) throw new GatewayRequestError('The authenticated actor is resolved by the server.')
}

function writeAuthRejection(
  response: ServerResponse, status: 401 | 403,
  operation: 'protected_request' | 'controller_resource' | 'reviewed_wallet_approval' | 'booking_decision' | 'document_disclosure',
  reason: 'bearer_required' | 'bearer_unrecognized' | 'controller_access_required' | 'reviewed_wallet_request_denied' | 'booking_decision_denied' | 'recipient_authentication_required' | 'source_authentication_required' | 'source_not_authorized',
  message: string,
): void {
  const requestId = randomUUID()
  response.setHeader('x-request-id', requestId)
  console.error(JSON.stringify({
    severity: 'WARN', timestamp: new Date().toISOString(), event: 'http_auth_rejected',
    requestId, operation, status, reason,
  }))
  writeJson(response, status, { error: message })
}

function writeJson(response: ServerResponse, status: number, body: unknown): void {
  if (response.headersSent) return
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' })
  response.end(JSON.stringify(body))
}

function rejectInfrastructureSelection(input: { channel?: unknown; zone?: unknown; smartContract?: unknown }): void {
  if (input.channel !== undefined || input.zone !== undefined || input.smartContract !== undefined) {
    throw new GatewayRequestError('Clients must not select a zone, channel or smart contract.')
  }
}

function requireActor(actor: WorkforceActor, capability: string): void {
  if (!actor.active) throw new GatewayRequestError('An active assignment is required.')
  if (actor.groupReferences.length === 0) throw new GatewayRequestError('An active group membership is required.')
  if (!actor.capabilities.includes(capability)) throw new Error(`The ${capability} capability is required.`)
  requireOpaqueReference(actor.tenantId, 'tenantId')
  requireOpaqueReference(actor.organizationReference, 'organizationReference')
  requireOpaqueReference(actor.employeeReference, 'employeeReference')
}

function zoneForJurisdiction(jurisdiction: string): 'eu' | 'na' {
  if (['ES', 'FR', 'DE', 'IT', 'PT', 'NL', 'BE', 'IE'].includes(jurisdiction)) return 'eu'
  if (['US', 'CA', 'MX'].includes(jurisdiction)) return 'na'
  throw new Error(`Unsupported governed jurisdiction: ${jurisdiction}`)
}

function normalize(value: string): string {
  return value.trim().toUpperCase()
}

function normalizeJurisdiction(value: string): string {
  const jurisdiction = normalize(value)
  if (!/^[A-Z]{2}$/.test(jurisdiction)) throw new Error('Jurisdiction must be an ISO 3166-1 alpha-2 code.')
  return jurisdiction
}

function requireOpaqueReference(value: string, field: string): void {
  if (!value || !value.trim() || /\s/.test(value)) throw new Error(`${field} must be a non-empty opaque reference.`)
}

function ledgerKey(channel: string, evidenceId: string): string {
  return `${channel}\u0000${evidenceId}`
}
