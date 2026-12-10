import {randomUUID} from 'node:crypto'
import {canonicalRequestDigest, verifyPinnedJwt, type PinnedVerificationKeySet} from 'antifraud-data-utils-ts/clearing-house'
import {isJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'
import type {ICryptography} from 'antifraud-data-utils-ts'
import type {PresentationReplayStore} from './credential-presentation-verification.js'
import type {EducationQualificationGateway, GatewayNetworkProfile} from './index.js'

export const reviewedWalletApprovalPath = '/v1/clearing-house/workforce/wallet-approval'

type ReviewKind = 'identity' | 'qualification'
type WalletLookup = Readonly<{
  tenantDid: string
  employeeId: string
  clientId: string
  holderReference: string
  configurationId: string
}>
type WalletBinding = WalletLookup & Readonly<{
  active: boolean
  employerOrganizationReference: string
  employmentReference: string
  evidenceId: string
  walletKeyThumbprint: string
}>
type TrustedRequester = Readonly<{
  active: boolean
  tenantDid: string
  employerOrganizationReference: string
  configurations: Readonly<Record<string, ReviewKind>>
  jwks: PinnedVerificationKeySet
}>

/** Reads current verified records. Tenant-supplied request fields are lookup keys only. */
export interface ReviewedWalletApprovalAuthority {
  readonly kind: 'memory' | 'fabric'
  readTenant(tenantDid: string): Promise<TrustedRequester | undefined>
  readWallet(lookup: WalletLookup): Promise<WalletBinding | undefined>
}

type Evidence = Pick<EducationQualificationGateway, 'bindReviewedIdentityEvidence' | 'readReviewedIdentityEvidence'
  | 'bindReviewedQualificationEvidence' | 'readReviewedQualificationEvidence'>

const requestFields = ['tenant_did', 'employee_id', 'client_id', 'holder_reference', 'configuration_id', 'nonce'] as const
const maxReceiptBytes = 65_536

function isReference(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 512 && !/\s/u.test(value)
}

export class ReviewedWalletRequestDenied extends Error {}

export class ReviewedWalletApprovalManager {
  readonly #clock: () => number
  readonly #endpoint: string
  constructor(private readonly options: Readonly<{
    endpoint: string
    issuer: string
    networkKind: Exclude<GatewayNetworkProfile['networkKind'], 'demo'>
    replay: PresentationReplayStore
    evidence: Evidence
    authority: ReviewedWalletApprovalAuthority
    signReceipt(payload: Record<string, unknown>): Promise<string>
    cryptography?: ICryptography
    now?: () => number
  }>) {
    const {networkKind, authority, replay, issuer} = options
    const endpoint = new URL(options.endpoint)
    const testLoopback = networkKind === 'test' && endpoint.protocol === 'http:' && endpoint.hostname === '127.0.0.1'
    if (!isReference(issuer) || endpoint.pathname !== reviewedWalletApprovalPath || endpoint.username || endpoint.password
      || endpoint.search || endpoint.hash || (endpoint.protocol !== 'https:' && !testLoopback)
      || !['test', 'local-network', 'test-network', 'network'].includes(networkKind)
      || !['memory', 'fabric'].includes(authority.kind) || !['memory', 'durable'].includes(replay.kind)
      || (networkKind !== 'test' && (authority.kind !== 'fabric' || replay.kind !== 'durable'))) {
      throw new Error('Reviewed wallet approval requires a trusted endpoint and current durable authority.')
    }
    this.#endpoint = endpoint.href
    this.#clock = options.now ?? (() => Math.floor(Date.now() / 1000))
  }

  async issue(body: Record<string, unknown>, assertion: string): Promise<string | undefined> {
    const {authority, issuer, replay} = this.options
    const denied = () => new ReviewedWalletRequestDenied('Reviewed wallet request denied.')
    if (Object.keys(body).length !== requestFields.length || !requestFields.every(field => isReference(body[field]))
      || !/^[A-Za-z0-9_-]{1,100}$/u.test(body.configuration_id as string)
      || assertion.length > 16_384) throw denied()
    const {tenant_did, employee_id, client_id, holder_reference, configuration_id, nonce} = body as Record<typeof requestFields[number], string>
    const tenant = await authority.readTenant(tenant_did)
    const kind = tenant && Object.hasOwn(tenant.configurations, configuration_id) ? tenant.configurations[configuration_id] : undefined
    if (tenant?.active !== true || tenant.tenantDid !== tenant_did || !isReference(tenant.employerOrganizationReference)
      || (kind !== 'identity' && kind !== 'qualification')) throw denied()
    const requestHash = canonicalRequestDigest(body)
    const now = this.#clock()
    // The employer tenant issues this assertion. Employee and holder are in the signed request digest.
    const authorized = await verifyPinnedJwt(assertion, tenant.jwks, tenant_did, now, {
      audience: this.#endpoint, cryptography: this.options.cryptography,
    }).catch(() => undefined)
    if (!authorized || authorized.sub !== tenant_did || authorized.aud !== this.#endpoint
      || authorized.request_hash !== requestHash || !isReference(authorized.jti)
      || !Number.isSafeInteger(authorized.iat) || !Number.isSafeInteger(authorized.exp)
      || authorized.exp! <= authorized.iat! || authorized.exp! - authorized.iat! > 60) throw denied()
    // A tenant signature authenticates the lookup. Both its proof and request nonce are single-use.
    const expiry = authorized.exp!
    const replayNamespace = [tenant_did, reviewedWalletApprovalPath]
    const assertionKey = canonicalRequestDigest([...replayNamespace, 'assertion', authorized.jti])
    const nonceKey = canonicalRequestDigest([...replayNamespace, 'nonce', nonce])
    if (!await replay.consume(assertionKey, expiry, now) || !await replay.consume(nonceKey, now + 90, now)) throw denied()

    const lookup: WalletLookup = {tenantDid: tenant_did, employeeId: employee_id, clientId: client_id,
      holderReference: holder_reference, configurationId: configuration_id}
    const wallet = await this.#currentWallet(lookup, tenant.employerOrganizationReference)
    if (!wallet) return undefined
    const walletDigest = canonicalRequestDigest(wallet)
    const evidence = await this.#review(kind, wallet)
    if (!evidence || this.#clock() >= expiry) return undefined
    const issuedAt = this.#clock()
    const receipt = await this.options.signReceipt({iss: issuer, aud: tenant_did, sub: holder_reference,
      iat: issuedAt, exp: issuedAt + 60, jti: randomUUID(), request_hash: requestHash,
      wallet_key_thumbprint: wallet.walletKeyThumbprint, ...evidence})
    if (typeof receipt !== 'string' || receipt.length > maxReceiptBytes
      || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u.test(receipt)) throw new Error('Reviewed wallet receipt signing failed.')
    const current = await this.#currentWallet(lookup, tenant.employerOrganizationReference)
    if (!current || canonicalRequestDigest(current) !== walletDigest) return undefined
    const currentEvidence = await this.#review(kind, current)
    if (!currentEvidence || canonicalRequestDigest(currentEvidence) !== canonicalRequestDigest(evidence)
      || this.#clock() >= expiry) return undefined
    return receipt
  }

  async #currentWallet(lookup: WalletLookup, employerOrganizationReference: string) {
    const wallet = await this.options.authority.readWallet(lookup)
    if (wallet?.active !== true || wallet.employerOrganizationReference !== employerOrganizationReference
      || !isReference(wallet.employmentReference) || !isReference(wallet.evidenceId)
      || !isJwkThumbprintSha256Urn(wallet.walletKeyThumbprint)
      || Object.entries(lookup).some(([field, value]) => wallet[field as keyof WalletLookup] !== value)) return undefined
    return {...lookup, employerOrganizationReference, active: true, employmentReference: wallet.employmentReference,
      evidenceId: wallet.evidenceId, walletKeyThumbprint: wallet.walletKeyThumbprint}
  }

  async #review(kind: ReviewKind, wallet: WalletBinding) {
    const {evidence} = this.options
    const {employerOrganizationReference, holderReference, evidenceId, employmentReference} = wallet
    const locator = {employerOrganizationReference, holderReference, evidenceId}
    if (kind === 'identity') {
      const binding = await evidence.bindReviewedIdentityEvidence(locator)
      if (!binding || binding.employmentReference !== employmentReference) return undefined
      const approved = await evidence.readReviewedIdentityEvidence(binding)
      if (approved) return {revision: canonicalRequestDigest(binding), claims: approved.claims}
      return undefined
    }
    const binding = await evidence.bindReviewedQualificationEvidence(locator)
    if (!binding || binding.employmentReference !== employmentReference) return undefined
    const approved = await evidence.readReviewedQualificationEvidence(binding)
    if (!approved?.qualification) return undefined
    return {revision: canonicalRequestDigest(binding), qualification: {...approved.qualification, subjectReference: holderReference}}
  }
}
