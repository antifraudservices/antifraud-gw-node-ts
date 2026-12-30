import type {Firestore} from '@google-cloud/firestore'
import {toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'
import {createDocumentAccessTokenResolvers, createDocumentPortalSourceIssuer, type DocumentAccessTokenBinding} from './document-access-token-resolver.js'
import type {RegisteredInvoiceCommunication} from 'antifraud-sdk-node-ts'
import {createFirestoreAddressedInvoiceReceiptRepository, type AddressedInvoiceIntakeSource} from './addressed-invoice-intake.js'
import type {DocumentServiceSource} from './configured-server.js'
import {createFirestoreDocumentAccessAdmissions} from './firestore-document-access-admissions.js'
import {createFirestoreDocumentPortalSourceSessions, type DocumentPortalSourceSessionAuthority} from './firestore-document-portal-source-sessions.js'
import {createFirestoreInvoiceDeliveryServices, type InvoiceDeliveryServiceAuthority} from './firestore-invoice-delivery-services.js'
import {createFirestoreInvoiceDestinations, type InvoiceDestinationAuthority} from './firestore-invoice-destinations.js'
import {createFirestoreInvoiceDocumentIndexRepository} from './firestore-invoice-document-index.js'
import {createKmsDocumentAccessTokenSigner} from './kms-reviewed-wallet-receipt.js'
import type {ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {WorkforceActor} from './index.js'

type Authentication = DocumentServiceSource['authentication']
type SenderTrust = Omit<NonNullable<Authentication['invoiceSender']>, 'resolveAdmission'>
type AdmissionAuthority = Parameters<typeof createFirestoreDocumentAccessAdmissions>[3]
type PortalIssuerOptions = Pick<Parameters<typeof createDocumentPortalSourceIssuer>[0], 'clientId'>
  & Partial<Pick<Parameters<typeof createDocumentPortalSourceIssuer>[0], 'resolveSession'>>
  & Readonly<{keyVersion: string; kid: string}>

export type FirestoreInvoiceIntakeConfiguration = Readonly<{
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>
  prefix: string
  keys: ProtectedDocumentIndexKeys
  openPortalSourceSessions?: (authority: DocumentPortalSourceSessionAuthority) => ReturnType<typeof createFirestoreDocumentPortalSourceSessions>
  receiptRepository?: AddressedInvoiceIntakeSource['repository']
  invoiceIndexRepository?: NonNullable<DocumentServiceSource['invoiceIndexRepository']>
  trust: Pick<Authentication, 'source' | 'recipient' | 'workload' | 'now'> & Readonly<{invoiceSender: SenderTrust}>
  authority: Readonly<{
    tokenAdmissions: Omit<AdmissionAuthority, 'resolveInvoiceSender' | 'now'>
    portalSourceSessions?: DocumentPortalSourceSessionAuthority
    services: InvoiceDeliveryServiceAuthority
    destinations: InvoiceDestinationAuthority
    resolveProviderLink?: AddressedInvoiceIntakeSource['resolveProviderLink']
  }>
}>

/** Assemble the managed invoice delivery configuration and the trusted enrollment writers using the same protected store. */
export function createFirestoreInvoiceIntakeProfile({
  firestore, prefix, keys, trust, authority, invoiceIndexRepository, receiptRepository,
  openPortalSourceSessions = sessionAuthority => createFirestoreDocumentPortalSourceSessions(firestore, prefix, keys, sessionAuthority, trust.now),
}: FirestoreInvoiceIntakeConfiguration) {
  const services = createFirestoreInvoiceDeliveryServices(firestore, prefix, keys, authority.services)
  const destinations = createFirestoreInvoiceDestinations(firestore, prefix, keys, authority.destinations)
  const portalSourceSessions = authority.portalSourceSessions && openPortalSourceSessions(authority.portalSourceSessions)
  const admissions = createFirestoreDocumentAccessAdmissions(firestore, prefix, keys, {
    now: trust.now,
    resolveSourceAssignment: authority.tokenAdmissions.resolveSourceAssignment.bind(authority.tokenAdmissions),
    resolveDisclosureRecipient: authority.tokenAdmissions.resolveDisclosureRecipient.bind(authority.tokenAdmissions),
    async resolvePortalSession(admission) {
      if (admission.kind === 'source' && portalSourceSessions) {
        return admission.binding.issuer === trust.source.issuer && portalSourceSessions.confirmAdmission(admission)
      }
      return await authority.tokenAdmissions.resolvePortalSession?.(admission) === true
    },
    resolveInvoiceSender: services.resolve,
  })
  const source = {
    authentication: {
      ...trust,
      invoiceSender: {...trust.invoiceSender, resolveAdmission: admissions.resolveInvoiceSender},
      resolveSource: admissions.resolveSource,
      resolveRecipient: admissions.resolveRecipient,
      resolveWorkload: admissions.resolveWorkload,
    },
    addressableInvoiceIntake: {
      repository: receiptRepository ?? createFirestoreAddressedInvoiceReceiptRepository(firestore, prefix, keys),
      directory: {resolveVerifiedRecipient: destinations.resolveVerifiedRecipient},
      resolveProviderLink: authority.resolveProviderLink?.bind(authority),
    },
    invoiceIndexRepository: invoiceIndexRepository ?? createFirestoreInvoiceDocumentIndexRepository(firestore, prefix, keys),
  } satisfies Pick<DocumentServiceSource, 'authentication' | 'addressableInvoiceIntake' | 'invoiceIndexRepository'>
  async function openPortalSourceIssuer({kid, keyVersion, clientId, resolveSession}: PortalIssuerOptions,
    transport?: Parameters<typeof createKmsDocumentAccessTokenSigner>[1]) {
    const profile = trust.source
    const approvedKey = profile.jwks.keys.find(key => key.kid === kid)
    const resolveCurrentSession = portalSourceSessions
      ? (cookie: string) => portalSourceSessions.resolveSession(cookie, clientId) : resolveSession
    if ((profile.algorithm ?? 'RS256') !== 'RS256' || !approvedKey || approvedKey.kty !== 'RSA'
      || !profile.clients.includes(clientId) || typeof resolveCurrentSession !== 'function'
      || (portalSourceSessions ? resolveSession !== undefined : typeof authority.tokenAdmissions.resolvePortalSession !== 'function')) {
      throw new Error('Managed portal source issuer requires a pinned RSA key, admitted client and live session authority.')
    }
    const signer = await createKmsDocumentAccessTokenSigner({
      issuer: profile.issuer, kid, keyVersion, publicKeyThumbprint: toJwkThumbprintSha256Urn(approvedKey),
    }, transport)
    return createDocumentPortalSourceIssuer({source: profile, clientId, resolveSession: resolveCurrentSession, now: trust.now,
      signAccessToken: signer.signAccessToken, admitPortalSource: admissions.admitPortalSource})
  }

  function openPortalInvoiceCustodyResolver({clientId, openCustody}: Readonly<{
    clientId: string
    openCustody(binding: DocumentAccessTokenBinding, actor: WorkforceActor): Promise<RegisteredInvoiceCommunication | undefined>
  }>): (cookie: string, token: string) => Promise<RegisteredInvoiceCommunication | undefined> {
    if (!portalSourceSessions || !trust.source.clients.includes(clientId) || typeof openCustody !== 'function') {
      throw new Error('Portal invoice custody requires an admitted client and live browser sessions.')
    }
    const sessions = portalSourceSessions
    const {resolveSourceAuthorization} = createDocumentAccessTokenResolvers(source.authentication)
    return async (cookie: string, token: string) => {
      const session = await sessions.resolveSession(cookie, clientId)
      if (!session) return undefined
      const authorization = await resolveSourceAuthorization(token)
      if (!authorization || authorization.binding.clientId !== clientId || authorization.binding.subject !== session.subject
        || !await admissions.confirmPortalSourceBinding(authorization.binding, session.sessionReference)) return undefined
      const custody = await openCustody(authorization.binding, authorization.actor)
      if (!custody || typeof custody.seal !== 'function' || typeof custody.openVerifiedReply !== 'function'
        || !await admissions.confirmPortalSourceBinding(authorization.binding, session.sessionReference)) return undefined
      return custody
    }
  }
  return {source, enrollment: {services, destinations, admissions, portalSourceSessions,
    openPortalSourceIssuer, openPortalInvoiceCustodyResolver}}
}
