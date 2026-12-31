// Flow contract: the Professional worker reads the issued FHIR collection from a scoped loopback EHR and delivers
// both exact originals to the enrolled recipient over registered encrypted HTTPS. The worker reviews and registers the proof under the clinic's encrypted custody and reads both files with the recipient's separate registered custody. The Gateway preserves the proof on replay. Withdrawing either enrollment withholds a completed delivery response even after the originals were filed.
// A different patient or another encounter for the same patient produces no indexed original.
import assert from 'node:assert/strict'
import {execFile, execFileSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:https'
import {createRequire} from 'node:module'
import {isAbsolute, join} from 'node:path'
import {promisify} from 'node:util'
import {PDFDocument} from 'pdf-lib'
import * as gateway from '../../dist/index.js'
import {createRegisteredInvoiceSupplier} from './registered-health-invoice-custody.mjs'

const execute = promisify(execFile)

export async function clinicalInvoiceOriginals(invoiceReference) {
  const pdf = await PDFDocument.create()
  pdf.addPage().drawText('Synthetic clinical invoice. Emergency service. USD 100.00')
  return [
    {role: 'invoice-pdf', mediaType: 'application/pdf', bytes: Buffer.from(await pdf.save())},
    {role: 'invoice-ubl', mediaType: 'application/xml', bytes: Buffer.from([
      '<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"',
      ' xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"',
      ' xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">',
      '<cbc:ID>' + invoiceReference + '</cbc:ID><cbc:IssueDate>2026-12-29</cbc:IssueDate>',
      '<cbc:DocumentCurrencyCode>USD</cbc:DocumentCurrencyCode>',
      '<cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>Synthetic Clinic</cbc:Name></cac:PartyName></cac:Party></cac:AccountingSupplierParty>',
      '<cac:AccountingCustomerParty><cac:Party><cac:PartyName><cbc:Name>Synthetic Holder</cbc:Name></cac:PartyName></cac:Party></cac:AccountingCustomerParty>',
      '<cac:LegalMonetaryTotal><cbc:PayableAmount currencyID="USD">100.00</cbc:PayableAmount></cac:LegalMonetaryTotal>',
      '<cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:LineExtensionAmount currencyID="USD">100.00</cbc:LineExtensionAmount>',
      '<cac:Item><cbc:Name>Synthetic Emergency Service</cbc:Name></cac:Item></cac:InvoiceLine></Invoice>',
    ].join(''))},
  ]
}

export async function createClinicIntake({
  fixtureRoot, firestore, prefix, keys, vault, vaultScope, vaultArtifacts, participant, recipient, beneficiary, registration,
  manifestBytes, documents, invoiceReference, issuerKey, proofAuthority, cryptography, now,
}) {
  const load = createRequire(join(fixtureRoot, 'package.json'))
  const {NodeManagedWallet} = load('antifraud-sdk-node-ts')
  const wallet = new NodeManagedWallet()
  await wallet.provision(recipient.organizationReference)
  const store = vaultArtifacts ?? new gateway.ConfidentialArtifactStore({
    objects: new gateway.GatewayDocumentObjectBackend(new gateway.NamespacedGatewayDocumentStore(
      new gateway.FirestoreGatewayDocumentBackend(firestore), 'antifraud_demo_')),
    objectPrefix: prefix + 'clinic-invoice-',
    wallet: {protectArtifact: (owner, value) => wallet.protectArtifactBytes(owner, value),
      unprotectArtifact: (owner, value) => wallet.unprotectArtifactBytes(owner, value)},
  })
  const decodeManifest = bytes => JSON.parse(Buffer.from(bytes).toString('utf8'))
  const decisionReference = 'decision:fixture-clinic-issue'
  const approvalAuthority = {
    decodeManifest,
    async authorizeApproval(decision) {return decision === decisionReference},
    async authorizeWithdrawal() {return false},
  }
  const approvals = vault ? gateway.createVaultInvoiceIssuanceApprovals(vault, vaultScope, keys, approvalAuthority)
    : gateway.createFirestoreInvoiceIssuanceApprovals(firestore, prefix, keys, approvalAuthority)
  const originals = documents.map(({contentId}) => ({artifactId: contentId, origin: 'uploaded'}))
  assert.equal(await approvals.approve({decisionReference, request: {
    participant, recipient, issuerReference: participant.organizationReference, invoiceReference, manifestBytes,
    originals, expiresAt: Date.now() + 120_000,
  }}), true)
  const senderReference = 'did:example:clinic'
  const recipientReference = 'did:example:holder'
  let deliveryAuthorized = true
  const supplier = await createRegisteredInvoiceSupplier(cryptography, {
    senderReference, recipientReference, isCurrent: () => deliveryAuthorized, now,
  })
  const actor = {...beneficiary, capabilities: ['confidential-artifact:write']}
  return {
    senderReference, recipientReference, deliveryToken: supplier.deliveryToken,
    deliveryTransport: supplier.transport, invoiceSender: supplier.invoiceSender,
    setDeliveryAccess: enabled => {deliveryAuthorized = enabled},
    source: {
      artifactsForTenant: store.forTenant.bind(store),
      resolveInvoiceIntakeCustody: supplier.resolveInvoiceIntakeCustody,
      addressableInvoiceIntake: {
        directory: {async resolveVerifiedRecipient(reference) {
          if (reference === recipientReference) return {recipientReference, actor}
        }},
        repository: vault ? gateway.createVaultAddressedInvoiceReceiptRepository(vault, vaultScope, keys)
          : gateway.createFirestoreAddressedInvoiceReceiptRepository(firestore, prefix, keys),
      },
      invoiceIssuing: {...proofAuthority, requests: approvals.requests, repository: registration, decodeManifest,
        async resolveSignerKey(_, selected) {
          if (selected.assignmentReference === participant.assignmentReference) return issuerKey
        },
      },
    },
  }
}

export async function deliverClinicInvoice(t, {
  fixtureRoot, gatewayHandler, senderReference, recipientReference, deliveryToken, signingToken, privateKey,
  invoiceReference, manifestVersion, documents, issuerReference, assertNotFiled, clinical, recipientToken, recipientTransport, setRecipientReadback,
  issuerTransport, setIssuerReadback, deliveryTransport, setDeliveryAccess,
}) {
  assert.ok(isAbsolute(fixtureRoot) && process.env.NODE_ENV === 'test')
  const root = process.env.ANTIFRAUD_TEST_PROFESSIONAL_PORTAL_ROOT
  assert.ok(root && isAbsolute(root))
  const directory = await mkdtemp(join(fixtureRoot, 'clinical-delivery-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const key = join(directory, 'loopback.key')
  const cert = join(directory, 'loopback.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], {stdio: 'ignore'})
  const selection = {invoiceIdentifier: invoiceReference, issuerReference: clinical.provider,
    recipientReference: clinical.patient, subjectReference: clinical.patient,
    recipientIndexReference: recipientReference, pdfIdentifier: 'ehr-invoice-pdf', ublIdentifier: 'ehr-invoice-ubl'}
  const collection = (subjectReference, encounterReference) => {
    const subject = {reference: subjectReference}
    const invoice = {resourceType: 'Invoice', identifier: [{value: invoiceReference}], status: 'issued',
      issuer: {reference: selection.issuerReference}, recipient: {reference: selection.recipientReference}, subject,
      lineItem: [{chargeItemReference: {reference: 'ChargeItem/clinic-care'}}]}
    const charge = {resourceType: 'ChargeItem', id: 'clinic-care', status: 'billed', subject,
      code: {text: 'Emergency service'}, context: {reference: encounterReference}}
    const refs = documents.map(({role, mediaType, bytes}) => ({
      resourceType: 'DocumentReference', status: 'current', subject,
      identifier: [{value: role === 'invoice-pdf' ? selection.pdfIdentifier : selection.ublIdentifier}],
      content: [{attachment: {contentType: mediaType, data: bytes.toString('base64')}}],
    }))
    return {resourceType: 'Bundle', type: 'collection', entry: [invoice, charge, ...refs].map(resource => ({resource}))}
  }
  const workReference = 'synthetic-clinical-invoice'
  const wrongSubject = 'synthetic-wrong-subject'
  const wrongEncounter = 'synthetic-wrong-encounter'
  const ehrToken = randomBytes(24).toString('base64url')
  const custodyToken = randomBytes(24).toString('base64url')
  const documentCalls = []
  const actions = {'/fixture/recipient-custody/seal': recipientTransport.seal,
    '/fixture/recipient-custody/open': recipientTransport.openVerifiedReply,
    '/fixture/issuer-custody/seal': issuerTransport.seal,
    '/fixture/issuer-custody/open': issuerTransport.openVerifiedReply,
    '/fixture/delivery-custody/seal': deliveryTransport.seal,
    '/fixture/delivery-custody/open': deliveryTransport.openVerifiedReply}
  const server = createServer({key: await readFile(key), cert: await readFile(cert)}, async (request, reply) => {
    if (Object.hasOwn(actions, request.url)) {
      if (request.method !== 'POST' || request.headers.authorization !== 'Bearer ' + custodyToken) {
        return reply.writeHead(404).end()
      }
      try {
        const buffers = []
        for await (const chunk of request) buffers.push(chunk)
        const result = await actions[request.url](JSON.parse(Buffer.concat(buffers).toString()))
        return reply.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(result))
      } catch {
        return reply.writeHead(400).end()
      }
    }
    if (!request.url.startsWith('/fixture/issued-invoice/')) {
      if (request.url.startsWith('/v1/didcomm/') || request.url.startsWith('/v1/document-index/')) {
        const actor = request.headers.authorization === 'Bearer ' + signingToken ? 'issuer'
          : request.headers.authorization === 'Bearer ' + recipientToken ? 'recipient'
            : request.headers.authorization === 'Bearer ' + deliveryToken ? 'delivery' : 'other'
        documentCalls.push([request.method, request.url, actor])
      }
      return gatewayHandler(request, reply)
    }
    if (request.headers.authorization !== 'Bearer ' + ehrToken) return reply.writeHead(401).end()
    const job = request.url.split('/').at(-1)
    if (request.method !== 'GET' || ![workReference, wrongSubject, wrongEncounter].includes(job)) return reply.writeHead(404).end()
    return reply.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify(
      collection(job === wrongSubject ? 'Patient/unrelated' : selection.subjectReference,
        job === wrongEncounter ? 'Encounter/same-patient-another-visit' : clinical.encounter),
    ))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const origin = 'https://127.0.0.1:' + server.address().port
  const authority = join(directory, 'authority.cjs')
  const proofFile = join(directory, 'proof.json')
  const signer = privateKey.export({format: 'pem', type: 'pkcs8'})
  const config = {selection, kind: 'emergency', encounter: {reference: clinical.encounter, fhirVersion: '4.0'},
    enrolledIssuerReference: issuerReference, signingGatewayOrigin: origin,
    destination: {senderReference, recipientReference, serviceReference: origin + '/v1/didcomm/invoice-intake'}}
  await writeFile(authority, `
    const {createPrivateKey, sign} = require('node:crypto')
    const {existsSync, readFileSync, writeFileSync} = require('node:fs')
    const signer = createPrivateKey(${JSON.stringify(signer)})
    const proofFile = ${JSON.stringify(proofFile)}
    const config = ${JSON.stringify(config)}
    const recipientToken = ${JSON.stringify(recipientToken)}
    const custodyToken = ${JSON.stringify(custodyToken)}
    function custody(role, action) {
      return async value => {
        const response = await fetch(config.signingGatewayOrigin + '/fixture/' + role + '-custody/' + action, {
          method: 'POST', headers: {authorization: 'Bearer ' + custodyToken, 'content-type': 'application/json'},
          body: JSON.stringify(value), redirect: 'error',
        })
        if (!response.ok) throw Error('Registered invoice custody is unavailable.')
        return response.json()
      }
    }
    module.exports.loadAuthorizedClinicInvoice = async workReference => {
      const response = await fetch(config.signingGatewayOrigin + '/fixture/issued-invoice/' + workReference, {
        headers: {authorization: 'Bearer ' + ${JSON.stringify(ehrToken)}}, redirect: 'error',
      })
      if (!response.ok) return
      const collection = await response.json()
      return {...config, workReference, collection, isCurrent: async () => true,
        readSigningCredential: async () => ${JSON.stringify(signingToken)},
        readDeliveryCredential: async () => ${JSON.stringify(deliveryToken)},
        readRecipientCredential: async () => recipientToken,
        deliveryInvoiceCommunication: {seal: custody('delivery', 'seal'), openVerifiedReply: custody('delivery', 'open')},
        signingInvoiceCommunication: {seal: custody('issuer', 'seal'), openVerifiedReply: custody('issuer', 'open')},
        recipientInvoiceCommunication: {seal: custody('recipient', 'seal'), openVerifiedReply: custody('recipient', 'open')},
        async getOrSignInvoiceProof(intent) {
          if (existsSync(proofFile)) {
            const existing = JSON.parse(readFileSync(proofFile, 'utf8'))
            if (existing.requestId !== intent.requestId || existing.manifestVersion !== intent.manifestVersion) throw Error('changed signing intent')
            return existing.proof
          }
          const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: intent.keyId, b64: false, crit: ['b64']})).toString('base64url')
          const bytes = Buffer.concat([Buffer.from(header + '.'), Buffer.from(intent.payload)])
          const proof = header + '..' + sign(null, bytes, signer).toString('base64url')
          writeFileSync(proofFile, JSON.stringify({requestId: intent.requestId, manifestVersion: intent.manifestVersion, proof}), {mode: 0o600, flag: 'wx'})
          return proof
        },
      }
    }
  `, {mode: 0o600})
  const run = job => execute(process.execPath, [join(root, 'scripts/professional-clinic-invoice-delivery.cjs'), job], {
    env: {PATH: process.env.PATH, NODE_EXTRA_CA_CERTS: cert, PROFESSIONAL_CLINIC_INVOICE_AUTHORITY_MODULE: authority},
    timeout: 12_000,
  })
  await assert.rejects(run(wrongSubject), {code: 1, stderr: 'clinic_invoice_delivery_unavailable\n'})
  await assertNotFiled()
  await assert.rejects(run(wrongEncounter), {code: 1, stderr: 'clinic_invoice_delivery_unavailable\n'})
  await assertNotFiled()
  const expected = {status: 'registered', invoiceReference, manifestVersion}
  assert.deepEqual(JSON.parse((await run(workReference)).stdout), expected)
  const firstProof = await readFile(proofFile, 'utf8')
  setDeliveryAccess(false)
  try {
    await assert.rejects(run(workReference), {code: 1, stderr: 'clinic_invoice_delivery_unavailable\n', stdout: ''})
  } finally {
    setDeliveryAccess(true)
  }
  setIssuerReadback(false)
  try {
    await assert.rejects(run(workReference), {code: 1, stderr: 'clinic_invoice_delivery_unavailable\n', stdout: ''})
  } finally {
    setIssuerReadback(true)
  }
  setRecipientReadback(false)
  try {
    await assert.rejects(run(workReference), {code: 1, stderr: 'clinic_invoice_delivery_unavailable\n', stdout: ''})
  } finally {
    setRecipientReadback(true)
  }
  assert.deepEqual(JSON.parse((await run(workReference)).stdout), expected)
  assert.equal(await readFile(proofFile, 'utf8'), firstProof)
  assert.ok(documentCalls.length >= 8)
  assert.ok(documentCalls.every(([method, path, actor]) => method === 'POST'
    && (actor === 'delivery' ? ['/v1/didcomm/invoice-intake', '/v1/didcomm/invoice-intake/_result'].includes(path)
      : ['issuer', 'recipient'].includes(actor) && ['/v1/didcomm/communications', '/v1/didcomm/communications/_result'].includes(path))))
  assert.ok(documentCalls.some(([, path, actor]) => actor === 'delivery' && path === '/v1/didcomm/invoice-intake/_result'))
  for (const actor of ['issuer', 'recipient']) {
    assert.ok(documentCalls.some(([, path, principal]) => actor === principal && path === '/v1/didcomm/communications/_result'))
  }
}
