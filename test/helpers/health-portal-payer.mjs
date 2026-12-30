// Flow contract: the actual Professional billing executable reads the current, scoped HTTPS EHR Encounter.
// An open Encounter creates no payer request. The closed Encounter submits one Claim and the retry reads back the saved receipt.
// For reimbursement, the payer commits the Claim and loses its first response. Conditional replay returns that same Claim before the worker records its receipt.
// The enrolled payer issues a separately identified decision for each scenario, and the SDK correlates each decision with its own signed invoice.
import assert from 'node:assert/strict'
import {execFile, execFileSync} from 'node:child_process'
import {once} from 'node:events'
import {existsSync} from 'node:fs'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {createServer as createHttpsServer} from 'node:https'
import {createRequire} from 'node:module'
import {isAbsolute, join} from 'node:path'
import {promisify} from 'node:util'

const execute = promisify(execFile)

export async function openHealthPortalPayer(t, {fixtureRoot, invoice, isAvailable, clinical, scenario, adjudicatedOwnerMinor}) {
  const load = createRequire(join(fixtureRoot, 'package.json'))
  const {createPayerClaimAdjudicationClient, readPayerInvoiceSettlement} = load('sos-sdk-node-ts')
  const {readCompletedClaimResponsibilitiesInMinorUnits} = load('fhir-data-utils-ts/converters')
  const insurer = 'Organization/synthetic-insurer'
  const {patient, provider, encounter} = clinical
  const coverage = 'Coverage/' + scenario
  const identifier = {system: 'https://clinic.example.invalid/billing', value: 'synthetic-emergency-' + scenario}
  const claimId = 'received-' + scenario
  const decisionId = 'decision-' + scenario
  const bearerToken = 'synthetic-health-portal-payer'
  const profile = {
    insurer, currency: 'USD', minorUnitDigits: 2,
    patient: {system: 'https://payer.example.invalid/totals', code: 'patient'},
    insurerTotal: {system: 'https://payer.example.invalid/totals', code: 'insurer'},
  }
  const claim = {
    resourceType: 'Claim', status: 'active', use: 'claim', identifier: [identifier],
    type: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/claim-type', code: 'professional'}]},
    created: '2026-12-29', priority: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/processpriority', code: 'normal'}]},
    patient: {reference: patient}, provider: {reference: provider}, insurer: {reference: insurer},
    insurance: [{sequence: 1, focal: true, coverage: {reference: coverage}}],
    item: [{sequence: 1, productOrService: {text: 'Synthetic emergency service'},
      encounter: [{reference: encounter}], net: {currency: 'USD', value: 100}}],
    total: {currency: 'USD', value: 100},
  }
  const professionalRoot = process.env.ANTIFRAUD_TEST_PROFESSIONAL_PORTAL_ROOT
  assert.ok(professionalRoot && isAbsolute(professionalRoot))
  const directory = await mkdtemp(join(fixtureRoot, 'clinic-claim-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const keyFile = join(directory, 'loopback.key')
  const certFile = join(directory, 'loopback.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', keyFile, '-out', certFile], {stdio: 'ignore'})
  const ehrToken = 'synthetic-health-portal-ehr'
  const encounterBinding = {fhirVersion: '4.0', versionId: '1', serviceRequest: clinical.serviceRequest}
  let encounterStatus = 'in-progress'
  let claimSubmissionCount = 0
  let claimRequestCount = 0
  let received
  const handler = async (request, reply) => {
    const send = (status, body) => reply.writeHead(status, {'content-type': 'application/fhir+json'}).end(JSON.stringify(body))
    if (request.method === 'GET' && request.url === '/ehr/' + encounter) {
      assert.equal(request.headers.authorization, 'Bearer ' + ehrToken)
      return send(200, {resourceType: 'Encounter', id: encounter.split('/')[1], status: encounterStatus,
        meta: {versionId: encounterBinding.versionId}, subject: claim.patient, serviceProvider: claim.provider,
        basedOn: [{reference: encounterBinding.serviceRequest}], period: {start: '2026-12-29T12:00:00Z',
          ...(encounterStatus === 'finished' ? {end: '2026-12-29T12:30:00Z'} : {})}})
    }
    assert.equal(request.headers.authorization, 'Bearer ' + bearerToken)
    if (!isAvailable()) return send(503, {resourceType: 'OperationOutcome'})
    if (request.method === 'POST' && request.url === '/fhir/Claim') {
      claimRequestCount++
      const condition = new URLSearchParams({identifier: identifier.system + '|' + identifier.value})
      assert.equal(request.headers['if-none-exist'], condition.toString())
      const chunks = []
      for await (const chunk of request) chunks.push(chunk)
      const submitted = JSON.parse(Buffer.concat(chunks).toString())
      assert.deepEqual(submitted, claim)
      if (received) return send(200, received)
      received = {...submitted, id: claimId, meta: {versionId: '1'}}
      claimSubmissionCount++
      if (scenario === 'reimbursement') return reply.destroy()
      return send(201, received)
    }
    assert.equal(request.method, 'GET')
    assert.equal(request.url, '/fhir/ClaimResponse/' + decisionId + '/_history/1')
    if (!received) return send(404, {resourceType: 'OperationOutcome'})
    return send(200, {
      resourceType: 'ClaimResponse', status: 'active', use: 'claim', outcome: 'complete', id: decisionId,
      meta: {versionId: '1'}, request: {reference: 'Claim/' + received.id}, patient: claim.patient, insurer: claim.insurer,
      total: [
        {category: {coding: [profile.patient]}, amount: {currency: 'USD', value: adjudicatedOwnerMinor / 100}},
        {category: {coding: [profile.insurerTotal]}, amount: {currency: 'USD', value: (invoice.invoiceTotalMinor - adjudicatedOwnerMinor) / 100}},
      ],
    })
  }
  const readServer = createServer(handler)
  const billingServer = createHttpsServer({key: await readFile(keyFile), cert: await readFile(certFile)}, handler)
  for (const server of [readServer, billingServer]) {
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => {server.closeAllConnections(); server.close()})
  }
  const billingOrigin = 'https://127.0.0.1:' + billingServer.address().port
  const authority = join(directory, 'authority.cjs')
  const receiptFile = join(directory, 'receipt.json')
  const workReference = 'synthetic-emergency-billing-' + scenario
  const approvalReference = 'approved-synthetic-emergency-' + scenario
  const approved = {workReference, approvalReference, claim, selection: {identifier, patient, provider, coverage, encounter},
    encounterBinding, payer: {baseUrl: billingOrigin + '/fhir', insurerReference: insurer}}
  await writeFile(authority, `
    const {existsSync, readFileSync, writeFileSync} = require('node:fs')
    const receiptFile = ${JSON.stringify(receiptFile)}
    const job = ${JSON.stringify(approved)}
    exports.loadApprovedPayerClaim = async reference => {
      if (reference !== job.workReference) return
      return {...job, isCurrent: async () => true,
        encounterSource: {baseUrl: ${JSON.stringify(billingOrigin + '/ehr')}, readCredential: async () => ${JSON.stringify(ehrToken)}},
        readPayerCredential: async () => ${JSON.stringify(bearerToken)},
        readRecordedPayerClaim: async () => existsSync(receiptFile) ? JSON.parse(readFileSync(receiptFile)) : undefined,
        recordReceivedPayerClaim: async value => writeFileSync(receiptFile, JSON.stringify(value), {flag: 'wx', mode: 0o600}),
      }
    }
  `, {mode: 0o600})
  const run = () => execute(process.execPath, [join(professionalRoot, 'scripts/professional-payer-claim-submission.cjs'), workReference], {
    env: {PATH: process.env.PATH, NODE_EXTRA_CA_CERTS: certFile, PROFESSIONAL_PAYER_CLAIM_AUTHORITY_MODULE: authority},
    timeout: 12_000,
  })
  await assert.rejects(run(), {code: 1, stderr: 'payer_claim_submission_unavailable\n'})
  assert.equal(claimSubmissionCount, 0)
  assert.equal(existsSync(receiptFile), false)
  encounterStatus = 'finished'
  if (scenario === 'reimbursement') {
    await assert.rejects(run(), {code: 1, stderr: 'payer_claim_submission_unavailable\n'})
    assert.equal(claimSubmissionCount, 1)
    assert.equal(claimRequestCount, 1)
    assert.equal(existsSync(receiptFile), false)
  }
  const result = {status: 'received', workReference}
  assert.deepEqual(JSON.parse((await run()).stdout), result)
  const claimReceipt = JSON.parse(await readFile(receiptFile, 'utf8'))
  assert.deepEqual(claimReceipt, {workReference, approvalReference, claimReference: 'Claim/' + claimId, versionId: '1'})
  assert.deepEqual(JSON.parse((await run()).stdout), result)
  assert.deepEqual(JSON.parse(await readFile(receiptFile, 'utf8')), claimReceipt)
  assert.equal(claimRequestCount, scenario === 'reimbursement' ? 2 : 1)
  const endpoint = {baseUrl: 'http://127.0.0.1:' + readServer.address().port + '/fhir', insurerReference: insurer, allowLoopbackHttp: true}
  const payer = createPayerClaimAdjudicationClient({
    ...endpoint, payerOrganizationReference: invoice.insurerReference,
    projectAdjudication: (expected, response) => readCompletedClaimResponsibilitiesInMinorUnits(expected, response, profile),
  })
  const decision = {adjudicationReference: invoice.adjudicationReference, responseId: decisionId, versionId: '1',
    expected: {claim: claimReceipt.claimReference, patient, insurer}, bearerToken, invoiceBinding: invoice, isCurrent: async () => true}
  return {claimReceipt, claimSubmissionCount, claimEncounterReference: received.item[0].encounter[0].reference,
    readSettlement: candidate => readPayerInvoiceSettlement(payer, candidate, decision)}
}
