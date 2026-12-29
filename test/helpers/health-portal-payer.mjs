// Flow contract: the synthetic billing Claim must be received before the payer issues its versioned ClaimResponse.
// The SDK correlates that response to the saved Claim and the exact signed invoice as the authority for settlement amounts.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import {createRequire} from 'node:module'
import {join} from 'node:path'

export async function openHealthPortalPayer(t, {fixtureRoot, invoice, isAvailable}) {
  const load = createRequire(join(fixtureRoot, 'package.json'))
  const {createPayerClaimSubmissionClient, createPayerClaimAdjudicationClient, readPayerInvoiceSettlement} = load('sos-sdk-node-ts')
  const {readCompletedClaimResponsibilitiesInMinorUnits} = load('fhir-data-utils-ts/converters')
  const insurer = 'Organization/synthetic-insurer'
  const patient = 'Patient/synthetic'
  const provider = 'Organization/clinic'
  const coverage = 'Coverage/synthetic'
  const encounter = 'Encounter/synthetic-closed'
  const identifier = {system: 'https://clinic.example.invalid/billing', value: 'synthetic-emergency'}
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
  let received
  const server = createServer(async (request, reply) => {
    const send = (status, body) => reply.writeHead(status, {'content-type': 'application/fhir+json'}).end(JSON.stringify(body))
    assert.equal(request.headers.authorization, 'Bearer ' + bearerToken)
    if (!isAvailable()) return send(503, {resourceType: 'OperationOutcome'})
    if (request.method === 'POST' && request.url === '/fhir/Claim') {
      const condition = new URLSearchParams({identifier: identifier.system + '|' + identifier.value})
      assert.equal(request.headers['if-none-exist'], condition.toString())
      const chunks = []
      for await (const chunk of request) chunks.push(chunk)
      const submitted = JSON.parse(Buffer.concat(chunks).toString())
      assert.deepEqual(submitted, claim)
      if (received) return send(200, received)
      received = {...submitted, id: 'received-claim', meta: {versionId: '1'}}
      return send(201, received)
    }
    assert.equal(request.method, 'GET')
    assert.equal(request.url, '/fhir/ClaimResponse/final-decision/_history/1')
    if (!received) return send(404, {resourceType: 'OperationOutcome'})
    return send(200, {
      resourceType: 'ClaimResponse', status: 'active', use: 'claim', outcome: 'complete', id: 'final-decision',
      meta: {versionId: '1'}, request: {reference: 'Claim/' + received.id}, patient: claim.patient, insurer: claim.insurer,
      total: [
        {category: {coding: [profile.patient]}, amount: {currency: 'USD', value: 20}},
        {category: {coding: [profile.insurerTotal]}, amount: {currency: 'USD', value: 80}},
      ],
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const endpoint = {baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir', insurerReference: insurer, allowLoopbackHttp: true}
  const submission = createPayerClaimSubmissionClient(endpoint)
  const submitted = await submission.submit({
    claim, selection: {identifier, patient, provider, coverage, encounter}, bearerToken, isCurrent: async () => true,
  })
  assert.deepEqual(submitted, {status: 'received', claimReference: 'Claim/received-claim', versionId: '1'})
  const payer = createPayerClaimAdjudicationClient({
    ...endpoint, payerOrganizationReference: invoice.insurerReference,
    projectAdjudication: (expected, response) => readCompletedClaimResponsibilitiesInMinorUnits(expected, response, profile),
  })
  const decision = {adjudicationReference: invoice.adjudicationReference, responseId: 'final-decision', versionId: '1',
    expected: {claim: submitted.claimReference, patient, insurer}, bearerToken, invoiceBinding: invoice, isCurrent: async () => true}
  return candidate => readPayerInvoiceSettlement(payer, candidate, decision)
}
