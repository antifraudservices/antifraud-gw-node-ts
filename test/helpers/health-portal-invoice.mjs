// Flow contract: both local portal route handlers use installed SDKs to read the same signed invoice and committed reimbursement
// from the authenticated Gateway over registered encrypted Communications for invoice evidence. The derived R4 and R5 views link the exact original and use the enrolled issuer mapping.
// The payer and EHR selection supplies the FHIR patient and clinic. Payer outage and withdrawal remove only the affected capabilities.
// With registered settlement custody both balances travel by encrypted POST using their own current scopes.
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {createRequire} from 'node:module'
import {isAbsolute, join} from 'node:path'
import {pathToFileURL} from 'node:url'

export async function verifyHealthPortalInvoice(t, {
  fixtureRoot, gatewayEndpoint, invoiceReference, manifestVersion, differentVersion, pdfArtifactId, issuerReference, pdf, clinical,
  holderToken, disclosedToken, billingToken, grantId, withdrawDisclosure, setPayerAvailable, transports, settlementTransports, browserGatewayHandler, professionalBrowser, personalBrowser,
}) {
  assert.ok(isAbsolute(fixtureRoot) && process.env.NODE_ENV === 'test')
  const directory = await mkdtemp(join(fixtureRoot, 'portal-invoice-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const load = createRequire(join(directory, 'fixture.cjs'))
  const {InvoiceClaim} = load('fhir-data-utils-ts/claims')
  const personalRoot = process.env.ANTIFRAUD_TEST_PERSONAL_PORTAL_ROOT
  const browserDriver = browserGatewayHandler
    && createRequire(join(personalRoot, 'package.json'))('@playwright/test')
  const {provider: fhirIssuerReference, patient: fhirRecipientReference} = clinical
  const exporterReference = 'Organization/exporter'
  const recorded = '2026-12-29T12:00:00Z'
  const projection = {fhirIssuerReference, documentId: 'clinic-pdf', provenanceId: 'verified-invoice-export', recorded,
    invoice: {id: 'clinic-invoice', claims: {
      [InvoiceClaim.Status]: 'issued', [InvoiceClaim.Issuer]: fhirIssuerReference,
      [InvoiceClaim.Recipient]: fhirRecipientReference, [InvoiceClaim.Date]: recorded,
      [InvoiceClaim.TotalGrossValue]: '100.00', [InvoiceClaim.TotalGrossCurrency]: 'USD',
    }}}
  const document = {invoiceReference, manifestVersion}
  const personal = await portal(t, {
    kind: 'indexed', envPrefix: 'PERSONAL', gatewayEndpoint, directory, load, issuerReference, projection, exporterReference,
    pdf: {...document, kind: 'indexed', issuerReference, artifactId: pdfArtifactId, gatewayAccessToken: holderToken},
    settlementToken: holderToken, transport: transports.indexed, settlementTransport: settlementTransports?.indexed,
  })
  const professional = await portal(t, {
    kind: 'disclosed', envPrefix: 'PROFESSIONAL', gatewayEndpoint, directory, load, issuerReference, projection, exporterReference,
    pdf: {...document, kind: 'disclosed', grant: {id: grantId, artifactId: pdfArtifactId}, gatewayAccessToken: disclosedToken},
    settlementToken: billingToken, transport: transports.disclosed, settlementTransport: settlementTransports?.disclosed,
  })

  for (const client of [personal, professional]) {
    await checkPdf(client, pdf)
    for (const [version, dateField] of [['4.0', 'date'], ['5.0', 'creation']]) {
      const response = await client.read('fhir', {fhirVersion: version})
      assert.equal(response.status, 200, `FHIR ${version} with ${client.kind} access`)
      assert.equal(response.headers.get('content-type'), 'application/fhir+json; fhirVersion=' + version)
      const exported = await response.json()
      assert.equal(exported.signature, undefined)
      const [invoice, evidence, provenance] = exported.entry.map(entry => entry.resource)
      assert.equal(invoice.resourceType, 'Invoice')
      assert.equal(invoice[dateField], recorded)
      assert.equal(invoice.issuer.reference, fhirIssuerReference)
      assert.equal(invoice.recipient.reference, fhirRecipientReference)
      assert.deepEqual(invoice.totalGross, {value: 100, currency: 'USD'})
      assert.equal(evidence.resourceType, 'DocumentReference')
      assert.equal(evidence.content[0].attachment.url, client.pdfUrl)
      assert.equal(provenance.agent[0].who.reference, exporterReference)
      assert.equal(provenance.signature, undefined)
    }
    assert.equal((await client.read('settlement', {invoiceVersion: differentVersion})).status, 404)
    await checkReimbursement(client)
  }

  setPayerAvailable(false)
  try {
    assert.equal((await personal.read('settlement')).status, 404)
    await checkPdf(personal, pdf)
    assert.equal((await personal.read('fhir', {fhirVersion: '5.0'})).status, 200)
  } finally {
    setPayerAvailable(true)
  }

  if (professionalBrowser) {
    const {verifyHealthInvoiceBrowser} = await import('./health-invoice-browser.mjs')
    await verifyHealthInvoiceBrowser({root: process.env.ANTIFRAUD_TEST_PROFESSIONAL_PORTAL_ROOT, directory,
      gatewayHandler: browserGatewayHandler, transport: transports.disclosed, pdf, setPayerAvailable, withdrawDisclosure, browserDriver,
      settlementTransport: settlementTransports?.disclosed,
      selection: {issuerReference, projection, pdf: {...document, kind: 'disclosed',
        grant: {id: grantId, artifactId: pdfArtifactId}, gatewayAccessToken: disclosedToken}},
      settlementSelection: {invoiceReference, invoiceVersion: manifestVersion, gatewayAccessToken: billingToken},
    })
  } else {
    await withdrawDisclosure()
  }
  assert.equal((await professional.read('pdf')).status, 404)
  assert.equal((await professional.read('fhir', {fhirVersion: '5.0'})).status, 404)
  await checkReimbursement(professional)
  await checkPdf(personal, pdf)
  professional.closeSession()
  assert.equal((await professional.read('settlement')).status, 404)
  await checkReimbursement(personal)
  if (personalBrowser) {
    const {verifyHealthInvoiceBrowser} = await import('./health-invoice-browser.mjs')
    await verifyHealthInvoiceBrowser({root: personalRoot, directory, browserDriver,
      gatewayHandler: browserGatewayHandler, transport: transports.indexed, pdf, setPayerAvailable,
      settlementTransport: settlementTransports?.indexed,
      selection: {issuerReference, projection, pdf: {...document, kind: 'indexed', issuerReference,
        artifactId: pdfArtifactId, gatewayAccessToken: holderToken}},
      settlementSelection: {invoiceReference, invoiceVersion: manifestVersion, gatewayAccessToken: holderToken},
    })
  }
  personal.closeSession()
  for (const [kind, options] of [['pdf'], ['fhir', {fhirVersion: '4.0'}], ['settlement']]) {
    assert.equal((await personal.read(kind, options)).status, 404)
  }
}

async function portal(t, {
  kind, envPrefix, gatewayEndpoint, directory, load, issuerReference, projection, exporterReference, pdf, settlementToken, transport, settlementTransport,
}) {
  const root = process.env['ANTIFRAUD_TEST_' + envPrefix + '_PORTAL_ROOT']
  assert.ok(root && isAbsolute(root), `The ${envPrefix} portal checkout is required.`)
  const portalOrigin = kind === 'indexed' ? 'https://personal.example.invalid' : 'https://professional.example.invalid'
  const {invoiceReference, manifestVersion} = pdf
  const fixture = {accessKind: kind, portalOrigin, gatewayEndpoint, exporterReference, allowLoopbackTest: true}
  const authority = join(directory, kind + '.cjs')
  const symbolName = randomUUID()
  const transportKey = Symbol.for(symbolName)
  globalThis[transportKey] = {document: transport, settlement: settlementTransport}
  t.after(() => {delete globalThis[transportKey]})
  await writeFile(authority, `
    let current = true
    const allowed = (cookie, invoice, version) => current && cookie === 'session=synthetic-active' &&
      invoice === ${JSON.stringify(invoiceReference)} && version === ${JSON.stringify(manifestVersion)}
    module.exports = {
      ...${JSON.stringify(fixture)},
      resolveDocument: async (...args) => allowed(...args) ? ${JSON.stringify({issuerReference, pdf, projection})} : undefined,
      resolveInvoiceCommunication: async (cookie, selection) =>
        allowed(cookie, selection.invoiceReference, selection.manifestVersion)
          ? globalThis[Symbol.for(${JSON.stringify(symbolName)})].document : undefined,
      ${settlementTransport ? `resolveSettlementCommunication: async (cookie, selection) =>
        allowed(cookie, selection.invoiceReference, selection.invoiceVersion)
          ? globalThis[Symbol.for(${JSON.stringify(symbolName)})].settlement : undefined,` : ''}
      resolveSettlementSelection: async (...args) => allowed(...args) ?
        ${JSON.stringify({invoiceReference, invoiceVersion: manifestVersion, gatewayAccessToken: settlementToken})} : undefined,
      closeSession: () => { current = false },
    }
  `, {mode: 0o600})
  const variable = envPrefix + '_INVOICE_DOCUMENT_AUTHORITY_MODULE'
  const previous = process.env[variable]
  process.env[variable] = authority
  t.after(() => {
    if (previous === undefined) delete process.env[variable]
    else process.env[variable] = previous
  })
  const representationRoute = await import(pathToFileURL(join(root, 'src/app/api/invoices/[representation]/route.ts')).href)
  const settlementRoute = await import(pathToFileURL(join(root, 'src/app/api/invoices/settlement/route.ts')).href)
  const origin = representation => new URL('/api/invoices/' + representation, portalOrigin)
  const selected = new URLSearchParams({invoice: invoiceReference, version: manifestVersion})
  const pdfUrl = origin('pdf').href + '?' + selected
  return {
    kind, pdfUrl, closeSession: load(authority).closeSession,
    read(representation, {fhirVersion, invoiceVersion = manifestVersion} = {}) {
      const selection = new URLSearchParams({invoice: invoiceReference, version: invoiceVersion})
      if (fhirVersion) selection.set('fhirVersion', fhirVersion)
      const url = origin(representation)
      url.search = selection.toString()
      const request = new Request(url, {headers: {'sec-fetch-site': 'same-origin', cookie: 'session=synthetic-active'}})
      return representation === 'settlement' ? settlementRoute.GET(request)
        : representationRoute.GET(request, {params: Promise.resolve({representation})})
    },
  }
}

async function checkPdf(client, pdf) {
  const response = await client.read('pdf')
  assert.equal(response.status, 200, `PDF with ${client.kind} access`)
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), pdf)
}

async function checkReimbursement(client) {
  const response = await client.read('settlement')
  assert.equal(response.status, 200, `settlement with ${client.kind} access`)
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
  const body = await response.json()
  assert.equal(body.invoiceBalanceMinor, 0)
  assert.equal(body.ownerReimbursementBalanceMinor, 0)
  assert.equal(body.ownerResponsibilityMinor, 2000)
  assert.equal(body.ownerReimbursedMinor, 8000)
  assert.equal(Object.hasOwn(body, 'receipts'), false)
  assert.equal(Object.hasOwn(body, 'adjudicationReference'), false)
}
