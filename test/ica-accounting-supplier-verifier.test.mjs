// Flow contract: an approved buyer and issuer binding selects one ICA organization lookup. The request
// checks the exact supplier identifier. Only a current response for the expected DID, domain, jurisdiction,
// sector and network authorizes the accounting supplier. Unknown bindings and failed lookups stop approval.
import assert from 'node:assert/strict'
import test from 'node:test'
import * as gateway from '../dist/index.js'

const owner = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
const issuer = 'org:issuer'
const identity = {supplierId: 'B00000001', supplierIdScheme: 'tax-registry'}
const binding = {domain: 'supplier.example', jurisdiction: 'ES-MD', sector: 'health-tech',
  organizationDid: 'did:web:supplier.example', ublScheme: 'tax-registry', registryScheme: 'NIF'}
const query = {domain: binding.domain, jurisdiction: binding.jurisdiction, sector: binding.sector,
  identifier: {scheme: 'NIF', value: identity.supplierId}}
const now = 1780000000000
const confirmed = {...query, organizationDid: binding.organizationDid, network: 'test-network',
  verifiedUntil: new Date(now + 1000).toISOString()}
const base = {
  origin: 'https://ica.example',
  network: 'test-network',
  resolveBearer: async () => 'fixture-lookup-token',
  resolveBinding: async (scope, reference) => (
    scope.tenantId === owner.tenantId && scope.organizationReference === owner.organizationReference
    && reference === issuer ? binding : undefined
  ),
  now: () => now,
}

test('checks the exact identifier against the bound issuer and jurisdiction through the fixed ICA origin', async () => {
  let calls = 0
  const verify = gateway.createIcaAccountingSupplierVerifier({...base, fetch: async (url, init) => {
    calls++
    assert.equal(String(url), 'https://ica.example/organization-domains/resolve')
    assert.equal(init.method, 'POST')
    assert.equal(init.redirect, 'error')
    assert.deepEqual(new Headers(init.headers).get('authorization'), 'Bearer fixture-lookup-token')
    assert.deepEqual(JSON.parse(String(init.body)), query)
    return Response.json(confirmed)
  }})
  assert.equal(await verify(owner, 'org:other', identity), false)
  assert.equal(await verify({...owner, tenantId: 'tenant:other'}, issuer, identity), false)
  assert.equal(await verify(owner, issuer, {...identity, supplierIdScheme: 'other'}), false)
  assert.equal(await verify(owner, issuer, {...identity, supplierId: 'bad\nrequest'}), false)
  assert.equal(calls, 0)
  assert.equal(await verify(owner, issuer, identity), true)
  assert.equal(calls, 1)
})

test('rejects stale, mismatched and unavailable ICA responses', async () => {
  const scenarios = [
    () => Response.json({...confirmed, organizationDid: 'did:web:other.example'}),
    () => Response.json({...confirmed, domain: 'other.example'}),
    () => Response.json({...confirmed, jurisdiction: 'ES'}),
    () => Response.json({...confirmed, sector: 'animal-care'}),
    () => Response.json({...confirmed, network: 'network'}),
    () => Response.json({...confirmed, identifier: {scheme: 'other', value: identity.supplierId}}),
    () => Response.json({...confirmed, identifier: {scheme: 'NIF', value: 'B00000002'}}),
    () => Response.json({...confirmed, verifiedUntil: new Date(now).toISOString()}),
    () => Response.redirect('https://other.example/', 307),
    () => new Response('disconnected', {status: 503}),
    () => new Response(JSON.stringify(confirmed), {headers: {'content-type': 'text/html'}}),
    () => Response.json({...confirmed, padding: 'x'.repeat(4096)}),
    () => {throw new Error('transport unavailable')},
  ]
  for (const response of scenarios) {
    const verify = gateway.createIcaAccountingSupplierVerifier({...base, fetch: response})
    assert.equal(await verify(owner, issuer, identity), false)
  }
  for (const origin of ['http://ica.example', 'https://user@ica.example/', 'https://ica.example/other', 'https://ica.example/?q=foo']) {
    assert.throws(() => gateway.createIcaAccountingSupplierVerifier({...base, origin}), /HTTPS ICA origin/)
  }
})

test('withholds confirmation when the enrolled lookup changes in flight', async () => {
  let current = binding
  const verify = gateway.createIcaAccountingSupplierVerifier({...base,
    resolveBinding: async () => current,
    fetch: async () => {
      current = {...binding, organizationDid: 'did:web:replacement.example'}
      return Response.json(confirmed)
    },
  })
  assert.equal(await verify(owner, issuer, identity), false)
})
