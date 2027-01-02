// Flow contract: an authenticated wallet and employer scope can redeem only the exact approved
// employment revision. Corrections, withdrawal and unrelated keys cannot release a detached
// proof. Retry reads the committed proof and cannot substitute another signed result.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {pathToFileURL} from 'node:url'
import {CryptographyService, decodePostQuantumDetachedProofQr} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const request = {issuerReference: 'urn:example:employer', subjectReference: 'urn:example:former-employee',
  relationshipReference: 'urn:example:closed-relationship', holderKeyId: 'urn:example:enrolled-wallet-key'}
const facts = {issuerReference: request.issuerReference, subjectReference: request.subjectReference,
  relationshipReference: request.relationshipReference, startDate: '2021-01-02', endDate: '2023-01-02',
  observedOn: '2027-01-02'}
const employmentPackageEntry = process.env.ANTIFRAUD_TEST_EMPLOYMENT_PACKAGE_ENTRY
const contract = employmentPackageEntry ? await import(pathToFileURL(employmentPackageEntry)) : undefined
const encode = contract?.encodeEmploymentAttestation ?? (claims => new TextEncoder().encode(JSON.stringify(claims)))

async function signer(kid, t) {
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  t.after(() => secretKeyBytes.fill(0))
  return {key: {...publicJWKey, kid}, async sign(bytes) {
    const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid, b64: false, crit: ['b64']})).toString('base64url')
    const proof = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]), secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(proof).toString('base64url')
  }}
}

async function fixture(t) {
  const employer = await signer('employer-signing-key', t)
  const record = {...request, ...facts, state: 'approved', revision: 'rev-1',
    authorizationReference: 'urn:example:employment-approval', issuerKey: employer.key,
    legacyDocumentNumber: 'sensitive-test-value', active: false}
  let current = record
  let committed
  let signatureCount = 0
  const source = {
    async readAuthorizedReview() {return current},
    async signApprovedEmployment({attestation}) {
      signatureCount++
      return employer.sign(attestation)
    },
    async commitIfCurrent({artifact, approvalDigest}) {
      if (!current) return undefined
      committed ??= {...artifact, approvalDigest}
      return committed
    },
  }
  const service = () => gateway.createReviewedEmploymentIssuer(source, encode, crypto)
  return {employer, record, source, service, replace: next => {current = next}, signed: () => signatureCount}
}

test('issues the exact completed period from the approved record and reuses a committed proof', async t => {
  const {employer, signed, service} = await fixture(t)
  const issuer = service()
  const issued = await issuer.issue(request)
  assert.deepEqual(JSON.parse(Buffer.from(issued.attestation)),
    contract ? {profile: 'employment-attestation-v1', ...facts} : facts)
  assert.deepEqual(Object.keys(issued).sort(), ['attestation', 'qrParts', 'version'])
  assert.equal(issued.qrParts.length, 2)
  assert.equal(await issuer.issue({...request, holderKeyId: 'urn:example:other-wallet'}), undefined)
  assert.equal(await issuer.issue({...request, issuerReference: 'urn:example:other-employer'}), undefined)
  assert.equal(signed(), 1)
  const replay = await issuer.issue(request)
  assert.deepEqual(replay, issued)
  assert.equal(decodePostQuantumDetachedProofQr(replay.qrParts), decodePostQuantumDetachedProofQr(issued.qrParts))
  if (contract) {
    const statusAuthority = await signer('employment-status-authority', t)
    const scope = 'urn:example:employment-status'
    const now = Date.parse('2027-01-02T12:00:00Z')
    const statusBytes = contract.encodeEmploymentAttestationStatus(issued.version, {
      scope, issuerReference: facts.issuerReference, key: employer.key, status: 'active',
      revision: 1, issuedAt: now - 200, validUntil: now + 200,
    })
    const verified = await contract.verifyEmploymentHistory([
      {attestation: issued.attestation, qrParts: issued.qrParts,
        snapshot: {bytes: statusBytes, proof: await statusAuthority.sign(statusBytes)}},
    ], {
      subjectReference: request.subjectReference, selectedVersions: [issued.version],
      resolveTrust: async () => ({key: statusAuthority.key, scope, minimumRevision: 1, now, maxAgeMs: 300}),
    }, crypto)
    assert.equal(verified.status, 'verified')
    assert.equal(verified.entries[0].endDate, facts.endDate)
    assert.ok(!JSON.stringify(verified).includes(request.subjectReference))
    t.diagnostic('The packed shared employment verifier authenticated the exact gateway proof and status snapshot.')
  }
})

test('withholds invalid signatures and approvals changed during signing or commit', async t => {
  const {record, source, service, replace, employer} = await fixture(t)
  const outsider = await signer('unrelated-issuer-key', t)
  const initialSigned = source.signApprovedEmployment
  const initialCommit = source.commitIfCurrent
  let commits = 0
  source.commitIfCurrent = async input => {
    commits++
    return initialCommit(input)
  }
  source.signApprovedEmployment = ({attestation}) => outsider.sign(attestation)
  assert.equal(await service().issue(request), undefined)
  source.signApprovedEmployment = async input => {
    const proof = await initialSigned(input)
    replace({...record, endDate: '2023-01-03'})
    return proof
  }
  assert.equal(await service().issue(request), undefined)
  assert.equal(commits, 0)
  replace(record)
  source.signApprovedEmployment = initialSigned
  source.commitIfCurrent = async input => {
    const result = await initialCommit(input)
    replace(undefined)
    return result
  }
  assert.equal(await service().issue(request), undefined)
  replace(record)
  source.commitIfCurrent = async ({artifact, approvalDigest}) => ({
    ...artifact, approvalDigest, detachedProof: await employer.sign(encode({...facts, endDate: '2023-01-03'})),
  })
  assert.equal(await service().issue(request), undefined)
})
