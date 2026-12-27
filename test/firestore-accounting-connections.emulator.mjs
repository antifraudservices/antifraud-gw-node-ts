// Flow contract: an authoritative enrollment approves one accounting organization, role and installation.
// Independent connected Gateways reopen the protected approval and apply it to a previously issued token.
// A wrong organization, changed role, reduced workload permission or revoked connection never broadens access.
// A revoked reference cannot be assigned to another installation or reused to revive a previously issued grant.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {createFirestoreAccountingConnections, createFirestoreDocumentAccessAdmissions} from '../dist/index.js'

const organization = {tenantId: 'tenant:synthetic-accounting', organizationReference: 'org:synthetic-accounting'}
const employee = {...organization, employeeReference: 'employee:accountant', assignmentReference: 'assignment:accounting',
  roleReference: 'role:bookkeeper', installationReference: 'installation:accounting'}
const workload = {...organization, principalType: 'workload', assignmentReference: 'assignment:service',
  serviceReference: 'service:invoice-sync', installationReference: 'installation:invoice-sync', purpose: 'invoice-accounting',
  sourceTenantId: 'tenant:buyer', sourceOrganizationReference: 'org:buyer', operations: ['discover', 'verify', 'download']}
const employeeReference = 'connection:accounting'
const workloadReference = 'connection:invoice-sync'

test('durably binds current organization authority and withdraws issued accounting access by connection', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const clients = [new Firestore({projectId}), new Firestore({projectId})]
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const prefix = 'antifraud_accounting_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const now = Math.floor(Date.now() / 1000)
  let liveOrganization = organization
  let employeeAssignment = employee
  let workloadAssignment = workload
  let beforeRead
  const approvedReferences = new Map([[employeeReference, employee], [workloadReference, workload]])
  const authority = {
    async authorizeApproval(reference, decision, recipient) {
      return decision === 'approval:' + reference && approvedReferences.get(reference)?.installationReference === recipient.installationReference
    },
    async authorizeWithdrawal(reference, decision, owner) {
      return decision === 'withdrawal:' + reference && owner.organizationReference === organization.organizationReference
    },
    async resolveVerifiedOrganization() {return liveOrganization},
    async resolveAssignment(identity) {
      await beforeRead?.()
      return identity.principalType === 'workload' ? workloadAssignment : employeeAssignment
    },
  }
  const writer = createFirestoreAccountingConnections(clients[0], prefix, keys, authority)
  const reader = createFirestoreAccountingConnections(clients[1], prefix, keys, authority)
  const approve = (reference, recipient) => writer.approve({reference, recipient, approvalReference: 'approval:' + reference})
  const withdraw = (reference, owner = organization) => writer.withdraw({reference, owner, withdrawalReference: 'withdrawal:' + reference})
  assert.equal(await approve(employeeReference, {...employee, installationReference: 'installation:unapproved'}), false)
  liveOrganization = {...organization, tenantId: 'tenant:other'}
  assert.equal(await approve(employeeReference, employee), false)
  liveOrganization = organization
  assert.deepEqual(await Promise.all([approve(employeeReference, employee), approve(employeeReference, employee)]), [true, true])
  assert.equal(await approve(workloadReference, workload), true)
  assert.deepEqual(await reader.resolve(employeeReference), employee)

  const admissions = createFirestoreDocumentAccessAdmissions(clients[1], prefix, keys, {
    resolveSourceAssignment: async () => undefined, resolveDisclosureRecipient: reader.resolve, now: () => now,
  })
  const employeeToken = {issuer: 'https://issuer.example.invalid', subject: 'employee:accountant',
    clientId: 'client:accounting', tokenId: 'token:enrolled-accountant'}
  const workloadToken = {...employeeToken, subject: workload.serviceReference, tokenId: 'token:enrolled-workload'}
  assert.equal(await admissions.admitRecipient({binding: employeeToken, identity: employee,
    connectionReference: employeeReference, expiresAt: now + 60}), true)
  assert.equal(await admissions.admitWorkload({binding: workloadToken, identity: workload,
    connectionReference: workloadReference, expiresAt: now + 60}), true)
  assert.deepEqual(await admissions.resolveRecipient(employeeToken), employee)
  employeeAssignment = {...employee, roleReference: 'role:other'}
  assert.equal(await admissions.resolveRecipient(employeeToken), undefined)
  employeeAssignment = employee
  workloadAssignment = {...workload, operations: ['discover', 'download']}
  assert.deepEqual((await admissions.resolveWorkload(workloadToken)).operations, ['discover', 'download'])
  liveOrganization = undefined
  assert.equal(await admissions.resolveWorkload(workloadToken), undefined)
  liveOrganization = organization

  assert.equal(await withdraw(employeeReference, {...organization, tenantId: 'tenant:other'}), false)
  const entered = Promise.withResolvers()
  const resume = Promise.withResolvers()
  beforeRead = async () => {entered.resolve(); await resume.promise}
  const pending = admissions.resolveRecipient(employeeToken)
  await entered.promise
  assert.equal(await withdraw(employeeReference), true)
  resume.resolve()
  assert.equal(await pending, undefined)
  beforeRead = undefined
  assert.equal(await withdraw(employeeReference), true)
  assert.equal(await approve(employeeReference, employee), false)
  assert.equal(await admissions.resolveRecipient(employeeToken), undefined)
  assert.deepEqual((await admissions.resolveWorkload(workloadToken)).operations, ['discover', 'download'])

  const rows = await clients[1].collection(prefix + 'accounting_connections').get()
  assert.equal(rows.size, 2)
  for (const row of rows.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
    for (const value of [employeeReference, workloadReference, organization.organizationReference, employeeToken.tokenId]) {
      assert.equal(JSON.stringify(row.data()).includes(value), false)
    }
  }
})
