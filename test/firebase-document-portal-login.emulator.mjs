// Flow contract: exchange a verified Firebase ID token only after a protected enrollment decision. Verify the portal cookie and two admitted document sessions against that exact assignment revision. End one session and prove the other stays active. Withdraw and restore the assignment from a separate Firestore client and deny prior admissions. Disable the Firebase account and deny its old cookie.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {createRequire} from 'node:module'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {createFirebaseDocumentPortalLogin, createFirebaseDocumentPortalSessionEnd, createFirebaseDocumentPortalSessionExchange,
  createFirestoreDocumentPortalSourceSessions, createFirestoreFirebaseDocumentAssignments} from '../dist/index.js'

test('verifies a Firebase Admin session cookie and withholds it after account disablement', {timeout:30_000}, async t => {
  const provider = process.env.FIREBASE_AUTH_EMULATOR_HOST ?? ''
  assert.match(provider,/^127\.0\.0\.1:[0-9]+$/u)
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '',/^127\.0\.0\.1:[0-9]+$/u)
  const packageRoot = process.env.ANTIFRAUD_TEST_FIREBASE_ADMIN_ROOT
  assert.ok(packageRoot?.startsWith('/'))
  const loadAdmin = createRequire(packageRoot + '/package.json')
  const {deleteApp, initializeApp} = loadAdmin('firebase-admin/app')
  const {getAuth} = loadAdmin('firebase-admin/auth')
  const projectId = 'demo-gudi-auth'
  const clientId = 'test-antifraud-professional'
  const cookieName = '__Host-antifraud-documents'
  const app = initializeApp({projectId}, 'document-login-' + randomUUID())
  const auth = getAuth(app)
  t.after(() => deleteApp(app))

  const created = await fetch('http://' + provider + '/identitytoolkit.googleapis.com/v1/accounts:signUp?key=test', {
    method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify({
      email:randomUUID() + '@example.invalid', password:randomUUID(), returnSecureToken:true,
    }),
  })
  assert.equal(created.status,200)
  const {idToken, localId:uid} = await created.json()
  const approval = {subject:'approved-employee', sessionReference:'protected-session'}
  const otherApproval = {...approval, sessionReference:'other-document-session'}
  let approvalInput
  assert.throws(() => createFirebaseDocumentPortalLogin({
    projectId, clientId, cookieName, auth, resolveEnrolledLogin:async () => approval,
  }), /configuration/u)
  const configuration = {
    projectId, clientId, cookieName, auth, allowLocalEmulator:true,
    async resolveEnrolledLogin(input) {
      if (input.uid === uid && input.cookieFingerprint === approvalInput?.cookieFingerprint) return approval
    },
  }
  const adapter = createFirebaseDocumentPortalLogin(configuration)
  const firestore = new Firestore({projectId})
  t.after(() => firestore.terminate())
  const identity = {tenantId:'tenant:synthetic', organizationReference:'org:synthetic',
    employeeReference:'employee:synthetic', assignmentReference:'assignment:synthetic'}
  const writer = new Firestore({projectId})
  t.after(() => writer.terminate())
  const assignmentPrefix = 'assignment_fixture_' + randomUUID().replaceAll('-','') + '_'
  const assignmentKeys = {encryptionKey:randomBytes(32), indexKey:randomBytes(32)}
  const enrollmentAuthority = {
    async authorizeChange(command) {return command.login.uid === uid && command.login.clientId === clientId},
    async verifyAssignment(login, assignment) {
      return login.uid === uid && assignment.subject === approval.subject
        && assignment.identity.assignmentReference === identity.assignmentReference
    },
  }
  const operator = createFirestoreFirebaseDocumentAssignments(writer, assignmentPrefix, assignmentKeys, enrollmentAuthority)
  const directory = createFirestoreFirebaseDocumentAssignments(firestore, assignmentPrefix, assignmentKeys, enrollmentAuthority)
  const login = {projectId,clientId,uid}
  const assignment = {subject:approval.subject,identity,scopes:['document:read-own'],
    expiresAt:Math.floor(Date.now()/1000)+600}
  const approve = {login, assignment, expectedRevision:null, decisionReference:'decision:approved'}
  let sessionAssignment
  const registry = createFirestoreDocumentPortalSourceSessions(firestore,
    'auth_fixture_' + randomUUID().replaceAll('-','') + '_', {encryptionKey:randomBytes(32), indexKey:randomBytes(32)}, {
      verifyBrowserSession:adapter.verifyBrowserSession, authorizeWithdrawal:async () => false,
      async authorizeSession(session) {
        return session.clientId === clientId && session.subject === approval.subject
          && [approval.sessionReference, otherApproval.sessionReference].includes(session.sessionReference)
          && await adapter.isCurrentLogin(approvalInput)
          && !!sessionAssignment && sessionAssignment.revision === (await directory.resolve(approvalInput))?.revision
      },
    })
  const portalOrigin = 'http://127.0.0.1:48980'
  const exchange = createFirebaseDocumentPortalSessionExchange({...configuration, portalOrigin, provider:'password',
    sessionLifetimeSeconds:300,
    async authorizeLogin(input) {
      sessionAssignment = await directory.resolve(input)
      if (sessionAssignment) return {...approval,expiresAt:sessionAssignment.expiresAt}
    },
    async admitLogin(input, binding) {
      approvalInput = input
      return registry.admit({...binding, clientId, identity:sessionAssignment.identity,
        scopes:sessionAssignment.scopes, expiresAt:Math.min(input.expiresAt,sessionAssignment.expiresAt)})
    },
  })
  const request = () => new Request(portalOrigin+'/api/documents/session',{
    method:'POST',headers:{origin:portalOrigin,Authorization:'Bearer '+idToken},
  })
  const denied = await exchange(request())
  assert.equal(denied.status,403)
  assert.equal(denied.headers.has('set-cookie'),false)
  const enrolledRevision = await operator.change(approve)
  assert.ok(enrolledRevision)
  const issued = await exchange(request())
  assert.equal(issued.status,204)
  const cookiePair = issued.headers.get('set-cookie').split(';')[0]
  const cookie = cookiePair.slice(cookieName.length+1)
  assert.equal(approvalInput.cookieFingerprint,createHash('sha256').update(cookie).digest('base64url'))
  assert.equal(await adapter.verifyBrowserSession(cookieName+'='+idToken,clientId),undefined)
  assert.equal(await adapter.verifyBrowserSession(cookiePair,'other-client'),undefined)
  const resolved = await adapter.verifyBrowserSession(cookiePair,clientId)
  assert.deepEqual(resolved,{...approval, expiresAt:approvalInput.expiresAt})
  assert.equal(await adapter.isCurrentLogin(approvalInput),true)
  assert.equal((await registry.resolveSession(cookieName+'='+cookie,clientId)).expiresAt,resolved.expiresAt)
  const admission = {binding:{issuer:'https://document-issuer.example.invalid', subject:approval.subject, clientId, tokenId:'protected-token'},
    identity, expiresAt:resolved.expiresAt, sessionReference:approval.sessionReference}
  assert.equal(await registry.confirmAdmission(admission),true)
  assert.equal(await registry.admit({...otherApproval, clientId, identity, scopes:['document:read-own'],
    expiresAt:resolved.expiresAt}),true)
  const otherAdmission = {...admission, sessionReference:otherApproval.sessionReference}
  assert.equal(await registry.confirmAdmission(otherAdmission),true)

  const end = createFirebaseDocumentPortalSessionEnd({...configuration, portalOrigin, endSession:registry.endSession})
  const endRequest = () => new Request(portalOrigin+'/api/documents/session/end',{
    method:'POST',headers:{origin:portalOrigin,cookie:cookiePair},
  })
  const ended = await end(endRequest())
  assert.equal(ended.status,204)
  assert.match(ended.headers.get('set-cookie'),/Max-Age=0$/u)
  assert.equal((await end(endRequest())).status,204)
  assert.equal(await adapter.isCurrentLogin(approvalInput),true)
  assert.equal(await registry.resolveSession(cookiePair,clientId),undefined)
  assert.equal(await registry.confirmAdmission(admission),false)
  assert.equal(await registry.confirmAdmission(otherAdmission),true)

  const withdrawn = await operator.change({...approve, assignment:null, expectedRevision:enrolledRevision,
    decisionReference:'decision:withdrawn'})
  assert.ok(withdrawn)
  assert.equal(await adapter.isCurrentLogin(approvalInput),true)
  assert.equal(await registry.confirmAdmission(otherAdmission),false)
  const restored = await operator.change({...approve, expectedRevision:withdrawn, decisionReference:'decision:restored'})
  assert.ok(restored && restored !== enrolledRevision)
  assert.equal(await registry.confirmAdmission(otherAdmission),false)

  await auth.updateUser(uid,{disabled:true})
  assert.equal(await adapter.verifyBrowserSession(cookieName+'='+cookie,clientId),undefined)
  assert.equal(await adapter.isCurrentLogin(approvalInput),false)
  assert.equal(await registry.resolveSession(cookieName+'='+cookie,clientId),undefined)
  assert.equal(await registry.confirmAdmission(admission),false)
  assert.equal(await registry.confirmAdmission(otherAdmission),false)
})
