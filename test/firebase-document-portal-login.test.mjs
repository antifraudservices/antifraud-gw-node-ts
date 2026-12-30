// Flow contract: verify the exact Firebase session cookie with revocation checking, bind the approved portal client/project/tenant and resolve the protected login by an opaque reference. Reject malformed and ambiguous cookies, a foreign project or tenant, and expired or disabled identities. Recheck issued sessions by Firebase UID and authentication time without retaining a cookie.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import * as gateway from '../dist/index.js'

const projectId = 'demo-document-login'
const issuer = 'https://session.firebase.google.com/' + projectId
const clientId = 'legal-organization-portal'
const cookieName = '__Host-antifraud-documents'
const cookie = 'header.claim.signature'
const now = 1_800_000_000
const claims = {aud:projectId, iss:issuer, sub:'verified-employee', uid:'verified-employee',
  auth_time:now-50, iat:now-40, exp:now+300, firebase:{tenant:'document-orgs'}}
const user = {uid:claims.uid, disabled:false, tokensValidAfterTime:new Date((now-60)*1000).toUTCString()}
const login = {subject:'source-employee', sessionReference:'session:protected'}

test('uses Admin cookie verification and the exact document login binding', async () => {
  const fingerprints = []
  const checked = []
  const verifier = gateway.createFirebaseDocumentPortalLogin({
    projectId, tenantId:'document-orgs', clientId, cookieName, now:() => now,
    auth:{
      async verifySessionCookie(value, revoked) {checked.push([value,revoked]); return claims},
      async getUser() {return user},
    },
    async resolveEnrolledLogin(input) {fingerprints.push(input); return login},
  })
  for (const invalid of [
    ['unrelated=ignored',clientId], [cookieName+'='+cookie+'; '+cookieName+'='+cookie,clientId],
    [cookieName+'='+cookie,'different-client'], [cookieName+'=not-a-session',clientId],
  ]) assert.equal(await verifier.verifyBrowserSession(...invalid), undefined)
  assert.deepEqual(checked, [])
  assert.deepEqual(await verifier.verifyBrowserSession('unrelated=ignored; '+cookieName+'='+cookie,clientId),
    {...login,expiresAt:claims.exp})
  assert.deepEqual(checked, [[cookie,true]])
  assert.deepEqual(fingerprints, [{uid:claims.uid, projectId, tenantId:'document-orgs', clientId,
    authenticatedAt:claims.auth_time, expiresAt:claims.exp,
    cookieFingerprint:createHash('sha256').update(cookie).digest('base64url')}])
})

test('rejects invalid Firebase account scopes and rechecks account withdrawal after issuance', async () => {
  let returned = claims
  let currentUser = user
  let approvals = 0
  const verifier = gateway.createFirebaseDocumentPortalLogin({projectId, tenantId:'document-orgs', clientId, cookieName,
    now:() => now, auth:{
      async verifySessionCookie() {if (!returned) throw Error('Revoked account'); return returned},
      async getUser(uid) {assert.equal(uid,claims.uid); return currentUser},
    }, async resolveEnrolledLogin() {approvals++; return login},
  })
  for (const invalid of [
    undefined, {...claims,aud:'other-project'}, {...claims,iss:'https://securetoken.google.com/'+projectId},
    {...claims,firebase:{tenant:'other-tenant'}}, {...claims,firebase:{}},
    {...claims,exp:now}, {...claims,sub:'other-employee'}, {...claims,auth_time:now+1},
  ]) {
    returned = invalid
    assert.equal(await verifier.verifyBrowserSession(cookieName+'='+cookie,clientId), undefined)
  }
  assert.equal(approvals,0)
  const admitted = {uid:claims.uid, projectId, tenantId:'document-orgs', clientId,
    authenticatedAt:claims.auth_time, expiresAt:claims.exp}
  assert.equal(await verifier.isCurrentLogin(admitted),true)
  currentUser = {...user,disabled:true}
  assert.equal(await verifier.isCurrentLogin(admitted),false)
  currentUser = {...user,tokensValidAfterTime:new Date((now-10)*1000).toUTCString()}
  assert.equal(await verifier.isCurrentLogin(admitted),false)
})
