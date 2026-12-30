// Flow contract: exchange a recent, revocation-checked Firebase ID token for an HttpOnly portal cookie only for the configured origin, provider and approved document assignment. Bind the returned cookie to its exact enrollment. Reject cross-origin requests before touching Firebase, refuse a different project or a non-recent login, and release no cookie when enrollment is withheld or changes.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import * as gateway from '../dist/index.js'

const now = 1_800_000_000
const projectId = 'demo-document-exchange'
const origin = 'https://documents.example.invalid'
const clientId = 'test-professional'
const cookieName = '__Host-antifraud-documents'
const idToken = 'id.claims.signature'
const cookie = 'cookie.claims.signature'
const firebase = {sign_in_provider:'google.com',tenant:'tenant:firebase'}
const account = {uid:'firebase-uid', sub:'firebase-uid', aud:projectId, auth_time:now-10,
  iat:now-5, exp:now+600, firebase}
const assignment = {subject:'employee:approved', sessionReference:'session:approved'}

function setup() {
  const calls = []
  const state = {claims:account, approved:assignment, enrolled:true, assignment}
  const handler = gateway.createFirebaseDocumentPortalSessionExchange({
    projectId, tenantId:firebase.tenant, clientId, portalOrigin:origin, cookieName, provider:'google.com',
    sessionLifetimeSeconds:300, now:() => now, auth:{
      async verifyIdToken(value,revoked) {
        calls.push(['verify-id',value,revoked])
        return {...state.claims,iss:'https://securetoken.google.com/'+projectId}
      },
      async createSessionCookie(value, options) {calls.push(['mint',value,options]); return cookie},
      async verifySessionCookie(value,revoked) {
        calls.push(['verify-cookie',value,revoked])
        return {...account,iss:'https://session.firebase.google.com/'+projectId,iat:now,exp:now+300}
      },
      async getUser() {return {uid:account.uid,disabled:false}},
    },
    async authorizeLogin(input) {
      calls.push(['authorize',input.uid])
      return state.approved
    },
    async admitLogin(input, binding) {
      calls.push(['admit',input.cookieFingerprint,binding])
      return state.enrolled
    },
    async resolveEnrolledLogin() {return state.assignment},
  })
  return {handler,calls,state}
}
const request = (requestOrigin=origin, method='POST', token=idToken) => new Request(origin+'/api/documents/session',{
  method,headers:{origin:requestOrigin,...(token ? {Authorization:'Bearer '+token} : {})},
})

test('ends only the enrolled browser session before clearing its cookie', async () => {
  let revoked = []
  let storageAvailable = true
  const end = gateway.createFirebaseDocumentPortalSessionEnd({
    projectId, tenantId:firebase.tenant, clientId, portalOrigin:origin, cookieName, now:() => now,
    auth:{
      async verifySessionCookie(value, checkAccountWideRevocation) {
        assert.equal(value,cookie)
        assert.equal(checkAccountWideRevocation,false)
        return {...account,iss:'https://session.firebase.google.com/'+projectId}
      },
      async getUser() {throw new Error('Logout never changes the Firebase account')},
    },
    async resolveEnrolledLogin(lookup) {
      assert.equal(lookup.cookieFingerprint,createHash('sha256').update(cookie).digest('base64url'))
      if (!storageAvailable) throw new Error('private storage failure')
      return assignment
    },
    async endSession(client, session) {revoked.push([client,session]); return true},
  })
  const call = (value=cookieName+'='+cookie, requestOrigin=origin) => end(new Request(origin+'/api/documents/session/end',{
    method:'POST',headers:{origin:requestOrigin,cookie:value},
  }))
  assert.equal((await call(undefined,'https://foreign.example.invalid')).status,403)
  assert.equal((await call(cookieName+'='+cookie+'; '+cookieName+'='+cookie)).status,403)
  assert.deepEqual(revoked,[])
  storageAvailable = false
  const failed = await call()
  assert.equal(failed.status,503)
  assert.equal(failed.headers.has('set-cookie'),false)
  storageAvailable = true
  const response = await call()
  assert.equal(response.status,204)
  assert.equal(response.headers.get('set-cookie'),cookieName+'=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0')
  assert.deepEqual(revoked,[[clientId,assignment]])
  revoked = []
  assert.equal((await call('')).status,204)
  assert.deepEqual(revoked,[])
})

test('only the exact verified and enrolled browser session receives a host-only cookie', async () => {
  const {handler,calls} = setup()
  assert.equal((await handler(request('https://foreign.example.invalid'))).status,403)
  assert.equal((await handler(request(origin,'GET'))).status,405)
  assert.equal((await handler(request(origin,'POST',''))).status,401)
  assert.deepEqual(calls,[])
  const response = await handler(request())
  assert.equal(response.status,204)
  assert.equal(response.headers.get('cache-control'),'no-store')
  assert.equal(response.headers.get('set-cookie'),cookieName+'='+cookie+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300')
  assert.deepEqual(calls.filter(([action])=>action!=='authorize'),[
    ['verify-id',idToken,true],['mint',idToken,{expiresIn:300000}],['verify-cookie',cookie,true],
    ['admit',createHash('sha256').update(cookie).digest('base64url'),assignment],
  ])
})

test('does not set the cookie for a stale login, an unapproved assignment or failed readback', async () => {
  const {handler,calls,state} = setup()
  state.claims = {...account, auth_time:now-301}
  assert.equal((await handler(request())).status,401)
  state.claims = {...account,aud:'wrong-project'}
  assert.equal((await handler(request())).status,401)
  state.claims = account
  state.approved = undefined
  assert.equal((await handler(request())).status,403)
  state.approved = {...assignment, expiresAt:now}
  assert.equal((await handler(request())).status,403)
  assert.ok(calls.every(([action])=>action!=='mint'))
  state.approved = assignment
  state.enrolled = false
  const withheld = await handler(request())
  assert.equal(withheld.status,403)
  assert.equal(withheld.headers.has('set-cookie'),false)
  state.enrolled = true
  state.assignment = {...assignment,sessionReference:'replaced'}
  const replaced = await handler(request())
  assert.equal(replaced.status,403)
  assert.equal(replaced.headers.has('set-cookie'),false)
})
