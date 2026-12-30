// Flow contract:
// 1. Verify a Firebase login and file its enrolled session under the current protected assignment.
// 2. Construct a new portal/Gateway instance and resolve both browser session and admission without shared process state.
// 3. Withdraw and reapprove through the independent operator, then verify the original session stays denied.
// 4. End a newly enrolled session through the independent instance and reject its old admission.
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {createRequire} from 'node:module'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

async function readInIndependentProcess(config, cookie, admission) {
  const program = `
    import {createRequire} from 'node:module'
    import {text} from 'node:stream/consumers'
    const {moduleUrl,config,cookie,admission} = JSON.parse(await text(process.stdin))
    const loadGateway = createRequire(moduleUrl)
    const loadAdmin = createRequire(process.env.ANTIFRAUD_TEST_FIREBASE_ADMIN_ROOT+'/package.json')
    const {Firestore} = loadGateway('@google-cloud/firestore')
    const {initializeApp,deleteApp} = loadAdmin('firebase-admin/app')
    const {getAuth} = loadAdmin('firebase-admin/auth')
    const gateway = await import(moduleUrl)
    const firestore = new Firestore({projectId:config.projectId})
    const app = initializeApp({projectId:config.projectId})
    const keys = {encryptionKey:new Uint8Array(config.keys.encryptionKey),indexKey:new Uint8Array(config.keys.indexKey)}
    try {
      const assignments = gateway.createFirestoreFirebaseDocumentAssignments(firestore,config.prefix,keys,{
        async authorizeChange() {return false},
        async verifyAssignment(login) {return login.clientId === config.clientId},
      })
      const {portalSourceSessionAuthority} = gateway.createFirestoreFirebaseDocumentPortalSessions({
        ...config,firestore,keys,assignments,auth:getAuth(app),
      })
      const portalSourceSessions = gateway.createFirestoreDocumentPortalSourceSessions(
        firestore,config.prefix,keys,portalSourceSessionAuthority,
      )
      const session = await portalSourceSessions.resolveSession(cookie,config.clientId)
      const admitted = await portalSourceSessions.confirmAdmission(admission)
      process.stdout.write(JSON.stringify({resolved:session?.sessionReference ?? null,admitted}))
    } finally {
      await Promise.all([firestore.terminate(),deleteApp(app)])
    }
  `
  const child = spawn(process.execPath,['--input-type=module','-e',program],{stdio:['pipe','pipe','ignore']})
  const finished = new Promise((resolve,reject) => {
    let output = ''
    child.stdout.setEncoding('utf8').on('data',chunk=>{output += chunk})
    child.on('error',reject)
    child.on('close',code=>{
      if (code !== 0) reject(new Error('Independent Firebase document reader failed.'))
      else resolve(JSON.parse(output))
    })
  })
  child.stdin.end(JSON.stringify({
    config:{...config,keys:{encryptionKey:[...config.keys.encryptionKey],indexKey:[...config.keys.indexKey]}},
    moduleUrl:new URL('../dist/index.js',import.meta.url).href,cookie,admission,
  }))
  return await finished
}

test('recovers Firebase cookie and assignment-revision bindings after a process restart', {timeout:30000}, async t => {
  const emulator = process.env.FIREBASE_AUTH_EMULATOR_HOST
  assert.match(emulator ?? '',/^127\.0\.0\.1:[0-9]+$/u)
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '',/^127\.0\.0\.1:[0-9]+$/u)
  const loadAdmin = createRequire(process.env.ANTIFRAUD_TEST_FIREBASE_ADMIN_ROOT + '/package.json')
  const {initializeApp,deleteApp} = loadAdmin('firebase-admin/app')
  const {getAuth} = loadAdmin('firebase-admin/auth')
  const projectId = 'demo-gudi-auth'
  const prefix = 'test_durable_portal_' + randomUUID().replaceAll('-','') + '_'
  const keys = {encryptionKey:randomBytes(32),indexKey:randomBytes(32)}
  const firstDb = new Firestore({projectId})
  const secondDb = new Firestore({projectId})
  const firstApp = initializeApp({projectId},randomUUID())
  const secondApp = initializeApp({projectId},randomUUID())
  t.after(async () => {await Promise.all([firstDb.terminate(),secondDb.terminate(),deleteApp(firstApp),deleteApp(secondApp)])})
  const email = randomUUID()+'@example.invalid'
  const password = randomUUID()
  async function login(action) {
    const response = await fetch('http://'+emulator+'/identitytoolkit.googleapis.com/v1/accounts:'+action+'?key=test',{
      method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email,password,returnSecureToken:true}),
    })
    assert.equal(response.status,200)
    return response.json()
  }
  const {localId:uid,idToken} = await login('signUp')
  const clientId = 'document-professional'
  const portalOrigin = 'http://127.0.0.1:48980'
  const config = {projectId,clientId,portalOrigin,provider:'password',cookieName:'__Host-antifraud-documents',
    allowLocalEmulator:true,sessionLifetimeSeconds:300,prefix,keys}
  const authority = {
    async authorizeChange(input) {return input.login.uid === uid && input.login.clientId === clientId},
    async verifyAssignment(input) {return input.uid === uid && input.clientId === clientId},
  }
  const operator = gateway.createFirestoreFirebaseDocumentAssignments(secondDb,prefix,keys,authority)
  const open = (db, app) => gateway.createFirestoreFirebaseDocumentPortalSessions({
    ...config,firestore:db,auth:getAuth(app),
    assignments:gateway.createFirestoreFirebaseDocumentAssignments(db,prefix,keys,authority),
  })
  const first = open(firstDb,firstApp)
  const second = open(secondDb,secondApp)
  const identity = {tenantId:'tenant:demo',organizationReference:'org:demo',employeeReference:'employee:demo',assignmentReference:'assignment:demo'}
  const approval = {login:{projectId,clientId,uid},assignment:{subject:'employee:demo',scopes:['document:read-own'],
    identity,expiresAt:Math.floor(Date.now()/1000)+600},expectedRevision:null,decisionReference:'decision:approve'}
  const exchange = token => first.exchangeDocumentPortalSession(new Request(portalOrigin+'/api/documents/session',{
    method:'POST',headers:{origin:portalOrigin,authorization:'Bearer '+token},
  }))
  assert.equal((await exchange(idToken)).status,403)
  const revision = await operator.change(approval)
  assert.ok(revision)
  const response = await exchange(idToken)
  assert.equal(response.status,204)
  const cookie = response.headers.get('set-cookie').split(';')[0]
  const resolved = await second.portalSourceSessions.resolveSession(cookie,clientId)
  assert.ok(resolved)
  assert.equal(await second.portalSourceSessions.resolveSession(cookie,'other-client'),undefined)
  const binding = {issuer:'https://issuer.example.invalid',subject:resolved.subject,clientId,tokenId:randomUUID()}
  const admission = {binding,identity,expiresAt:resolved.expiresAt,sessionReference:resolved.sessionReference}
  assert.equal(await second.portalSourceSessions.confirmAdmission(admission),true)
  assert.deepEqual(await readInIndependentProcess(config,cookie,admission),{resolved:resolved.sessionReference,admitted:true})
  const withdrawn = await operator.change({...approval,assignment:null,expectedRevision:revision,decisionReference:'decision:withdraw'})
  assert.ok(withdrawn)
  assert.equal(await second.portalSourceSessions.confirmAdmission(admission),false)
  assert.deepEqual(await readInIndependentProcess(config,cookie,admission),{resolved:null,admitted:false})
  const restored = await operator.change({...approval,expectedRevision:withdrawn,decisionReference:'decision:restore'})
  assert.ok(restored)
  assert.equal(await second.portalSourceSessions.resolveSession(cookie,clientId),undefined)
  assert.equal(await second.portalSourceSessions.confirmAdmission(admission),false)

  // A new Firebase sign-in after the original cookie's issue second yields a fresh signed cookie.
  await new Promise(resolve=>setTimeout(resolve,1100))
  const newResponse = await exchange((await login('signInWithPassword')).idToken)
  assert.equal(newResponse.status,204)
  const newCookie = newResponse.headers.get('set-cookie').split(';')[0]
  const newSession = await second.portalSourceSessions.resolveSession(newCookie,clientId)
  assert.ok(newSession && newSession.sessionReference !== resolved.sessionReference)
  const newAdmission = {...admission,sessionReference:newSession.sessionReference,expiresAt:newSession.expiresAt}
  assert.equal(await first.portalSourceSessions.confirmAdmission(newAdmission),true)
  assert.equal((await second.endDocumentPortalSession(new Request(portalOrigin+'/api/documents/session/end',{
    method:'POST',headers:{origin:portalOrigin,cookie:newCookie},
  }))).status,204)
  assert.equal(await first.portalSourceSessions.confirmAdmission(newAdmission),false)
})
