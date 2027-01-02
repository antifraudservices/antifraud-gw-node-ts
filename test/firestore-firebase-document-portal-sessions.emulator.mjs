// Flow contract:
// 1. Verify a Firebase login and file its enrolled session under the current protected assignment.
// 2. Construct a new portal/Gateway instance and resolve both browser session and admission without shared process state.
// 3. Withdraw and reapprove through the independent operator, then verify the original session stays denied.
// 4. End a newly enrolled session through the independent instance and reject its old admission.
// 5. With PostgreSQL or a named Firestore database, each portal uses the SOS Vault for cookie bindings and sessions. A new process
// reads the same Vault, an independent host remains isolated and the superseded direct collections stay empty.
// Session start and end cross each Next BFF's normal server handler before the Vault-backed authority.
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {createRequire} from 'node:module'
import {mkdtemp, writeFile, rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {isAbsolute, join} from 'node:path'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

async function readInIndependentProcess(config, cookie, admission) {
  const program = `
    import {createRequire} from 'node:module'
    import {text} from 'node:stream/consumers'
    import {pathToFileURL} from 'node:url'
    const {moduleUrl,config,cookie,admission} = JSON.parse(await text(process.stdin))
    const loadGateway = createRequire(moduleUrl)
    const loadAdmin = createRequire(process.env.ANTIFRAUD_TEST_FIREBASE_ADMIN_ROOT+'/package.json')
    const {Firestore} = loadGateway('@google-cloud/firestore')
    const {initializeApp,deleteApp} = loadAdmin('firebase-admin/app')
    const {getAuth} = loadAdmin('firebase-admin/auth')
    const gateway = await import(moduleUrl)
    const firestore = new Firestore({projectId:config.projectId,databaseId:config.databaseId})
    const app = initializeApp({projectId:config.projectId})
    const keys = {encryptionKey:new Uint8Array(config.keys.encryptionKey),indexKey:new Uint8Array(config.keys.indexKey)}
    let connection
    try {
      if (config.databaseId) {
        const {openPortalVault} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_PORTAL_VAULT_MODULE).href)
        connection = {repository:openPortalVault(firestore,config.vaultScope)}
      } else if (config.vaultScope) {
        const {openVault} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE).href)
        connection = await openVault(process.env.ANTIFRAUD_TEST_POSTGRES_URL,config.vaultScope,config.schema)
      }
      const assignments = gateway.createFirestoreFirebaseDocumentAssignments(firestore,config.prefix,keys,{
        async authorizeChange() {return false},
        async verifyAssignment(login) {return login.clientId === config.clientId},
      })
      const settings = {...config,keys,assignments,auth:getAuth(app)}
      const {portalSourceSessionAuthority} = connection
        ? gateway.createVaultFirebaseDocumentPortalSessions({...settings,vault:connection.repository})
        : gateway.createFirestoreFirebaseDocumentPortalSessions({...settings,firestore})
      const portalSourceSessions = connection
        ? gateway.createVaultDocumentPortalSourceSessions(connection.repository,config.vaultScope,keys,portalSourceSessionAuthority)
        : gateway.createFirestoreDocumentPortalSourceSessions(firestore,config.prefix,keys,portalSourceSessionAuthority)
      const session = await portalSourceSessions.resolveSession(cookie,config.clientId)
      const admitted = await portalSourceSessions.confirmAdmission(admission)
      process.stdout.write(JSON.stringify({resolved:session?.sessionReference ?? null,admitted}))
    } finally {
      await Promise.all([firestore.terminate(),deleteApp(app),connection?.close?.()])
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

const fixturePath = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE
const hostedFixture = process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_PORTAL_VAULT_MODULE
assert.ok(!(fixturePath && hostedFixture), 'Select one Firebase session Vault adapter per run.')
const profiles = fixturePath || hostedFixture ? ['personal','professional'] : ['professional']
profiles.forEach(profile => test('recovers the '+profile+' Firebase cookie and assignment-revision bindings after a process restart', {timeout:30000}, async t => {
  const emulator = process.env.FIREBASE_AUTH_EMULATOR_HOST
  assert.match(emulator ?? '',/^127\.0\.0\.1:[0-9]+$/u)
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '',/^127\.0\.0\.1:[0-9]+$/u)
  const loadAdmin = createRequire(process.env.ANTIFRAUD_TEST_FIREBASE_ADMIN_ROOT + '/package.json')
  const {initializeApp,deleteApp} = loadAdmin('firebase-admin/app')
  const {getAuth} = loadAdmin('firebase-admin/auth')
  const projectId = 'demo-gudi-auth'
  const databaseId = hostedFixture ? profile + '-documents' : undefined
  const prefix = 'test_durable_portal_' + randomUUID().replaceAll('-','') + '_'
  const keys = {encryptionKey:randomBytes(32),indexKey:randomBytes(32)}
  const firstDb = new Firestore({projectId,databaseId})
  const secondDb = new Firestore({projectId,databaseId})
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
  const clientId = 'document-'+profile
  const portalOrigin = 'http://127.0.0.1:48980'
  const config = {projectId,clientId,portalOrigin,provider:'password',cookieName:'__Host-antifraud-documents',
    allowLocalEmulator:true,sessionLifetimeSeconds:300,prefix,keys,databaseId}
  const authority = {
    async authorizeChange(input) {return input.login.uid === uid && input.login.clientId === clientId},
    async verifyAssignment(input) {return input.uid === uid && input.clientId === clientId},
  }
  const operator = gateway.createFirestoreFirebaseDocumentAssignments(secondDb,prefix,keys,authority)
  let connectVault
  const connections = []
  if (fixturePath) {
    assert.ok(isAbsolute(fixturePath))
    const databaseUrl = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
    assert.equal(databaseUrl.hostname,'127.0.0.1')
    assert.equal(databaseUrl.protocol,'postgresql:')
    const {openVault} = await import(pathToFileURL(fixturePath).href)
    config.vaultScope = 'dev_test_document-'+profile
    config.schema = 'portal_session_'+randomUUID().replaceAll('-','')
    connectVault = async (_db, scope) => {
      const connection = await openVault(databaseUrl.href,scope,config.schema)
      connections.push(connection)
      return connection.repository
    }
    t.after(() => Promise.all(connections.map(connection => connection.close())))
  } else if (hostedFixture) {
    assert.ok(isAbsolute(hostedFixture))
    const {openPortalVault} = await import(pathToFileURL(hostedFixture).href)
    config.vaultScope = 'dev_test_document-'+profile+'-'+randomUUID().slice(0,8)
    connectVault = async (db, scope) => {
      const repository = openPortalVault(db,scope)
      connections.push({repository})
      return repository
    }
  }
  const open = async (db, app, vaultScope = config.vaultScope) => {
    const settings = {...config,auth:getAuth(app),
      assignments:gateway.createFirestoreFirebaseDocumentAssignments(db,prefix,keys,authority)}
    return connectVault
      ? gateway.createVaultFirebaseDocumentPortalSessions({...settings,vaultScope,vault:await connectVault(db,vaultScope)})
      : gateway.createFirestoreFirebaseDocumentPortalSessions({...settings,firestore:db})
  }
  const first = await open(firstDb,firstApp)
  const second = await open(secondDb,secondApp)
  const identity = {tenantId:'tenant:demo',organizationReference:'org:demo',employeeReference:'employee:demo',assignmentReference:'assignment:demo'}
  const approval = {login:{projectId,clientId,uid},assignment:{subject:'employee:demo',scopes:['document:read-own'],
    identity,expiresAt:Math.floor(Date.now()/1000)+600},expectedRevision:null,decisionReference:'decision:approve'}
  let handleSession = (request, action) => action === 'start'
    ? first.exchangeDocumentPortalSession(request) : second.endDocumentPortalSession(request)
  if (connectVault) {
    const portalsRoot = process.env.ANTIFRAUD_TEST_DOCUMENT_PORTALS_ROOT
    assert.ok(isAbsolute(portalsRoot ?? ''))
    const portal = profile === 'personal' ? 'antifraud-personal-next' : 'antifraud-professional-nextjs'
    const entry = join(portalsRoot,portal,'src/server/document-session.ts')
    const bff = await import(pathToFileURL(entry).href)
    const directory = await mkdtemp(join(tmpdir(),'antifraud-session-authority-'))
    const modulePath = join(directory,'authority.cjs')
    const handle = 'session-authority:'+randomUUID()
    globalThis[Symbol.for(handle)] = {
      exchangeDocumentPortalSession: first.exchangeDocumentPortalSession,
      endDocumentPortalSession: second.endDocumentPortalSession,
    }
    await writeFile(modulePath,'module.exports = globalThis[Symbol.for('+JSON.stringify(handle)+')]\n',{mode:0o600})
    t.after(async () => {
      delete globalThis[Symbol.for(handle)]
      await rm(directory,{recursive:true,force:true})
    })
    handleSession = async (request, action) => {
      const values = {ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN:portalOrigin,ANTIFRAUD_DOCUMENT_SESSION_MODULE:modulePath}
      const prior = Object.fromEntries(Object.keys(values).map(key => [key,process.env[key]]))
      Object.assign(process.env,values)
      try {return await bff.handleDocumentSession(request,action)}
      finally {
        for (const [key,value] of Object.entries(prior)) {
          if (value === undefined) delete process.env[key]
          else process.env[key]=value
        }
      }
    }
  }
  const host = new URL(portalOrigin).host
  const exchange = token => handleSession(new Request(portalOrigin+'/api/documents/session',{
    method:'POST',headers:{host,origin:portalOrigin,authorization:'Bearer '+token},
  }), 'start')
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
  if (connectVault) {
    const isolated = await open(secondDb,secondApp,'dev_test_document-unrelated')
    assert.equal(await isolated.portalSourceSessions.resolveSession(cookie,clientId),undefined)
    assert.equal(await isolated.portalSourceSessions.confirmAdmission(admission),false)
    for (const section of ['firebase_document_session_cookies','firebase_document_session_references','document_portal_source_sessions']) {
      assert.equal((await secondDb.collection(prefix+section).get()).empty,true)
      const rows = await connections[1].repository.listContainersInSection(config.vaultScope+'__documents',section)
      assert.equal(rows.length,1)
      for (const privateValue of [cookie,uid,identity.organizationReference,resolved.sessionReference]) {
        assert.equal(JSON.stringify(rows[0]).includes(privateValue),false)
      }
    }
  }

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
  assert.equal((await handleSession(new Request(portalOrigin+'/api/documents/session/end',{
    method:'POST',headers:{host,origin:portalOrigin,cookie:newCookie},
  }), 'end')).status,204)
  assert.equal(await first.portalSourceSessions.confirmAdmission(newAdmission),false)
}))
