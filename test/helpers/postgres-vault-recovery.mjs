// Flow contract: use PostgreSQL's logical backup tools on a synthetic loopback
// fixture. Restore its scoped schema into a newly created database, then remove
// the temporary database and backup when the caller completes its verification.
import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {mkdtemp, rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {promisify} from 'node:util'

const run = promisify(execFile)

export async function withRestoredPostgresVault(source, schema, verify) {
  assert.equal(source.protocol, 'postgresql:')
  assert.equal(source.hostname, '127.0.0.1')
  assert.match(source.port, /^\d{1,5}$/u)
  assert.match(schema, /^antifraud_artifacts_[a-f0-9]{32}$/u)
  const sourceDatabase = decodeURIComponent(source.pathname.slice(1))
  assert.match(sourceDatabase, /^[a-z0-9_]+$/u)
  const destination = 'antifraud_vault_restore_' + randomUUID().replaceAll('-', '')
  const connection = ['--host', source.hostname, '--port', source.port, '--username', decodeURIComponent(source.username), '--no-password']
  const options = {env: {...process.env, PGPASSWORD: decodeURIComponent(source.password)},
    timeout: 60_000, maxBuffer: 12 * 1024 * 1024}
  const directory = await mkdtemp(join(tmpdir(), 'antifraud-vault-backup-'))
  const archive = join(directory, 'vault.dump')
  let created = false
  try {
    await run('pg_dump', [...connection, '--dbname', sourceDatabase, '--schema', schema,
      '--format=custom', '--no-owner', '--no-privileges', '--file', archive], options)
    const {stdout: archiveData} = await run('pg_restore', ['--data-only', '--file=-', archive], options)
    assert.match(archiveData, /^COPY /mu, 'The Vault archive must contain database records.')
    await run('createdb', [...connection, '--maintenance-db', sourceDatabase, '--template=template0', destination], options)
    created = true
    await run('pg_restore', [...connection, '--dbname', destination, '--no-owner',
      '--no-privileges', '--single-transaction', '--exit-on-error', archive], options)
    const restoredUrl = new URL(source)
    restoredUrl.pathname = '/' + destination
    await verify(restoredUrl, archiveData)
  } finally {
    try {
      if (created) await run('dropdb', [...connection, '--maintenance-db', sourceDatabase, destination], options)
    } finally {
      await rm(directory, {recursive: true, force: true})
    }
  }
}
