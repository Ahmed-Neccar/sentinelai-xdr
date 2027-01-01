// Ephemeral test signature only. No trust store writes, deployment or release artifact.
import assert from 'node:assert/strict'
import {createHash, createPublicKey, generateKeyPairSync} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {appendFileSync, existsSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {gzipSync} from 'node:zlib'
import {DatabaseSync} from 'node:sqlite'
import release from '../c4_release.cjs'
import {current, install, rollback, upgrade} from '../distribution.mjs'

const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const files = ['management.mjs', 'commercial.mjs', 'distribution.mjs', 'candidate.mjs']
const recovery = ['lab.dump', 'alpha.csv', 'beta.csv', 'point.json', 'config.json']
const [mode, dir] = process.argv.slice(2)
const sha = execFileSync('git', ['rev-parse', 'HEAD'], {encoding:'utf8'}).trim()
assert.equal(sha, process.env.GITHUB_SHA)
const contents = Object.fromEntries(files.map(name => {
  const raw = execFileSync('git', ['show', sha + ':scripts/' + name])
  assert.deepEqual(readFileSync('scripts/' + name), raw)
  return [name, raw.toString('utf8')]
}))
// Never manufacture container digests. This package covers four management modules only.
const bundle = gzipSync(JSON.stringify({version:'1.0', schema:2,
  manifest:{sha, simulation:true, compatibility:{schema:'026'}}, files:contents}))
assert.deepEqual(readdirSync(dir).sort(), [...recovery].sort())
const payload = release.build(sha, {
  'management.lab.gz':bundle,
  ...Object.fromEntries(recovery.map(name => [name, readFileSync(join(dir, name))]))
})
const id = digest(payload)
if (mode === 'sign') {
  const {privateKey, publicKey} = generateKeyPairSync('ed25519')
  const signature = release.sign(payload, privateKey)
  const key = publicKey.export({type:'spki', format:'der'}).toString('base64')
  appendFileSync(process.env.GITHUB_OUTPUT,
    'key=' + key + '\nsig=' + signature.toString('base64') + '\npackage=' + id + '\n')
  console.log('LAB disposable signature, package SHA-256', id)
} else {
  assert.equal(mode, 'verify')
  // The key and expected digest come from the producing job, outside the download.
  const publicKey = createPublicKey({key:Buffer.from(process.env.TEST_PUB, 'base64'),
    format:'der', type:'spki'})
  const signature = Buffer.from(process.env.TEST_SIG, 'base64')
  assert.equal(id, process.env.TEST_PACKAGE)
  assert.ok(release.verify(payload, signature, publicKey, sha))
  assert.equal(release.verify(payload, signature, generateKeyPairSync('ed25519').publicKey, sha), false)
  const changed = Buffer.from(payload)
  changed[0] ^= 1
  assert.equal(release.verify(changed, signature, publicKey, sha), false)
  console.log('LAB separate runner verified package SHA-256', id)
  const temp = mkdtempSync(join(tmpdir(), 'pilot-mgmt-'))
  try {
    const archive = join(temp, 'management.lab.gz')
    writeFileSync(archive, bundle, {flag:'wx',mode:0o600})
    for (const step of ['a','b']) {
      const site = join(temp, 'site-' + step)
      const crt = join(temp, step + '.crt'), key = join(temp, step + '.key')
      execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
        '-days','1','-keyout',key,'-out',crt], {stdio:'ignore'})
      install(site, readFileSync(crt), readFileSync(key), 'localhost')
      const before = current(site)
      const db = new DatabaseSync(join(before, 'commercial.db'))
      try { db.exec("INSERT INTO customers VALUES ('sample','Synthetic')") } finally { db.close() }
      upgrade(site, archive, digest(bundle))
      const after = current(site)
      assert.notEqual(before, after)
      for (const name of files) assert.equal(readFileSync(join(after, name), 'utf8'), contents[name])
      const validate = (directory, version) => {
        const db = new DatabaseSync(join(directory, 'commercial.db'), {readOnly:true})
        try {
          assert.equal(db.prepare('PRAGMA user_version').get().user_version, version)
          assert.equal(db.prepare('SELECT name FROM customers').get().name, 'Synthetic')
        } finally { db.close() }
      }
      validate(after, 2)
      rollback(site)
      assert.equal(current(site), before)
      validate(before, 1)
      // This is fixture cleanup, not a native product uninstaller.
      rmSync(site, {recursive:true})
      assert.ok(!existsSync(site))
    }
  } finally {
    rmSync(temp, {recursive:true,force:true})
  }
  assert.ok(!existsSync(temp))
  console.log('LAB management installs=2 upgrades=2 rollbacks=2 temporary roots removed=2')
}
