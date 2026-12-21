import {randomBytes, createCipheriv, createDecipheriv} from 'node:crypto'
import {readFileSync as read, writeFileSync, renameSync, mkdirSync, statSync} from 'node:fs'
import {join} from 'node:path'

const write = (path, data) => writeFileSync(path, data, {flag:'wx', mode:0o600})
function key(path) {
  const bytes = read(path)
  if (bytes.length !== 32) throw Error('Expected 32-byte key')
  return bytes
}
function seal(bytes, secret, label) {
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', secret, iv)
  c.setAAD(Buffer.from(label))
  const body = Buffer.concat([c.update(bytes), c.final()])
  return Buffer.concat([iv, c.getAuthTag(), body])
}
function open(bytes, secret, label) {
  const c = createDecipheriv('aes-256-gcm', secret, bytes.subarray(0,12))
  c.setAAD(Buffer.from(label))
  c.setAuthTag(bytes.subarray(12,28))
  return Buffer.concat([c.update(bytes.subarray(28)), c.final()])
}

const [action, source, target, primary, recovery] = process.argv.slice(2)
const label = 'sentinel-backup-v1'
switch (action) {
  case 'keygen':
    write(source, randomBytes(32))
    break
  case 'backup': {
    // Encrypt a prepared archive containing manifest, database and app data.
    const a = key(primary), b = key(recovery)
    if (a.equals(b)) throw Error('Use independent recovery key')
    const dataKey = randomBytes(32)
    write(target, Buffer.concat([seal(dataKey,a,'primary'), seal(dataKey,b,'recovery'),
      seal(read(source),dataKey,label)]))
    break
  }
  case 'restore':
  case 'recover': {
    const data = read(source)
    const normal = action === 'restore'
    const secret = open(normal ? data.subarray(0,60) : data.subarray(60,120),
      key(primary), normal ? 'primary' : 'recovery')
    const archive = open(data.subarray(120),secret,label)
    mkdirSync(target,{mode:0o700})
    write(join(target,'backup.zip'),archive)
    break
  }
  case 'rollback': {
    // Local release directory with current and previous version markers.
    const previous = read(join(source,'previous'),'utf8').trim()
    if (!/^v?\d+\.\d+\.\d+$/.test(previous) ||
        !statSync(join(source,previous)).isDirectory()) throw Error('Invalid release')
    const tmp = join(source,'.current-' + randomBytes(8).toString('hex'))
    write(tmp,previous)
    renameSync(tmp,join(source,'current'))
    break
  }
  default: throw Error('keygen FILE | backup ZIP OUT KEY RECOVERY | restore IN NEW_DIR KEY | recover IN NEW_DIR RECOVERY | rollback RELEASE_DIR')
}
