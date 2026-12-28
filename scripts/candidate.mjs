import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
import assert from "node:assert/strict";

const git = (...args) => execFileSync("git", args);
const images = ["backend","frontend","postgres","redis","nginx","prometheus"];
const locks = ["backend/requirements.lock","backend/requirements-ml.txt","frontend/package-lock.json","sensor/requirements.lock"];

export function candidate(build) {
  const sha = git("rev-parse","HEAD").toString().trim();
  assert.match(sha,/^[a-f0-9]{40}$/);
  assert.deepEqual(Object.keys(build).sort(), [...images].sort());
  for (const name of images) {
    assert.equal(build[name].sha,sha,name);
    assert.match(build[name].digest,/^sha256:[a-f0-9]{64}$/);
  }
  const hashes = Object.fromEntries(locks.map(path => {
    const bytes = git("show",sha+":"+path);
    assert.ok(bytes.length);
    return [path,createHash("sha256").update(bytes).digest("hex")];
  }));
  const migrations = git("ls-tree","--name-only",sha+":backend/alembic/versions").toString()
    .split("\n").filter(x=>/^\d+_.*\.py$/.test(x)).sort();
  const schema = migrations.at(-1).split("_")[0];
  // 027 adds the upload dispatch marker; the migration guard prevents dropping pending receipts.
  assert.equal(schema,"027","Review schema compatibility");
  return {sha, images:Object.fromEntries(images.map(k=>[k,build[k].digest])), locks:hashes,
    compatibility:{commercial:"1.0",api:"v1",schema,python:"3.12",postgres:"16",redis:"7",node:"22"}};
}

export function verify(manifest,build) {
  assert.deepEqual(manifest,candidate(build));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const read = file => JSON.parse(readFileSync(file,"utf8"));
  const [mode,input,file] = process.argv.slice(2);
  const build = read(input);
  if (mode === "generate") console.log(JSON.stringify(candidate(build),null,2));
  else if (mode === "verify") verify(read(file),build);
  else throw Error("generate build.json | verify build.json manifest.json");
}
