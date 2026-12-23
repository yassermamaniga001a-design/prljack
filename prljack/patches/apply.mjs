// apply.mjs - minimal unified-diff applier. No redirect, no patch, no git.
import fs from 'node:fs';

const strip = p => p.replace(/^[ab]\//, '');
const raw = fs.readFileSync(process.argv[2], 'utf8').split(/\r?\n/)
  .filter(l => !/^```/.test(l));

const files = [];
let i = 0;
while (i < raw.length) {
  if (!raw[i].startsWith('--- ')) { i++; continue; }
  const oldp = raw[i].slice(4).trim();
  const newp = raw[i + 1].slice(4).trim();
  i += 2;
  const hunks = [];
  while (i < raw.length && raw[i].startsWith('@@')) {
    const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(raw[i]);
    if (!m) throw new Error('bad hunk header: ' + raw[i]);
    const oc0 = m[2] === undefined ? 1 : +m[2];
    const nc0 = m[4] === undefined ? 1 : +m[4];
    let oc = 0, nc = 0;
    i++;
    const h = [];
    while (i < raw.length && (oc < oc0 || nc < nc0)) {
      const l = raw[i];
      if (l.startsWith('\\')) { i++; continue; }
      const c = l.length ? l[0] : ' ';
      if (c === ' ') { oc++; nc++; h.push(' ' + l.slice(1)); }
      else if (c === '-') { oc++; h.push('-' + l.slice(1)); }
      else if (c === '+') { nc++; h.push('+' + l.slice(1)); }
      else break;
      i++;
    }
    hunks.push(h);
  }
  files.push({ oldp, newp, hunks });
}

let created = 0, patched = 0;
for (const f of files) {
  const target = strip(f.newp);
  const isNew = f.oldp === '/dev/null';

  if (isNew) {
    const body = [];
    for (const h of f.hunks) for (const l of h) if (l[0] === '+') body.push(l.slice(1));
    fs.mkdirSync(target.replace(/\/[^/]+$/, '') || '.', { recursive: true });
    fs.writeFileSync(target, body.join('\n') + '\n');
    console.log('created  ' + target);
    created++;
    continue;
  }

  const cur = fs.readFileSync(target, 'utf8').split('\n');
  let cursor = 0;
  for (const h of f.hunks) {
    const oldLines = h.filter(l => l[0] !== '+').map(l => l.slice(1));
    const newLines = h.filter(l => l[0] !== '-').map(l => l.slice(1));

    const find = from => {
      for (let k = from; k + oldLines.length <= cur.length; k++) {
        let ok = true;
        for (let z = 0; z < oldLines.length; z++)
          if (cur[k + z] !== oldLines[z]) { ok = false; break; }
        if (ok) return k;
      }
      return -1;
    };

    let at = find(cursor);
    if (at < 0) at = find(0);
    if (at < 0) throw new Error('hunk not found in ' + target + ': ' + oldLines[0]);
    cur.splice(at, oldLines.length, ...newLines);
    cursor = at + newLines.length;
  }
  fs.writeFileSync(target, cur.join('\n'));
  console.log('patched  ' + target);
  patched++;
}

console.log(`\ndone: ${created} created, ${patched} patched`);