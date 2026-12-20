const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const INDEX = path.join(__dirname, '..', 'index.js');
const SDK = path.resolve(__dirname, '..', '..', '..', 'sdk', 'python');
const PY = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'create-ocp-agent-'));
}

function scaffold(cwd, name) {
  return spawnSync(process.execPath, [INDEX, name], { cwd, encoding: 'utf8' });
}

test('generated agent.py compiles, imports and runs against the current SDK', () => {
  const cwd = tmp();
  try {
    const r = scaffold(cwd, 'demo-agent_1');
    assert.strictEqual(r.status, 0, r.stderr);
    const agent = path.join(cwd, 'demo-agent_1', 'agent.py');
    for (const f of ['agent.py', 'ocp-agent.yml', 'package.json', 'README.md']) {
      assert.ok(fs.existsSync(path.join(cwd, 'demo-agent_1', f)), f);
    }
    const env = { ...process.env, PYTHONPATH: SDK };

    const comp = spawnSync(PY, ['-c', 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")', agent],
      { env, encoding: 'utf8' });
    assert.strictEqual(comp.status, 0, comp.stderr);

    // import + instantiate smoke test (EVL constructor with mandatory components)
    const smoke = spawnSync(PY, ['-c',
      'import importlib.util,sys\n' +
      'spec=importlib.util.spec_from_file_location("gen_agent", sys.argv[1])\n' +
      'm=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n' +
      'pur,eal,evl=m.build_evl()\n' +
      'assert evl.consent_mgr is not None and evl.pur is pur and evl.eal is eal\n' +
      'print("ok")', agent], { env, encoding: 'utf8' });
    assert.strictEqual(smoke.status, 0, smoke.stderr);
    assert.match(smoke.stdout, /ok/);

    // the generated agent actually runs end to end
    const run = spawnSync(PY, [agent], { env, encoding: 'utf8', cwd });
    assert.strictEqual(run.status, 0, run.stderr);
    assert.match(run.stdout, /EVL result: PASS/);
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test('unsafe agent names are rejected before anything is written', () => {
  const bad = ['Bad', 'a b', 'x"; import os #', '../evil', 'a/b', 'a\nb', '', 'x'.repeat(65), 'a:b', "a'b", 'ünï'];
  for (const name of bad) {
    const cwd = tmp();
    try {
      const r = scaffold(cwd, name);
      assert.notStrictEqual(r.status, 0, `accepted ${JSON.stringify(name)}`);
      assert.match(r.stderr, /Invalid agent name/);
      assert.deepStrictEqual(fs.readdirSync(cwd), [], `wrote files for ${JSON.stringify(name)}`);
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  }
});

test('validateName allows exactly [a-z0-9-_]', () => {
  const { validateName } = require(INDEX);
  assert.strictEqual(validateName('my-agent_2'), 'my-agent_2');
  assert.throws(() => validateName('My'), /Invalid agent name/);
  assert.throws(() => validateName(undefined), /Invalid agent name/);
});
