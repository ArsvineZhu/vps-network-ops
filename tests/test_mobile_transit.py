"""Mobile transit measurements must preserve manual choices and use full downloads."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed to run the mobile script")
def test_mobile_selects_bandwidth_winner_in_existing_automatic_group() -> None:
    script = Path("src/vps_ops/assets/mobile_transit.js").read_text(encoding="utf-8")
    script = script.replace("__TRANSIT_NAME__", json.dumps("Alice-Transit"))
    script = script.replace("__PROBE_URL__", json.dumps("https://example.com/test"))
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const script = fs.readFileSync(0, 'utf8');
const state = {
  'Alice-Transit': 'Alice-Transit-Auto',
  'Alice-Transit-Auto': 'current',
  'Alice-Transit-Probe': 'DIRECT',
};
const members = ['DIRECT', 'current', 'fast'];
const stored = {};
let now = 1000000;
let requests = 0;
vm.runInNewContext(script, {
  Date: { now: () => now },
  console: { log: () => {} },
  $script: { type: 'http-request' },
  $persistentStore: { read: k => stored[k], write: (v, k) => { stored[k] = v; return true; } },
  $config: {
    getSelectedPolicy: name => state[name] || null,
    getSubPolicies: (name, cb) => cb(JSON.stringify(members.map(n => ({ name: n, type: 'proxy' })))),
    setSelectPolicy: (group, name) => { state[group] = name; return true; },
  },
  $httpClient: { get: (options, cb) => {
    if (options.node !== 'Alice-Transit-Probe') throw new Error('must use the independent probe group');
    if (state['Alice-Transit-Auto'] !== 'current') throw new Error('changed live traffic during measurement');
    requests++;
    now += { DIRECT: 5000, current: 4000, fast: 1000 }[state['Alice-Transit-Probe']];
    cb(null, { status: 206 }, new Uint8Array(1048576));
  } },
  $done: () => process.stdout.write(JSON.stringify({ state, requests, stored })),
}, { timeout: 5000 });
"""
    result = subprocess.run(
        ["node", "-e", harness],
        input=script,
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    outcome = json.loads(result.stdout)
    assert outcome["requests"] == 3
    assert outcome["state"]["Alice-Transit-Auto"] == "fast"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed to run the mobile script")
@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("faster", "fast"),
        ("direct_fast", "fast"),
        ("close", "current"),
        ("manual", "current"),
        ("manual_during_test", "current"),
        ("incomplete", "current"),
        ("missing", "current"),
    ],
)
def test_mobile_transit_respects_bandwidth_and_manual_choice(scenario: str, expected: str) -> None:
    script = Path("src/vps_ops/assets/mobile_transit.js").read_text(encoding="utf-8")
    script = script.replace("__TRANSIT_NAME__", json.dumps("Alice-Transit"))
    script = script.replace("__PROBE_URL__", json.dumps("https://example.com/test"))
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const state = {
  'Alice-Transit': input.scenario === 'manual' ? 'manual-route' : 'Alice-Transit-Auto',
  'Alice-Transit-Measured': 'current',
  'Alice-Transit-Probe': input.scenario === 'missing' ? null : 'DIRECT',
};
const members = ['DIRECT', 'current', 'fast'];
let now = 1000000;
let requests = 0;
const stored = {};
const context = {
  Date: { now: () => now },
  console: { log: () => {} },
  $persistentStore: { read: k => stored[k], write: (v, k) => { stored[k] = v; return true; } },
  $config: {
    getSelectedPolicy: name => state[name] || null,
    getSubPolicies: (name, cb) => cb(JSON.stringify(members.map(n => ({ name: n, type: 'proxy' })))),
    setSelectPolicy: (group, name) => { state[group] = name; return true; },
  },
  $httpClient: {
    get: (options, cb) => {
      requests++;
      if (options.node !== 'Alice-Transit-Probe' || options.headers.Range !== 'bytes=0-1048575') {
        throw new Error('measurement must use the dedicated tunnel probe and byte range');
      }
      const route = state['Alice-Transit-Probe'];
      const speeds = input.scenario === 'close'
        ? { DIRECT: 4000, current: 1200, fast: 1000 }
        : { DIRECT: input.scenario === 'direct_fast' ? 500 : 4000, current: 4000, fast: 1000 };
      now += speeds[route];
      if (input.scenario === 'manual_during_test') state['Alice-Transit'] = 'manual-route';
      const length = input.scenario === 'incomplete' && route === 'fast' ? 100 : 1048576;
      cb(null, { status: 206 }, new Uint8Array(length));
    },
  },
  $done: () => process.stdout.write(JSON.stringify({ state, requests, stored })),
};
vm.runInNewContext(input.script, context, { timeout: 5000 });
"""
    result = subprocess.run(
        ["node", "-e", harness],
        input=json.dumps({"scenario": scenario, "script": script}),
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    outcome = json.loads(result.stdout)
    assert outcome["state"]["Alice-Transit-Measured"] == expected
    if scenario in {"manual", "missing"}:
        assert outcome["requests"] == 0
    else:
        assert outcome["requests"] > 0
    if scenario == "missing":
        result = json.loads(outcome["stored"]["vps-ops.Alice-Transit.result"])
        assert result["status"] == "missing"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed to run the mobile script")
def test_mobile_transit_panel_displays_measured_speed() -> None:
    script = Path("src/vps_ops/assets/mobile_transit.js").read_text(encoding="utf-8")
    script = script.replace("__TRANSIT_NAME__", json.dumps("Alice-Transit"))
    script = script.replace("__PROBE_URL__", json.dumps("https://example.com/test"))
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const result = { status: 'ok', selected: 'fast', samples: [{ name: 'fast', milliseconds: 1000 }] };
vm.runInNewContext(input.script, {
  $script: { type: 'generic' },
  $persistentStore: { read: () => JSON.stringify(result) },
  $done: value => process.stdout.write(JSON.stringify(value)),
}, { timeout: 5000 });
"""
    result = subprocess.run(
        ["node", "-e", harness],
        input=json.dumps({"script": script}),
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    panel = json.loads(result.stdout)
    assert "fast" in panel["content"]
    assert "8.4 Mbps" in panel["content"]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed to run the mobile script")
def test_mobile_transit_strides_across_many_candidates() -> None:
    script = Path("src/vps_ops/assets/mobile_transit.js").read_text(encoding="utf-8")
    script = script.replace("__TRANSIT_NAME__", json.dumps("Alice-Transit"))
    script = script.replace("__PROBE_URL__", json.dumps("https://example.com/test"))
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const script = fs.readFileSync(0, 'utf8');
const state = {
  'Alice-Transit': 'Alice-Transit-Auto',
  'Alice-Transit-Measured': 'n0',
  'Alice-Transit-Probe': 'DIRECT',
};
const members = ['DIRECT', ...Array.from({ length: 12 }, (_, i) => `n${i}`)];
const probed = [];
const stored = {};
let now = 1000000;
vm.runInNewContext(script, {
  Date: { now: () => now },
  console: { log: () => {} },
  $script: { type: 'http-request' },
  $persistentStore: { read: k => stored[k], write: (v, k) => { stored[k] = v; return true; } },
  $config: {
    getSelectedPolicy: name => state[name] || null,
    getSubPolicies: (_name, cb) => cb(JSON.stringify(members.map(n => ({ name: n, type: 'proxy' })))),
    setSelectPolicy: (group, name) => { state[group] = name; return true; },
  },
  $httpClient: { get: (_options, cb) => {
    probed.push(state['Alice-Transit-Probe']);
    now += 1000;
    cb(null, { status: 206 }, new Uint8Array(1048576));
  } },
  $done: () => process.stdout.write(JSON.stringify({ probed })),
}, { timeout: 5000 });
"""
    result = subprocess.run(
        ["node", "-e", harness],
        input=script,
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    probed = json.loads(result.stdout)["probed"]
    assert probed == ["DIRECT", "n0", "n1", "n6"]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed to run the mobile script")
def test_cron_only_triggers_tunnel_and_reports_failure() -> None:
    script = Path("src/vps_ops/assets/mobile_transit.js").read_text(encoding="utf-8")
    script = script.replace("__TRANSIT_NAME__", json.dumps("Alice-Transit"))
    script = script.replace("__PROBE_URL__", json.dumps("https://example.com/test"))
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const stored = {};
vm.runInNewContext(input.script, {
  $script: { type: 'cron' },
  $persistentStore: { write: (value, key) => { stored[key] = value; } },
  $httpClient: { get: (options, callback) => {
    if (options.url !== 'http://alice-transit.invalid/measure') throw new Error('wrong trigger');
    callback('network unavailable', null);
  } },
  $done: () => process.stdout.write(JSON.stringify(stored)),
}, { timeout: 5000 });
"""
    result = subprocess.run(
        ["node", "-e", harness],
        input=json.dumps({"script": script}),
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    stored = json.loads(result.stdout)
    assert json.loads(stored["vps-ops.Alice-Transit.result"])["status"] == "trigger"
