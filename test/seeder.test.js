'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { seedPhishlets, MANIFEST } = require('../src/main/phishlets/seeder');

function tmp(label) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `sable-seed-${label}-`));
}

function setup() {
  const bundled = tmp('bundled');
  const target = tmp('target');
  fs.writeFileSync(path.join(bundled, 'microsoft.yaml'), 'name: microsoft\nversion: 2\n');
  fs.writeFileSync(path.join(bundled, 'google.yaml'), 'name: google\nversion: 2\n');
  return { bundled, target };
}

test('a first run installs every bundled phishlet', () => {
  const { bundled, target } = setup();
  const report = seedPhishlets(target, bundled);
  assert.deepStrictEqual(report.installed.sort(), ['google.yaml', 'microsoft.yaml']);
  assert.match(fs.readFileSync(path.join(target, 'microsoft.yaml'), 'utf8'), /version: 2/);
  assert.ok(fs.existsSync(path.join(target, MANIFEST)), 'a manifest is written');
});

test('a second run with no change does nothing', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  const report = seedPhishlets(target, bundled);
  assert.deepStrictEqual(report.unchanged.sort(), ['google.yaml', 'microsoft.yaml']);
  assert.deepStrictEqual(report.refreshed, []);
  assert.deepStrictEqual(report.preserved, []);
});

test('an upgraded bundle refreshes an unedited copy', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  // Ship a new host map, as an IdP-moved fix would.
  fs.writeFileSync(path.join(bundled, 'microsoft.yaml'), 'name: microsoft\nversion: 3\n');
  const report = seedPhishlets(target, bundled);
  assert.deepStrictEqual(report.refreshed, ['microsoft.yaml']);
  assert.deepStrictEqual(report.preserved, []);
  assert.match(fs.readFileSync(path.join(target, 'microsoft.yaml'), 'utf8'), /version: 3/);
});

test('an operator edit is preserved over a newer bundle', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  fs.writeFileSync(path.join(target, 'microsoft.yaml'), 'name: microsoft\n# local host edit\n');
  fs.writeFileSync(path.join(bundled, 'microsoft.yaml'), 'name: microsoft\nversion: 3\n');
  const report = seedPhishlets(target, bundled);
  assert.deepStrictEqual(report.preserved, ['microsoft.yaml']);
  assert.deepStrictEqual(report.refreshed, []);
  assert.match(fs.readFileSync(path.join(target, 'microsoft.yaml'), 'utf8'), /local host edit/);
});

test('an edited file is refreshed once the edit matches the new bundle', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  fs.writeFileSync(path.join(target, 'microsoft.yaml'), 'name: microsoft\nversion: 3\n');
  fs.writeFileSync(path.join(bundled, 'microsoft.yaml'), 'name: microsoft\nversion: 3\n');
  const report = seedPhishlets(target, bundled);
  assert.deepStrictEqual(report.unchanged.sort(), ['google.yaml', 'microsoft.yaml']);
  assert.deepStrictEqual(report.refreshed, []);
});

test('a legacy install (no manifest) is refreshed', () => {
  const { bundled, target } = setup();
  // Simulate an install made before the manifest existed.
  fs.writeFileSync(path.join(target, 'microsoft.yaml'), 'name: microsoft\nversion: 1\n');
  fs.writeFileSync(path.join(target, 'google.yaml'), 'name: google\nversion: 1\n');
  const report = seedPhishlets(target, bundled);
  assert.strictEqual(report.legacy, true);
  assert.deepStrictEqual(report.refreshed.sort(), ['google.yaml', 'microsoft.yaml']);
  assert.match(fs.readFileSync(path.join(target, 'microsoft.yaml'), 'utf8'), /version: 2/);
});

test('a phishlet added to the bundle later is installed', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  fs.writeFileSync(path.join(bundled, 'okta.yaml'), 'name: okta\n');
  const report = seedPhishlets(target, bundled);
  assert.deepStrictEqual(report.installed, ['okta.yaml']);
  assert.ok(fs.existsSync(path.join(target, 'okta.yaml')));
});

test('non-yaml files in the bundle are ignored', () => {
  const { bundled, target } = setup();
  fs.writeFileSync(path.join(bundled, 'README.md'), 'hello');
  seedPhishlets(target, bundled);
  assert.ok(!fs.existsSync(path.join(target, 'README.md')));
});

test('a missing bundle directory is a no-op', () => {
  const target = tmp('target');
  const report = seedPhishlets(target, path.join(target, 'nope'));
  assert.deepStrictEqual(report.installed, []);
});

test('a corrupt manifest is treated as legacy rather than throwing', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  fs.writeFileSync(path.join(target, MANIFEST), '{ not json');
  const report = seedPhishlets(target, bundled);
  assert.strictEqual(report.legacy, true);
  assert.deepStrictEqual(report.unchanged.sort(), ['google.yaml', 'microsoft.yaml']);
});

test('the manifest is written atomically', () => {
  const { bundled, target } = setup();
  seedPhishlets(target, bundled);
  assert.ok(!fs.existsSync(`${MANIFEST}.tmp`));
  assert.ok(!fs.existsSync(path.join(target, `${MANIFEST}.tmp`)));
  const parsed = JSON.parse(fs.readFileSync(path.join(target, MANIFEST), 'utf8'));
  assert.ok(parsed.files['microsoft.yaml']);
});
