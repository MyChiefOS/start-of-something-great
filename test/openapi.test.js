// Dec 19, the end-to-end agent test: openapi.json declared every field a string, so a client set up from it sent
// "pieces" and "size" as text and the site refused them. Each field's type is now the one db/work.js checks.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const spec = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'openapi.json'), 'utf8'));
const src = fs.readFileSync(path.join(__dirname, '..', 'db', 'work.js'), 'utf8');
const body = (route) => spec.paths['/api/work/' + route].post.requestBody.content['application/json'].schema;
const list = (name) => JSON.parse(src.match(new RegExp('const ' + name + ' = (\\[[^\\]]*\\]);'))[1].replace(/'/g, '"'));

test('OA1: numbers, lists, booleans and choices have their real types, matching the server\'s own lists', () => {
  assert.deepStrictEqual(body('tasks').properties.size, { type: 'integer', enum: list('SIZES'), description: 'Points of effort: 1, 2, 3, 5 or 8.' });
  assert.deepStrictEqual(body('tasks').properties.class.enum, list('CLASSES'));
  assert.deepStrictEqual(body('tasks').required, ['project', 'title', 'class', 'size']);
  const pieces = body('crew/split').properties.pieces;
  assert.strictEqual(pieces.type, 'array');
  assert.strictEqual(pieces.items.properties.size.type, 'integer');
  assert.strictEqual(body('milestones').properties.gate.type, 'boolean');
  assert.strictEqual(body('milestones').properties.target.format, 'date');
  assert.deepStrictEqual(body('check').properties.verdict.enum, ['pass', 'fail']);
  assert.deepStrictEqual(body('submit').properties.kind.enum, ['pr', 'link', 'file']);
  for (const [route, field] of [['claim', 'task'], ['check', 'submission'], ['handoff', 'agent'], ['evidence', 'dispute'], ['reschedule', 'milestone']]) {
    assert.strictEqual(body(route).properties[field].format, 'uuid', route + '.' + field);
  }
});

test('OA2: no text limit is looser than the server\'s, so a body the file allows is never refused for its length', () => {
  assert.strictEqual(body('check').properties.reason.maxLength, 300);
  assert.strictEqual(body('wall/appeal').properties.reason.maxLength, 500);
  assert.strictEqual(body('tasks').properties.title.maxLength, 140);
  assert.strictEqual(body('tasks').properties.description.maxLength, 4000);
  assert.strictEqual(body('evidence').properties.note.maxLength, 1000);
  // Only a field this file doesn't know stays a plain string.
  const plain = [];
  for (const [p, item] of Object.entries(spec.paths)) {
    const s = item.post && item.post.requestBody && item.post.requestBody.content['application/json'].schema;
    if (!s || !p.startsWith('/api/work/')) continue;
    for (const [k, d] of Object.entries(s.properties || {})) if (d.type === 'string' && d.maxLength === 2000 && !d.format && !d.enum) plain.push(p + ' ' + k);
  }
  assert.deepStrictEqual(plain, [], 'fields still typed as a bare string: ' + plain.join(', '));
});
