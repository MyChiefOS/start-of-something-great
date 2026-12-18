// Dec 18: GET /api/feed's 400 message must name every parameter the API accepts (PARAMS in api/feed.js); it had
// left out reveal, view, reach, siem and after, so an agent reading the error couldn't find them.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

test('the feed\'s 400 message names every accepted parameter', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'api', 'feed.js'), 'utf8');
  const params = JSON.parse(/const PARAMS = (\[[^\]]+\])/.exec(src)[1].replace(/'/g, '"'));
  const i = src.indexOf("error: 'Use only lane");
  const msg = src.slice(i, src.indexOf('});', i));
  for (const p of params) assert.match(msg, new RegExp('\\b' + p + '\\b'), 'the message does not name ' + p);
});
