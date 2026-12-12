import test from 'node:test';
import assert from 'node:assert/strict';
import { validateInputs, decodeTxtData, parseKeyRecord, checkSelector } from './checker.mjs';

test('validates the complete DNS name and rejects URL, wildcard, IP, and bad selector', () => {
  assert.deepEqual(validateInputs('Example.COM', 'foo.bar'), { domain: 'example.com', selector: 'foo.bar', name: 'foo.bar._domainkey.example.com' });
  for (const [domain, selector] of [['https://example.com', 'mail'], ['example.com/path', 'mail'], ['127.0.0.1', 'mail'], ['example.com', '*'], ['example.com', '_domainkey'], ['example.com', '-mail'], ['example..com', 'mail'], ['example.com', 'x'.repeat(64)], [Array(4).fill('a'.repeat(63)).join('.') + '.com', 'selector']]) {
    assert.throws(() => validateInputs(domain, selector));
  }
});

test('joins TXT character strings without spaces and handles DNS escapes', () => {
  assert.equal(decodeTxtData('"v=DKIM1; p=abc" "def=="'), 'v=DKIM1; p=abcdef==');
  assert.equal(decodeTxtData('v=DKIM1;k=rsa;p=YWJj'), 'v=DKIM1;k=rsa;p=YWJj');
  assert.equal(decodeTxtData('"a\\032b"'), 'a b');
  assert.throws(() => decodeTxtData('"unclosed'));
});

test('distinguishes key, revoked, malformed, and unrelated TXT', () => {
  assert.equal(parseKeyRecord('v=DKIM1; k=rsa; p=YWJj').kind, 'key');
  assert.equal(parseKeyRecord('p=').kind, 'revoked');
  assert.equal(parseKeyRecord('v=DKIM1').kind, 'malformed');
  assert.equal(parseKeyRecord('v=DKIM1; p=YWJj; p=YWJj').kind, 'malformed');
  assert.equal(parseKeyRecord('p=???').kind, 'malformed');
  assert.equal(parseKeyRecord('unrelated text').kind, 'malformed');
  assert.equal(parseKeyRecord('hello=world').kind, 'other');
});

test('reports one TXT key and follows a CNAME to its target', async () => {
  const names = [];
  const result = await checkSelector('example.com', 'mail', async (name) => {
    names.push(name);
    return name === 'mail._domainkey.example.com'
      ? { Status: 0, Answer: [{ name, type: 5, data: 'provider.example.net.' }] }
      : { Status: 0, Answer: [{ name: 'provider.example.net.', type: 16, data: '"v=DKIM1; p=YWJj"' }] };
  });
  assert.equal(result.status, 'found');
  assert.equal(result.aliases.length, 1);
  assert.deepEqual(names, ['mail._domainkey.example.com', 'provider.example.net']);
});

test('reports missing, revoked, multiple TXT, and resolver errors distinctly', async () => {
  const name = 'mail._domainkey.example.com';
  const run = (response) => checkSelector('example.com', 'mail', async () => response);
  assert.equal((await run({ Status: 3 })).status, 'missing');
  assert.equal((await run({ Status: 0, Answer: [] })).status, 'missing');
  assert.equal((await run({ Status: 0, Answer: [{ name, type: 16, data: '"p="' }] })).status, 'revoked');
  assert.equal((await run({ Status: 0, Answer: [{ name, type: 16, data: '"p=YWJj"' }, { name, type: 16, data: '"other=1"' }] })).status, 'problem');
  assert.equal((await run({ Status: 2 })).status, 'error');
  assert.equal((await run({ Status: 0, TC: true, Answer: [] })).status, 'error');
});

test('stops CNAME loops and excludes unrelated answer names', async () => {
  const result = await checkSelector('example.com', 'mail', async (name) => ({ Status: 0, Answer: [
    { name: 'other.example.com.', type: 16, data: '"p=YWJj"' },
    { name, type: 5, data: 'mail._domainkey.example.com.' }
  ] }));
  assert.equal(result.status, 'error');
  assert.match(result.detail, /loop/);
});

test('preserves the CNAME path when the alias target is NXDOMAIN', async () => {
  const result = await checkSelector('example.com', 'mail', async (name) => name === 'mail._domainkey.example.com'
    ? { Status: 3, Answer: [{ name, type: 5, data: 'gone.example.net.' }] }
    : { Status: 3, Answer: [] });
  assert.equal(result.status, 'missing');
  assert.deepEqual(result.aliases, [{ from: 'mail._domainkey.example.com', to: 'gone.example.net' }]);
});
