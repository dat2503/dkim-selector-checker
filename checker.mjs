export function validateInputs(domainInput, selectorInput) {
  const domain = String(domainInput ?? '').trim().toLowerCase();
  const selector = String(selectorInput ?? '').trim().toLowerCase();
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const valid = (value) => value.length <= 253 && value.split('.').every((part) => label.test(part));
  if (!domain || !valid(domain) || domain.split('.').length < 2 || /^\d+$/.test(domain.split('.').at(-1))) {
    throw new Error('Enter a domain such as example.com using ASCII DNS labels (Punycode for internationalized names).');
  }
  if (!selector || !valid(selector)) {
    throw new Error('Enter the selector from the DKIM-Signature s= tag using DNS labels.');
  }
  const name = `${selector}._domainkey.${domain}`;
  if (name.length > 253) throw new Error('The combined DKIM DNS name is too long.');
  return { domain, selector, name };
}

// DNS JSON represents one TXT RR as one or more quoted character strings.
// Concatenate those strings without inserting spaces, as RFC 6376 requires.
export function decodeTxtData(data) {
  if (typeof data !== 'string') throw new Error('Invalid DNS TXT response.');
  const chunks = [];
  let pos = 0;
  while (pos < data.length) {
    while (/\s/.test(data[pos] ?? '') && pos < data.length) pos++;
    if (pos >= data.length) break;
    if (data[pos] !== '"') {
      if (chunks.length) throw new Error('Invalid DNS TXT response.');
      return data;
    }
    pos++;
    let chunk = '';
    let closed = false;
    while (pos < data.length) {
      const char = data[pos++];
      if (char === '"') { closed = true; break; }
      if (char !== '\\') { chunk += char; continue; }
      if (pos >= data.length) throw new Error('Invalid DNS TXT escape.');
      const escape = data[pos++];
      if (/^[0-9]$/.test(escape) && /^[0-9]{2}$/.test(data.slice(pos, pos + 2))) {
        chunk += String.fromCharCode(Number(escape + data.slice(pos, pos + 2)));
        pos += 2;
      } else chunk += escape;
    }
    if (!closed) throw new Error('Invalid DNS TXT response.');
    chunks.push(chunk);
  }
  return chunks.join('');
}

export function parseKeyRecord(value) {
  const tags = {};
  for (const part of value.split(';')) {
    if (!part.trim()) continue;
    const match = /^\s*([a-z][a-z0-9_-]*)\s*=\s*(.*?)\s*$/i.exec(part);
    if (!match) return { kind: 'malformed', reason: 'A tag is malformed.' };
    const key = match[1].toLowerCase();
    if (Object.hasOwn(tags, key)) return { kind: 'malformed', reason: `Duplicate ${key}= tag.` };
    tags[key] = match[2];
  }
  if (!Object.hasOwn(tags, 'p') && tags.v?.toUpperCase() !== 'DKIM1') return { kind: 'other' };
  if (Object.hasOwn(tags, 'v') && tags.v !== 'DKIM1') return { kind: 'malformed', reason: 'Unsupported DKIM version.' };
  if (!Object.hasOwn(tags, 'p')) return { kind: 'malformed', reason: 'The required p= public key is missing.' };
  const key = tags.p.replace(/\s/g, '');
  if (key && (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(key))) {
    return { kind: 'malformed', reason: 'p= is not valid base64.' };
  }
  return { kind: key ? 'key' : 'revoked', tags, keyType: tags.k || 'rsa', flags: tags.t || '' };
}

export async function googleDnsQuery(name, signal) {
  const url = new URL('https://dns.google/resolve');
  url.searchParams.set('name', name);
  url.searchParams.set('type', 'TXT');
  const response = await fetch(url, { signal, headers: { accept: 'application/dns-json' } });
  if (!response.ok) throw new Error(`Public DNS service returned HTTP ${response.status}.`);
  const body = await response.json();
  if (!body || !Number.isInteger(body.Status) || !Array.isArray(body.Answer ?? [])) {
    throw new Error('Public DNS service returned an invalid response.');
  }
  return body;
}

export async function checkSelector(domainInput, selectorInput, query = googleDnsQuery) {
  const input = validateInputs(domainInput, selectorInput);
  const aliases = [];
  const seen = new Set();
  let current = input.name;
  for (let hop = 0; hop <= 5; hop++) {
    const folded = current.toLowerCase();
    if (seen.has(folded)) return { ...input, status: 'error', detail: 'CNAME loop detected.', aliases };
    seen.add(folded);
    const data = await query(current);
    if (data.TC) return { ...input, status: 'error', detail: 'DNS response was truncated; try again later.', aliases };
    if (data.Status !== 0 && data.Status !== 3) return { ...input, status: 'error', detail: `DNS lookup failed with status ${data.Status}; try again later.`, aliases };
    const answers = data.Answer ?? [];
    const owner = `${current.toLowerCase().replace(/\.$/, '')}.`;
    const atOwner = answers.filter((rr) => String(rr.name ?? '').toLowerCase().replace(/\.$/, '') + '.' === owner);
    const txt = atOwner.filter((rr) => rr.type === 16);
    const cnames = atOwner.filter((rr) => rr.type === 5);
    if (data.Status === 3 && !cnames.length) return { ...input, status: 'missing', detail: `DNS reports NXDOMAIN for ${current}.`, aliases };
    if (txt.length && cnames.length) return { ...input, status: 'error', detail: 'DNS returned both TXT and CNAME at the same name.', aliases };
    if (txt.length) {
      const records = txt.map((rr) => {
        try {
          const value = decodeTxtData(rr.data);
          return { value, parsed: parseKeyRecord(value) };
        } catch (error) {
          return { value: String(rr.data ?? ''), parsed: { kind: 'malformed', reason: error.message } };
        }
      });
      const keys = records.filter((record) => record.parsed.kind !== 'other');
      let status = 'found';
      let detail = 'A DKIM public key is published for this selector.';
      if (txt.length > 1) { status = 'problem'; detail = 'Multiple TXT records exist at this selector; DKIM results are undefined.'; }
      else if (!keys.length) { status = 'problem'; detail = 'TXT exists, but it does not look like a DKIM key record.'; }
      else if (keys[0].parsed.kind === 'malformed') { status = 'problem'; detail = keys[0].parsed.reason; }
      else if (keys[0].parsed.kind === 'revoked') { status = 'revoked'; detail = 'The selector is revoked: p= is empty.'; }
      return { ...input, status, detail, aliases, resolvedName: current, records };
    }
    if (cnames.length > 1) return { ...input, status: 'error', detail: 'Multiple CNAME records exist at the same name.', aliases };
    if (!cnames.length) return { ...input, status: 'missing', detail: `No TXT or CNAME record was returned for ${current}.`, aliases };
    const target = String(cnames[0].data ?? '').replace(/\.$/, '').toLowerCase();
    if (!target || target.length > 253 || !/^[a-z0-9_.-]+$/.test(target) || target.split('.').some((part) => !part)) return { ...input, status: 'error', detail: 'CNAME target is invalid.', aliases };
    aliases.push({ from: current, to: target });
    current = target;
  }
  return { ...input, status: 'error', detail: 'CNAME chain is longer than five hops.', aliases };
}
