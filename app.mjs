import { checkSelector } from './checker.mjs';

const form = document.querySelector('form');
const output = document.querySelector('#result');
const button = document.querySelector('button[type="submit"]');

function line(parent, tag, text, className) {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  parent.append(element);
  return element;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  output.replaceChildren();
  button.disabled = true;
  line(output, 'p', 'Checking public DNS…');
  try {
    const result = await checkSelector(form.elements.domain.value, form.elements.selector.value);
    output.replaceChildren();
    output.dataset.status = result.status;
    line(output, 'h2', result.status === 'found' ? 'Key record found' : result.status === 'revoked' ? 'Selector revoked' : result.status === 'missing' ? 'Record not found' : 'Needs attention');
    line(output, 'p', result.detail);
    line(output, 'p', `Queried: ${result.name}`, 'mono');
    for (const alias of result.aliases) line(output, 'p', `CNAME: ${alias.from} → ${alias.to}`, 'mono');
    for (const record of result.records ?? []) {
      line(output, 'h3', 'TXT record');
      line(output, 'pre', record.value);
      if (record.parsed.kind === 'key' || record.parsed.kind === 'revoked') {
        line(output, 'p', `Key type: ${record.parsed.keyType}${record.parsed.flags ? ` · Flags: ${record.parsed.flags}` : ''}`);
        if (record.parsed.flags.split(':').includes('y')) line(output, 'p', 'The t=y flag marks this selector as testing.');
      }
    }
    line(output, 'p', 'This is a DNS lookup for one selector. It does not verify an email signature, discover every selector, or prove DMARC alignment.', 'limit');
  } catch (error) {
    output.replaceChildren();
    output.dataset.status = 'error';
    line(output, 'h2', 'Could not complete lookup');
    line(output, 'p', error.message || 'Please try again.');
  } finally {
    button.disabled = false;
  }
});
