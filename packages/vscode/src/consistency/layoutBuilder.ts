// The builder composes a pattern. Only the common core matcher interprets it.
export const layoutBuilderModel = String.raw`
  const fields = new Map([
    ['site', 'Site'], ['role', 'Role'], ['vendor', 'Vendor'], ['deviceType', 'Device type'],
    ['region', 'Region'], ['organisation', 'Organisation'], ['datacentre', 'Datacentre'],
    ['environment', 'Environment'], ['device', 'Device'],
  ]);
  const display = field => fields.get(field) || field;
  const lines = text => text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  const presetPath = name => '**/' + name + '/**';

  function fieldNames(patterns) {
    const names = new Set();
    for (const pattern of patterns) {
      for (const match of pattern.matchAll(/\{([a-zA-Z][a-zA-Z0-9_-]{0,63})\}/g)) names.add(match[1]);
    }
    return names;
  }

  function compose(parts) {
    const segments = [];
    for (const { value, mode, custom } of parts) {
      if (mode === 'fixed') {
        if (/[{}*?\r\n]/.test(value)) return { error: 'This name contains pattern characters. Choose Skip or a field.' };
        segments.push(value);
      } else if (mode === 'skip') segments.push('*');
      else if (mode === 'file') segments.push('{device}.' + value.split('.').at(-1));
      else if (mode === 'stem') segments.push('{device}.*');
      else {
        const name = mode === 'custom' ? custom.trim() : mode;
        if (!/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(name)) {
          return { error: 'Use a field name starting with a letter and up to 64 letters, numbers, underscores or hyphens.' };
        }
        segments.push('{' + name + '}');
      }
    }
    return { pattern: segments.join('/') };
  }
`;

export const layoutBuilderScript = String.raw`
  const sample = id('sample'), parts = id('segments'), patterns = id('patterns'), exclusions = id('exclusions');
  const presets = ['history','archive','backups','decommissioned','templates'];
  let samples = [], draft, segments, selected = [], seenFields;

  function option(select, value, label) {
    const item = el('option', label);
    item.value = value;
    select.append(item);
  }

  function loadSamples(preferred) {
    const term = id('sample-search').value.toLowerCase();
    const subset = samples.filter(path => path.toLowerCase().includes(term)).slice(0, 100);
    if (preferred && !subset.includes(preferred)) subset.unshift(preferred);
    sample.replaceChildren();
    for (const path of subset) option(sample, path, path);
    if (preferred) sample.value = preferred;
    if (!subset.length) option(sample, '', 'No matching paths');
    sample.disabled = !subset.length;
    renderSample();
  }
  function useSample(path) {
    if (draft) {
      id('builder').open = true;
      id('draft-hint').textContent = 'Add or clear your pattern before choosing another sample.';
      id('clear-pattern').focus();
      return;
    }
    id('sample-search').value = '';
    loadSamples(path);
    id('builder').open = true;
    sample.focus();
  }

  function renderSample() {
    parts.replaceChildren();
    const values = sample.value ? sample.value.split('/') : [];
    segments = values.map((value, i) => {
      const file = i === values.length - 1;
      const select = el('select');
      select.id = 'part-' + i;
      const label = el('label', value, 'segment');
      label.htmlFor = select.id;
      if (file) {
        if (value.lastIndexOf('.') > 0 && !value.endsWith('.') && !/[{}*?\r\n]/.test(value.split('.').at(-1))) {
          option(select, 'stem', 'Device · any extension');
          option(select, 'file', 'Device · .' + value.split('.').at(-1) + ' only');
        }
        option(select, 'device', 'Full filename');
      } else {
        option(select, 'skip', 'Skip');
        for (const [name, title] of fields) if (name !== 'device') option(select, name, title);
      }
      option(select, 'fixed', 'Fixed text');
      if (file) option(select, 'skip', 'Skip');
      option(select, 'custom', 'Custom field…');
      const custom = el('input');
      custom.placeholder = 'e.g. businessUnit';
      custom.maxLength = 64;
      custom.setAttribute('aria-label', 'Custom field for ' + value);
      custom.hidden = true;
      const line = el('div', '', 'pair');
      const controls = el('div', '', 'controls');
      controls.append(select, custom);
      line.append(label, controls);
      parts.append(line);
      select.addEventListener('change', () => {
        custom.hidden = select.value !== 'custom';
        if (!custom.hidden) custom.focus();
        build();
      });
      custom.addEventListener('input', build);
      return { value, select, custom };
    });
    build(false);
  }

  function build(edit = true) {
    const result = compose(segments.map(item => ({
      value:item.value, mode:item.select.value, custom:item.custom.value,
    })));
    if (edit && result.pattern && lines(patterns.value).includes(result.pattern)) {
      result.error = 'This pattern is already in the list.';
    }
    draft = edit ? result : undefined;
    id('generated').textContent = result.error || result.pattern;
    id('generated').classList.toggle('warning', !!result.error);
    id('add-pattern').disabled = !sample.value || !!result.error;
    id('clear-pattern').hidden = !edit;
    id('draft-hint').textContent = edit ? 'Preview includes this draft. Add or clear it before saving.' : '';
    sample.disabled = edit || !sample.value;
    id('sample-search').disabled = edit;
    if (edit) changed();
  }

  function commitPattern(add) {
    if (add) patterns.value = [...lines(patterns.value), id('generated').textContent].join('\n');
    else {
      const saved = fieldNames(lines(patterns.value));
      selected = selected.filter(field => saved.has(field));
    }
    renderSample();
    changed();
    if (add) {
      id('builder').open = false;
      patterns.focus();
      patterns.setSelectionRange(patterns.value.length, patterns.value.length);
    } else sample.focus();
  }

  function choose(field, checked) {
    selected = checked ? [...selected, field] : selected.filter(name => name !== field);
    changed();
    if (!checked && !fieldNames(layout.patterns).has(field)) patterns.focus();
  }

  function showFields() {
    const available = fieldNames(layout.patterns);
    const names = new Set([...available, ...selected]);
    const key = JSON.stringify([[...available], [...names]]);
    id('field-hint').textContent = !names.size ? 'Map a folder to make grouping fields available.'
      : !selected.length ? 'Choose one or more fields. Leave them clear to compare by platform.'
      : 'Group by ' + selected.map(display).join(' + ') + '. Platforms stay separate.';
    if (seenFields === key) return;
    seenFields = key;
    const target = id('fields');
    target.replaceChildren();
    for (const field of names) {
      const availableHere = available.has(field);
      const label = el('label', '', availableHere ? '' : 'warning');
      const input = el('input');
      input.type = 'checkbox';
      input.value = field;
      input.checked = selected.includes(field);
      input.addEventListener('change', () => choose(field, input.checked));
      label.append(input, display(field) + (availableHere ? '' : ' (missing)'));
      target.append(label);
    }
  }

  for (const folder of presets) {
    const label = el('label');
    const input = el('input');
    input.type = 'checkbox';
    input.id = 'exclude-' + folder;
    input.addEventListener('change', () => {
      const path = presetPath(folder);
      const current = lines(exclusions.value);
      exclusions.value = (input.checked ? [...current, path] : current.filter(item => item.toLowerCase() !== path)).join('\n');
      changed();
    });
    label.append(input, folder);
    id('presets').append(label);
  }

  function readLayout() {
    const exclude = lines(exclusions.value);
    const globs = new Set(exclude.map(item => item.toLowerCase()));
    for (const folder of presets) id('exclude-' + folder).checked = globs.has(presetPath(folder));
    const active = lines(patterns.value);
    if (draft?.pattern) active.push(draft.pattern);
    return { version: 1, exclude, patterns: active, groupBy: selected };
  }

  id('sample-search').addEventListener('input', () => loadSamples());
  sample.addEventListener('change', renderSample);
  id('add-pattern').addEventListener('click', () => commitPattern(true));
  id('clear-pattern').addEventListener('click', () => commitPattern(false));
  patterns.addEventListener('input', () => draft ? build() : changed());
  exclusions.addEventListener('input', () => changed());
`;
