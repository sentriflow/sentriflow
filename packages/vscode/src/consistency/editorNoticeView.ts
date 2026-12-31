/** Policy webview. Viewing an observed or approved body is always a separate user action. */
export const noticeCss = `
  #notice-comparison { margin-top: 6px; }
  .notice-options { display: grid; gap: 8px 12px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 225px), 1fr)); align-items: end; }
  .notice-tools { display: flex; gap: 4px 8px; flex-wrap: wrap; align-items: center; }
  .notice-tools button, .notice-view { min-height: 24px; padding: 2px 4px; text-align: left; }
  .notice-tools summary { padding-block: 2px; }
  .notice-tools details[open] { flex-basis: 100%; }
  .notice-tools code { display: block; user-select: all; }
  .notice-item { padding: 8px 0; }
  .notice-item + .notice-item { border-top: 1px solid var(--border); }
  .notice-item[aria-current=true] h3::after { content: ' · Selected'; color: var(--muted); font-weight: 400; }
  .notice-item .notice-tools { margin-top: 3px; }
  .notice-item .bar { gap: 2px 10px; }
  .notice-item h3 { flex: 1 1 150px; }
  .notice-selected { font-weight: 600; }
  #banner-template mark { color: var(--fg); background: var(--vscode-editor-findMatchHighlightBackground, #ad8f2366); text-decoration: underline; }
  #banner-template pre { margin-top: 4px; }
  .overview-line .notice-view { padding-inline: 4px; margin-left: 4px; font-weight: normal; }
`;

export const noticeScript = String.raw`
  const noticeModes = [['exact','Exact text'],['hostname','Ignore device hostname'],['fields','Ignore named fields'],
    ['hostname+fields','Ignore hostname and named fields']];
  const noticeModeName = mode => noticeModes.find(entry => entry[0] === mode)?.[1] || 'Exact text';
  const fingerprintMode = fingerprint => /^sha256\+([^:]+)/.exec(fingerprint)?.[1] || 'exact';
  const previewFingerprint = () => (preview?.hierarchy ? preview.hierarchy.declared : preview?.values)?.[0];
  const templateFor = (fingerprint, templates = state.templates) => templates?.find(item => item.fingerprint === fingerprint);
  function previousTemplates() {
    const entries = new Map(state.templates?.map(template => [template.fingerprint, template]));
    for (const {template} of state.changes) {
      if (template?.after) entries.delete(template.after.fingerprint);
      if (template?.before) entries.set(template.before.fingerprint, template.before);
    }
    return Array.from(entries.values());
  }
  function noticeTitle(fingerprint, templates = preview?.templates || state.templates) {
    const named = templateFor(fingerprint, templates);
    const short = fingerprint.slice(-64, -56);
    if (named) return templates.some(entry => entry !== named && entry.name === named.name) ? named.name + ' · ' + short : named.name;
    const position = state.notice?.variants.findIndex(item => item.fingerprint === fingerprint) ?? -1;
    return position >= 0 ? 'Variant ' + number(position + 1) : 'Unnamed banner · ' + short;
  }
  function fingerprintDetails(value) {
    const detail = node('details', undefined, 'small');
    detail.append(node('summary', 'Fingerprint'), node('code', value));
    return detail;
  }
  function noticeAction(action, options) {
    if (!blocked() && !waitingFor) post('noticeAction', {action, ...options});
  }
  function addNoticeView(host, fingerprint, dimension) {
    if (!isFingerprint(fingerprint)) return;
    // Only staged values are available to the host's local viewer.
    if (dirty() && dimension === state.target.dimension && previewFingerprint() === fingerprint && input.noticeText) return;
    const view = button('View expected', () => noticeAction('view', {fingerprint, dimension}));
    view.classList.add('notice-view');
    view.setAttribute('aria-label', 'View expected ' + settingName(dimension) + ' · ' + noticeTitle(fingerprint));
    host.append(view);
  }

  function useNotice(fingerprint) {
    changeInput(fingerprint ? {mode:'exact', text:fingerprint} : {mode:'absent', text:''});
    if (fingerprint) byId('special-fields').querySelector('button')?.focus();
    else byId('mode').focus();
  }

  function renderTemplatePicker() {
    const host = byId('notice-picker');
    host.hidden = !state.notice || !state.templates?.length;
    host.replaceChildren();
    if (host.hidden) return;
    const label = node('label', 'Reuse a policy template');
    const picker = node('select');
    picker.id = label.htmlFor = 'notice-templates';
    picker.append(new Option('Choose a template…', ''));
    for (const item of state.templates) {
      const storage = item.hasText ? 'approved text' : 'fingerprint only';
      picker.append(new Option(noticeTitle(item.fingerprint, state.templates) + ' · ' + noticeModeName(fingerprintMode(item.fingerprint)) + ' · ' + storage, item.fingerprint));
    }
    picker.addEventListener('change', () => {
      const fingerprint = picker.value;
      picker.value = '';
      if (fingerprint) useNotice(fingerprint);
    });
    host.append(label, picker);
  }

  // Tie each load to the current edit. A slow disk read must not replace newer input, even after Undo.
  let noticeLoad;
  function loadNotice(fingerprint, approve = false) {
    byId('notice-load-error').hidden = true;
    noticeLoad = {requestId, fingerprint, approve};
    noticeAction('edit', {fingerprint, requestId});
  }
  function acceptNoticeEdit(message) {
    if (!noticeLoad || blocked() || waitingFor || dialog.open || !state?.notice ||
        state.revision !== message.revision || state.target.dimension !== message.dimension ||
        message.requestId !== requestId || noticeLoad.requestId !== requestId || noticeLoad.fingerprint !== message.fingerprint) return;
    const approve = noticeLoad.approve;
    noticeLoad = undefined;
    changeInput({mode:'exact', text:message.text, noticeText:true, hostname:message.hostname || '',
      noticeMode:message.noticeMode, ...(approve || input.templateName !== undefined || message.templateName
        ? {templateName:input.templateName ?? message.templateName ?? '', storeText:approve || (input.storeText ?? message.storeText)}
        : {})});
    byId('special-fields').querySelector(approve && !input.templateName ? '[data-template-name]' : 'textarea')?.focus();
  }

  function markSelectedNotice() {
    if (!state.notice) return;
    const selected = input.mode === 'absent' ? '' : input.mode === 'exact' && !input.noticeText && input.text ? input.text : undefined;
    for (const use of byId('variants').querySelectorAll('[data-notice]')) {
      use.hidden = use.dataset.notice === selected;
      use.closest('li').setAttribute('aria-current', String(use.hidden));
    }
  }

  function renderNoticeVariants(focusIndex) {
    const {variants, expected, mode, unassessed} = state.notice;
    const assessed = variants.reduce((total, variant) => total + variant.count, 0);
    const scope = state.hierarchy ? scopeNames[editScope()] : groupTarget() ? 'Peer group' : 'Platform';
    setText('variants-title', 'Observed banners · ' + scope);
    setText('variants-count', countOf(assessed, 'assessed capture') + (unassessed ? ' · ' + number(unassessed) + ' unassessed' : ''));
    const comparison = byId('notice-comparison');
    const previous = comparison.querySelector('select')?.value;
    const samples = variants.filter(variant => variant.fingerprint);
    const sampleTitle = item => {
      const variant = 'Variant ' + number(item.index + 1);
      const template = templateFor(item.fingerprint);
      return template ? template.name + ' · ' + variant : variant;
    };
    const canCompare = expected && samples.some(sample => sample.fingerprint !== expected) || samples.length > 1;
    const picker = node('select');
    comparison.replaceChildren(node('p', noticeModeName(mode) + ' · View samples locally before choosing a requirement.', 'small muted'));
    if (canCompare) {
      const label = node('label', 'Compare with');
      picker.id = label.htmlFor = 'notice-base';
      if (expected) picker.append(new Option('Staged expectation · ' + noticeTitle(expected, state.templates), 'expected'));
      for (const sample of samples) {
        picker.append(new Option(sampleTitle(sample) + ' · ' + sample.source, String(sample.index)));
      }
      if (focusIndex !== undefined && previous) picker.value = previous;
      comparison.append(label, picker);
    }

    const list = byId('variants');
    const rows = [];
    list.replaceChildren();
    variants.slice(0, variantLimit).forEach(({fingerprint, source, count, index, majority}, position) => {
      const row = node('li', undefined, 'notice-item');
      const heading = node('div', undefined, 'bar');
      const title = fingerprint ? sampleTitle({fingerprint, index}) : 'No explicit banner';
      const usage = number(count) + ' of ' + number(assessed) + (majority ? ' · majority' : '');
      heading.append(node('h3', title), node('span', usage, 'small'));
      const tools = node('div', undefined, 'notice-tools');
      row.append(heading, node('p', 'Example · ' + source, 'muted small'), tools);
      function add(label, action) {
        const control = button(label, action);
        control.setAttribute('aria-label', label + ' · ' + title + ' · ' + source);
        tools.append(control);
        return control;
      }
      if (fingerprint) {
        add('View text', () => noticeAction('sample', {index}));
        if (mode !== 'exact') add('Preview ignored text', () => noticeAction('preview', {index}));
        if (canCompare) {
          const compare = add('Compare', () => {
            if (picker.value === 'expected') noticeAction('compare', {fingerprint:expected, index});
            else noticeAction('compareSamples', {base:Number(picker.value), index});
          });
          const base = node('span', undefined, 'notice-selected small');
          tools.append(base);
          rows.push(() => {
            const matches = picker.value === 'expected' && fingerprint === expected;
            compare.hidden = matches || picker.value === String(index);
            base.hidden = !compare.hidden;
            base.textContent = matches ? 'Matches expectation' : 'Comparison base';
            const against = picker.value === 'expected' ? 'expectation' : 'variant ' + number(Number(picker.value) + 1);
            compare.setAttribute('aria-label', 'Compare ' + title + ' with ' + against);
            compare.title = 'Compare with ' + against;
          });
        }
      }
      const use = fingerprint ? 'Use this banner' : 'Require absence';
      add(use + (state.hierarchy && editScope() !== 'device' ? ' at ' + scope + ' scope' : ''), () => useNotice(fingerprint)).dataset.notice = fingerprint || '';
      if (fingerprint) tools.append(fingerprintDetails(fingerprint));
      list.append(row);
      if (position === focusIndex) row.tabIndex = -1;
    });
    const update = () => rows.forEach(updateRow => updateRow());
    picker.addEventListener('change', update);
    update();
    markSelectedNotice();
    const focus = focusIndex === undefined ? undefined : list.children[focusIndex];
    if (focus) (focus.querySelector('button:not([hidden])') || focus).focus();
    byId('more-variants').hidden = variants.length <= variantLimit;
    byId('variants-empty').hidden = variants.length !== 0;
  }

  function describeNoticeChange(item, {before, after, textChanged, hostnameChanged}) {
    const description = template => template
      ? template.name + ' · ' + (template.hasText ? 'Approved text in policy' : 'Fingerprint only')
      : 'No named template';
    const details = node('dl');
    details.append(fact('Before', description(before)), fact('Draft', description(after)));
    item.append(node('h3', 'Banner template · shared across this policy'), details);
    if (textChanged || hostnameChanged) {
      const label = textChanged && hostnameChanged ? 'Approved text and sample hostname'
        : hostnameChanged ? 'Sample hostname' : 'Approved text';
      item.append(node('p', label + ' changed. The comparison fingerprint is unchanged.', 'small'));
    }
    if (after?.hasText) item.append(node('p', 'Anyone with this policy file can read the approved text and any sample hostname.', 'small warning'));
  }
`;
