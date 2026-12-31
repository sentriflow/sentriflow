/** Specialized controls share the editor's input history, host preview and accessible field helpers. */
export const noticeFieldsScript = String.raw`
    function noticeFields(host) {
      const fingerprint = !input.noticeText && input.text;
      const template = fingerprint && templateFor(fingerprint);
      const mode = input.noticeMode || fingerprintMode(fingerprint);
      const name = input.templateName ?? template?.name ?? '';
      const approved = input.storeText ?? !!template?.hasText;
      function update(patch, typing = false) {
        const next = { ...input, ...patch };
        if (typing) shown = next;
        changeInput(next, typing);
        if (typing) shown = input;
      }

      if (fingerprint) {
        const tools = node('div', undefined, 'notice-tools');
        const view = button('View expected', () => noticeAction('view', { fingerprint, dimension:state.target.dimension }));
        const edit = button('Edit text', () => loadNotice(fingerprint));
        const replace = button('Write replacement', () => {
          changeInput({mode:'exact', text:'', noticeMode:mode, hostname:'', noticeText:true});
          host.querySelector('textarea')?.focus();
        });
        tools.append(view, edit, replace, fingerprintDetails(fingerprint));
        const source = state.notice?.variants.find(item => item.fingerprint === fingerprint)?.source;
        const origin = template?.hasText ? 'Approved policy text available' :
          source ? 'Matching sample · ' + source : 'No matching sample in this scope. A fingerprint alone cannot recover the text.';
        host.append(help(noticeModeName(mode) + ' · ' + origin), tools);
      } else {
        const selector = selectControl(noticeModes, mode);
        selector.addEventListener('change', () => {
          update({noticeText:true, noticeMode:selector.value, hostname:selector.value.includes('hostname') ? input.hostname || '' : ''});
          host.querySelector('select')?.focus({ preventScroll:true });
        });
        const controls = node('div', undefined, 'notice-options');
        controls.append(labelled('Compare banners by', selector));
        if (mode.includes('hostname')) {
          const sample = textControl(input.hostname, 'Hostname in the text below');
          requireField(sample, 'Enter a valid sample hostname, or choose a mode that keeps hostnames literal.');
          sample.addEventListener('input', () => update({noticeText:true, hostname:sample.value}, true));
          controls.append(labelled('Sample hostname', sample));
        }
        host.append(controls);
        if (mode.includes('hostname')) host.append(help('Enter the hostname used in this example. To keep it literal, choose a mode that checks hostnames.'));
        if (mode.includes('fields')) host.append(help('Single values on Location, Site, Asset, Asset ID and Device ID lines may vary.'));
        const text = node('textarea');
        text.rows = 5;
        text.autocomplete = 'off';
        text.autocapitalize = 'off';
        text.spellcheck = false;
        text.placeholder = 'Enter the message without commands or delimiters';
        text.value = input.text;
        requireField(text, 'Enter the banner text or choose Require absence.');
        text.addEventListener('input', () => update({text:text.value, noticeMode:mode, noticeText:true}, true));
        const box = node('details');
        box.id = 'banner-template';
        box.open = mode !== 'exact';
        box.append(node('summary', 'Preview compared text'), help('Highlighted placeholders can vary by device.'), node('pre'));
        host.append(labelled('Banner text', text), box);
      }

      const fields = node('div', undefined, 'notice-options');
      const title = textControl(name, 'e.g. Corporate access warning');
      if (approved) requireField(title, 'Name this template to include approved text.');
      title.addEventListener('input', () => update({templateName:title.value, storeText:approved}, true));
      const storage = selectControl([['private','Fingerprint only'],['approved','Approved text + fingerprint']], approved ? 'approved' : 'private');
      storage.addEventListener('change', () => {
        const storeText = storage.value === 'approved';
        if (storeText && fingerprint && !template?.hasText) {
          // Show the exact body that would go into the policy before enabling plaintext.
          storage.value = 'private';
          return loadNotice(fingerprint, true);
        }
        update({templateName:title.value, storeText});
        host.querySelector(approved || title.value ? '[data-storage]' : '[data-template-name]')?.focus({preventScroll:true});
      });
      storage.dataset.storage = '';
      title.dataset.templateName = '';
      const storageHint = approved
        ? 'Anyone with the policy can read the text, including ignored fields and any sample hostname.'
        : 'The policy keeps the fingerprint and optional name. Without a matching capture, the wording cannot be recovered.';
      const removed = template?.hasText && !approved;
      const privacy = node('p', removed ? 'This removes the approved wording wherever this template is used in the policy.' : storageHint,
        approved || removed ? 'warning small' : 'muted small');
      privacy.id = 'banner-storage-hint';
      fields.append(labelled(approved ? 'Template name (required)' : 'Template name (optional)', title), labelled('Policy storage', storage));
      storage.setAttribute('aria-describedby', 'banner-storage-hint value-error');
      const storageOptions = node('div', undefined, 'field');
      storageOptions.id = 'banner-storage';
      storageOptions.append(fields, privacy, help('Name and storage are shared wherever this fingerprint is used in the policy.'));
      const shared = node('div', undefined, 'field small');
      shared.id = 'banner-shared';
      shared.setAttribute('role', 'status');
      shared.hidden = true;
      host.append(shared, storageOptions);
    }

    // Re-entering an existing fingerprint reuses its metadata by default. Never
    // imply that an existing plaintext policy will become fingerprint-only.
    function renderSharedTemplate() {
      const shared = byId('banner-shared');
      const template = templateFor(previewFingerprint());
      const retained = template && input.storeText === undefined;
      byId('banner-storage').hidden = !!retained;
      shared.hidden = !template;
      shared.replaceChildren();
      if (!template) return;
      const label = '“' + template.name + '”';
      if (retained) {
        const storage = template.hasText ? 'its existing approved text' : 'fingerprint-only storage';
        shared.append(node('p', 'Matches the shared template ' + label + '. The draft keeps ' + storage + '. Your typed text is used only for comparison.', template.hasText ? 'warning' : 'muted'),
          button('Review shared template', () => useNotice(template.fingerprint)));
      } else if (template.hasText && !input.storeText) {
        shared.append(node('p', 'This removes the approved wording from ' + label + ' everywhere in this policy.', 'warning'));
      } else if (template.name !== input.templateName || !!input.storeText !== template.hasText) {
        shared.append(node('p', 'These changes affect every requirement using ' + label + '.', 'warning'));
      }
      shared.hidden = !shared.childNodes.length;
    }

    function renderComparedText(box) {
      renderSharedTemplate();
      const text = preview?.noticeTemplate;
      box.hidden = !text;
      const output = box.querySelector('pre');
      output.replaceChildren();
      if (!text) return;
      // Literal braces are escaped by the core in non-exact mode. Never mark them as ignored.
      const parts = input.noticeMode && input.noticeMode !== 'exact' ? text.split(/(\{\{(?:hostname|field)\}\})/g) : [text];
      const hint = box.querySelector('p');
      hint.hidden = parts.length === 1 && (!input.noticeMode || input.noticeMode === 'exact');
      hint.textContent = parts.length === 1 ? 'No hostname or field values were ignored.' : 'Highlighted placeholders can vary by device.';
      for (let i = 0; i < parts.length; i++) output.append(i % 2 ? node('mark', parts[i]) : parts[i]);
    }
`;
