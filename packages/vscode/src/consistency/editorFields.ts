import { sshCipherNames, sshMacNames } from '@sentriflow/core';
import { accessCodec, accessRows } from './editorAccessFields';

export const fieldsCss = `
  #special-fields, .policy-fields, .policy-row { display: grid; gap: 8px; min-width: 0; }
  #special-fields input { width: 100%; }
  #special-fields :is(input, select, textarea) { font-weight: normal; }
  .policy-fields { grid-template-columns: repeat(auto-fit, minmax(min(100%, 125px), 1fr)); align-items: end; }
  .policy-row { margin: 0; padding: 6px 9px 9px; border: 1px solid var(--border); border-radius: 4px; }
  .policy-row legend { font-weight: 600; padding-inline: 5px; }
  .policy-fields.access { grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); }
  .policy-item { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
  .policy-item select { flex: 1 1 175px; }
  .policy-item input { flex: 1 1 115px; }
  .policy-fields:empty { display: none; }
  .policy-item button { padding-inline: 6px; min-width: 26px; }
  .policy-item .move { font-size: 17px; line-height: 1; }
  .policy-item .actions { gap: 3px; margin-inline-start: auto; }
  .policy-item .muted { font-variant-numeric: tabular-nums; }
  #special-fields pre { padding: 7px 9px; border-left: 2px solid var(--focus); background: var(--surface); max-height: 11em; overflow: auto; }
  #special-fields .text-button { justify-self: start; }
`;

// Serialize only the requirements. A field may be incomplete during input and undo,
// so retain its local form state separately from the host-validated policy values.
export const fieldsScript = String.raw`
  const sshAlgorithms = ${JSON.stringify({ sshCiphers: sshCipherNames, sshMacs: sshMacNames })};
  const formToken = value => value && !/\s/.test(value) ? value : '?';
  const opt = (name, value) => value ? ' ' + name + ' ' + formToken(value) : '';
  const lineToken = value => /^\d+$/.test(value) ? value : '?';
  const rangeToken = row => lineToken(row.first) + (row.last ? '-' + lineToken(row.last) : '');
  ${accessCodec}
  function timeoutRow(value, vendor) {
    const parts = value.split(' ');
    const output = parts.at(-1) === 'output';
    if (output) parts.pop();
    const seconds = Number(parts.pop().slice(0, -1));
    const [scope, ...rest] = parts;
    const row = { scope, minutes: String(Math.floor(seconds / 60)), seconds: String(seconds % 60), output: output ? 'yes' : 'no' };
    if (scope === 'login-class' || scope === 'admin-profile') row.name = rest[0];
    if (['vty', 'console', 'ssh'].includes(scope)) {
      row.command = rest.pop();
      if (row.command === 'idle-timeout') row.scope = 'management-' + scope;
      else if (vendor !== 'cisco-nxos') [row.first, row.last] = rest[0].split('-');
    }
    return row;
  }

  function timeoutLine(row, vendor) {
    const parts = [row.scope.replace(/^management-/, '')];
    const named = row.scope === 'admin-profile' || row.scope === 'login-class';
    if (named) parts.push(formToken(row.name));
    const line = row.scope === 'vty' || row.scope === 'console';
    const command = line ? row.command : row.scope.startsWith('management-') ? 'idle-timeout' : '';
    if (line && vendor !== 'cisco-nxos') parts.push(row.scope === 'vty' ? rangeToken(row) : lineToken(row.first));
    if (command) parts.push(command);
    const extra = command === 'exec-timeout' && vendor !== 'cisco-nxos' ? row.seconds || '0' : '0';
    const valid = /^\d{1,6}$/.test(row.minutes) && /^\d{1,2}$/.test(extra) && Number(extra) <= 59;
    parts.push((valid ? String(Number(row.minutes) * 60 + Number(extra)) : '?') + 's');
    if (command === 'session-timeout' && row.output === 'yes') parts.push('output');
    return parts.join(' ');
  }

  function decodePolicyRow(value, dimension, vendor) {
    const form = accessForm(dimension, vendor);
    if (form) return decodeAccessRow(value, form, vendor);
    const [scope, second, ...rest] = value.split(' ');
    switch (dimension) {
      case 'aaa': {
        const row = { scope, address: second };
        for (let i = 0; i < rest.length; i += 2) row[rest[i]] = rest[i+1];
        return row;
      }
      case 'managementAcl': {
        const [first, last] = second.split('-');
        const [family, acl, option, vrf] = rest;
        return { first, last, family, acl, option, vrf };
      }
      case 'sessionTimeout': return timeoutRow(value, vendor);
      case 'sshVersion': return { version: value.slice(7) };
      case 'sshCiphers':
      case 'sshMacs':
        if (second === 'mode' || second === 'cbc' || second === 'hmac-md5' && ['enabled', 'disabled'].includes(rest[0])) {
          return { scope: second, value: rest[0] };
        }
        return { scope, names: [second, ...rest] };
      default: return { scope, value: second };
    }
  }

  function encodePolicyRow(row, dimension, vendor) {
    const form = accessForm(dimension, vendor);
    if (form) return encodeAccessRow(row, form, vendor);
    const scope = row.scope;
    switch (dimension) {
      case 'aaa':
        return scope + ' ' + formToken(row.address) + (scope === 'tacacs+' ? opt('port', row.port)
          : opt('auth-port', row['auth-port']) + opt('acct-port', row['acct-port'])) + opt('vrf', row.vrf);
      case 'managementAcl':
        return 'vty ' + rangeToken(row) + ' ' + row.family + ' ' + formToken(row.acl) +
          (row.option ? ' ' + row.option + (row.option === 'vrfname' ? ' ' + formToken(row.vrf) : '') : '');
      case 'sessionTimeout': return timeoutLine(row, vendor);
      case 'sshVersion': return 'server ' + (row.version || '?');
      case 'sshMacs':
      case 'sshCiphers':
        if (scope === 'server' || scope === 'client') return scope + ' ' + row.names.map(formToken).join(' ');
        return 'server ' + scope + ' ' + formToken(row.value);
      default: return scope + ' ' + formToken(row.value);
    }
  }

  // Keep host validation authoritative. If the reported row has an empty
  // required control, explain which input to complete without echoing its value.
  function fieldError(host, error) {
    host.querySelector('[aria-invalid="true"]')?.removeAttribute('aria-invalid');
    if (!error) return '';
    const row = /\b(?:row|line) (\d+)\b/i.exec(error)?.[1];
    const field = [...host.querySelectorAll('[required]')].find(widget =>
      !widget.value.trim() && (!row || widget.dataset.control?.startsWith((Number(row) - 1) + '/')));
    if (!field) return error;
    field.setAttribute('aria-invalid', 'true');
    const prefix = row && host.querySelectorAll('.policy-row').length > 1 ? 'Row ' + row + '. ' : '';
    return prefix + field.dataset.missing;
  }

  const renderFields = (() => {
    const snapshots = new WeakMap();
    const switches = [['enabled','Enabled'],['disabled','Disabled']];
    const noticeModes = [['exact','Exact text'],['hostname','Ignore device hostname'],['fields','Ignore named fields'],
      ['hostname+fields','Ignore hostname and named fields']];
    let shown;
    function requireField(widget, message) {
      widget.required = true;
      widget.dataset.missing = message;
    }
    function selectControl(options, current, prompt) {
      const widget = node('select');
      if (prompt) widget.append(new Option(prompt, ''));
      for (const item of options) widget.append(typeof item === 'string' ? new Option(item, item) : new Option(item[1], item[0]));
      widget.value = current ?? '';
      return widget;
    }
    function textControl(current, hint, numeric = false) {
      const widget = node('input');
      widget.value = current || '';
      widget.placeholder = hint || '';
      if (numeric) widget.inputMode = 'numeric';
      widget.spellcheck = false;
      widget.autocomplete = 'off';
      widget.autocapitalize = 'off';
      return widget;
    }
    let fieldNumber = 0;
    function labelled(title, widget) {
      const field = node('div', undefined, 'field');
      const label = node('label', title);
      label.htmlFor = widget.id = 'policy-input-' + ++fieldNumber;
      widget.setAttribute('aria-describedby', 'value-error');
      field.append(label, widget);
      return field;
    }
    function help(text) { return node('p', text, 'muted small'); }
    function focusControl(host, key) {
      const fields = [...host.querySelectorAll('[data-control]')];
      const target = fields.find(field => field.dataset.control === key) || fields[0];
      target?.focus({ preventScroll: true });
      target?.scrollIntoView({ block: 'nearest' });
    }

    function noticeFields(host) {
      const saved = !input.noticeText && input.text;
      const mode = input.noticeMode || (saved && /^sha256\+([^:]+)/.exec(saved)?.[1]) || 'exact';
      const compose = (text, comparison, hostname, typing) => {
        const next = { mode: 'exact', text, noticeText: true, noticeMode: comparison, hostname };
        if (typing) shown = next;
        changeInput(next, typing);
        if (typing) shown = input;
      };
      host.append(help('Staging keeps only a fingerprint. Copy your text before switching settings or reviewing changes. Device banners stay unchanged.'));
      if (saved) {
        host.append(help('Comparison · ' + noticeModes.find(pair => pair[0] === mode)[1]),
          button('Compose replacement', () => {
            compose('', mode, '', false);
            host.querySelector('textarea')?.focus();
          }));
        return;
      }
      const selector = selectControl(noticeModes, mode);
      selector.addEventListener('change', () => {
        compose(input.text, selector.value, selector.value.includes('hostname') ? input.hostname || '' : '', false);
        host.querySelector('select')?.focus({ preventScroll: true });
      });
      host.append(labelled('Compare banners by', selector));
      if (mode.includes('hostname')) {
        const name = textControl(input.hostname, 'Hostname in the text below');
        name.addEventListener('input', () => compose(input.text, mode, name.value, true));
        host.append(labelled('Device hostname', name));
      }
      if (mode.includes('fields')) host.append(help('Values on Location, Site, Asset ID and Device ID lines may vary.'));
      const text = node('textarea');
      text.rows = 5;
      text.autocomplete = 'off';
      text.autocapitalize = 'off';
      text.spellcheck = false;
      text.placeholder = 'Enter the message without commands or delimiters';
      text.value = input.text;
      text.addEventListener('input', () => compose(text.value, mode, input.hostname || '', true));
      const previewBox = node('details');
      previewBox.id = 'banner-template';
      previewBox.append(node('summary', 'Preview compared text'), node('pre'));
      host.append(labelled('Banner text', text), previewBox);
    }

    ${accessRows}
    function rowFields(host, dimension, vendor) {
      const form = accessForm(dimension, vendor);
      const ios = vendor === 'cisco-ios', nxos = vendor === 'cisco-nxos', forti = vendor === 'fortinet-fortigate';
      const router = vendor === 'mikrotik-routeros';
      const ciphers = dimension === 'sshCiphers';
      const algorithms = ciphers || dimension === 'sshMacs';
      const scopes = [['server','Server']];
      if (algorithms && ios) scopes.push(['client', 'Client']);
      if (ciphers && nxos) scopes.push(['mode', 'Cipher mode']);
      if (algorithms && forti) scopes.push(ciphers ? ['cbc','CBC switch'] : ['hmac-md5','HMAC-MD5 switch']);
      const display = forti ? [['pre-login','Pre-login'],['post-login','Post-login']] : [['show-at-login','Show at login']];
      const timeoutScopes = forti ? [['admin','Administrator'],['admin-profile','Administrator profile']]
        : vendor === 'juniper-junos' ? [['login-class','Login class']] : [['vty','VTY'],['console','Console']];
      if (vendor === 'arista-eos') timeoutScopes.push(['management-ssh','Management SSH'],['management-console','Management console']);
      const once = algorithms ? scopes : dimension === 'bannerDisplay' ? display : form?.choices;
      const used = (scope, current) => rows.some(row => row !== current && choiceScope(row.scope) === choiceScope(scope));
      function blank(scope) {
        if (form) return blankAccessRow(form);
        switch (dimension) {
          case 'aaa': return { scope: router ? 'radius' : 'tacacs+' };
          case 'managementAcl': return { family: 'ipv4' };
          case 'sessionTimeout': return { scope: timeoutScopes[0][0], command: 'exec-timeout', output: 'no' };
          case 'sshCrypto': return { scope: 'strong-crypto' };
          default: return { scope, names: [''] };
        }
      }
      const rows = snapshots.has(input) ? structuredClone(snapshots.get(input)) :
        input.text ? input.text.split('\n').map(value => decodePolicyRow(value, dimension, vendor)) : [blank(once?.[0][0])];
      function commit(typing, focus) {
        const next = { mode: 'exact', text: rows.map(row => encodePolicyRow(row, dimension, vendor)).join('\n') };
        // Incomplete fields or equivalent keywords can serialize identically.
        // A selector may still change which dependent fields should be shown.
        if (input.text === next.text) {
          snapshots.set(input, structuredClone(rows));
          if (!typing) shown = undefined;
          renderForm();
        } else {
          snapshots.set(next, structuredClone(rows));
          if (typing) shown = next;
          changeInput(next, typing);
          if (typing) shown = input;
        }
        if (focus) focusControl(host, focus);
      }
      const noun = form?.noun || { aaa:'server', managementAcl:'binding', sessionTimeout:'timeout', bannerDisplay:'display setting',
        sshCiphers:'cipher setting', sshMacs:'MAC setting' }[dimension];
      if (form?.hint) host.append(help(form.hint));
      if (dimension === 'aaa') host.append(help('Enter the server address and any explicit ports. Leave unspecified ports blank. Never enter keys.'));
      if (dimension === 'managementAcl') host.append(help('Each range binds one ACL per address family. Check the report for gaps and undefined ACLs.'));
      if (algorithms) host.append(help('Match the configured order. Available names describe settings the scanner recognizes, including legacy algorithms.'));
      rows.forEach((row, index) => {
        const section = node(noun ? 'fieldset' : 'div', undefined, 'policy-row');
        const grid = node('div', undefined, form ? 'policy-fields access' : 'policy-fields');
        if (noun) section.append(node('legend', noun.charAt(0).toUpperCase() + noun.slice(1) + ' ' + (index + 1)));
        section.append(grid);
        const key = name => index + '/' + name;
        function add(name, title, widget, update) {
          const typing = widget.tagName === 'INPUT';
          widget.dataset.control = key(name);
          widget.addEventListener(typing ? 'input' : 'change', () => {
            row[name] = widget.value;
            if (update) update(widget.value);
            commit(typing, !typing && key(name));
          });
          grid.append(labelled(title, widget));
        }
        const entry = (name, label, hint, numeric) => {
          const widget = textControl(row[name], hint, numeric);
          if (['list','name','address','first','acl','minutes'].includes(name) ||
              name === 'vrf' && dimension === 'managementAcl') {
            requireField(widget, 'Enter a value for ' + label + '.');
          }
          add(name, label, widget);
        };
        const choose = (name, label, choices, prompt, update) => {
          const widget = selectControl(choices, row[name], prompt);
          if (prompt) requireField(widget, 'Choose a value for ' + label + '.');
          if (name === 'scope' && once) {
            for (const option of widget.options) {
              option.disabled = !!option.value && used(option.value, row);
            }
          }
          add(name, label, widget, update);
        };
        // Algorithms and authentication methods are ordered. Permissions are
        // a set. Keep the same keyboard/focus behavior for all three controls.
        function sequence(items, label, options, { groups = false, unordered = false, all = false } = {}) {
          const itemKey = slot => key((algorithms ? 'algorithm' : label.toLowerCase()) + slot);
          const noun = label === 'MAC' ? label : label.toLowerCase();
          items.forEach((item, position) => {
            const line = node('div', undefined, 'policy-item');
            const available = groups ? options : options.filter(option => {
              const value = typeof option === 'string' ? option : option[0];
              return item === value || !items.includes(value);
            });
            if (all && items.length === 1) available.push('all');
            const named = groups && item.startsWith('group ') && !options.some(([value]) => value === item);
            const choice = selectControl(available, named ? 'group' : item, 'Choose ' + noun);
            const title = label + ' ' + (position + 1);
            requireField(choice, 'Choose ' + title + (items.length > 1 ? ' or remove it.' : '.'));
            choice.dataset.control = itemKey(position);
            choice.setAttribute('aria-label', title);
            choice.setAttribute('aria-describedby', 'value-error');
            choice.addEventListener('change', () => {
              items[position] = choice.value === 'group' ? 'group ' : choice.value;
              commit(false, itemKey(position));
            });
            const number = node('span', String(position + 1), 'muted small');
            number.setAttribute('aria-hidden', 'true');
            line.append(number, choice);
            if (named) {
              const group = textControl(item.slice(6), 'Group name');
              requireField(group, 'Enter a group name for ' + title + '.');
              group.dataset.control = key('group' + position);
              group.setAttribute('aria-label', 'Group name for method ' + (position + 1));
              group.setAttribute('aria-describedby', 'value-error');
              group.addEventListener('input', () => {
                items[position] = 'group ' + group.value;
                commit(true);
              });
              line.append(group);
            }
            if (items.length > 1) {
              const controls = node('div', undefined, 'actions');
              function move(offset) {
                const target = position + offset;
                const label = offset > 0 ? 'down' : 'up';
                const action = button(offset > 0 ? '↓' : '↑', () => {
                  [items[position], items[target]] = [items[target], items[position]];
                  commit(false, itemKey(target));
                });
                action.classList.add('move');
                action.setAttribute('aria-label', 'Move ' + title + ' ' + label);
                action.title = 'Move ' + label;
                action.disabled = target < 0 || target >= items.length;
                return action;
              }
              const remove = button('Remove', () => {
                items.splice(position, 1);
                commit(false, itemKey(Math.min(position, items.length - 1)));
              });
              remove.setAttribute('aria-label','Remove ' + title);
              if (!unordered) controls.append(move(-1), move(1));
              controls.append(remove);
              line.append(controls);
            }
            section.append(line);
          });
          if (all && items.includes('all') || !groups && items.length >= options.length) return;
          const addItem = button('Add ' + noun, () => {
            items.push('');
            commit(false, itemKey(items.length - 1));
          });
          addItem.disabled = items.includes('');
          section.append(addItem);
        }
        const range = () => {
          entry('first','First line','0–99',true);
          entry('last','Last line','Single if blank',true);
        };
        if (form) {
          accessRow(form, vendor, row, { choose, entry, sequence });
        } else if (dimension === 'aaa') {
          const protocols = [['radius','RADIUS']];
          if (!router || row.scope === 'tacacs+') protocols.unshift(['tacacs+', 'TACACS+']);
          choose('scope','Protocol',protocols);
          entry('address',router ? 'IP address' : 'IP or hostname');
          if (!ios && !forti || row.vrf) entry('vrf','VRF','Optional');
          if (row.scope === 'tacacs+') entry('port','Port','Optional',true);
          else {
            entry('auth-port','Auth port','Optional',true);
            if (!forti || row['acct-port']) entry('acct-port','Accounting port','Optional',true);
          }
        } else if (dimension === 'managementAcl') {
          range();
          choose('family','Family',[['ipv4','IPv4'],['ipv6','IPv6']]);
          entry('acl','ACL name or number');
          choose('option','VRF option',[['','None'],['vrf-also','Include VRFs'],['vrfname','Named VRF']]);
          if (row.option === 'vrfname') entry('vrf','VRF name');
        } else if (dimension === 'sessionTimeout') {
          choose('scope','Scope',timeoutScopes,undefined,() => {
            if (!row.command || row.command === 'idle-timeout') row.command = 'exec-timeout';
            row.output ??= 'no';
          });
          if (row.scope === 'login-class' || row.scope === 'admin-profile') entry('name','Name');
          const line = row.scope === 'vty' || row.scope === 'console';
          if (line) {
            if (!nxos && row.scope === 'vty') range();
            if (!nxos && row.scope === 'console') entry('first','Console line','0–99',true);
            choose('command','Timer',['exec-timeout','session-timeout','absolute-timeout']);
            if (ios && row.command === 'session-timeout') choose('output','Include output',[['no','No'],['yes','Yes']]);
          }
          entry('minutes','Minutes',forti ? '0–480' : vendor === 'juniper-junos' ? '0–1440' : '0–525600',true);
          if (line && row.command === 'exec-timeout' && !nxos) entry('seconds','Extra seconds','0–59',true);
        } else if (dimension === 'sshVersion') {
          const versions = [['2','Version 2']];
          if (!forti) versions.push(['1','Version 1']);
          if (!ios) versions.push(['1 2','Versions 1 and 2']);
          choose('version','Server version',versions,'Choose version');
        } else if (dimension === 'sshCrypto') {
          choose('value','Strong cryptography',switches,'Choose state');
        } else if (dimension === 'bannerDisplay') {
          choose('scope','Display',display);
          choose('value','State',switches,'Choose state');
        } else if (algorithms) {
          choose('scope','Applies to',scopes,undefined,() => { row.names ??= ['']; });
          if (row.scope === 'mode') choose('value','Mode',[['strong','Strong'],['weak','Weak']],'Choose mode');
          else if (row.scope === 'cbc' || row.scope === 'hmac-md5') choose('value','State',switches,'Choose state');
          else sequence(row.names, ciphers ? 'Cipher' : 'MAC', sshAlgorithms[dimension], { all: nxos });
        }
        if (noun && rows.length > 1) {
          const controls = node('div', undefined, 'actions');
          const remove = button('Remove ' + noun, () => {
            rows.splice(index,1);
            commit(false, Math.min(rows.length - 1,index) + '/scope');
          });
          remove.setAttribute('aria-label', 'Remove ' + noun + ' ' + (index + 1));
          controls.append(remove);
          section.append(controls);
        }
        host.append(section);
      });
      const available = once?.find(([scope]) => !used(scope));
      if (noun && rows.length < 256 && (!once || available)) {
        const addRow = button('Add ' + noun, () => {
          rows.push(blank(available?.[0]));
          commit(false, (rows.length - 1) + (dimension === 'managementAcl' ? '/first' : '/scope'));
        });
        if (form?.choices) addRow.disabled = rows.some(row => !row.scope);
        host.append(addRow);
      }
    }

    return function renderFields() {
      const host = byId('special-fields');
      const {dimension, vendor} = state.target;
      const specialized = !['ntp','dns','syslog'].includes(dimension);
      if (!specialized || input.mode !== 'exact') {
        host.replaceChildren();
        shown = undefined;
        return specialized;
      }
      if (shown !== input) {
        shown = input;
        host.replaceChildren();
        if (['loginBanner','motdBanner','execBanner'].includes(dimension)) noticeFields(host);
        else rowFields(host, dimension, vendor);
      }
      const box = byId('banner-template');
      if (box) {
        box.hidden = !preview?.noticeTemplate;
        box.querySelector('pre').textContent = preview?.noticeTemplate || '';
      }
      return true;
    };
  })();

  byId('special-fields').addEventListener('focusout', () => { typing = false; });
`;
