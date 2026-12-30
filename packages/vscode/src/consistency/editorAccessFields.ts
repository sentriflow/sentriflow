import { junosPermissionNames } from '@sentriflow/core';

// This runs in the webview. Only finite, credential-free SNMP descriptions cross
// the bridge. The host still validates every row (including imported policies).
export const accessCodec = String.raw`
  const permissions = ${JSON.stringify(junosPermissionNames)};
  const snmpAgent = [['agent enabled','Agent enabled'],['agent disabled','Agent disabled']];
  function snmpChoices(vendor) {
    if (vendor === 'mikrotik-routeros') return [
      ...snmpAgent, ['traps v1','Traps · v1'], ['traps v2c','Traps · v2c'], ['traps v3','Traps · v3'],
      ['community v1/v2c noAuthNoPriv','Community · v1/v2c noAuthNoPriv'],
      ['community v3 authNoPriv','Community · v3 authNoPriv'], ['community v3 authPriv','Community · v3 authPriv'],
    ];
    if (vendor === 'juniper-junos' || vendor === 'fortinet-fortigate') return [
      ...(vendor === 'juniper-junos' ? [] : snmpAgent),
      ['v1','v1'], ['v2c','v2c'], ['v3','v3 · version only'],
      ['v3 no-auth-no-priv','v3 · noAuthNoPriv'], ['v3 auth-no-priv','v3 · authNoPriv'], ['v3 auth-priv','v3 · authPriv'],
    ];
    const choices = [['community v1/v2c','Community · v1/v2c']];
    for (const [kind, label] of [['group','Group'], ['host','Host'], ['user','User']]) {
      if (kind !== 'user') choices.push([kind + ' v1',label + ' · v1'], [kind + ' v2c',label + ' · v2c']);
      choices.push([kind + ' v3 noauth',label + ' · v3 noAuthNoPriv'], [kind + ' v3 auth',label + ' · v3 authNoPriv'],
        [kind + ' v3 priv',label + ' · v3 authPriv']);
    }
    if (vendor === 'cisco-nxos') choices.push(
      ['v3 enforce-privacy','v3 · enforce privacy'], ['user v3 enforce-privacy','User · v3 enforce privacy']);
    return choices;
  }
  function accessForm(dimension, vendor) {
    if (dimension === 'snmpSecurity') return {
      noun: 'security profile', label: 'SNMP security', choices: snmpChoices(vendor),
      hint: 'Choose each required version and security level. Community strings, usernames and keys are excluded.',
    };
    const login = dimension === 'aaaAuthentication';
    if (!login && dimension !== 'aaaAuthorization') return;
    if (vendor === 'fortinet-fortigate') return {
      noun: 'source', label: login ? 'Administrator login' : 'Access profile',
      choices: login ? [['login local','Local'],['login remote','Remote']] : [['exec local','Local'],['exec remote','Remote override']],
      hint: 'Include both sources if they apply to different administrators.',
    };
    if (vendor === 'mikrotik-routeros') return login ? {
      label: 'Login order', choices: [['local','Local only'], ['local then radius','Local then RADIUS']],
    } : {
      noun: 'group setting', label: 'Authorization', choices: [
        ['local group','Local group'], ['radius group','RADIUS group'], ...['read','write','full'].map(
          role => ['radius default group ' + role,'RADIUS default · ' + role]),
      ],
      hint: 'Include both local and RADIUS groups when RADIUS is enabled. Add a default group if configured.',
    };
    if (vendor === 'juniper-junos') return login ? {
      kind: 'order', hint: 'Choose login methods in device order. Local means the Junos password method.',
    } : {
      kind: 'class', noun: 'authorization setting',
      hint: 'Match permissions for each login class. Permission order does not matter.',
    };
    return {
      kind: 'switch', noun: login ? 'method list' : 'authorization setting', login,
      hint: 'Match methods in configured order. Enter only list and server group names. Never enter keys.',
    };
  }
  function choiceScope(value) {
    return /^(agent|traps|radius default group) /.exec(value)?.[1] || value;
  }
  function decodeAccessRow(value, form, vendor) {
    if (form.choices) return { scope: value };
    const [scope, ...parts] = value.split(' ');
    const row = { ...blankAccessRow(form), scope };
    if (form.kind === 'class') {
      if (scope === 'login-class') [row.name, , ...row.permissions] = parts;
      return row;
    }
    if (form.kind === 'switch') {
      if (vendor === 'cisco-ios' && scope === 'config-commands') return { ...row, value: parts[0] };
      if (scope === 'commands' && vendor !== 'cisco-nxos' && /^(?:[0-9]|1[0-5]|all)$/.test(parts[0])) row.level = parts.shift();
      row.list = parts.shift();
    }
    row.methods = [];
    for (let i = 0; i < parts.length; i++) {
      row.methods.push(parts[i] === 'group' ? 'group ' + parts[++i] : parts[i]);
    }
    return row;
  }
  function encodeAccessRow(row, form, vendor) {
    if (form.choices) return row.scope || '?';
    const { scope } = row;
    if (form.kind === 'class') return scope === 'commands' ? 'commands tacacs+ disabled'
      : 'login-class ' + formToken(row.name) + ' permissions ' + row.permissions.map(formToken).sort().join(' ');
    const parts = [scope];
    if (form.kind === 'switch') {
      if (vendor === 'cisco-ios' && scope === 'config-commands') return scope + ' ' + formToken(row.value);
      let list = formToken(row.list);
      if (scope === 'commands' && vendor !== 'cisco-nxos') {
        if (row.level || vendor === 'cisco-ios') parts.push(formToken(row.level));
        // EOS consumes a numeric level or "all" before the list name.
        else if (/^all$/i.test(list) || /^\d{1,10}$/.test(list) && Number(list) <= 15) list = '?';
      }
      if (/^default$/i.test(list) || vendor !== 'cisco-ios' && /^console$/i.test(list)) list = list.toLowerCase();
      parts.push(list);
    }
    for (const method of row.methods) {
      if (method.startsWith('group ')) {
        const group = formToken(method.slice(6));
        parts.push('group', /^(radius|tacacs\+)$/i.test(group) ? group.toLowerCase() : group);
      } else parts.push(formToken(method));
    }
    return parts.join(' ');
  }
  function blankAccessRow(form) {
    if (form.choices) return { scope: '' };
    if (form.kind === 'class') return { scope: 'login-class', permissions: [''] };
    return { scope: form.login || form.kind === 'order' ? 'login' : 'exec', list: 'default', methods: [''] };
  }
`;

export const accessRows = String.raw`
    function accessRow(form, vendor, row, { choose, entry, sequence }) {
      if (form.choices) {
        choose('scope', form.label, form.choices, 'Choose setting');
      } else if (form.kind === 'class') {
        choose('scope','Authorization',[['login-class','Login class'],['commands','TACACS+ commands off']]);
        if (row.scope === 'login-class') {
          entry('name','Class name');
          sequence(row.permissions, 'Permission', permissions, { unordered: true });
        }
      } else if (form.kind === 'order') {
        sequence(row.methods, 'Method', [['local','Local'],['radius','RADIUS'],['tacacs+','TACACS+']]);
      } else {
        choose('scope','Applies to', form.login ? [['login','Login'],['enable','Enable']]
          : [['exec','Exec'],['commands','Commands'],['config-commands','Configuration commands']]);
        if (row.scope === 'config-commands' && vendor === 'cisco-ios') {
          choose('value','Authorization',switches,'Choose state');
          return;
        }
        if (row.scope === 'commands' && vendor !== 'cisco-nxos') {
          const levels = Array.from({ length: 16 }, (_, i) => String(i));
          if (vendor === 'arista-eos') levels.unshift(['','Unspecified'],['all','All']);
          choose('level','Privilege level',levels, vendor === 'cisco-ios' ? 'Choose level' : undefined);
        }
        if (vendor === 'cisco-nxos') choose('list','List',[['default','Default'],['console','Console']]);
        else entry('list','List name','default or name');
        const options = [
          ['group tacacs+','TACACS+ group'], ['group radius','RADIUS group'], ['group','Named server group'],
          ['local','Local'], ['local-case','Local (case-sensitive)'],
          ...(form.login ? [['enable','Enable'],['line','Line']] : [['if-authenticated','If authenticated']]),
          ['none','None'],
        ];
        sequence(row.methods, 'Method', options, { groups: true });
      }
    }
`;
