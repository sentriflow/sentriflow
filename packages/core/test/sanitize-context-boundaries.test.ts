import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src/sanitize';
import { LineClaims } from '../src/sanitize/claims';
import { scanPatterns } from '../src/sanitize/patterns';
const value = 'Gv2Y1AzT7EbLmQ6JoV8CyRKf';
const suffix = 'XYsLqHRPtZbCaMVeAwJkNFoDU57831';
for (const keepText of [false, true]) {
  describe('sanitiser credential and syntax boundaries', () => {
    const xml = { vendorId: 'paloalto-panos', keepText };
    const cli = { vendorId: 'cisco-ios', keepText };
    test('retains XML names, including attribute separators, and screens values independently', () => {
      const before = '<config>\r\n<'+value+'\r\n '+value+' = "'+value+'" a="x>y">'+value+'</'+value+'   >\r\n</config>';
      const after = before.replace('= "'+value+'"','= "sftoken-1"').replace('>'+value+'<','>sftoken-1<');
      const out = sanitizeConfig(before,xml);
      expect(out.text).toBe(after);
      expect(out.spans.map(s=>s.category)).toEqual(['token','token']);
      expect(sanitizeConfig(out.text,xml).spans).toEqual([]);
      const self = '<config><'+value+' '+value+'="plain"/></config>';
      expect(sanitizeConfig(self,xml).text).toBe(self);
    });
    test('retains a parsed tag name without exempting the same value in CDATA, text or an attribute', () => {
      const input='<config><'+value+' v="'+value+'"><![CDATA['+value+']]></'+value+'></config>';
      expect(sanitizeConfig(input,xml).text).toBe('<config><'+value+' v="sftoken-1"><![CDATA[sftoken-1]]></'+value+'></config>');
      expect(sanitizeConfig('custom '+value,cli).text).toBe('custom sftoken-1');
    });
    test('redacts the Discord webhook credential without swallowing message routes or numeric identifiers', () => {
      const prefix='https://discord.com/api/v10/webhooks/123456789012345678/';
      const out=sanitizeConfig('custom '+prefix+suffix+'/messages/123456789012345679',cli);
      expect(out.text.endsWith('/api/v10/webhooks/123456789012345678/sftoken-1/messages/123456789012345679')).toBe(true);
      expect(sanitizeConfig(out.text,cli).spans).toEqual([]);
      for (const uri of ['https://discord.com.example.net/api/webhooks/123456789012345678/'+value,'https://discord.com/api/webhooks/name/'+value,'https://discord.com/api/v10/public/123456789012345678/'+value]) expect(sanitizeConfig('custom '+uri,cli).text.endsWith(value)).toBe(true);
    });
    test('redacts the credential slot of a Slack webhook and preserves host, path IDs and query handling', () => {
      // Reserved example identifiers, not an operational webhook.
      const path = '/services/T01234567/B01234567/';
      for (const candidate of [value, suffix]) {
        const before='custom https://hooks.slack.com'+path+candidate+'?label=example';
        const out=sanitizeConfig(before,cli);
        expect(out.text).toBe('custom https://sfhost-1.d1.example.net'+path+'sftoken-1?sftoken-2');
        expect(out.spans.map(s=>s.category)).toEqual(['name','token','token']);
        expect(sanitizeConfig(out.text,cli).spans).toEqual([]);
      }
      const ordinary='custom https://updates.example.net/artifacts/0123456789abcdef0123456789abcdef01234567/image.bin';
      expect(sanitizeConfig(ordinary,cli).text).toBe(ordinary);
      for (const uri of ['https://hooks.slack.com.example.net'+path+value,'https://hooks.slack.com/reports/T01234567/B01234567/'+value,'https://updates.example.net'+path+suffix]) expect(sanitizeConfig('custom '+uri,cli).text.endsWith(uri.slice(uri.indexOf('/',8)))).toBe(true);
    });
  });
}

test('an existing partial claim does not leave the rest of a proved webhook credential exposed', () => {
  const uri='https://hooks.slack.com/services/T01234567/B01234567/'+value;
  const start=uri.length-value.length;
  const claims=new LineClaims(uri);
  claims.add(start+3,start+6,'secret','plain');
  scanPatterns(claims,{propagate:new Map(),names:new Map(),domains:new Set(),macSixSix:false});
  const relevant=claims.list.filter(c=>c.end>start).sort((a,b)=>a.start-b.start);
  expect(relevant.map(x=>[x.start-start,x.end-start,x.category])).toEqual([[0,3,'token'],[3,6,'secret'],[6,value.length,'token']]);
});
test('recognised PAN-OS XML keeps syntactic names while known secret values propagate', () => {
  const src='<config version="10.2.0"><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>pa-edge</hostname></system></deviceconfig><password><![CDATA['+value+']]></password><'+value+'/><opaque>'+value+'</opaque></entry></devices></config>';
  for (const keepText of [false,true]) {
    const r=sanitizeConfig(src,{keepText});
    expect(r.report.notices).not.toContain('vendor-unknown');
    expect(r.text).toContain('<password><![CDATA[sfsecret-1]]></password><'+value+'/><opaque>sfsecret-1</opaque>');
    expect(sanitizeConfig(r.text,{keepText}).spans).toEqual([]);
  }
});

test('explicit HTTPS port remains stable when the provider hostname is retained or mapped', () => {
  const reserved='custom https://sfhost-3.d4.example.net/services/T12345678/B12345678/'+suffix;
  expect(sanitizeConfig(reserved,{vendorId:'cisco-ios'}).text).toBe(reserved);
  for (const host of ['hooks.slack.com','HOOKS.SLACK.COM']) {
    const input='custom https://'+host+':443/services/T12345678/B12345678/'+suffix;
    const first=sanitizeConfig(input,{vendorId:'cisco-ios',keepText:true});
    expect(first.text.endsWith(':443/services/T12345678/B12345678/sftoken-1')).toBe(true);
    const replay=sanitizeConfig(first.text,{vendorId:'cisco-ios',keepText:true});
    expect(replay.text).toBe(first.text);
    expect(replay.spans).toEqual([]);
  }
});
