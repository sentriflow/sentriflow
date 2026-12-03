// Nextra 4 reads only _meta.js/_meta.ts files (the _meta.json files here are ignored).
// The rule catalogue lives on www; /rules/ stays as a hidden noindex stub that the
// Cloudflare redirect covers, so it gets no sidebar entry. The navbar "Rules" link
// to www is in app/layout.tsx.
export default {
  rules: { display: 'hidden' },
};
