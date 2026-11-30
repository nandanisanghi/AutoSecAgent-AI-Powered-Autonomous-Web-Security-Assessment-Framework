"""DOM extraction script run inside the page (read-only; returns plain data)."""

EXTRACT_DOM_JS = r"""
() => {
  const clip = (s, n) => (s || '').toString().slice(0, n);
  const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (e) { return null; } };
  const forms = Array.from(document.forms).slice(0, 50).map((f, i) => {
    const inputs = Array.from(f.elements).slice(0, 60).filter(e => e.name || e.id).map(e => ({
      tag: e.tagName.toLowerCase(),
      name: clip(e.name || e.id, 100),
      type: clip((e.getAttribute('type') || e.tagName).toLowerCase(), 30),
      autocomplete: clip(e.getAttribute('autocomplete') || '', 40),
      required: !!e.required,
      maxlength: e.maxLength > 0 ? e.maxLength : null,
      pattern: clip(e.getAttribute('pattern') || '', 100),
      hidden: (e.getAttribute('type') || '').toLowerCase() === 'hidden',
      value_length: (e.value || '').length,
    }));
    return {
      index: i,
      id: clip(f.id, 100),
      name: clip(f.getAttribute('name') || '', 100),
      action: abs(f.getAttribute('action') || document.location.href),
      method: (f.getAttribute('method') || 'GET').toUpperCase(),
      autocomplete: clip(f.getAttribute('autocomplete') || '', 20),
      inputs,
    };
  });
  const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 300)
    .map(a => ({ href: abs(a.getAttribute('href')), text: clip(a.textContent.trim(), 80) }))
    .filter(l => l.href && /^https?:/i.test(l.href));
  const buttons = Array.from(document.querySelectorAll('button, input[type=submit], input[type=button]')).slice(0, 100)
    .map(b => ({ text: clip((b.textContent || b.value || '').trim(), 60), type: clip(b.getAttribute('type') || '', 20) }));
  const scripts = Array.from(document.scripts).slice(0, 100).map(s => s.src ? abs(s.src) : null).filter(Boolean);
  const inlineScripts = Array.from(document.scripts).filter(s => !s.src).length;
  const resources = Array.from(document.querySelectorAll('img[src], link[href], iframe[src], video[src], audio[src], source[src]'))
    .slice(0, 200).map(e => abs(e.getAttribute('src') || e.getAttribute('href'))).filter(Boolean);
  const comments = [];
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  while (walker.nextNode() && comments.length < 50) comments.push(clip(walker.currentNode.nodeValue.trim(), 300));
  const meta = {};
  document.querySelectorAll('meta[name], meta[http-equiv]').forEach(m => {
    const k = (m.getAttribute('name') || m.getAttribute('http-equiv')).toLowerCase();
    meta[clip(k, 60)] = clip(m.getAttribute('content'), 200);
  });
  const hasLogout = !!Array.from(document.querySelectorAll('a,button')).find(e => /log ?out|sign ?out/i.test(e.textContent || ''));
  return {
    title: clip(document.title, 300),
    forms, links, buttons, scripts, resources, comments, meta,
    inline_scripts: inlineScripts,
    iframes: document.querySelectorAll('iframe').length,
    element_count: document.getElementsByTagName('*').length,
    text_excerpt: clip(document.body ? document.body.innerText : '', 3000),
    has_logout: hasLogout,
    blocked: !!document.querySelector('[data-autosec-blocked]'),
  };
}
"""
