'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  const els = {
    form: $('form'), domain: $('domain'), headers: $('headers'), bounce: $('bounce'), selector: $('selector'),
    more: $('more'), go: $('go'), formError: $('formError'),
    sampleButtons: $('sampleButtons'), sampleNote: $('sampleNote'),
    trace: $('trace'), traceList: $('traceList'), traceTitle: $('traceTitle'), traceSpinner: $('traceSpinner'),
    report: $('report'), badge: $('badge'),
  };

  // Small DOM helper. Text always goes in as text nodes, never as HTML.
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  const SEV_LABEL = { critical: 'Critical', warning: 'Warning', info: 'Info', pass: 'Checks out' };
  const CHECK_LABEL = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC', mx: 'Mail servers (MX)', blocklists: 'Block lists', rdns: 'Reverse DNS', age: 'Domain age' };
  const TOOL_LABEL = {
    check_spf: 'Reading the SPF record', check_dmarc: 'Reading the DMARC record', check_dkim: 'Probing DKIM selectors',
    check_mx: 'Looking up mail servers', check_domain_blocklists: 'Checking domain block lists',
    check_ip_blocklists: 'Checking the sending IP on block lists', check_reverse_dns: 'Checking reverse DNS',
    check_domain_age: 'Reading the domain registration date', parse_headers: 'Reading the email headers',
    classify_bounce: 'Classifying the bounce',
  };

  let currentRun = null;
  let lastReport = null;
  let health = null;

  // ---------- model badge ----------

  function setBadge(kind, text) {
    els.badge.className = 'badge ' + (kind || '');
    els.badge.textContent = text;
  }

  function badgeForReport(r) {
    if (r.mode === 'agent' && r.model) {
      if (/^Meta/.test(r.provider || '')) setBadge('agent', `Agent: Muse Spark on the Meta Model API (model reported: ${r.model})`);
      else setBadge('agent', `Agent: ${r.model} via ${r.provider}`);
    } else {
      setBadge('rules', 'Rules-only mode: no model wrote this report' + (r.model_note ? ` (${r.model_note.replace(/\.$/, '')})` : ''));
    }
  }

  async function loadHealth() {
    try {
      const res = await fetch('/api/health');
      health = await res.json();
      if (health.llm_configured) setBadge('agent', `Agent: Muse Spark on the Meta Model API (configured model: ${health.model})`);
      else setBadge('rules', 'Rules-only mode: no model key is set on this server');
      if (!/^Meta/.test(health.provider || '') && health.llm_configured) setBadge('agent', `Agent: ${health.model} via ${health.provider}`);
    } catch (_) {
      setBadge('', 'Model status unknown');
    }
  }

  // ---------- samples ----------

  async function loadSamples() {
    try {
      const res = await fetch('/samples/index.json');
      const list = await res.json();
      for (const s of list) {
        els.sampleButtons.append(h('button', { class: 'btn small', type: 'button', title: s.blurb || '', onclick: () => useSample(s) }, s.label));
      }
    } catch (_) {
      els.sampleButtons.append(h('span', { class: 'samples-label', text: 'Samples are not available right now.' }));
    }
  }

  async function useSample(s) {
    try {
      const get = async (f) => (f ? (await fetch('/samples/' + f)).text() : '');
      const [headers, bounce] = await Promise.all([get(s.headersFile), get(s.bounceFile)]);
      els.domain.value = s.domain;
      els.headers.value = headers;
      els.bounce.value = bounce;
      els.selector.value = '';
      els.more.open = true;
      els.sampleNote.hidden = false;
      els.sampleNote.textContent = 'Sample loaded: ' + (s.blurb || '') + ' The DNS answers for this invented domain are canned, so the demo works offline.';
      run();
    } catch (_) {
      showFormError('Could not load that sample.');
    }
  }

  // ---------- trace ----------

  const rows = new Map();

  function resetTrace() {
    rows.clear();
    els.traceList.textContent = '';
    els.trace.hidden = false;
    els.traceTitle.textContent = 'Investigating';
    els.traceSpinner.classList.remove('done');
  }

  function argsText(args) {
    const parts = Object.entries(args || {}).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => `${k}=${v}`);
    return parts.length ? `(${parts.join(', ')})` : '';
  }

  function onStep(e) {
    let row = rows.get(e.id);
    if (!row) {
      const icon = h('span', { class: 'icon', 'aria-hidden': 'true' });
      const name = h('span', { class: 'trace-name', text: e.name });
      const args = h('span', { class: 'trace-args', text: ' ' + argsText(e.args) });
      const label = h('span', { class: 'trace-summary', text: TOOL_LABEL[e.name] || 'Working' });
      const tag = e.note ? h('span', { class: 'trace-tag', text: e.note }) : null;
      const ms = h('span', { class: 'trace-ms', text: '' });
      const li = h('li', { class: 'trace-row' }, icon, h('span', {}, name, args, tag, label), ms);
      els.traceList.append(li);
      row = { li, label, ms };
      rows.set(e.id, row);
    }
    if (e.status === 'done' || e.status === 'error') {
      row.li.classList.add(e.status);
      row.label.textContent = e.summary || '';
      row.ms.textContent = e.ms != null ? `${e.ms} ms` : '';
    }
  }

  function onNote(e) {
    els.traceList.append(h('li', { class: 'trace-note', text: e.text }));
  }

  // ---------- SSE ----------

  async function readStream(res, onEvent) {
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n\n')) !== -1) {
        const frame = buf.slice(0, i);
        buf = buf.slice(i + 2);
        let event = 'message';
        const data = [];
        for (const line of frame.split('\n')) {
          if (line.startsWith('event:')) event = line.slice(6).trim();
          else if (line.startsWith('data:')) data.push(line.slice(5).trim());
        }
        if (!data.length) continue;
        try { onEvent(event, JSON.parse(data.join('\n'))); } catch (_) { /* ignore a bad frame */ }
      }
    }
  }

  // ---------- run ----------

  function showFormError(msg) {
    els.formError.textContent = msg || '';
  }

  async function run() {
    showFormError('');
    const domain = els.domain.value.trim();
    if (!domain) {
      showFormError('Enter the domain you send from, for example yourdomain.com.');
      els.domain.focus();
      return;
    }
    if (currentRun) currentRun.abort();
    const ctl = new AbortController();
    currentRun = ctl;
    const body = { domain };
    if (els.headers.value.trim()) body.headers = els.headers.value;
    if (els.bounce.value.trim()) body.bounce = els.bounce.value;
    if (els.selector.value.trim()) body.selector = els.selector.value.trim();

    els.go.disabled = true;
    els.go.textContent = 'Investigating...';
    els.report.hidden = true;
    els.report.textContent = '';
    resetTrace();
    let gotReport = false;

    try {
      const res = await fetch('/api/diagnose', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: ctl.signal });
      if (!res.ok) {
        let msg = 'Something went wrong. Please try again.';
        try { msg = (await res.json()).error || msg; } catch (_) { /* keep default */ }
        throw new Error(msg);
      }
      await readStream(res, (event, data) => {
        if (event === 'step') onStep(data);
        else if (event === 'note') onNote(data);
        else if (event === 'report') { gotReport = true; renderReport(data); }
        else if (event === 'error') throw new Error(data.message || 'The investigation failed.');
      });
      if (!gotReport) throw new Error('The connection ended before the report arrived. Please try again.');
      els.traceTitle.textContent = 'Investigation complete';
      els.traceSpinner.classList.add('done');
    } catch (err) {
      if (err.name === 'AbortError') return;
      els.traceTitle.textContent = 'Investigation stopped';
      els.traceSpinner.classList.add('done');
      els.report.hidden = false;
      els.report.textContent = '';
      els.report.append(h('p', { class: 'error-box', role: 'alert', text: err.message }));
    } finally {
      if (currentRun === ctl) currentRun = null;
      els.go.disabled = false;
      els.go.textContent = 'Investigate';
    }
  }

  // ---------- copy ----------

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = h('textarea', { 'aria-hidden': 'true' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { document.execCommand('copy'); } catch (__) { /* nothing more to try */ }
      ta.remove();
    }
    const old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = old; }, 1500);
  }

  function copyButton(text, label) {
    const b = h('button', { class: 'btn small', type: 'button', 'aria-label': label || 'Copy' }, 'Copy');
    b.addEventListener('click', () => copyText(text, b));
    return b;
  }

  // ---------- report ----------

  function fixBlock(fix) {
    if (!fix) return null;
    const kind = { dns: 'DNS change', setting: 'Setting to change', sending: 'Sending change' }[fix.kind] || 'Fix';
    const rowsEl = [];
    if (fix.host) rowsEl.push(h('div', { class: 'fix-row' }, h('span', { class: 'k', text: 'Host' }), h('code', { text: fix.host }), copyButton(fix.host, 'Copy host')));
    if (fix.type) rowsEl.push(h('div', { class: 'fix-row' }, h('span', { class: 'k', text: 'Type' }), h('code', { text: fix.type }), copyButton(fix.type, 'Copy record type')));
    if (fix.value) rowsEl.push(h('div', { class: 'fix-row' }, h('span', { class: 'k', text: fix.kind === 'dns' ? 'Value' : 'Text' }), h('code', { text: fix.value }), copyButton(fix.value, 'Copy value')));
    return h('div', { class: 'fix' }, h('span', { class: 'fix-kind', text: kind }), rowsEl.length ? h('div', { class: 'fix-rows' }, rowsEl) : null, fix.note ? h('p', { class: 'fix-note', text: fix.note }) : null);
  }

  function findingCard(f) {
    const full = f.severity === 'critical' || f.severity === 'warning';
    return h('article', { class: `finding ${f.severity}`, id: 'f-' + f.id, 'data-check': f.check || '' },
      h('div', { class: 'finding-head' },
        h('span', { class: `pill ${f.severity}`, text: SEV_LABEL[f.severity] }),
        h('h3', { text: f.title }),
        f.symptom ? h('span', { class: 'pill tag', text: 'Symptom, not the cause' }) : null,
        f.source === 'model' ? h('span', { class: 'pill tag', text: 'Found by the model' }) : null,
        h('span', { class: 'pill fixed', hidden: true, 'data-fixed': '', text: 'Now passes' })),
      f.evidence ? h('span', { class: 'label-sm', text: 'What was read' }) : null,
      f.evidence ? h('pre', { class: 'evidence', text: f.evidence }) : null,
      f.why ? h('p', { class: 'why', text: f.why }) : null,
      full ? fixBlock(f.fix) : null);
  }

  function renderReport(r) {
    lastReport = r;
    badgeForReport(r);
    const root = els.report;
    root.hidden = false;
    root.textContent = '';

    root.append(h('div', { class: 'report-head' },
      h('h2', { class: 'verdict', text: r.verdict }),
      h('div', { class: 'chips' },
        h('span', { class: `chip ${r.confidence}`, text: `Confidence: ${r.confidence}` }),
        h('span', { class: 'chip', text: 'Likely cause: ' + String(r.cause_category).replace(/_/g, ' ') }),
        h('span', { class: 'chip', text: r.mode === 'agent' ? 'Agent mode' : 'Rules-only mode' }),
        r.simulated ? h('span', { class: 'chip', text: 'Sample data' }) : null)));

    if (r.model_note) root.append(h('p', { class: 'model-note', text: r.model_note }));

    const byId = new Map(r.findings.map((f) => [f.id, f]));
    if (r.fix_order.length) {
      root.append(h('h3', { class: 'section-title', text: 'Fix these in this order' }));
      const ol = h('ol', { class: 'fix-order' });
      for (const id of r.fix_order) {
        const f = byId.get(id);
        if (!f) continue;
        const a = h('a', { href: '#f-' + id, text: f.title });
        a.addEventListener('click', (ev) => {
          ev.preventDefault();
          const target = document.getElementById('f-' + id);
          if (target) {
            target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            target.classList.remove('flash');
            void target.offsetWidth;
            target.classList.add('flash');
          }
        });
        ol.append(h('li', { 'data-check': f.check || '' }, a));
      }
      root.append(ol);
    }

    const action = r.findings.filter((f) => f.severity === 'critical' || f.severity === 'warning');
    const causes = action.filter((f) => !f.symptom);
    const symptoms = action.filter((f) => f.symptom);
    if (causes.length) {
      root.append(h('h3', { class: 'section-title', text: 'What we found' }));
      for (const f of causes) root.append(findingCard(f));
    } else if (!symptoms.length) {
      root.append(h('p', { text: 'No delivery problem showed up in the checks we could read.' }));
    }
    if (symptoms.length) {
      root.append(h('h3', { class: 'section-title', text: 'What the receiver reported' }));
      for (const f of symptoms) root.append(findingCard(f));
    }

    const info = r.findings.filter((f) => f.severity === 'info');
    if (info.length) root.append(h('details', { class: 'group' }, h('summary', { text: `Context (${info.length})` }), info.map(findingCard)));
    const pass = r.findings.filter((f) => f.severity === 'pass');
    if (pass.length) root.append(h('details', { class: 'group' }, h('summary', { text: `What checked out (${pass.length})` }), pass.map(findingCard)));

    if (r.could_not_read && r.could_not_read.length) {
      root.append(h('details', { class: 'group', open: true },
        h('summary', { text: `What we could not read (${r.could_not_read.length})` }),
        h('ul', { class: 'unread-list' }, r.could_not_read.map((c) => h('li', { text: c })))));
    }

    // Re-check and export
    const resultsBox = h('div', { class: 'recheck-results', 'aria-live': 'polite' });
    const bar = h('div', { class: 'recheck' });
    if (r.recheck && r.recheck.length) {
      const btn = h('button', { class: 'btn primary', type: 'button' }, 'Re-check what failed');
      btn.addEventListener('click', () => recheck(r, btn, resultsBox));
      bar.append(btn, h('span', { class: 'hint', text: 'Made a change? Wait a few minutes for DNS to update, then re-check. Only the failed checks run again.' }));
    }
    const jsonBtn = h('button', { class: 'btn', type: 'button' }, 'Copy report as JSON');
    jsonBtn.addEventListener('click', () => copyText(JSON.stringify(r, null, 2), jsonBtn));
    bar.append(jsonBtn, resultsBox);
    root.append(bar);

    root.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // ---------- re-check ----------

  async function recheck(r, btn, box) {
    btn.disabled = true;
    btn.textContent = 'Checking...';
    box.textContent = '';
    try {
      const res = await fetch('/api/recheck', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ domain: r.context.domain, checks: r.recheck, selector: r.context.selector || undefined, ip: r.context.ip || undefined }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Re-check failed.');
      let fixed = 0;
      let failing = 0;
      for (const name of r.recheck) {
        const x = data.results[name];
        if (!x) continue;
        const label = CHECK_LABEL[name] || name;
        if (x.status === 'pass') {
          fixed++;
          box.append(h('span', { class: 'rc pass', text: `${label}: now passes${x.partial ? ' (some lists could not be read)' : ''}` }));
        } else if (x.status === 'fail') {
          failing++;
          box.append(h('span', { class: 'rc fail', text: `${label}: still failing (${x.failing.length})` }));
        } else {
          box.append(h('span', { class: 'rc unread', text: `${label}: could not be read` }));
        }
        // Mark the cards for checks that now pass.
        document.querySelectorAll(`.finding[data-check="${name}"]`).forEach((card) => {
          if (x.status === 'pass' && (card.classList.contains('critical') || card.classList.contains('warning'))) {
            const tag = card.querySelector('[data-fixed]');
            if (tag) tag.hidden = false;
          }
        });
        document.querySelectorAll(`.fix-order li[data-check="${name}"]`).forEach((li) => li.classList.toggle('now-pass', x.status === 'pass'));
      }
      box.append(h('p', { class: 'rc-note', text: data.simulated ? 'This is a sample domain with canned DNS, so nothing changes here. On a real domain, publish the fix and run this again.' : failing === 0 ? 'Everything we could re-check now passes.' : `${fixed} now pass, ${failing} still need work. DNS changes can take a few minutes to show up.` }));
    } catch (err) {
      box.append(h('p', { class: 'error-box', role: 'alert', text: err.message }));
    } finally {
      btn.disabled = false;
      btn.textContent = 'Re-check what failed';
    }
  }

  // ---------- wiring ----------

  els.form.addEventListener('submit', (e) => {
    e.preventDefault();
    run();
  });
  loadSamples();
  loadHealth();
})();
