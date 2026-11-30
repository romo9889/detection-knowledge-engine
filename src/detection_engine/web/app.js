/* Detection & Knowledge Engine - frontend.
 *
 * Vanilla JS on purpose. The UI's job is to render what the API returns and
 * to make the human-in-the-loop boundary obvious on screen; neither needs a
 * framework, and a build step would put a compiled bundle between the
 * reader and the behaviour.
 *
 * One rule enforced here: nothing auto-executes. The AI summary can mention
 * an action, and a playbook step can name one, but a request to
 * /api/actions/* is only ever sent from a click handler on a button the
 * user pressed, after a confirmation dialog.
 */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const state = { alerts: [], selected: null, phases: [], actions: [], dryRun: true };

/* ---------------- helpers ---------------- */

function headers() {
  return {
    'Content-Type': 'application/json',
    'X-User-Name': $('#user-name').value.trim() || 'anonymous',
    'X-User-Role': $('#user-role').value,
  };
}

async function api(path, options = {}) {
  const res = await fetch(path, { ...options, headers: headers() });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { detail: text }; }
  if (!res.ok) {
    const detail = data && data.detail
      ? (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail))
      : res.statusText;
    throw new Error(detail);
  }
  return data;
}

/* Everything from the API is rendered as text, never as markup. Alert
 * fields carry attacker-influenced data (pod names, ARNs, user agents) and
 * AI output is free text -- neither should be able to inject HTML into the
 * analyst's console. */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(typeof c === 'string' ? document.createTextNode(c) : c);
  }
  return node;
}

/* `node.replaceChildren(a, b, c)` stringifies a null child into the literal
 * text "null" -- unlike el(), which filters them. Several render functions
 * build their children with conditionals, so they go through here instead
 * of calling replaceChildren directly. */
function mount(node, ...children) {
  node.replaceChildren(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
}

function toast(message, isError = false) {
  const t = $('#toast');
  t.textContent = message;
  t.style.borderColor = isError ? 'var(--crit)' : 'var(--accent)';
  t.classList.add('show');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => t.classList.remove('show'), 4200);
}

const fmtTime = (iso) => { try { return new Date(iso).toLocaleString(); } catch { return iso; } };
const titleCase = (s) => String(s || '').replace(/_/g, ' ');

/* ---------------- tabs ---------------- */

$$('nav.tabs button').forEach((btn) => {
  btn.addEventListener('click', () => {
    $$('nav.tabs button').forEach((b) => b.setAttribute('aria-selected', String(b === btn)));
    $$('.view').forEach((v) => { v.hidden = v.id !== `view-${btn.dataset.view}`; });
    if (btn.dataset.view === 'knowledge') loadKnowledge();
    if (btn.dataset.view === 'rules') loadRules();
    if (btn.dataset.view === 'about') loadArchitecture();
  });
});

/* ---------------- triage: list ---------------- */

async function loadHealth() {
  try {
    const h = await api('/api/health');
    $('#health').textContent =
      `${h.rules_loaded} rules · AI: ${h.ai_model} · actions: ${h.actions_dry_run ? 'DRY RUN' : 'LIVE'}`;
    state.dryRun = h.actions_dry_run;
  } catch (e) { $('#health').textContent = `offline: ${e.message}`; }
}

async function loadStats() {
  const s = await api('/api/alerts/stats');
  const cells = [
    ['total alerts', s.total],
    ['new', s.by_status.new || 0],
    ['resolved', s.by_status.resolved || 0],
    ['high+', (s.by_severity.high || 0) + (s.by_severity.critical || 0)],
  ];
  $('#stats').replaceChildren(
    ...cells.map(([k, n]) => el('div', { class: 'stat' },
      el('div', { class: 'n', text: String(n) }),
      el('div', { class: 'k', text: k }))),
  );
}

async function loadAlerts() {
  const params = new URLSearchParams();
  const st = $('#filter-status').value, sv = $('#filter-severity').value;
  if (st) params.set('status', st);
  if (sv) params.set('severity', sv);
  state.alerts = await api(`/api/alerts?${params}`);

  const list = $('#alert-list');
  if (!state.alerts.length) {
    list.replaceChildren(el('div', { class: 'empty' },
      'No alerts yet. Press "Scan log files" to replay the sample logs through the rule engine.'));
    return;
  }
  list.replaceChildren(...state.alerts.map((a) =>
    el('div', {
      class: `alert-item sev-${a.severity}`,
      'aria-current': String(state.selected === a.alert_id),
      onclick: () => selectAlert(a.alert_id),
    },
      el('div', { class: 't', text: a.rule_title }),
      el('div', { class: 'm' },
        el('span', { class: `badge ${a.severity}`, text: a.severity }),
        el('span', { text: titleCase(a.status) }),
        el('span', { text: titleCase(a.phase) }),
        el('span', { text: fmtTime(a.created_at) })))));
}

/* ---------------- triage: detail ---------------- */

async function selectAlert(alertId) {
  state.selected = alertId;
  $$('.alert-item').forEach((n, i) =>
    n.setAttribute('aria-current', String(state.alerts[i] && state.alerts[i].alert_id === alertId)));

  const detail = $('#alert-detail');
  detail.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'empty', text: 'Loading…' })));

  const ctx = await api(`/api/alerts/${alertId}/context`);
  const incident = await api(`/api/alerts/${alertId}/incident`);
  mount(detail,
    renderAlertCard(ctx.alert),
    renderPhases(ctx.alert, ctx.phases),
    renderAiCard(alertId),
    renderPlaybook(ctx.playbook, ctx.alert),
    renderContacts(ctx.contacts),
    renderHistory(ctx.past_incidents),
    renderReport(ctx.alert, ctx.playbook, incident),
    renderEvidence(ctx.alert),
  );
  loadActionLog(alertId);
}

function renderAlertCard(a) {
  const ev = a.matched_event || {};
  return el('div', { class: 'card' },
    el('div', { class: 'row', style: 'justify-content:space-between;align-items:flex-start' },
      el('h3', { text: a.rule_title }),
      el('span', { class: `badge ${a.severity}`, text: a.severity })),
    el('p', { class: 'muted', style: 'margin:4px 0 10px;font-size:12.5px', text: a.description }),
    el('span', { class: 'pill det' }, el('span', { class: 'dot' }),
      'matched deterministically by rule ' + a.rule_id),
    el('dl', { class: 'kv', style: 'margin-top:12px' },
      el('dt', { text: 'Actor' }), el('dd', { class: 'mono', text: ev.actor || '—' }),
      el('dt', { text: 'Action' }), el('dd', { class: 'mono', text: ev.action || '—' }),
      el('dt', { text: 'Resource' }), el('dd', { class: 'mono', text: ev.resource || '—' }),
      el('dt', { text: 'Source IP' }), el('dd', { class: 'mono', text: ev.source_ip || '—' }),
      el('dt', { text: 'Log source' }), el('dd', { text: ev.source || '—' }),
      el('dt', { text: 'Detected' }), el('dd', { text: fmtTime(a.created_at) }),
      el('dt', { text: 'MITRE' }), el('dd', { text: (a.mitre_techniques || []).join(', ') || '—' }),
      a.context && Object.keys(a.context).length
        ? [el('dt', { text: 'Correlation' }),
           el('dd', { class: 'mono', text: JSON.stringify(a.context) })] : null),
    el('div', { class: 'row', style: 'margin-top:10px' },
      ...(a.tags || []).map((t) => el('span', { class: 'tag', text: t }))));
}

function renderPhases(alert, phases) {
  state.phases = phases;
  return el('div', { class: 'card' },
    el('h2', { text: 'Incident phase' }),
    el('div', { class: 'phases' },
      ...phases.map((p) => el('div', {
        class: 'phase',
        'aria-current': String(p.id === alert.phase),
        title: p.description,
        onclick: () => setPhase(alert.alert_id, p.id),
      }, p.name_en, el('small', { text: p.name_de })))),
    el('p', { class: 'notice' },
      'A new alert always starts in Detection. Only a human advances it — the engine detects, it does not contain.'));
}

async function setPhase(alertId, phase) {
  try {
    await api(`/api/alerts/${alertId}/triage`, { method: 'PATCH', body: JSON.stringify({ phase }) });
    toast(`Phase set to ${titleCase(phase)}`);
    await Promise.all([loadAlerts(), loadStats()]);
    selectAlert(alertId);
  } catch (e) { toast(e.message, true); }
}

function renderAiCard(alertId) {
  const body = el('div', {}, el('div', { class: 'empty', text: 'No summary requested yet.' }));
  const button = el('button', { class: 'primary', onclick: run }, 'Explain this alert');

  async function run() {
    button.disabled = true;
    body.replaceChildren(el('div', { class: 'empty', text: 'Retrieving documents…' }));
    try {
      const r = await api(`/api/assistant/explain/${alertId}`, { method: 'POST' });
      mount(body,
        r.degraded
          ? el('p', { class: 'notice warn' },
              `No language model is running, so this is the deterministic summary assembled directly from the retrieved documents${r.error ? ` (${r.error})` : ''}. Content is identical; only the phrasing is mechanical.`)
          : null,
        el('div', { class: 'summary', text: r.summary }),
        el('p', { class: 'notice' }, r.disclaimer),
        el('h2', { style: 'margin-top:12px', text: `Sources used (${r.documents.length})` }),
        el('div', { class: 'citations' },
          ...r.documents.map((d) => el('div', { class: 'citation' },
            el('div', { class: 'ct', text: d.title }),
            el('div', { class: 'muted', style: 'font-size:11px', text: `${d.doc_type} · ${d.doc_id}` }),
            el('details', {}, el('summary', { text: 'show the exact text the model received' }),
              el('pre', { text: d.excerpt }))))),
        el('p', { class: 'muted', style: 'font-size:11px;margin-top:8px', text: `model: ${r.model}` }));
    } catch (e) {
      body.replaceChildren(el('p', { class: 'notice warn', text: e.message }));
    } finally { button.disabled = false; }
  }

  return el('div', { class: 'card ai-panel' },
    el('div', { class: 'row', style: 'justify-content:space-between' },
      el('h2', { style: 'margin:0' }, 'AI assistant ',
        el('span', { class: 'pill ai' }, el('span', { class: 'dot' }), 'explains only')),
      button),
    body);
}

function renderPlaybook(pb, alert) {
  if (!pb) {
    return el('div', { class: 'card' }, el('h2', { text: 'Playbook' }),
      el('div', { class: 'empty' },
        'No playbook is linked to this rule yet. A Knowledge Giver should write one.'));
  }
  return el('div', { class: 'card' },
    el('h2', { text: 'Playbook (documented response)' }),
    el('h3', { text: pb.title }),
    el('p', { class: 'muted', style: 'font-size:12.5px', text: pb.summary }),
    el('div', { style: 'margin-top:10px' },
      ...pb.steps.slice().sort((a, b) => a.order - b.order).map((s) =>
        el('div', { class: 'step' },
          el('div', { class: 'num', text: String(s.order) }),
          el('div', { class: 'body' },
            el('div', { class: 'ph', text: titleCase(s.phase) }),
            el('div', { text: s.instruction }),
            s.action_name
              ? el('div', { style: 'margin-top:6px' },
                  el('button', {
                    class: 'action',
                    onclick: () => openActionDialog(s.action_name, alert.alert_id),
                  }, `▶ ${titleCase(s.action_name)}`))
              : null)))),
    el('p', { class: 'notice' },
      'Buttons run a predefined script from a closed registry. Nothing here runs on its own — '
      + (state.dryRun ? 'and this instance is in DRY RUN, so commands are shown, not executed.'
                      : 'this instance executes commands for real.')));
}

function renderContacts(contacts) {
  if (!contacts || !contacts.length) return el('div', { hidden: true });
  return el('div', { class: 'card' },
    el('h2', { text: 'Who to notify (contact matrix)' }),
    ...contacts.map((c) => el('div', { class: 'row', style: 'justify-content:space-between;padding:5px 0' },
      el('span', {}, el('strong', { text: c.display_name }),
        el('span', { class: 'muted', text: ` — ${c.role_name}` })),
      el('span', { class: 'mono muted', text: c.channel }))));
}

function renderHistory(past) {
  if (!past || !past.length) return el('div', { hidden: true });
  return el('div', { class: 'card' },
    el('h2', { text: `Past incidents from this rule (${past.length})` }),
    ...past.map((i) => el('div', { style: 'padding:6px 0;border-bottom:1px solid var(--border)' },
      el('div', {}, el('strong', { text: i.title }),
        el('span', { class: 'muted', text: ` · ${titleCase(i.status)} · ${fmtTime(i.created_at)}` })),
      i.notes ? el('div', { class: 'muted', style: 'font-size:12px', text: i.notes }) : null)));
}

function renderReport(alert, playbook, incident) {
  const title = el('input', {
    style: 'width:100%;margin-bottom:7px',
    value: (incident && incident.title) || alert.rule_title,
  });
  const notes = el('textarea', { rows: '3', placeholder: 'Triage notes…' });
  notes.value = (incident && incident.notes) || '';
  const report = el('textarea', { rows: '12', class: 'mono' });
  report.value = (incident && incident.report)
    || (playbook ? fillTemplate(playbook.report_template, alert) : '');
  const status = el('select', {},
    ...['triaged', 'in_progress', 'resolved', 'false_positive'].map((s) =>
      el('option', { value: s, selected: incident && incident.status === s }, titleCase(s))));

  async function save() {
    try {
      await api(`/api/alerts/${alert.alert_id}/incident`, {
        method: 'PUT',
        body: JSON.stringify({
          title: title.value, notes: notes.value,
          report: report.value, status: status.value,
        }),
      });
      toast('Report saved — it is now retrievable for the next alert from this rule.');
      await Promise.all([loadAlerts(), loadStats()]);
    } catch (e) { toast(e.message, true); }
  }

  return el('div', { class: 'card' },
    el('h2', { text: 'Incident report (Post-Incident phase)' }),
    el('p', { class: 'notice' },
      'Saving indexes this write-up into the knowledge base. The next person who gets this alert '
      + 'will see it as retrieved context — this is the learning loop.'),
    title, notes,
    el('div', { style: 'margin-top:7px' }, report),
    el('div', { class: 'row', style: 'margin-top:8px' },
      status, el('button', { class: 'primary', onclick: save }, 'Save report')));
}

function fillTemplate(tpl, alert) {
  if (!tpl) return '';
  return tpl
    .replaceAll('{rule_title}', alert.rule_title)
    .replaceAll('{rule_id}', alert.rule_id)
    .replaceAll('{detected_at}', fmtTime(alert.created_at));
}

function renderEvidence(alert) {
  return el('div', { class: 'card' },
    el('h2', { text: 'Raw evidence' }),
    el('details', {}, el('summary', { class: 'muted', text: 'Show the matched log event' }),
      el('pre', { class: 'json', text: JSON.stringify(alert.matched_event, null, 2) })),
    el('div', { id: 'action-log', style: 'margin-top:10px' }));
}

async function loadActionLog(alertId) {
  try {
    const entries = await api(`/api/actions/log?alert_id=${alertId}`);
    const target = $('#action-log');
    if (!target) return;
    mount(target,
      el('h2', { text: `Actions executed on this alert (${entries.length})` }),
      entries.length
        ? el('div', {}, ...entries.map((e) => el('div', { style: 'padding:5px 0;font-size:12.5px' },
            el('strong', { text: titleCase(e.action_name) }),
            el('span', { class: 'muted', text: ` by ${e.executed_by} (${titleCase(e.executed_by_role)}) · ${fmtTime(e.executed_at)}` }),
            el('pre', { class: 'json', text: e.result }))))
        : el('p', { class: 'muted', style: 'font-size:12.5px', text: 'None yet.' }));
  } catch { /* non-critical panel */ }
}

/* ---------------- action dialog (human-in-the-loop) ---------------- */

async function openActionDialog(actionName, alertId) {
  if (!state.actions.length) {
    const data = await api('/api/actions');
    state.actions = data.actions;
    state.dryRun = data.dry_run;
  }
  const action = state.actions.find((a) => a.name === actionName);
  if (!action) { toast(`Unknown action ${actionName}`, true); return; }

  $('#ad-title').textContent = action.title;
  $('#ad-desc').textContent = action.description;
  const form = $('#ad-form');
  form.replaceChildren(...action.parameters.map((p) => el('div', {},
    el('label', { for: `ap-${p.name}` },
      `${p.name}${p.required ? ' *' : ''} — ${p.description}`),
    el('input', { id: `ap-${p.name}`, placeholder: p.example, 'data-param': p.name }))));

  const warn = $('#ad-warn');
  const notes = [];
  if (action.destructive) notes.push('This action is marked destructive and requires the Knowledge Giver role.');
  notes.push(state.dryRun
    ? 'DRY RUN is on: the command will be shown, not executed.'
    : 'LIVE MODE: this will really run against your environment.');
  warn.textContent = notes.join(' ');
  warn.hidden = false;

  const dialog = $('#action-dialog');
  $('#ad-run').onclick = async (event) => {
    event.preventDefault();
    const parameters = {};
    $$('#ad-form input').forEach((i) => { if (i.value.trim()) parameters[i.dataset.param] = i.value.trim(); });
    try {
      const r = await api(`/api/actions/${actionName}`, {
        method: 'POST',
        // `confirmed` is set here, in the click handler of a button a human
        // pressed. There is no other call site.
        body: JSON.stringify({ parameters, alert_id: alertId, confirmed: true }),
      });
      dialog.close();
      toast(`${action.title}: ${r.dry_run ? 'dry run complete' : (r.succeeded ? 'executed' : 'failed')}`, !r.succeeded);
      loadActionLog(alertId);
    } catch (e) { toast(e.message, true); }
  };
  $('#ad-cancel').onclick = (event) => { event.preventDefault(); dialog.close(); };
  dialog.showModal();
}

/* ---------------- knowledge hub ---------------- */

async function loadKnowledge() {
  const [playbooks, articles, phases] = await Promise.all([
    api('/api/knowledge/playbooks'), api('/api/knowledge/articles'), api('/api/knowledge/phases'),
  ]);

  $('#kb-playbooks').replaceChildren(...playbooks.map((p) =>
    el('details', { style: 'padding:6px 0;border-bottom:1px solid var(--border)' },
      el('summary', {}, el('strong', { text: p.title }),
        el('span', { class: 'muted', text: p.rule_id ? ` · rule: ${p.rule_id}` : ' · general' })),
      el('p', { class: 'muted', style: 'font-size:12.5px', text: p.summary }),
      ...p.steps.slice().sort((a, b) => a.order - b.order).map((s) =>
        el('div', { class: 'step' },
          el('div', { class: 'num', text: String(s.order) }),
          el('div', { class: 'body' },
            el('div', { class: 'ph', text: titleCase(s.phase) }),
            el('div', { text: s.instruction })))))));

  $('#kb-articles').replaceChildren(...articles.map((a) =>
    el('details', { style: 'padding:6px 0;border-bottom:1px solid var(--border)' },
      el('summary', {}, el('strong', { text: a.title }),
        el('span', { class: 'muted', text: ` · ${a.author || 'unknown'} (${titleCase(a.author_role)})` })),
      el('pre', { style: 'white-space:pre-wrap;font-family:inherit;font-size:12.5px', text: a.body }))));

  const sel = $('#art-phase');
  if (sel.options.length <= 1) {
    phases.forEach((p) => sel.append(el('option', { value: p.id }, p.name_en)));
  }
}

$('#btn-kb-search').addEventListener('click', async () => {
  const q = $('#kb-search').value.trim();
  if (q.length < 2) return;
  const r = await api(`/api/knowledge/search?q=${encodeURIComponent(q)}`);
  mount($('#kb-results'),
    r.results.length
      ? el('div', { class: 'citations', style: 'margin-top:10px' },
          ...r.results.map((h) => el('div', { class: 'citation' },
            el('div', { class: 'ct', text: h.title }),
            el('div', { class: 'muted', style: 'font-size:11px', text: `${h.doc_type} · ${h.doc_id}` }),
            el('pre', { text: (h.body || '').slice(0, 400) }))))
      : el('div', { class: 'empty', text: 'No matches.' }));
});

$('#btn-art-save').addEventListener('click', async () => {
  const title = $('#art-title').value.trim();
  const body = $('#art-body').value.trim();
  if (!title || !body) { toast('Title and body are required', true); return; }
  try {
    await api('/api/knowledge/articles', {
      method: 'POST',
      body: JSON.stringify({
        title, body,
        phase: $('#art-phase').value || null,
        tags: $('#art-tags').value.split(',').map((t) => t.trim()).filter(Boolean),
      }),
    });
    $('#art-title').value = ''; $('#art-body').value = ''; $('#art-tags').value = '';
    toast('Published to the Knowledge Hub');
    loadKnowledge();
  } catch (e) { toast(e.message, true); }
});

/* ---------------- rules ---------------- */

async function loadRules() {
  const data = await api('/api/rules');
  $('#rules-list').replaceChildren(...data.rules.map((r) =>
    el('details', { style: 'padding:7px 0;border-bottom:1px solid var(--border)' },
      el('summary', {}, el('strong', { text: r.title }),
        el('span', { class: `badge ${r.level}`, style: 'margin-left:8px', text: r.level })),
      el('dl', { class: 'kv', style: 'margin-top:8px' },
        el('dt', { text: 'id' }), el('dd', { class: 'mono', text: r.id }),
        el('dt', { text: 'log source' }), el('dd', { text: r.source }),
        el('dt', { text: 'correlation' }), el('dd', { text: r.has_correlation ? 'stateful' : 'stateless' }),
        el('dt', { text: 'MITRE' }), el('dd', { text: r.mitre.join(', ') || '—' })),
      el('p', { class: 'muted', style: 'font-size:12.5px', text: r.description }),
      r.falsepositives.length
        ? el('div', {}, el('div', { class: 'ph muted', text: 'Known false positives' }),
            el('ul', {}, ...r.falsepositives.map((f) => el('li', { class: 'muted', text: f }))))
        : null)));

  mount($('#rules-errors'),
    data.load_errors.length
      ? el('div', { class: 'notice warn' },
          `${data.load_errors.length} rule file(s) failed to load — these are detection gaps: `
          + data.load_errors.map((e) => e.path).join(', '))
      : el('p', { class: 'muted', style: 'font-size:12px', text: 'All rule files loaded cleanly.' }));
}

function showRuleResult(result, ok) {
  $('#rule-result').replaceChildren(
    el('div', { class: ok ? 'notice' : 'notice warn', text: result }));
}

$('#btn-rule-validate').addEventListener('click', async () => {
  try {
    const r = await api('/api/rules/validate', {
      method: 'POST',
      body: JSON.stringify({ filename: $('#rule-filename').value || 'draft.yml', content: $('#rule-yaml').value }),
    });
    showRuleResult(r.valid ? `Valid. Rule id: ${r.rule_id}` : `Invalid:\n${r.errors.join('\n')}`, r.valid);
  } catch (e) { showRuleResult(e.message, false); }
});

$('#btn-rule-upload').addEventListener('click', async () => {
  try {
    const r = await api('/api/rules', {
      method: 'POST',
      body: JSON.stringify({ filename: $('#rule-filename').value, content: $('#rule-yaml').value }),
    });
    showRuleResult(`Uploaded and loaded: ${r.rule_id}`, true);
    loadRules();
  } catch (e) { showRuleResult(e.message, false); }
});

$('#btn-rule-reload').addEventListener('click', async () => {
  try {
    const r = await api('/api/rules/reload', { method: 'POST' });
    showRuleResult(`Reloaded ${r.loaded} rule(s), ${r.errors.length} error(s).`, true);
    loadRules();
  } catch (e) { showRuleResult(e.message, false); }
});

/* ---------------- architecture ---------------- */

async function loadArchitecture() {
  const [arch, ai] = await Promise.all([api('/api/architecture'), api('/api/assistant/status')]);

  $('#arch-layers').replaceChildren(...arch.layers.map((l) =>
    el('div', { class: 'card', style: 'background:var(--panel-2);margin-bottom:9px' },
      el('div', { class: 'row', style: 'justify-content:space-between' },
        el('strong', { text: l.name }),
        l.decides
          ? el('span', { class: 'pill det' }, el('span', { class: 'dot' }), 'makes the decision')
          : el('span', { class: 'pill', text: 'does not decide' })),
      el('div', { class: 'row', style: 'margin-top:7px' },
        ...l.components.map((c) => el('span', { class: 'tag', text: c }))))));

  $('#arch-invariants').replaceChildren(...arch.invariants.map((i) => el('li', { text: i })));

  mount($('#arch-ai'),
    el('div', { class: 'row', style: 'gap:18px;align-items:flex-start' },
      el('div', { style: 'flex:1;min-width:220px' },
        el('div', { class: 'ph', style: 'color:var(--det)', text: 'Can' }),
        el('ul', {}, ...ai.capabilities.map((c) => el('li', { text: titleCase(c) })))),
      el('div', { style: 'flex:1;min-width:220px' },
        el('div', { class: 'ph', style: 'color:var(--crit)', text: 'Cannot' }),
        el('ul', {}, ...ai.restrictions.map((r) => el('li', { text: r }))))),
    el('p', { class: 'notice', text: `Current model: ${ai.model} (reachable: ${ai.available})` }));
}

/* ---------------- wiring ---------------- */

$('#btn-scan').addEventListener('click', async () => {
  const btn = $('#btn-scan');
  btn.disabled = true; btn.textContent = 'Scanning…';
  try {
    const r = await api('/api/rules/scan', { method: 'POST', body: JSON.stringify({ limit: 20000 }) });
    toast(`Scanned ${r.events_scanned} events — ${r.alerts_created} alert(s) matched.`);
    await Promise.all([loadAlerts(), loadStats()]);
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = 'Scan log files'; }
});

$('#btn-refresh').addEventListener('click', () => Promise.all([loadAlerts(), loadStats(), loadHealth()]));
$('#filter-status').addEventListener('change', loadAlerts);
$('#filter-severity').addEventListener('change', loadAlerts);

(async function init() {
  await loadHealth();
  await Promise.all([loadStats(), loadAlerts()]);
})();
