/* Analysis-job panel for the finding page (plain JS, no build). Uses the dashboard's globals: api,
   esc, sha, when, OUT, ME. Job state lives in the database (GET /api/findings/:id/jobs); the timer
   below only re-reads it while a job is active — it is not the job system. Progress is reported as
   observed facts (stage, source requests, heartbeat), never as a percentage. */
(function () {
  const STATUS = {
    queued: 'Queued', running: 'Running', succeeded: 'Completed', failed: 'Run failed',
    cancelled: 'Cancelled', interrupted: 'Interrupted — outcome uncertain',
  };
  const ACTIVE = new Set(['queued', 'running']);
  let timer = null, lastActive = new Set();

  function cardHtml() {
    return '<section class="card" id="jobsCard"><h3>AI analysis jobs</h3><div id="jobsBody"><div class="mut">Loading jobs…</div></div></section>';
  }

  function headerHtml() {
    const a = ME.analysis || { enabled: false };
    if (!a.enabled) return '<div class="note warn">AI analysis jobs are not enabled on this server.</div>';
    return `<div class="note info"><span class="pill mock">MOCK execution</span> Offline placeholder model — results are NOT a real analysis and cost nothing.${a.worker ? '' : ' <b>No worker runs in this server process</b> — jobs stay queued until one starts.'}</div>`
      + (ME.canDecide ? '<p><button class="primary" id="jobReq">Request AI assessment</button> <span id="jobMsg" class="mut"></span></p>' : '<p class="mut">Your role is read-only (viewer) — you cannot request or control analyses.</p>');
  }

  function failureText(j) {
    const f = j.failure || {};
    if (j.status === 'cancelled') {
      return f.executionStopped === true ? 'Execution stopped — no result was recorded.'
        : f.executionStopped === false ? 'Cancellation came after the last point where execution can stop: the run completed and its result was discarded.'
        : 'The worker was lost after cancellation was requested — whether execution stopped is unknown.';
    }
    if (j.status === 'interrupted') return 'The worker was lost while a model request may have been in flight. Outcome and spend are unknown, so it was not retried automatically.';
    return `${esc(f.kind || 'error')}: ${esc(f.message || '')}`;
  }

  function usageText(u) {
    if (!u || !Object.keys(u).length) return '';
    const parts = [];
    if (u.calls != null) parts.push(`${u.calls} model calls`);
    if (u.tokens != null) parts.push(`${u.tokens} tokens`);
    if (u.ms != null) parts.push(`${(u.ms / 1000).toFixed(1)} s`);
    return `<div class="mut">Usage: ${parts.join(' · ') || 'not reported'} — ${esc(u.note || u.accounting || '')} ${esc(u.usdNote || 'USD cost unknown')}</div>`;
  }

  function jobHtml(j) {
    const p = j.progress || {};
    const lines = [];
    lines.push(`<div><span class="pill js-${esc(j.status)}">${esc(STATUS[j.status] || j.status)}</span> <span class="mut">attempt ${j.attempt}/${j.maxAttempts} · requested by ${esc(String(j.requestedBy).replace(/^user:/, ''))} · ${when(j.createdAt)}</span>${j.retryOf ? ' <span class="mut">(retry)</span>' : ''}</div>`);
    if (j.status === 'running') {
      lines.push(`<div class="mut">Stage: evidence and model run (no finer progress is observable) · source requests: ${Number(p.sourceRequests || 0)} · last heartbeat ${when(j.heartbeatAt)}</div>`);
      if (j.cancelRequestedAt) lines.push('<div class="note warn">Cancellation requested — it takes effect at the next source-code request. A model call already in progress is not aborted.</div>');
    }
    if (j.status === 'queued') lines.push('<div class="mut">Waiting for a worker.</div>');
    if ((p.recoveries || []).length) lines.push(`<div class="mut">Recovered after ${p.recoveries.length} lost worker(s): the earlier attempt's lease expired and it recorded nothing.</div>`);
    if (j.status === 'succeeded') {
      const r = j.result || {};
      if (j.resultVerdictId) {
        lines.push(`<div>AI outcome recorded: ${esc(OUT[r.outcome] || r.outcome)}${r.confidence != null ? ` · confidence ${esc(r.confidence)}` : ''} — <a href="#ai-${esc(j.resultVerdictId)}" class="jobLink" data-v="${esc(j.resultVerdictId)}">view assessment</a></div>`);
        if (r.gated) lines.push(`<div class="mut">The model proposed “${esc(OUT[r.runnerOutcome] || r.runnerOutcome)}”; the evidence gate recorded it as “${esc(OUT[r.outcome] || r.outcome)}” (see the assessment's limitations).</div>`);
      }
      else if (r.writeSkipped) lines.push(`<div class="note ok">Human decision kept — the AI result was not written: ${esc(r.writeSkipped)}</div>`);
    }
    if (['failed', 'cancelled', 'interrupted'].includes(j.status)) {
      lines.push(`<div class="note ${j.status === 'cancelled' ? 'warn' : 'bad'}">${j.status === 'failed' ? '<b>Execution failure — not a vulnerability outcome.</b> ' : ''}${failureText(j)}</div>`);
    }
    if (j.evidence && j.evidence.status) lines.push(`<div class="mut">Evidence read at ${sha(j.evidence.resolvedSha)} (${esc(j.evidence.status)})</div>`);
    lines.push(usageText(j.usage));
    const btns = [];
    if (ME.canDecide && ACTIVE.has(j.status) && !j.cancelRequestedAt) btns.push(`<button class="jobCancel" data-id="${esc(j.id)}">${j.status === 'queued' ? 'Cancel' : 'Request cancellation'}</button>`);
    const retryable = j.status === 'interrupted' || (j.status === 'failed' && (j.failure || {}).retryable !== false);
    if (ME.canDecide && retryable) btns.push(`<button class="jobRetry" data-id="${esc(j.id)}">Retry</button>`);
    if (btns.length) lines.push(`<div style="margin-top:4px">${btns.join(' ')}</div>`);
    return `<div class="hist${ACTIVE.has(j.status) ? ' cur' : ''}">${lines.join('')}</div>`;
  }

  async function refresh(w, onCompleted) {
    const body = document.getElementById('jobsBody');
    if (!body) { clearTimeout(timer); return; } // left the page
    let jobs;
    try { jobs = await api(`/api/findings/${w.finding.id}/jobs`); }
    catch (e) { body.innerHTML = headerHtml() + `<div class="state err">Could not load jobs: ${esc(e.message)}</div>`; wire(w, onCompleted); return; }
    if (!document.getElementById('jobsBody')) return;
    const active = new Set(jobs.filter((j) => ACTIVE.has(j.status)).map((j) => j.id));
    const finished = [...lastActive].filter((id) => !active.has(id));
    lastActive = active;
    body.innerHTML = headerHtml() + (jobs.length ? jobs.map(jobHtml).join('') : '<p class="mut">No analysis requested yet.</p>');
    wire(w, onCompleted);
    clearTimeout(timer);
    if (finished.length && jobs.some((j) => finished.includes(j.id) && j.resultVerdictId)) { onCompleted(); return; }
    if (active.size) timer = setTimeout(() => refresh(w, onCompleted), 2000);
  }

  function wire(w, onCompleted) {
    const msg = (t) => { const m = document.getElementById('jobMsg'); if (m) m.textContent = t; };
    const req = document.getElementById('jobReq');
    if (req) req.onclick = async () => {
      req.disabled = true; msg('Requesting…');
      const key = (crypto.randomUUID && crypto.randomUUID()) || String(Date.now()) + Math.random().toString(16).slice(2);
      try {
        const r = await api(`/api/findings/${w.finding.id}/assessments`, { method: 'POST', headers: { 'Idempotency-Key': key } });
        msg(r.created ? 'Queued.' : r.reason === 'active_job' ? 'An analysis is already active for this finding — showing it.' : 'Already submitted.');
      } catch (e) { msg(e.message); }
      req.disabled = false; refresh(w, onCompleted);
    };
    for (const b of document.querySelectorAll('.jobCancel')) b.onclick = async () => {
      b.disabled = true;
      try { const r = await api(`/api/jobs/${b.dataset.id}/cancel`, { method: 'POST' }); msg(r.effect === 'cancelled' ? 'Cancelled.' : 'Cancellation requested.'); }
      catch (e) { msg(e.message); }
      refresh(w, onCompleted);
    };
    for (const b of document.querySelectorAll('.jobRetry')) b.onclick = async () => {
      b.disabled = true;
      const key = (crypto.randomUUID && crypto.randomUUID()) || String(Date.now());
      try { await api(`/api/jobs/${b.dataset.id}/retry`, { method: 'POST', headers: { 'Idempotency-Key': key } }); msg('Retry queued.'); }
      catch (e) { msg(e.message); }
      refresh(w, onCompleted);
    };
    for (const a of document.querySelectorAll('.jobLink')) a.onclick = (ev) => {
      ev.preventDefault(); const t = document.getElementById('ai-' + a.dataset.v); if (t) { t.scrollIntoView({ behavior: 'smooth' }); t.classList.add('flash'); }
    };
  }

  window.JobsPanel = {
    cardHtml,
    mount(w, onCompleted) { clearTimeout(timer); lastActive = new Set(); refresh(w, onCompleted); },
  };
})();
