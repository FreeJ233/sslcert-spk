/* 到点 · 群晖 SSL 证书自动续期 —— 管理页脚本（数据来自本机 /api） */
(() => {
  'use strict';

  const $  = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const pad2 = (n) => String(n).padStart(2, '0');
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const DAY = 86400000;

  /* ───────── 小工具 ───────── */
  const viewLogin = $('#view-login');
  const shell = $('#shell');
  const viewWizard = $('#view-wizard');
  const viewDash = $('#view-dashboard');

  function showView(v) {
    viewLogin.classList.toggle('hidden', v !== 'login');
    shell.classList.toggle('hidden', v === 'login');
    viewWizard.classList.toggle('hidden', v !== 'wizard');
    viewDash.classList.toggle('hidden', v !== 'dashboard');
    window.scrollTo(0, 0);
  }

  let toastTimer;
  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('is-on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('is-on'), 3200);
  }

  async function api(path, body) {
    try {
      const opt = body === undefined
        ? { method: 'GET' }
        : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
      const r = await fetch(path, Object.assign({ credentials: 'same-origin' }, opt));
      const j = await r.json().catch(() => ({}));
      j.__status = r.status;
      if (r.status === 401 && path !== '/api/login') showView('login');
      return j;
    } catch (e) {
      return { ok: false, message: '连不上后端服务（' + e + '）', __status: 0 };
    }
  }

  const S = {
    providers: {},
    status: null,
    step: 1,
    provider: 'aliyun',
    domains: [],
    credOk: false,
  };

  const fmtDate = (ts) => {
    const d = new Date(ts * 1000);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  };
  const fmtMD = (ts) => {
    const d = new Date(ts * 1000);
    return `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  };

  /* ═════════ 登录 ═════════ */
  function loginErr(m) { $('#login-err').textContent = m || ''; }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const u = $('#login-user').value.trim();
    const p = $('#login-pass').value;
    if (!u || !p) { loginErr('填一下账号和密码'); return; }
    const btn = $('#login-btn');
    btn.disabled = true; btn.textContent = '验证中…';
    const r = await api('/api/login', { username: u, password: p });
    btn.disabled = false; btn.textContent = '进入';
    if (!r.ok) { loginErr(r.message || '登录失败'); return; }
    loginErr('');
    $('#login-pass').value = '';
    $('#top-user').textContent = r.user || u;
    await afterLogin();
  });

  async function afterLogin() {
    const st = await api('/api/status');
    if (st.__status === 401) return;
    S.status = st;
    if (!st.configured) {
      enterWizard();
    } else {
      renderDashboard(st);
      showView('dashboard');
      loadLogs();
    }
  }

  $('#btn-logout').addEventListener('click', async () => {
    await api('/api/logout', {});
    showView('login');
    loginErr('');
  });

  /* ═════════ 首次配置 ═════════ */
  function setStep(n) {
    S.step = n;
    $$('.wz-step').forEach((li) => {
      const s = Number(li.dataset.step);
      li.classList.toggle('is-active', s === n);
      li.classList.toggle('is-done', s < n);
    });
    $$('.wz-pane').forEach((p) => { p.hidden = Number(p.dataset.step) !== n; });
    window.scrollTo(0, 0);
  }

  function enterWizard() {
    showView('wizard');
    const canBack = !!(S.status && S.status.configured);
    const backBtn = $('#wz-back');
    backBtn.classList.toggle('hidden', !canBack);
    backBtn.disabled = false;
    S.domains = ((S.status && S.status.domains) || []).slice();
    renderDomains();
    $('#email').value = (S.status && S.status.email) || '';
    const ca = (S.status && S.status.ca) || 'letsencrypt';
    $$('#acme input').forEach((i) => { i.checked = i.value === ca; });
    S.provider = (S.status && S.status.provider) || 'aliyun';
    S.credOk = false;
    renderProviders();
    renderCredFields();
    $('#issue-progress').classList.add('hidden');
    $('#issue-steps').innerHTML = '';
    $('#issue-msg').textContent = '';
    $('#issue-msg').className = 'issue-msg';
    const btn = $('#start-issue');
    btn.classList.remove('hidden'); btn.disabled = false; btn.textContent = '开始签发';
    $('#enter-dashboard').classList.add('hidden');
    setStep(1);
  }

  /* ---- 第 1 步：域名 ---- */
  const chipsEl = $('#domain-chips');

  function renderDomains() {
    chipsEl.innerHTML = '';
    S.domains.forEach((d) => {
      const chip = document.createElement('span');
      chip.className = 'chip';
      const txt = document.createElement('span');
      txt.textContent = d;
      const x = document.createElement('button');
      x.type = 'button';
      x.className = 'chip-x';
      x.setAttribute('aria-label', '去掉 ' + d);
      x.textContent = '×';
      x.addEventListener('click', () => {
        S.domains = S.domains.filter((v) => v !== d);
        renderDomains();
      });
      chip.append(txt, x);
      chipsEl.appendChild(chip);
    });
  }

  const DOMAIN_RE = /^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/;

  function addDomain() {
    const input = $('#domain-input');
    const val = input.value.trim().toLowerCase().replace(/，/g, ',').split(',')[0];
    if (!val) return;
    if (!DOMAIN_RE.test(val)) { toast('域名格式不对，试试 example.com 或 *.example.com'); return; }
    if (S.domains.includes(val)) { toast('这个域名已经在列表里了'); return; }
    S.domains.push(val);
    input.value = '';
    renderDomains();
    input.focus();
  }

  $('#add-domain').addEventListener('click', addDomain);
  $('#domain-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); addDomain(); }
  });

  $('#to-step-2').addEventListener('click', () => {
    const email = $('#email').value.trim();
    if (!S.domains.length) { toast('至少写一个域名'); return; }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { toast('邮箱格式不对'); return; }
    setStep(2);
  });

  /* ---- 第 2 步：DNS 平台 ---- */
  const provEl = $('#prov');

  function renderProviders() {
    provEl.innerHTML = '';
    Object.keys(S.providers).forEach((key) => {
      const p = S.providers[key];
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'provb' + (key === S.provider ? ' is-on' : '');
      b.textContent = p.short || p.name || key;
      b.setAttribute('aria-pressed', String(key === S.provider));
      b.addEventListener('click', () => {
        S.provider = key;
        S.credOk = false;
        renderProviders();
        renderCredFields();
      });
      provEl.appendChild(b);
    });
  }

  function credValue(f) {
    const el = $('#cred-' + f.key);
    return el ? el.value.trim() : '';
  }

  function collectCreds(provider) {
    const out = {};
    const p = S.providers[provider] || {};
    (p.fields || []).forEach((f) => {
      const v = credValue(f);
      const saved = S.status && S.status.credsSet && S.status.credsSet[f.key];
      if (v) out[f.key] = v;
      else if (!saved && f.default) out[f.key] = f.default;
    });
    return out;
  }

  function renderCredFields() {
    const p = S.providers[S.provider] || { fields: [] };
    const wrap = $('#cred-fields');
    wrap.innerHTML = '';
    const saved = (S.status && S.status.credsSet) || {};

    (p.fields || []).forEach((f) => {
      const id = 'cred-' + f.key;
      const row = document.createElement('div');
      row.className = 'fld';
      const lab = document.createElement('label');
      lab.className = 'fld-lb';
      lab.setAttribute('for', id);
      lab.textContent = f.label;
      const inp = document.createElement('input');
      inp.className = 'inp';
      inp.id = id;
      inp.type = f.secret ? 'password' : 'text';
      inp.spellcheck = false;
      inp.autocomplete = 'off';
      inp.placeholder = saved[f.key]
        ? '已保存，留空就不改'
        : (f.default ? ('默认 ' + f.default) : (f.placeholder || ''));
      inp.addEventListener('input', () => { S.credOk = false; });
      row.append(lab, inp);
      wrap.appendChild(row);
    });

    $('#provider-hint').textContent = p.hint || '';

    const hasFields = (p.fields || []).length > 0;
    $('#test-cred').classList.toggle('hidden', !hasFields);

    const allSaved = hasFields && (p.fields || []).every((f) => saved[f.key]);
    S.credOk = !hasFields || allSaved;

    const st = $('#cred-status');
    st.className = 'cred-status';
    st.textContent = !hasFields
      ? '这种模式不用凭据，签发时在记录里看要加的 TXT。'
      : (allSaved ? '凭据已经保存过，不改的话可以直接下一步。' : '填好之后点「测试凭据」，通过了才能进下一步。');
  }

  function setCredStatus(kind, text) {
    const el = $('#cred-status');
    el.className = 'cred-status' + (kind ? ' ' + kind : '');
    el.textContent = text;
  }

  $('#test-cred').addEventListener('click', async () => {
    const p = S.providers[S.provider] || {};
    const fields = p.fields || [];
    if (!fields.length) return;

    const creds = collectCreds(S.provider);
    const saved = (S.status && S.status.credsSet) || {};
    const missing = fields.filter((f) => !credValue(f) && !saved[f.key] && !f.default);
    if (missing.length) {
      setCredStatus('bad', '还差：' + missing.map((f) => f.label).join('、'));
      return;
    }

    const btn = $('#test-cred');
    btn.disabled = true; btn.textContent = '验证中…';
    setCredStatus('', '正在问 ' + (p.name || S.provider) + ' …');

    const r = await api('/api/test-credentials', { provider: S.provider, credentials: creds });

    btn.disabled = false; btn.textContent = '测试凭据';
    if (r.ok === true) { S.credOk = true; setCredStatus('ok', '✓ ' + (r.message || '凭据有效')); }
    else if (r.ok === null) { S.credOk = true; setCredStatus('', 'ℹ ' + (r.message || '这个平台不做预检')); }
    else { S.credOk = false; setCredStatus('bad', r.message || '验证没通过'); }
  });

  $('#back-to-1').addEventListener('click', () => setStep(1));

  $('#to-step-3').addEventListener('click', () => {
    const p = S.providers[S.provider] || {};
    if ((p.fields || []).length && !S.credOk) { toast('先点「测试凭据」并通过'); return; }
    setStep(3);
    renderRecap();
  });

  /* ---- 第 3 步：确认 + 签发 ---- */
  function acmeVal() {
    const el = $('#acme input:checked');
    return el ? el.value : 'letsencrypt';
  }

  function providerName(key) {
    const p = S.providers[key] || {};
    return p.name || key;
  }

  function renderRecap() {
    const rows = [
      ['域名', esc(S.domains.join('、') || '—')],
      ['联系邮箱', esc($('#email').value.trim() || '—')],
      ['签发机构', acmeVal() === 'zerossl' ? 'ZeroSSL' : "Let's Encrypt"],
      ['DNS 平台', esc(providerName(S.provider))],
      ['续期', '到期前 30 天，每 12 小时检查一次'],
      ['部署', '写进 DSM 证书库，设为默认证书，重新加载 nginx'],
    ];
    $('#recap').innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('');
  }

  function issueMsg(kind, text) {
    const el = $('#issue-msg');
    el.className = 'issue-msg' + (kind ? ' ' + kind : '');
    el.textContent = text || '';
  }

  function renderSteps(steps) {
    const list = $('#issue-steps');
    list.innerHTML = '';
    (steps || []).forEach((s, i) => {
      const li = document.createElement('li');
      li.className = s.state === 'ok' ? 'is-ok' : (s.state === 'run' ? 'is-run' : '');
      li.innerHTML = `<span class="st-no">${i + 1}</span><span class="st-name">${esc(s.name)}</span><span class="st-state">${s.state === 'ok' ? '完成' : (s.state === 'run' ? '进行中…' : (s.state === 'fail' ? '失败' : '等待'))}</span>`;
      list.appendChild(li);
    });
  }

  async function pollJob(onUpdate) {
    for (let i = 0; i < 900; i++) {
      const j = await api('/api/job');
      if (j && j.state) {
        onUpdate && onUpdate(j);
        if (j.state !== 'running') return j;
      }
      await sleep(900);
    }
    return { state: 'error', message: '等太久了，任务可能还在跑，稍后刷新看看。' };
  }

  $('#start-issue').addEventListener('click', async () => {
    const payload = {
      domains: S.domains,
      email: $('#email').value.trim(),
      ca: acmeVal(),
      provider: S.provider,
      credentials: collectCreds(S.provider),
      setDefault: $('#opt-default').checked,
      autoRenew: $('#opt-auto').checked,
    };
    const r = await api('/api/config', payload);
    if (!r.ok) { issueMsg('bad', r.message || '配置保存失败'); return; }

    const btn = $('#start-issue');
    btn.disabled = true; btn.textContent = '签发中…';
    $('#wz-back').disabled = true;
    issueMsg('', '');
    $('#issue-progress').classList.remove('hidden');

    const issue = await api('/api/issue', { mode: 'issue' });
    if (!issue.ok) {
      btn.disabled = false; btn.textContent = '开始签发';
      $('#wz-back').disabled = false;
      issueMsg('bad', issue.message || '没法开始签发');
      return;
    }

    const job = await pollJob((j) => { renderSteps(j.steps); issueMsg('', j.message || ''); });
    renderSteps(job.steps);
    $('#wz-back').disabled = false;

    if (job.state === 'ok') {
      issueMsg('ok', '✓ ' + (job.message || '签发完成'));
      btn.classList.add('hidden');
      $('#enter-dashboard').classList.remove('hidden');
      toast('证书签发好了');
    } else {
      btn.disabled = false; btn.textContent = '再试一次';
      issueMsg('bad', job.message || '签发失败，看日志找原因');
    }
  });

  $('#back-to-2').addEventListener('click', () => setStep(2));

  $('#enter-dashboard').addEventListener('click', async () => {
    await afterLogin();
  });

  /* ═════════ 仪表盘 ═════════ */
  function renderFlap(days, animate) {
    const el = $('#flap');
    const s = String(Math.max(0, days)).padStart(4, '0');
    el.innerHTML = '';
    el.setAttribute('aria-label', `还有 ${days} 天到期`);
    [...s].forEach((ch, i) => {
      const t = document.createElement('span');
      t.className = 'flap-t' + (animate ? ' is-flip' : '');
      t.style.setProperty('--i', i);
      const d = document.createElement('span');
      d.className = 'flap-d';
      d.textContent = ch;
      t.appendChild(d);
      el.appendChild(t);
    });
  }

  function emptyFlap() {
    const el = $('#flap');
    el.innerHTML = '';
    for (let i = 0; i < 4; i++) {
      const t = document.createElement('span');
      t.className = 'flap-t';
      t.style.setProperty('--i', i);
      const d = document.createElement('span');
      d.className = 'flap-d';
      d.textContent = '–';
      t.appendChild(d);
      el.appendChild(t);
    }
  }

  function renderRuler(cert, thresholdDays) {
    const r = $('#ruler');
    if (!cert || !cert.notBefore || !cert.notAfter) {
      r.style.opacity = '.35';
      return;
    }
    r.style.opacity = '1';
    const total = cert.notAfter - cert.notBefore;
    const nowF = Math.min(1, Math.max(0, (Date.now() / 1000 - cert.notBefore) / total));
    const winStart = cert.notAfter - thresholdDays * 86400;
    const winF = Math.min(1, Math.max(0, (winStart - cert.notBefore) / total));

    r.style.setProperty('--win', (winF * 100).toFixed(2) + '%');
    r.style.setProperty('--now', (nowF * 100).toFixed(2) + '%');

    const rlStart = $('#rl-start'), rlWin = $('#rl-win'), rlEnd = $('#rl-end'), rlNow = $('#rl-now');
    rlStart.style.left = '0';
    rlWin.style.left = (winF * 100).toFixed(2) + '%';
    rlWin.style.transform = 'translateX(-50%)';
    rlEnd.style.left = 'auto'; rlEnd.style.right = '0';
    rlNow.style.left = (nowF * 100).toFixed(2) + '%';

    rlStart.textContent = '签发 ' + fmtMD(cert.notBefore);
    rlWin.textContent = '续期窗口 ' + fmtMD(winStart);
    rlEnd.textContent = '到期 ' + fmtMD(cert.notAfter);
  }

  function renderDashboard(st) {
    S.status = st;

    $('#top-user').textContent = st.user || $('#top-user').textContent || '';
    $('#top-host').textContent = location.host;

    const cert = st.cert || null;
    const caName = st.ca === 'zerossl' ? 'ZeroSSL' : "Let's Encrypt";

    if (cert && cert.present) {
      renderFlap(cert.daysLeft, false);
      $('#exp-date').textContent = fmtDate(cert.notAfter);
      $('#iss-date').textContent = fmtDate(cert.notBefore);

      $('#dash-doms').innerHTML = (cert.domains || st.domains || []).map((d) => `<li>${esc(d)}</li>`).join('');
      $('#dash-ca').textContent = caName;
      const validDays = Math.round((cert.notAfter - cert.notBefore) / 86400);
      $('#fact-sub').textContent = `有效期 ${validDays} 天，序列号 ${cert.serial || '—'}`;

      const fp = (cert.fingerprint || '').split(':').map((s) => s.trim()).filter(Boolean);
      if (fp.length > 16) {
        const mid = 16;
        $('#fp').innerHTML = `<span>${esc(fp.slice(0, mid).join(':'))}</span><span>${esc(fp.slice(mid).join(':'))}</span>`;
      } else {
        $('#fp').innerHTML = `<span>${esc((cert.fingerprint || '—'))}</span><span></span>`;
      }

      renderRuler(cert, st.thresholdDays || 30);

      const winTs = cert.notAfter - (st.thresholdDays || 30) * 86400;
      $('#note-tx').textContent = st.autoRenew
        ? `自动续期开着：${fmtMD(winTs)} 那天会自己换新。`
        : `自动续期关着，${fmtMD(cert.notAfter)} 到期前记得自己来续。`;
      $('#hero-lb').textContent = '距离到期';
    } else {
      emptyFlap();
      $('#exp-date').textContent = '—';
      $('#iss-date').textContent = '—';
      $('#dash-doms').innerHTML = (st.domains || []).map((d) => `<li>${esc(d)}</li>`).join('') || '<li>—</li>';
      $('#dash-ca').textContent = caName;
      $('#fact-sub').textContent = '还没有签发出证书';
      $('#fp').innerHTML = '<span>—</span><span></span>';
      renderRuler(null, 30);
      $('#note-tx').textContent = '还没有证书。点「改配置」走一遍签发。';
      $('#hero-lb').textContent = '没有证书';
    }

    $('#dash-auto-renew').checked = !!st.autoRenew;
    $('#dash-auto-deploy').checked = !!st.setDefault;

    const bits = [];
    if (st.lastCheck) bits.push('上次检查：' + fmtDate(st.lastCheck) + ' ' + new Date(st.lastCheck * 1000).toTimeString().slice(0, 5));
    if (st.nextCheck) bits.push('下一次检查：' + new Date(st.nextCheck * 1000).toTimeString().slice(0, 5));
    if (st.lastError) bits.push('上次报错：' + st.lastError);
    $('#side-note').textContent = bits.join('。');
  }

  /* ── 日志 ── */
  async function loadLogs() {
    const r = await api('/api/log?lines=80');
    const lines = (r && r.lines) || [];
    const logEl = $('#log');
    logEl.innerHTML = '';
    // 后端按时间正序返回，这里倒过来显示：最新的在最上面
    lines.slice().reverse().forEach((l) => {
      const div = document.createElement('div');
      div.className = 'log-line';
      div.innerHTML = `<span class="ts">${esc(l.t)}</span><span class="lv lv-${l.lv === 'ok' ? 'ok' : (l.lv === 'error' || l.lv === 'bad' ? 'err' : 'info')}"></span><span class="msg"></span>`;
      div.querySelector('.msg').textContent = l.m;
      logEl.appendChild(div);
    });
    if (!lines.length) logEl.innerHTML = '<div class="log-line"><span class="ts">—</span><span class="lv lv-info"></span><span class="msg">还没有记录</span></div>';
  }

  /* ── 立即续期 ── */
  $('#btn-renew').addEventListener('click', async () => {
    const btn = $('#btn-renew');
    btn.disabled = true; btn.textContent = '续期中…';
    const issue = await api('/api/issue', { mode: 'renew' });
    if (!issue.ok) {
      btn.disabled = false; btn.textContent = '立即续期';
      toast(issue.message || '没法开始');
      return;
    }
    const job = await pollJob(null);
    btn.disabled = false; btn.textContent = '立即续期';
    if (job.state === 'ok') {
      toast('续期完成');
      const st = await api('/api/status');
      if (st && st.configured !== undefined) {
        renderDashboard(st);
        renderFlap(st.cert && st.cert.present ? st.cert.daysLeft : 0, true);
      }
    } else {
      toast(job.message || '续期失败，看日志找原因');
    }
    loadLogs();
  });

  $('#btn-to-wizard').addEventListener('click', () => enterWizard());

  /* 从仪表盘进来改配置 → 可以直接回去，不做任何修改 */
  $('#wz-back').addEventListener('click', async () => {
    const st = await api('/api/status');
    if (st && st.configured !== undefined) {
      S.status = st;
      renderDashboard(st);
      showView('dashboard');
      loadLogs();
    } else {
      toast('连不上后端，稍后再试');
    }
  });

  $('#dash-auto-renew').addEventListener('change', async (e) => {
    const r = await api('/api/config', { autoRenew: e.target.checked });
    toast(r.ok ? (e.target.checked ? '自动续期开着，到期前 30 天自己换' : '自动续期关了，到期前记得自己来') : (r.message || '保存失败'));
  });

  $('#dash-auto-deploy').addEventListener('change', async (e) => {
    const r = await api('/api/config', { setDefault: e.target.checked });
    toast(r.ok ? (e.target.checked ? '签发 / 续期后会设为 DSM 默认证书' : '以后只签发，不改 DSM 的默认证书') : (r.message || '保存失败'));
  });

  $('#copy-fp').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('#fp').textContent.trim().replace(/\s+/g, ''));
      toast('指纹复制好了');
    } catch (err) {
      toast('浏览器不给写剪贴板，手动选中复制一下');
    }
  });

  /* ═════════ 启动 ═════════ */
  (async function boot() {
    const p = await api('/api/providers');
    if (p && p.providers) S.providers = p.providers;

    const s = await api('/api/session');
    if (s && s.authed) {
      $('#top-user').textContent = s.user || '';
      await afterLogin();
    } else {
      showView('login');
    }
  })();
})();