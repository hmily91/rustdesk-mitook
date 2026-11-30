const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ADMIN_TOKEN = new URLSearchParams(location.search).get('token') || '';

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (ADMIN_TOKEN) headers['X-Admin-Token'] = ADMIN_TOKEN;
  if (opts.body) headers['Content-Type'] = 'application/json';
  const r = await fetch(path, { ...opts, headers });
  const text = await r.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
  if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
  return data;
}

function toast(msg) {
  $('toast').textContent = msg;
  $('toast').classList.remove('hidden');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => $('toast').classList.add('hidden'), 2600);
}

function fmt(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (isNaN(d)) return ts;
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

async function loadAll() {
  try {
    const [stats, pending, devices, software, events] = await Promise.all([
      api('/api/admin/stats'),
      api('/api/admin/pending'),
      api('/api/admin/devices'),
      api('/api/admin/software'),
      api('/api/admin/events?limit=50'),
    ]);
    $('sTotal').textContent = stats.total_devices;
    $('sAuthed').textContent = stats.authorized_devices;
    $('sPending').textContent = stats.pending_devices;
    $('sSoftware').textContent = stats.software_count;
    $('sToday').textContent = stats.today_auth;
    $('pendingBadge').textContent = pending.length;
    $('healthDot').className = 'status-dot on';
    $('healthText').textContent = '服务正常';

    $('pendingBody').innerHTML = pending.length ? pending.map(p => `
      <tr>
        <td><span class="tag authorized">${esc(p.software_display || p.software)}</span></td>
        <td>${esc(p.device_name) || '—'}</td>
        <td class="id" title="${esc(p.device_id)}">${esc(p.device_id)}</td>
        <td>${esc(p.local_ip) || '—'}</td>
        <td>${esc(p.client_ip) || '—'}</td>
        <td>${fmt(p.last_seen)}</td>
        <td>${p.expired
            ? '<span class="tag expired">已过期</span>'
            : p.code_generated ? '<span class="tag pending">码已生成</span>' : '<span class="tag pending">等待授权</span>'}</td>
        <td><button class="btn primary sm" onclick="doAuthorize('${esc(p.challenge_token)}', '${esc(p.device_name || p.device_id)}')">
            ${p.expired ? '重新生成' : '生成授权码'}</button></td>
      </tr>`).join('') : '<tr><td colspan="8" class="empty">暂无待授权设备</td></tr>';

    renderDevices(devices);
    $('softwareBody').innerHTML = software.length ? software.map(s => `
      <tr>
        <td><code>${esc(s.name)}</code></td>
        <td><b>${esc(s.display_name)}</b></td>
        <td>${esc(s.description) || '—'}</td>
        <td>${s.device_count || 0}</td>
        <td>${s.authorized_count || 0}</td>
        <td>${s.name === 'rustdesk' ? '<span class="tag authorized">内置</span>' :
            `<button class="btn danger sm" onclick="delSoftware('${esc(s.name)}')">删除</button>`}</td>
      </tr>`).join('') : '<tr><td colspan="6" class="empty">暂无软件</td></tr>';

    $('eventBody').innerHTML = events.length ? events.map(e => `
      <tr><td>${fmt(e.created_at)}</td><td>${esc(e.software)}</td>
          <td class="id" title="${esc(e.device_id)}">${esc(e.device_id)}</td>
          <td>${esc(e.event)}</td><td>${esc(e.detail) || '—'}</td></tr>`).join('')
      : '<tr><td colspan="5" class="empty">暂无日志</td></tr>';
  } catch (e) {
    $('healthDot').className = 'status-dot off';
    $('healthText').textContent = '连接失败';
    toast('加载失败: ' + e.message);
  }
}

let allDevices = [];
function renderDevices(list) {
  allDevices = list;
  const q = ($('deviceSearch').value || '').toLowerCase().trim();
  const filtered = list.filter(d =>
    !q || [d.device_name, d.device_id, d.local_ip, d.software].some(v => String(v||'').toLowerCase().includes(q)));
  $('deviceBody').innerHTML = filtered.length ? filtered.map(d => `
    <tr>
      <td><span class="tag authorized">${esc(d.software_display || d.software)}</span></td>
      <td>${esc(d.device_name) || '—'}</td>
      <td class="id" title="${esc(d.device_id)}">${esc(d.device_id)}</td>
      <td>${esc(d.local_ip) || '—'}</td>
      <td>${fmt(d.last_seen)}</td>
      <td>${fmt(d.last_auth_at)}</td>
      <td>${d.status === 'authorized' ? '<span class="tag authorized">已授权</span>' : '<span class="tag pending">待授权</span>'}</td>
      <td><button class="btn danger sm" onclick="delDevice('${esc(d.software)}','${esc(d.device_id)}')">删除授权</button></td>
    </tr>`).join('') : '<tr><td colspan="8" class="empty">暂无已授权设备</td></tr>';
}

async function doAuthorize(token, device) {
  try {
    const r = await api('/api/admin/authorize?challenge_token=' + encodeURIComponent(token), { method: 'POST' });
    $('modalDevice').textContent = `${r.software} · ${device}`;
    $('modalCode').textContent = r.code;
    $('codeModal').dataset.code = r.code;
    $('codeModal').classList.remove('hidden');
    await loadAll();
  } catch (e) { toast('授权失败: ' + e.message); }
}

async function delDevice(software, deviceId) {
  if (!confirm(`确认删除 ${software} / ${deviceId} 的授权？\n该设备下次启动需重新输入授权码。`)) return;
  try {
    await api(`/api/admin/devices/${encodeURIComponent(software)}/${encodeURIComponent(deviceId)}`, { method: 'DELETE' });
    toast('授权已删除');
    await loadAll();
  } catch (e) { toast('删除失败: ' + e.message); }
}

async function delSoftware(name) {
  if (!confirm(`确认删除软件 ${name}？`)) return;
  try { await api('/api/admin/software/' + encodeURIComponent(name), { method: 'DELETE' }); toast('已删除'); await loadAll(); }
  catch (e) { toast('删除失败: ' + e.message); }
}

document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    document.querySelectorAll('.panel').forEach(p => p.classList.add('hidden'));
    $('panel-' + tab.dataset.tab).classList.remove('hidden');
  });
});

$('refreshBtn').onclick = loadAll;
$('deviceSearch').oninput = () => renderDevices(allDevices);
$('modalClose').onclick = () => $('codeModal').classList.add('hidden');
$('copyCodeBtn').onclick = async () => {
  const code = $('codeModal').dataset.code || '';
  try { await navigator.clipboard.writeText(code); toast('已复制: ' + code); }
  catch { toast('授权码: ' + code); }
};
$('swModalClose').onclick = () => $('softwareModal').classList.add('hidden');
$('addSoftwareBtn').onclick = () => $('softwareModal').classList.remove('hidden');
$('swSaveBtn').onclick = async () => {
  const name = $('swName').value.trim(), display = $('swDisplay').value.trim();
  if (!name || !display) { toast('请填写标识和名称'); return; }
  try {
    await api('/api/admin/software', { method: 'POST', body: JSON.stringify({
      name, display_name: display, description: $('swDesc').value.trim() }) });
    $('softwareModal').classList.add('hidden');
    $('swName').value = $('swDisplay').value = $('swDesc').value = '';
    toast('已登记'); await loadAll();
  } catch (e) { toast('保存失败: ' + e.message); }
};

loadAll();
setInterval(loadAll, 20000);
