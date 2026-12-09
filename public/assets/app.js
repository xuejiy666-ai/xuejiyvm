(() => {
  const $ = (s) => document.querySelector(s);
  let job = null, timer = null, fileName = '';

  const drop = $('#drop'), file = $('#file'), fileRow = $('#fileRow');
  const upBar = $('#upBar'), upFill = $('#upFill'), upHint = $('#upHint');
  const go = $('#go'), jobBar = $('#jobBar'), jobFill = $('#jobFill');
  const stateLine = $('#stateLine'), log = $('#log'), dl = $('#dl');

  const fmt = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1024).toFixed(0) + ' KB';

  drop.addEventListener('click', () => file.click());
  $('#rePick').addEventListener('click', () => file.click());
  ['dragenter','dragover'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.style.borderColor = '#2F6BFF'; }));
  ['dragleave','drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.style.borderColor = ''; }));
  drop.addEventListener('drop', ev => { if (ev.dataTransfer.files[0]) upload(ev.dataTransfer.files[0]); });
  file.addEventListener('change', () => { if (file.files[0]) upload(file.files[0]); });

  document.querySelectorAll('.mode').forEach(m => {
    m.addEventListener('click', () => {
      document.querySelectorAll('.mode').forEach(x => x.classList.remove('on'));
      m.classList.add('on');
      m.querySelector('input').checked = true;
      syncPlaceholder();
    });
  });
  function mode() { const r = document.querySelector('input[name=mode]:checked'); return r ? r.value : 'oncreate'; }
  function syncPlaceholder() {
    const ta = $('#rules');
    const m = mode();
    ta.style.display = (m === 'custom' || m === 'manual') ? 'block' : 'none';
    ta.placeholder = m === 'manual'
      ? '一行一个类名:\ncom.a.MainActivity\ncom.a.Util'
      : 'class * { onCreate; }\nclass com.a.** { *; }';
  }
  syncPlaceholder();

  function upload(f) {
    if (!/\.apk$/i.test(f.name) && f.type !== 'application/vnd.android.package-archive') {
      return alert('请选择 .apk 文件');
    }
    fileName = f.name;
    const fd = new FormData();
    fd.append('file', f);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', 'api.php?action=upload');
    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      upBar.hidden = false;
      const p = Math.round(e.loaded / e.total * 100);
      upFill.style.width = p + '%';
      upHint.textContent = '上传中 ' + p + '% · ' + fmt(e.loaded) + ' / ' + fmt(e.total);
    };
    xhr.onload = () => {
      let r = {};
      try { r = JSON.parse(xhr.responseText); } catch (e) {}
      if (!r.ok) { upHint.textContent = '上传失败: ' + (r.error || xhr.status); return; }
      job = r.job;
      $('#idRow').hidden = false;
      $('#jobIdText').textContent = r.job;
      $('#copyId').onclick = () => navigator.clipboard && navigator.clipboard.writeText(r.job);
      fileRow.hidden = false;
      $('#fileName').textContent = fileName;
      $('#fileSize').textContent = fmt(r.size) + ' · 已上传';
      upBar.hidden = true;
      upHint.textContent = '上传完成，可以开始加固';
    };
    xhr.onerror = () => { upHint.textContent = '上传出错'; };
    xhr.send(fd);
  }

  // 凭 ID 取回
  $('#lookupBtn').addEventListener('click', () => {
    const id = ($('#lookupId').value || '').trim().toLowerCase();
    if (!/^[a-f0-9]{16}$/.test(id)) { $('#lookupHint').textContent = 'ID 应为 16 位十六进制'; return; }
    fetch('api.php?action=lookup&job=' + id)
      .then(r => r.json())
      .then(st => {
        if (st.error) { $('#lookupHint').textContent = st.error; return; }
        job = id;
        $('#jobIdText').textContent = id;
        $('#idRow').hidden = false;
        log.classList.add('show');
        log.textContent = st.log || '';
        jobBar.hidden = false;
        const s0 = st.state;
        if (s0 === 'done' && st.has_out) {
          jobFill.style.width = '100%';
          stateLine.textContent = '已完成 · ' + (st.size ? fmt(st.size) : '') + ' · ' + st.age_min + ' 分钟前';
          dl.hidden = false;
          dl.onclick = () => { location.href = 'api.php?action=download&job=' + encodeURIComponent(id); };
          $('#lookupHint').textContent = '任务已完成，可直接下载';
        } else if (s0 === 'running') {
          stateLine.textContent = '任务还在处理，1.5 秒后自动刷新…';
          $('#lookupHint').textContent = '任务运行中，已自动接管轮询';
          poll();
        } else {
          stateLine.textContent = '状态: ' + s0;
          $('#lookupHint').textContent = '任务状态: ' + s0;
        }
      })
      .catch(() => { $('#lookupHint').textContent = '查询失败'; });
  });

  go.addEventListener('click', () => {
    if (!job) return alert('先选择并上传 APK');
    const fd = new FormData();
    fd.append('job', job);
    fd.append('mode', mode());
    fd.append('rules', $('#rules').value);
    fd.append('classes', $('#rules').value);
    fd.append('sigcheck', $('#sigcheck').checked ? '1' : '');
    go.disabled = true;
    fetch('api.php?action=start', { method: 'POST', body: fd })
      .then(r => r.json())
      .then(r => {
        if (!r.ok) { go.disabled = false; return alert('启动失败: ' + r.error); }
        jobBar.hidden = false; jobFill.style.width = '8%';
        stateLine.textContent = '已进入队列…';
        log.classList.add('show'); log.textContent = '';
        poll();
      })
      .catch(() => { go.disabled = false; alert('网络错误'); });
  });

  function poll() {
    clearTimeout(timer);
    fetch('api.php?action=status&job=' + encodeURIComponent(job))
      .then(r => r.json())
      .then(st => {
        if (st.log) { log.textContent = st.log; log.scrollTop = log.scrollHeight; }
        const s = st.state || 'unknown';
        if (s === 'running') {
          stateLine.textContent = '处理中…（重写 dex / 加密数据包 / 拼装 so / 签名）';
          jobFill.style.width = '55%';
          timer = setTimeout(poll, 1200);
        } else if (s === 'done') {
          jobFill.style.width = '100%';
          stateLine.textContent = '加固完成' + (st.size ? ' · ' + fmt(st.size) : '');
          dl.hidden = false;
          dl.onclick = () => { location.href = 'api.php?action=download&job=' + encodeURIComponent(job); };
          go.disabled = false;
        } else if (s === 'error') {
          jobFill.style.width = '100%';
          jobFill.style.background = '#FF4D5A';
          stateLine.textContent = '处理失败，请看下方日志';
          go.disabled = false;
        } else {
          stateLine.textContent = '状态: ' + s;
          timer = setTimeout(poll, 1500);
        }
      })
      .catch(() => { timer = setTimeout(poll, 2000); });
  }
})();
