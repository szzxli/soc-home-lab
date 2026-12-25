/*
 * Self-study completion record. The name is drawn on a canvas in this browser
 * and nowhere else: not the address bar, not browser storage, not GoatCounter,
 * and not any request. kev-manifest.json decides which packs have a lab.
 */
(function (root) {
  'use strict';

  var LAB_ID = /^[a-z0-9][a-z0-9-]{0,40}$/;
  var CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
  var FILE_PATH = /^(?:[\w.-]+\/)*[\w.-]+$/;
  var FONT = 'Liberation Sans, DejaVu Sans, system-ui, Segoe UI, sans-serif';
  var PUBLIC_ORIGIN = 'https://szzxli.github.io/soc-home-lab/web/lab-record.html';

  function sanitizeSearch(search) {
    var raw = search.charAt(0) === '?' ? search.slice(1) : (search || '');
    var q = new URLSearchParams(raw);
    var next = new URLSearchParams();
    var lab = q.get('lab') || '';
    if (LAB_ID.test(lab) || CVE_ID.test(lab)) next.set('lab', lab);
    var ref = q.get('ref');
    if (ref === 'lab-cert' || ref === 'shl-share') next.set('ref', ref);
    var nocount = q.get('nocount');
    if (nocount === '1' || nocount === '0') next.set('nocount', nocount);
    ['v', 'cb', '_'].forEach(function (k) { if (q.has(k)) next.set(k, '1'); });
    if (q.has('cachebust')) next.set('cachebust', '1');
    return next.toString();
  }

  function cleanName(raw) {
    return String(raw == null ? '' : raw).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80);
  }

  function formatDate(d) {
    var y = d.getFullYear();
    var m = String(d.getMonth() + 1).padStart(2, '0');
    var day = String(d.getDate()).padStart(2, '0');
    return y + '-' + m + '-' + day;
  }

  function packLists(manifest) {
    var labs = [];
    var unavailable = [];
    ((manifest && manifest.packs) || []).forEach(function (p) {
      if (!p || !LAB_ID.test(p.id) || !p.title) return;
      var file = typeof p.file === 'string' && FILE_PATH.test(p.file) && p.file.indexOf('..') === -1 ? p.file : '';
      var cves = (Array.isArray(p.cves) ? p.cves : []).filter(function (c) { return CVE_ID.test(c); });
      var kevCount = cves.filter(function (c) {
        return manifest.cves && manifest.cves[c] && manifest.cves[c].inKev;
      }).length;
      labs.push({ id: p.id, title: String(p.title), cves: cves, kevCount: kevCount, file: file });
    });
    labs.sort(function (a, b) { return a.title.localeCompare(b.title); });
    ((manifest && manifest.intel) || []).forEach(function (item) {
      if (!item || !CVE_ID.test(item.cve)) return;
      unavailable.push({
        id: item.cve,
        label: String(item.label || item.cve),
        why: String(item.why || 'No lab')
      });
    });
    unavailable.sort(function (a, b) { return a.label.localeCompare(b.label); });
    return { labs: labs, unavailable: unavailable };
  }

  function publicPage(id) {
    return PUBLIC_ORIGIN + '?lab=' + encodeURIComponent(id) + '&ref=lab-cert';
  }

  function sharePage(id) {
    return PUBLIC_ORIGIN + '?lab=' + encodeURIComponent(id) + '&ref=shl-share';
  }

  function shareCopy(pack, dateStr) {
    var lines = ['I finished a self-study lab in soc-home-lab: ' + pack.title + '.', ''];
    var n = (pack.cves || []).length;
    if (n > 0) {
      var kev = pack.kevCount || 0;
      if (kev > 0 && kev === n) {
        lines.push('It covers ' + n + (n === 1 ? ' CVE' : ' CVEs') + ' listed in the CISA KEV catalog.');
      } else if (kev > 0) {
        lines.push('It covers ' + n + (n === 1 ? ' CVE' : ' CVEs') + ', ' + kev + ' of them in the CISA KEV catalog.');
      } else {
        lines.push('It covers ' + n + (n === 1 ? ' CVE' : ' CVEs') + '.');
      }
      lines.push('');
    }
    lines.push('This is a self-attested completion record for detection practice on synthetic data. It is not a certificate and cannot be verified.');
    if (dateStr) {
      lines.push('');
      lines.push('Noted on ' + dateStr + '.');
    }
    lines.push('');
    lines.push(sharePage(pack.id));
    return lines.join('\n');
  }

  function shareShortText(pack) {
    return 'I finished a self-study lab in soc-home-lab: ' + pack.title + '. Self-attested record (not a certificate) for detection practice on synthetic data.';
  }

  function linkedInHref(id) {
    return 'https://www.linkedin.com/sharing/share-offsite/?url=' + encodeURIComponent(sharePage(id));
  }

  function xHref(pack) {
    return 'https://x.com/intent/post?text=' + encodeURIComponent(shareShortText(pack) + ' ' + sharePage(pack.id));
  }

  function blueskyHref(pack) {
    return 'https://bsky.app/intent/compose?text=' + encodeURIComponent(shareShortText(pack) + ' ' + sharePage(pack.id));
  }

  function fileName(id) {
    return 'soc-home-lab-self-study-record-' + id + '.png';
  }

  function writeQuery(labId) {
    var cur = new URLSearchParams(root.location.search);
    var next = new URLSearchParams();
    if (LAB_ID.test(labId) || CVE_ID.test(labId)) next.set('lab', labId);
    var ref = cur.get('ref');
    if (ref === 'lab-cert' || ref === 'shl-share') next.set('ref', ref);
    var nocount = cur.get('nocount');
    if (nocount === '1' || nocount === '0') next.set('nocount', nocount);
    ['v', 'cb', '_'].forEach(function (k) { if (cur.has(k)) next.set(k, '1'); });
    if (cur.has('cachebust')) next.set('cachebust', '1');
    var s = next.toString();
    var now = root.location.search.charAt(0) === '?' ? root.location.search.slice(1) : (root.location.search || '');
    if (s !== now) {
      root.history.replaceState(null, '', root.location.pathname + (s ? '?' + s : '') + root.location.hash);
    }
  }

  function start() {
    var doc = root.document;
    var nameInput = doc.getElementById('learner-name');
    var select = doc.getElementById('lab');
    var status = doc.getElementById('record-status');
    var generate = doc.getElementById('generate');
    var download = doc.getElementById('download');
    var copyBtn = doc.getElementById('copy-text');
    var shareLink = doc.getElementById('share-linkedin');
    var shareX = doc.getElementById('share-x');
    var shareBluesky = doc.getElementById('share-bluesky');
    var shareText = doc.getElementById('share-text');
    var canvas = doc.getElementById('record');
    var labLink = doc.getElementById('lab-link');
    var unavailableList = doc.getElementById('not-covered-list');
    var notCovered = doc.getElementById('not-covered');
    var labsById = {};
    var unavailById = {};
    var ready = false;

    function setStatus(message, unavailable) {
      status.textContent = message;
      status.classList.toggle('notice', !!unavailable);
    }

    function refreshGenerate() {
      var pack = labsById[select.value];
      generate.disabled = !(pack && cleanName(nameInput.value));
    }

    function drawEmpty() {
      var ctx = canvas.getContext('2d');
      paintChrome(ctx);
      ctx.fillStyle = '#9aa4af';
      ctx.font = '400 28px ' + FONT;
      ctx.fillText('Generate a record to preview it here.', 64, 300);
    }

    function invalidate() {
      ready = false;
      download.disabled = true;
      copyBtn.disabled = true;
      shareLink.hidden = true;
      shareLink.removeAttribute('href');
      shareX.hidden = true;
      shareX.removeAttribute('href');
      shareBluesky.hidden = true;
      shareBluesky.removeAttribute('href');
      shareText.value = '';
      drawEmpty();
    }

    function showLab(pack) {
      labLink.textContent = '';
      if (!pack || !pack.file) {
        labLink.hidden = true;
        return;
      }
      var a = doc.createElement('a');
      a.href = 'https://github.com/szzxli/soc-home-lab/blob/main/' + pack.file;
      a.textContent = 'Open the lab checklist';
      labLink.appendChild(a);
      labLink.hidden = false;
    }

    function onGenerate() {
      var pack = labsById[select.value];
      var name = cleanName(nameInput.value);
      if (!pack || !name) return;
      drawRecord(canvas.getContext('2d'), {
        name: name,
        title: pack.title,
        cves: pack.cves,
        date: formatDate(new Date())
      });
      shareText.value = shareCopy(pack, formatDate(new Date()));
      shareLink.href = linkedInHref(pack.id);
      shareLink.hidden = false;
      shareX.href = xHref(pack);
      shareX.hidden = false;
      shareBluesky.href = blueskyHref(pack);
      shareBluesky.hidden = false;
      download.disabled = false;
      copyBtn.disabled = false;
      ready = true;
      setStatus('Record image updated in this browser. It is not a certificate and cannot be verified.', false);
    }

    nameInput.addEventListener('input', function () {
      refreshGenerate();
      if (ready) {
        invalidate();
        setStatus('The preview was cleared. Choose Generate to draw the image again.', false);
        refreshGenerate();
      }
    });
    nameInput.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || generate.disabled) return;
      e.preventDefault();
      onGenerate();
      if (root.countEvent) root.countEvent('lab-record/generate');
    });
    generate.addEventListener('click', onGenerate);

    select.addEventListener('change', function () {
      var id = select.value;
      if (unavailById[id]) {
        writeQuery(id);
        invalidate();
        showLab(null);
        refreshGenerate();
        setStatus(unavailableMessage(unavailById[id]), true);
        return;
      }
      var pack = labsById[id];
      writeQuery(pack ? pack.id : '');
      invalidate();
      showLab(pack);
      refreshGenerate();
      if (pack) {
        setStatus(pack.title + '. Detection practice on synthetic data. Generate a record when you are done.', false);
      } else {
        setStatus('Choose a lab that ships in this repo.', false);
      }
    });

    download.addEventListener('click', function () {
      var pack = labsById[select.value];
      if (!ready || !pack) return;
      canvas.toBlob(function (blob) {
        if (!blob) {
          setStatus('The image could not be created in this browser.', false);
          return;
        }
        var url = root.URL.createObjectURL(blob);
        var a = doc.createElement('a');
        a.href = url;
        a.download = fileName(pack.id);
        doc.body.appendChild(a);
        a.click();
        a.remove();
        root.setTimeout(function () { root.URL.revokeObjectURL(url); }, 1500);
      }, 'image/png');
    });

    copyBtn.addEventListener('click', function () {
      var text = shareText.value;
      if (!ready || !text) return;
      function done() {
        setStatus('Copied. The text has no name in it. Attach the downloaded image yourself.', false);
      }
      if (root.navigator.clipboard && root.navigator.clipboard.writeText) {
        root.navigator.clipboard.writeText(text).then(done, function () { fallback(); });
      } else {
        fallback();
      }
      function fallback() {
        shareText.focus();
        shareText.select();
        try { doc.execCommand('copy'); } catch (err) { /* selection is still there */ }
        done();
      }
    });

    drawEmpty();
    setStatus('Loading labs from kev-manifest.json.', false);

    root.fetch('../07-kev-hunting/kev-manifest.json')
      .then(function (res) {
        if (!res.ok) throw new Error('status');
        return res.json();
      })
      .then(function (manifest) {
        var lists = packLists(manifest);
        var labGroup = doc.createElement('optgroup');
        labGroup.label = 'Labs';
        lists.labs.forEach(function (pack) {
          labsById[pack.id] = pack;
          var opt = doc.createElement('option');
          opt.value = pack.id;
          opt.textContent = pack.title;
          labGroup.appendChild(opt);
        });
        select.appendChild(labGroup);
        var blocked = doc.createElement('optgroup');
        blocked.label = 'No lab — not available';
        lists.unavailable.forEach(function (item) {
          unavailById[item.id] = item;
          var opt = doc.createElement('option');
          opt.value = item.id;
          opt.disabled = true;
          opt.textContent = item.label + ' — not available';
          blocked.appendChild(opt);
          var li = doc.createElement('li');
          li.textContent = item.label + ' (' + item.id + ') — not available. ' + item.why;
          unavailableList.appendChild(li);
        });
        if (blocked.children.length) select.appendChild(blocked);

        var incoming = new URLSearchParams(root.location.search).get('lab') || '';
        if (labsById[incoming]) {
          select.value = incoming;
          showLab(labsById[incoming]);
          setStatus(labsById[incoming].title + '. Detection practice on synthetic data. Generate a record when you are done.', false);
        } else if (unavailById[incoming]) {
          setStatus(unavailableMessage(unavailById[incoming]), true);
          if (notCovered) notCovered.open = true;
        } else if (incoming) {
          writeQuery('');
          setStatus('Not available. That id is not a lab in this repo, so there is no completion record for it.', true);
        } else {
          setStatus('Choose a lab that ships in this repo.', false);
        }
        refreshGenerate();
      })
      .catch(function () {
        setStatus('The lab list could not be loaded from kev-manifest.json.', true);
      });
  }

  function unavailableMessage(item) {
    return 'Not available. ' + item.label + ' has no lab in this repo (' + item.why + '), so there is no completion record for it.';
  }

  function paintChrome(ctx) {
    ctx.clearRect(0, 0, 1200, 627);
    ctx.fillStyle = '#0a0e14';
    ctx.fillRect(0, 0, 1200, 627);
    ctx.fillStyle = '#33ff66';
    ctx.fillRect(0, 0, 1200, 10);
    ctx.font = '700 18px ' + FONT;
    ctx.fillText('SOC HOME LAB', 64, 52);
    ctx.fillStyle = '#ffffff';
    ctx.font = '700 42px ' + FONT;
    ctx.fillText('Self-study completion record', 64, 108);
    ctx.fillStyle = '#9aa4af';
    ctx.font = '400 20px ' + FONT;
    ctx.fillText('Detection practice on synthetic data.', 64, 148);
    ctx.strokeStyle = '#243041';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(64, 176);
    ctx.lineTo(1136, 176);
    ctx.stroke();
    ctx.fillStyle = '#1a1408';
    ctx.fillRect(0, 555, 1200, 72);
    ctx.fillStyle = '#ffb000';
    ctx.fillRect(0, 555, 1200, 4);
    ctx.font = '700 24px ' + FONT;
    var bar = 'Not a certificate. Cannot be verified.';
    ctx.fillText(bar, (1200 - ctx.measureText(bar).width) / 2, 600);
  }

  function wrap(ctx, text, maxWidth) {
    var words = String(text).split(/\s+/);
    var lines = [];
    var cur = '';
    for (var i = 0; i < words.length; i++) {
      var trial = cur ? cur + ' ' + words[i] : words[i];
      if (ctx.measureText(trial).width <= maxWidth) cur = trial;
      else {
        if (cur) lines.push(cur);
        cur = words[i];
      }
    }
    if (cur) lines.push(cur);
    return lines;
  }

  function clipLines(ctx, lines, max, maxWidth) {
    if (lines.length <= max) return lines;
    var out = lines.slice(0, max);
    var last = out[max - 1];
    while (last.length > 1 && ctx.measureText(last + '…').width > maxWidth) last = last.slice(0, -1);
    out[max - 1] = last.replace(/\s+$/, '') + '…';
    return out;
  }

  function drawRecord(ctx, fields) {
    paintChrome(ctx);
    ctx.fillStyle = '#9aa4af';
    ctx.font = '700 13px ' + FONT;
    ctx.fillText('NAME', 64, 214);
    var name = fields.name;
    var size = 48;
    ctx.font = '700 ' + size + 'px ' + FONT;
    while (size > 28 && ctx.measureText(name).width > 1072) {
      size -= 2;
      ctx.font = '700 ' + size + 'px ' + FONT;
    }
    while (name.length > 1 && ctx.measureText(name).width > 1072) name = name.slice(0, -1);
    if (name !== fields.name) name = name.replace(/\s+$/, '') + '…';
    ctx.fillStyle = '#ffffff';
    ctx.fillText(name, 64, 268);

    ctx.fillStyle = '#9aa4af';
    ctx.font = '700 13px ' + FONT;
    ctx.fillText('LAB', 64, 328);
    ctx.fillStyle = '#ffffff';
    ctx.font = '700 30px ' + FONT;
    var titleLines = clipLines(ctx, wrap(ctx, fields.title, 1072), 2, 1072);
    titleLines.forEach(function (line, i) { ctx.fillText(line, 64, 372 + i * 38); });

    var cveText = (fields.cves || []).join(' · ');
    if (cveText) {
      ctx.fillStyle = '#9aa4af';
      ctx.font = '400 18px ' + FONT;
      var cveLines = clipLines(ctx, wrap(ctx, cveText, 1072), 2, 1072);
      cveLines.forEach(function (line, i) { ctx.fillText(line, 64, 468 + i * 26); });
    }
    ctx.fillStyle = '#9aa4af';
    ctx.font = '400 18px ' + FONT;
    ctx.fillText('Noted on ' + fields.date + ' · self-attested · github.com/szzxli/soc-home-lab', 64, 530);
  }

  var api = {
    sanitizeSearch: sanitizeSearch,
    cleanName: cleanName,
    formatDate: formatDate,
    packLists: packLists,
    publicPage: publicPage,
    sharePage: sharePage,
    shareCopy: shareCopy,
    linkedInHref: linkedInHref,
    xHref: xHref,
    blueskyHref: blueskyHref,
    fileName: fileName
  };
  root.LabRecord = api;
  if (root.document && root.document.getElementById && root.document.getElementById('learner-name')) start();
})(typeof window !== 'undefined' ? window : globalThis);
