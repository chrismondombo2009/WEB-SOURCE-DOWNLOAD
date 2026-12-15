(() => {
  "use strict";

  const STORAGE_OPTS = "xalif-options";
  const STORAGE_HISTORY = "xalif-history";
  const $ = (id) => document.getElementById(id);

  const form = $("packForm");
  const urlInput = $("pageUrl");
  const submitBtn = $("submitBtn");
  const cancelBtn = $("cancelBtn");
  const homeScreen = $("homeScreen");
  const nowLabel = $("nowLabel");
  const nowSub = $("nowSub");
  const ring = $("ring");
  const ringPct = $("ringPct");
  const progressPanel = $("progressPanel");
  const resultPanel = $("resultPanel");
  const stepsList = $("stepsList");
  const summaryGrid = $("summaryGrid");
  const fileTree = $("fileTree");
  const treeSearch = $("treeSearch");
  const downloadBtn = $("downloadBtn");
  const zipSizeLabel = $("zipSizeLabel");
  const copyUrlBtn = $("copyUrlBtn");
  const anotherBtn = $("anotherBtn");
  const shareBtn = $("shareBtn");
  const warningBox = $("warningBox");
  const historyList = $("historyList");
  const toasts = $("toasts");
  const term = $("term");
  const optImages = $("optImages");
  const optFonts = $("optFonts");
  const optJs = $("optJs");
  const optCss = $("optCss");
  const optInline = $("optInline");
  const optPage = $("optPage");
  const optLinks = $("optLinks");
  const optDepth = $("optDepth");

  let csrf = "";
  let abortCtrl = null;
  let lastResult = null;
  let zipBlob = null;
  let zipName = "xalif-web2zip-site.zip";
  let zipUrl = "";
  let packFiles = Object.create(null);
  let toastTimer = 0;

  const CRC32 = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();

  const steps = ["fetch", "parse", "assets", "rewrite", "zip", "done"];

  function toast(message, type) {
    if (toastTimer) clearTimeout(toastTimer);
    const el = document.createElement("div");
    el.className = "toast" + (type === "error" ? " error" : type === "ok" ? " ok" : "");
    el.textContent = message;
    toasts.replaceChildren(el);
    toastTimer = setTimeout(() => { if (el.parentNode) el.remove(); toastTimer = 0; }, 2800);
  }

  function saveOptions() {
    localStorage.setItem(STORAGE_OPTS, JSON.stringify({
      images: optImages.checked,
      fonts: optFonts.checked,
      js: optJs.checked,
      css: optCss.checked,
      inline: optInline.checked,
      depth: optDepth.value,
    }));
  }

  function loadOptions() {
    try {
      const o = JSON.parse(localStorage.getItem(STORAGE_OPTS) || "null");
      if (!o) return;
      optImages.checked = o.images !== false;
      optFonts.checked = o.fonts !== false;
      optJs.checked = o.js !== false;
      optCss.checked = o.css !== false;
      optInline.checked = !!o.inline;
      optDepth.value = String(o.depth ?? "0");
    } catch { /* ignore */ }
  }

  function getHistory() {
    try {
      const data = JSON.parse(localStorage.getItem(STORAGE_HISTORY) || "[]");
      return Array.isArray(data) ? data.slice(0, 10) : [];
    } catch { return []; }
  }

  function setHistory(items) {
    localStorage.setItem(STORAGE_HISTORY, JSON.stringify(items.slice(0, 10)));
    renderHistory();
  }

  function hostOf(url) {
    try { return new URL(url).hostname; } catch { return url || ""; }
  }

  function timeOf(ts) {
    const d = new Date(ts);
    if (!ts || Number.isNaN(d.getTime())) return "";
    return [d.getHours(), d.getMinutes()].map((n) => String(n).padStart(2, "0")).join(":");
  }

  function syncDepthUi() {
    const links = String(optDepth.value) === "1";
    optPage.checked = !links;
    optLinks.checked = links;
  }

  function setDepth(v) {
    optDepth.value = String(v);
    syncDepthUi();
    saveOptions();
  }

  function renderHistory() {
    const items = getHistory();
    historyList.innerHTML = "";
    items.forEach((item) => {
      const li = document.createElement("li");
      const urlEl = document.createElement("span");
      urlEl.className = "h-url";
      urlEl.textContent = item.source || hostOf(item.url) || item.url;
      const meta = document.createElement("span");
      meta.className = "h-meta";
      const bits = [];
      if (item.files) bits.push(item.files + "f");
      if (item.size) bits.push(item.size);
      const t = timeOf(item.at);
      if (t) bits.push(t);
      meta.textContent = bits.join(" · ");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "regen";
      btn.setAttribute("aria-label", "Regenerate");
      btn.innerHTML = '<svg viewBox="0 0 24 24" width="13" height="13"><path fill="currentColor" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" d="M17.65 6.35A7.95 7.95 0 0 0 12 4V1L7 6l5 5V7a6 6 0 1 1-6 6H4a8 8 0 1 0 13.65-6.65z"/></svg>';
      btn.addEventListener("click", () => {
        urlInput.value = item.url;
        processUrl();
      });
      li.append(urlEl, meta, btn);
      historyList.appendChild(li);
    });
  }

  function show(el) {
    homeScreen.hidden = el !== homeScreen;
    progressPanel.hidden = el !== progressPanel;
    resultPanel.hidden = el !== resultPanel;
  }

  function isPublicUrl(raw) {
    try {
      const u = new URL(raw);
      if (u.protocol !== "http:" && u.protocol !== "https:") return false;
      const h = u.hostname.toLowerCase();
      if (h === "localhost" || h.endsWith(".localhost")) return false;
      if (h === "0.0.0.0" || h === "::1" || h === "[::1]") return false;
      if (/^(127|10|169\.254)\./.test(h)) return false;
      if (/^192\.168\./.test(h)) return false;
      if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return false;
      return true;
    } catch {
      return false;
    }
  }

  function fail(message) {
    submitBtn.disabled = false;
    abortCtrl = null;
    show(homeScreen);
    toast(message || "Could not pack this page.", "error");
  }

  function ts() {
    const d = new Date();
    return [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, "0")).join(":");
  }

  function log(lvl, msg) {
    const line = document.createElement("div");
    line.className = lvl || "sys";
    const time = document.createElement("span");
    time.className = "t";
    time.textContent = ts();
    line.append(time, document.createTextNode(msg));
    const caret = term.querySelector(".caret");
    if (caret) caret.remove();
    term.appendChild(line);
    const c = document.createElement("span");
    c.className = "caret";
    term.appendChild(c);
    term.scrollTop = term.scrollHeight;
  }

  function setProgress(percent, activeStep, sub) {
    const p = Math.max(0, Math.min(100, Number(percent) || 0));
    ring.style.setProperty("--p", String(p));
    ringPct.textContent = String(Math.round(p));
    if (nowLabel && activeStep) nowLabel.textContent = activeStep;
    if (nowSub) nowSub.textContent = sub || "";
    [...stepsList.querySelectorAll("[data-step]")].forEach((el) => {
      const key = el.getAttribute("data-step");
      el.classList.remove("active", "done");
      const idx = steps.indexOf(key);
      const current = steps.indexOf(activeStep);
      if (idx < current) el.classList.add("done");
      if (idx === current) el.classList.add("active");
    });
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function b64ToBlob(b64) {
    return new Blob([b64ToBytes(b64)], { type: "application/zip" });
  }

  function u16(n) {
    const b = new Uint8Array(2);
    b[0] = n & 255;
    b[1] = (n >>> 8) & 255;
    return b;
  }

  function u32(n) {
    const b = new Uint8Array(4);
    b[0] = n & 255;
    b[1] = (n >>> 8) & 255;
    b[2] = (n >>> 16) & 255;
    b[3] = (n >>> 24) & 255;
    return b;
  }

  function concat(parts) {
    let len = 0;
    for (const p of parts) len += p.length;
    const out = new Uint8Array(len);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }

  function crc32(buf) {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) c = CRC32[(c ^ buf[i]) & 255] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  function zipStore(files) {
    const enc = new TextEncoder();
    const locals = [];
    const centrals = [];
    let offset = 0;
    let count = 0;
    for (const [name, data] of Object.entries(files)) {
      const n = enc.encode(String(name).replace(/\\/g, "/"));
      const crc = crc32(data);
      const size = data.length;
      const local = concat([
        u32(0x04034b50), u16(20), u16(0x0800), u16(0), u16(0), u16(0),
        u32(crc), u32(size), u32(size), u16(n.length), u16(0), n, data,
      ]);
      const central = concat([
        u32(0x02014b50), u16(20), u16(20), u16(0x0800), u16(0), u16(0), u16(0),
        u32(crc), u32(size), u32(size), u16(n.length), u16(0), u16(0), u16(0),
        u16(0), u32(0), u32(offset), n,
      ]);
      locals.push(local);
      centrals.push(central);
      offset += local.length;
      count++;
    }
    const localAll = concat(locals);
    const centralAll = concat(centrals);
    const end = concat([u32(0x06054b50), u16(0), u16(0), u16(count), u16(count), u32(centralAll.length), u32(localAll.length), u16(0)]);
    return new Blob([localAll, centralAll, end], { type: "application/zip" });
  }

  function bindZipBlob(blob, name) {
    if (zipUrl) URL.revokeObjectURL(zipUrl);
    zipBlob = blob;
    zipName = name || "xalif-web2zip-site.zip";
    zipUrl = URL.createObjectURL(zipBlob);
    downloadBtn.href = zipUrl;
    downloadBtn.setAttribute("download", zipName);
  }

  function bindZip(data) {
    bindZipBlob(b64ToBlob(data.zip_b64), data.filename || "xalif-web2zip-site.zip");
  }

  function renderTree(node, query) {
    const q = (query || "").trim().toLowerCase();
    if (node.type === "file") {
      const row = document.createElement("div");
      row.className = "tree-file";
      if (q && !node.name.toLowerCase().includes(q) && !(node.path || "").toLowerCase().includes(q)) row.hidden = true;
      row.innerHTML = "<span></span><span class=\"size\"></span>";
      row.children[0].textContent = node.name;
      row.children[1].textContent = formatBytes(node.size || 0);
      return row;
    }
    const det = document.createElement("details");
    det.className = "tree-item";
    det.open = true;
    const sum = document.createElement("summary");
    sum.textContent = node.name;
    det.appendChild(sum);
    (node.children || []).forEach((child) => det.appendChild(renderTree(child, query)));
    if (q) {
      const visible = [...det.querySelectorAll(".tree-file")].some((el) => !el.hidden);
      if (!visible && !node.name.toLowerCase().includes(q)) det.hidden = true;
    }
    return det;
  }

  function showResult(data) {
    lastResult = data;
    if (data.zip_b64) bindZip(data);
    setProgress(100, "done", "");
    show(resultPanel);
    const counts = data.type_counts || {};
    const cards = [
      [data.file_count, "files"],
      [data.zip_size_label, "zip"],
      [counts.img || 0, "img"],
    ];
    summaryGrid.innerHTML = "";
    cards.forEach(([value, label]) => {
      const el = document.createElement("div");
      el.className = "stat";
      el.innerHTML = "<b></b><span></span>";
      el.querySelector("b").textContent = String(value);
      el.querySelector("span").textContent = label;
      summaryGrid.appendChild(el);
    });
    fileTree.innerHTML = "";
    fileTree.appendChild(renderTree(data.tree || { name: "package", type: "folder", children: [] }, ""));
    zipSizeLabel.textContent = data.zip_size_label ? " · " + data.zip_size_label : "";
    warningBox.hidden = !(data.warnings && data.warnings.length);
    warningBox.textContent = (data.warnings || []).join(" ");
    const packedUrl = urlInput.value.trim();
    const hist = getHistory().filter((h) => h.url !== packedUrl);
    hist.unshift({
      url: packedUrl,
      source: data.source || hostOf(packedUrl),
      filename: data.filename,
      files: data.file_count,
      size: data.zip_size_label,
      at: Date.now(),
    });
    setHistory(hist);
  }

  function handleEvent(event, data) {
    if (!data || typeof data !== "object") return;
    if (event === "blob" && data.path && data.b64) {
      packFiles[data.path] = b64ToBytes(data.b64);
      return;
    }
    if (event === "log") { log(data.lvl || "sys", data.msg || ""); return; }
    if (event === "step") { setProgress(data.percent, data.id, ""); return; }
    if (event === "progress") { setProgress(data.percent, "assets", (data.current || 0) + "/" + (data.total || 0)); return; }
    if (event === "done") { showResult(data); toast("Saved", "ok"); return; }
    if (event === "error") {
      if (data.csrf) csrf = data.csrf;
      throw new Error(data.error || "Failed");
    }
  }

  function finishPartial() {
    const names = Object.keys(packFiles);
    if (!names.length) return false;
    const files = names.map((path) => ({
      path,
      size: packFiles[path].length,
      name: path.split("/").pop(),
    }));
    const blob = zipStore(packFiles);
    const packedUrl = urlInput.value.trim();
    bindZipBlob(blob, "xalif-web2zip-" + (hostOf(packedUrl) || "site") + ".zip");
    showResult({
      filename: zipName,
      source: packedUrl,
      tree: { name: "package", type: "folder", children: files.map((f) => ({ type: "file", name: f.name, path: f.path, size: f.size })) },
      files,
      file_count: files.length,
      zip_size_label: formatBytes(blob.size),
      type_counts: {},
      warnings: ["Stopped. Packed files downloaded so far."],
    });
    toast("Packed " + files.length, "ok");
    return true;
  }

  function parseSseBlock(block) {
    let event = "message";
    const dataLines = [];
    block.split("\n").forEach((line) => {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
    });
    if (!dataLines.length) return null;
    try {
      return { event, data: JSON.parse(dataLines.join("\n")) };
    } catch {
      return null;
    }
  }

  function applySseText(text) {
    String(text).replace(/^\uFEFF/, "").split("\n\n").forEach((part) => {
      if (!part.trim()) return;
      const parsed = parseSseBlock(part);
      if (parsed) handleEvent(parsed.event, parsed.data);
    });
  }

  function parseJsonSafe(text) {
    const t = String(text || "").replace(/^\uFEFF/, "").trim();
    if (!t) return null;
    try { return JSON.parse(t); } catch { return null; }
  }

  function friendlyError(err) {
    const m = String((err && err.message) || err || "");
    if (/JSON|Unexpected token|is not valid|<!DOCTYPE|<\?php/i.test(m)) return "Could not pack this page.";
    if (/Failed to fetch|NetworkError|Load failed/i.test(m)) return "Could not reach packer.";
    return m || "Could not pack this page.";
  }

  function makeCsrf() {
    const b = new Uint8Array(32);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }

  function joinUrl(base, rel) {
    try { return new URL(rel, base).href; } catch { return ""; }
  }

  function localPath(abs, fallback) {
    try {
      const u = new URL(abs);
      let p = decodeURIComponent(u.pathname || "/").replace(/^\/+/, "");
      if (!p || p.endsWith("/")) p += fallback;
      return p.replace(/[^a-zA-Z0-9._/-]+/g, "_");
    } catch {
      return fallback;
    }
  }

  function cssUrls(css, base) {
    const out = [];
    String(css).replace(/url\((['"]?)([^'")]+)\1\)/gi, (_, _q, u) => {
      const t = String(u || "").trim();
      if (t && !/^data:|^javascript:/i.test(t)) out.push(joinUrl(base, t));
      return _;
    });
    String(css).replace(/@import\s+(?:url\()?['"]?([^'")\s]+)['"]?\)?/gi, (_, u) => {
      const t = String(u || "").trim();
      if (t && !/^data:/i.test(t)) out.push(joinUrl(base, t));
      return _;
    });
    return out;
  }

  async function getBytes(abs, signal) {
    try {
      const r = await fetch(abs, { signal, mode: "cors", credentials: "omit" });
      if (!r.ok) return null;
      return new Uint8Array(await r.arrayBuffer());
    } catch {
      return null;
    }
  }

  async function clientPack(pageUrl, signal) {
    setProgress(8, "fetch", "");
    log("sys", "on-device pack");
    const page = await fetch(pageUrl, { signal, mode: "cors", credentials: "omit" });
    if (!page.ok) throw new Error("Could not fetch page.");
    const finalUrl = page.url || pageUrl;
    const htmlText = await page.text();
    setProgress(22, "parse", "");
    const doc = new DOMParser().parseFromString(htmlText, "text/html");
    const map = Object.create(null);
    const files = Object.create(null);
    packFiles = Object.create(null);

    const inflight = Object.create(null);

    function put(rel, bytes) {
      let name = rel || "file.bin";
      if (files[name]) {
        const i = name.lastIndexOf(".");
        name = (i > 0 ? name.slice(0, i) : name) + "-" + Object.keys(files).length + (i > 0 ? name.slice(i) : "");
      }
      files[name] = bytes;
      packFiles[name] = bytes;
      return name;
    }

    async function grab(abs, fallback) {
      if (!abs) return "";
      if (map[abs]) return map[abs];
      if (inflight[abs]) return inflight[abs];
      if (!isPublicUrl(abs)) return abs;
      inflight[abs] = (async () => {
        const rel = localPath(abs, fallback);
        map[abs] = rel;
        const bytes = await getBytes(abs, signal);
        if (!bytes) return abs;
        map[abs] = put(rel, bytes);
        log("ok", map[abs]);
        return map[abs];
      })();
      try { return await inflight[abs]; } finally { delete inflight[abs]; }
    }

    const wantImg = optImages.checked;
    const wantFont = optFonts.checked;
    const wantJs = optJs.checked;
    const wantCss = optCss.checked;
    const jobs = [];

    doc.querySelectorAll("link[href]").forEach((el) => {
      const rel = (el.getAttribute("rel") || "").toLowerCase();
      const abs = joinUrl(finalUrl, el.getAttribute("href"));
      if (rel.includes("stylesheet") && wantCss) jobs.push(["css", el, abs]);
      else if ((rel.includes("icon") || rel.includes("apple")) && wantImg) jobs.push(["img", el, abs]);
      else if (rel.includes("preload") && wantCss) jobs.push(["file", el, abs]);
    });
    if (wantJs) {
      doc.querySelectorAll("script[src]").forEach((el) => {
        jobs.push(["js", el, joinUrl(finalUrl, el.getAttribute("src"))]);
      });
    }
    if (wantImg) {
      doc.querySelectorAll("img[src]").forEach((el) => {
        jobs.push(["img", el, joinUrl(finalUrl, el.getAttribute("src"))]);
      });
      doc.querySelectorAll("source[src], video[poster], image[href], use[href]").forEach((el) => {
        const raw = el.getAttribute("src") || el.getAttribute("poster") || el.getAttribute("href");
        if (raw) jobs.push(["img", el, joinUrl(finalUrl, raw)]);
      });
    }

    setProgress(40, "assets", "");
    let n = 0;
    const pool = 8;
    for (let i = 0; i < jobs.length; i += pool) {
      if (signal.aborted) throw new DOMException("cancelled", "AbortError");
      await Promise.all(jobs.slice(i, i + pool).map(async ([kind, el, abs]) => {
        const fallback = kind === "css" ? "style.css" : kind === "js" ? "script.js" : "asset.bin";
        const rel = await grab(abs, fallback);
        n++;
        setProgress(40 + Math.min(40, n), "assets", n + "/" + jobs.length);
        if (!rel || rel === abs) return;
        if (el.hasAttribute("href")) el.setAttribute("href", rel);
        if (el.hasAttribute("src")) el.setAttribute("src", rel);
        if (el.hasAttribute("poster")) el.setAttribute("poster", rel);
      }));
    }

    if (wantCss) {
      const cssNames = Object.keys(files).filter((k) => /\.css$/i.test(k));
      for (const name of cssNames) {
        let css = new TextDecoder().decode(files[name]);
        const found = cssUrls(css, finalUrl);
        await Promise.all(found.map(async (abs) => {
          const ext = (abs.match(/\.([a-z0-9]+)(?:\?|$)/i) || [])[1] || "bin";
          const isFont = /woff2?|ttf|otf|eot/i.test(ext);
          const isImg = /png|jpe?g|gif|webp|svg|ico|avif/i.test(ext);
          if (isFont && !wantFont) return;
          if (isImg && !wantImg) return;
          const rel = await grab(abs, "asset." + ext);
          if (rel && rel !== abs) css = css.split(abs).join(rel);
        }));
        files[name] = new TextEncoder().encode(css);
        packFiles[name] = files[name];
      }
    }

    setProgress(88, "rewrite", "");
    const outHtml = "<!DOCTYPE html>\n" + doc.documentElement.outerHTML;
    files["index.html"] = new TextEncoder().encode(outHtml);
    packFiles["index.html"] = files["index.html"];
    setProgress(94, "zip", "");
    const blob = zipStore(files);
    const names = Object.keys(files);
    bindZipBlob(blob, "xalif-web2zip-" + (hostOf(finalUrl) || "site") + ".zip");
    showResult({
      filename: zipName,
      source: finalUrl,
      tree: { name: "package", type: "folder", children: names.map((name) => ({ type: "file", name: name.split("/").pop(), path: name, size: files[name].length })) },
      files: names.map((path) => ({ path, name: path.split("/").pop(), size: files[path].length })),
      file_count: names.length,
      zip_size_label: formatBytes(blob.size),
      type_counts: { img: names.filter((n) => /\.(png|jpe?g|gif|webp|svg|ico|avif)$/i.test(n)).length },
      warnings: ["Packed on device."],
    });
    toast("Saved", "ok");
  }

  async function consumeSse(res) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    const flush = () => {
      const parts = buf.split("\n\n");
      buf = parts.pop() || "";
      for (const part of parts) {
        if (!part.trim()) continue;
        const parsed = parseSseBlock(part);
        if (parsed) handleEvent(parsed.event, parsed.data);
      }
    };
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        flush();
      }
      buf += decoder.decode();
      if (buf.trim()) {
        const parsed = parseSseBlock(buf);
        if (parsed) handleEvent(parsed.event, parsed.data);
      }
    } finally {
      flush();
    }
  }

  async function loadCsrf() {
    if (!csrf) csrf = makeCsrf();
    try {
      const res = await fetch("api/process.php", { credentials: "same-origin" });
      const data = parseJsonSafe(await res.text());
      if (data && data.csrf) csrf = data.csrf;
    } catch { /* Web2App / file mode */ }
  }

  async function processUrl() {
    const url = urlInput.value.trim();
    if (!url) {
      show(homeScreen);
      toast("Enter a public http or https link.", "error");
      urlInput.focus();
      return;
    }
    if (!isPublicUrl(url)) {
      show(homeScreen);
      toast("Only public http/https pages.", "error");
      urlInput.focus();
      return;
    }
    show(progressPanel);
    submitBtn.disabled = true;
    term.innerHTML = "";
    packFiles = Object.create(null);
    setProgress(4, "fetch", "");
    log("sys", url);
    abortCtrl = new AbortController();
    try {
      const res = await fetch("api/process.php", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          "X-CSRF-TOKEN": csrf,
        },
        body: JSON.stringify({
          url, csrf, stream: true,
          include_images: optImages.checked,
          include_fonts: optFonts.checked,
          include_js: optJs.checked,
          include_css: optCss.checked,
          inline: optInline.checked,
          crawl_depth: Number(optDepth.value || 0),
        }),
        signal: abortCtrl.signal,
      });
      const ctype = (res.headers.get("content-type") || "").toLowerCase();
      const canReadStream = !!(res.body && typeof res.body.getReader === "function");
      if (ctype.includes("text/event-stream") && canReadStream) {
        await consumeSse(res);
      } else {
        const text = await res.text();
        if (/event:\s*\w+/.test(text)) {
          applySseText(text);
        } else {
          const data = parseJsonSafe(text);
          if (!data || /<\?php|<!DOCTYPE/i.test(text)) {
            await clientPack(url, abortCtrl.signal);
            return;
          }
          if (data.csrf) csrf = data.csrf;
          if (!res.ok || !data.success) throw new Error(data.error || "Failed");
          showResult(data);
          toast("Saved", "ok");
        }
      }
    } catch (err) {
      if (err.name === "AbortError" || /cancel/i.test(err.message || "")) {
        if (!finishPartial()) {
          setProgress(0, "fetch", "");
          toast("Stopped", "error");
        }
      } else if (/JSON|Unexpected token|is not valid|Failed to fetch|NetworkError|Load failed|Could not pack/i.test(String(err.message || ""))) {
        try {
          await clientPack(url, abortCtrl ? abortCtrl.signal : undefined);
        } catch (e2) {
          if (e2.name === "AbortError") {
            if (!finishPartial()) toast("Stopped", "error");
          } else {
            fail(friendlyError(e2));
          }
        }
      } else {
        const msg = friendlyError(err);
        setProgress(0, "fetch", "");
        log("err", msg);
        fail(msg);
      }
    } finally {
      submitBtn.disabled = false;
      abortCtrl = null;
    }
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); saveOptions(); processUrl(); });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); processUrl(); }
  });
  cancelBtn.addEventListener("click", () => { if (abortCtrl) abortCtrl.abort(); });
  [optImages, optFonts, optJs, optCss, optInline].forEach((el) => el.addEventListener("change", saveOptions));
  optPage.addEventListener("change", () => setDepth(optPage.checked ? "0" : "1"));
  optLinks.addEventListener("change", () => setDepth(optLinks.checked ? "1" : "0"));
  treeSearch.addEventListener("input", () => {
    if (!lastResult) return;
    fileTree.innerHTML = "";
    fileTree.appendChild(renderTree(lastResult.tree, treeSearch.value));
  });
  copyUrlBtn.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(urlInput.value.trim()); } catch { /* silent */ }
  });
  shareBtn.addEventListener("click", async () => {
    if (!zipBlob) return;
    const types = ["application/zip", "application/octet-stream"];
    for (const type of types) {
      const file = new File([zipBlob], zipName, { type });
      try {
        if (!navigator.share) break;
        await navigator.share({ files: [file], title: zipName, text: zipName });
        return;
      } catch (err) {
        if (err && err.name === "AbortError") return;
      }
    }
    const a = document.createElement("a");
    a.href = zipUrl || URL.createObjectURL(zipBlob);
    a.download = zipName;
    a.rel = "noopener";
    a.click();
  });
  anotherBtn.addEventListener("click", () => show(homeScreen));
  loadOptions();
  syncDepthUi();
  renderHistory();
  loadCsrf();
})();
