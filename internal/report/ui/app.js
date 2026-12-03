(() => {
  "use strict";

  const bootEl = document.getElementById("tongle-bootstrap");
  let boot = { mode: "static", redacted: true, report: null };
  try {
    boot = JSON.parse(bootEl ? bootEl.textContent : "{}");
  } catch (e) {
    console.error("初始化数据解析失败：", e);
  }

  const mqlReduced = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;

  const state = {
    mode: boot.mode === "live" ? "live" : "static",
    token: boot.token || "",
    redact: typeof boot.default_redact === "boolean" ? boot.default_redact : !!boot.redacted,
    lang: "zh",
    report: boot.report || null,
    telemetry: null,
    selectedLayer: -1,
    hoverLayer: -1,
    activeCheckID: "",
    filter: "all",
    evidenceExpanded: false,
    busy: false,
    motionPaused: mqlReduced ? mqlReduced.matches : false,
    pointer: { x: -999, y: -999, active: false },
  };

  document.body.setAttribute("data-mode", state.mode);

  const OS_LABELS = { darwin: "macOS", windows: "Windows", linux: "Linux" };

  // =========================================================================
  // 中英双语词典（克制自然的工程产品表达，去除 AI 口吻）
  // =========================================================================
  const I18N = {
    zh: {
      htmlLang: "zh-CN",
      docTitle: "通了 — 校园网多设备连通诊断台",
      brand: "通了",
      sealTitle: "通了 TONGLE · 校园网多设备诊断",
      navStack: "协议栈",
      navProbe: "实测台",
      navDossier: "诊断卷宗",
      redactOn: "已脱敏",
      redactOff: "显示原值",
      staticRedacted: "离线脱敏报告",
      staticRaw: "离线原值报告",
      langSwitch: "EN",
      themeToLight: "亮底",
      themeToDark: "暗底",
      rerun: "重测",
      sampling: "采样中…",
      pauseMeteor: "暂停流星",
      resumeMeteor: "恢复流星",
      heroProbeBtn: "测同网段隔离",
      heroFocusAll: "查看诊断卷宗",
      heroFocusFail: (code) => `定位 ${code} 阻塞与处理步骤`,
      heroFocusWarn: (code) => `查看 ${code} 提醒详情`,
      polUplink: "L1–L2 · 出口与校园网关",
      polProxy: "L3 · 代理与路由分流",
      polNat: "L4 · NAT 传输锥体",
      polTs: "L5 · Tailscale 组网",
      probeL2Title: "同网段二层隔离实测",
      probeL2Desc: "输入宿舍或实验室另一台设备的内网 IP，验证是否被校园网关 ARP 代答隔离。",
      peerIpPh: "对方内网 IP，如 10.0.126.157",
      peerPortsPh: "选填端口，如 3389",
      peerRun: "测这台",
      probeL5Title: "Tailscale 真实延迟实测",
      probeL5Desc: "向在线节点发包实测 P2P 直连或 DERP 真实往返延迟。",
      probeL5Busy: "正在向在线节点发包实测往返延迟…",
      probeL5Done: "已完成在线节点真实往返延迟采样。",
      tsPingBtn: "发包实测延迟",
      filterAll: "全部层级",
      filterAttn: "提醒与阻塞",
      filterOk: "正常通路",
      evExpandAll: "展开全部依据",
      evCollapseAll: "收起全部依据",
      exportHtml: "导出网页",
      copyJson: "复制 JSON",
      footPrivacy: "默认只读 · 零遥测 · 所有探测均在本机回环完成",
      footGithubAria: "访问作者 GitHub 主页 github.com/lllujohn",
      fixHeading: "建议处理步骤",
      copyConfig: "复制配置",
      copied: "已复制",
      copiedClip: "已复制到剪贴板",
      copyFail: "复制失败，请手动复制",
      copiedRedactedJson: "已复制脱敏 JSON",
      copiedRawJson: "已复制原值 JSON",
      exportedHtml: "已导出单文件离线报告",
      rerunDoneRedacted: "重测完成（已隐藏敏感信息）",
      rerunDoneRaw: "重测完成（显示本机原值）",
      peerDone: "L2 同网段隔离探测完成",
      tsDone: "L5 Tailscale 真实延迟实测完成",
      evFields: (n) => `查看采集依据 · ${n} 项原始字段`,
      evProbeOnly: "查看探针标识",
      emptyReport: "暂无诊断记录。",
      emptyFilter: "当前筛选条件下没有对应条目，切回「全部层级」可查看完整卷宗。",
      noSection: "当前报告未包含该层级",
      enterPeerIp: "请先填入对方设备的局域网 IP。",
      badPort: (tok) => `端口「${tok}」超出 1–65535 有效范围。`,
      svcDisconnected: "本地诊断服务已断开",
      svcDisconnectedDesc: "请确认终端中的 tongle ui 进程仍在运行。",
      stageSummary: (s) => `${s.ok} 通路 · ${s.warn} 提醒 · ${s.fail} 阻塞`,
      secStatusOk: (n) => `${n} 项通路`,
      secStatusWarn: (n) => `${n} 项提醒`,
      secStatusFail: (n) => `${n} 处阻塞`,
      secStatusInfo: "状态正常",
      samplingState: "□ 并发探测",
      samplingName: "正在只读扫描本机五层协议状态…",
      marks: { ok: "通路正常", info: "状态信息", warn: "需留意", fail: "链路阻塞", skip: "已跳过" },
      jumps: { netinfo: "出口", peer: "隔离", proxy: "代理", nat: "NAT", tailscale: "组网" },
      cfgClash: "Clash / Mihomo 排除配置",
      cfgSingbox: "sing-box 排除配置",
    },
    en: {
      htmlLang: "en",
      docTitle: "Tongle — Campus Multi-Device Network Diagnostics",
      brand: "Tongle",
      sealTitle: "TONGLE · Campus Connectivity Diagnostics",
      navStack: "Stack",
      navProbe: "Probes",
      navDossier: "Dossier",
      redactOn: "Masked",
      redactOff: "Raw IPs",
      staticRedacted: "Offline · Masked",
      staticRaw: "Offline · Raw",
      langSwitch: "中",
      themeToLight: "Light",
      themeToDark: "Dark",
      rerun: "Scan",
      sampling: "Scanning…",
      pauseMeteor: "Pause meteors",
      resumeMeteor: "Resume meteors",
      heroProbeBtn: "Probe LAN Peer",
      heroFocusAll: "Open Full Dossier",
      heroFocusFail: (code) => `Inspect ${code} Blocker`,
      heroFocusWarn: (code) => `Review ${code} Notice`,
      polUplink: "L1–L2 · Uplink & Gateway",
      polProxy: "L3 · Proxy & Split Routing",
      polNat: "L4 · NAT Traversal Cone",
      polTs: "L5 · Tailscale Mesh",
      probeL2Title: "LAN Client Isolation Probe",
      probeL2Desc: "Enter a local peer IP in your dorm or lab subnet to test for gateway Proxy-ARP isolation.",
      peerIpPh: "Peer LAN IP, e.g. 10.0.126.157",
      peerPortsPh: "Ports, e.g. 3389",
      peerRun: "Probe",
      probeL5Title: "Tailscale Live RTT Ping",
      probeL5Desc: "Ping online peers to measure actual P2P direct vs. DERP relay round-trip latency.",
      probeL5Busy: "Pinging online Tailscale peers for live RTT…",
      probeL5Done: "Live Tailscale round-trip latency measured.",
      tsPingBtn: "Measure Live RTT",
      filterAll: "All Layers",
      filterAttn: "Notices & Issues",
      filterOk: "Clear",
      evExpandAll: "Expand Evidence",
      evCollapseAll: "Collapse Evidence",
      exportHtml: "Export HTML",
      copyJson: "Copy JSON",
      footPrivacy: "Read-only by default · Zero telemetry · 100% local loopback execution",
      footGithubAria: "Open author GitHub profile github.com/lllujohn",
      fixHeading: "Recommended Steps",
      copyConfig: "Copy Config",
      copied: "Copied",
      copiedClip: "Copied to clipboard",
      copyFail: "Copy failed — please copy manually",
      copiedRedactedJson: "Masked JSON copied",
      copiedRawJson: "Raw JSON copied",
      exportedHtml: "Standalone offline HTML exported",
      rerunDoneRedacted: "Scan complete (sensitive fields masked)",
      rerunDoneRaw: "Scan complete (raw local values)",
      peerDone: "L2 LAN peer probe complete",
      tsDone: "L5 Tailscale live RTT complete",
      evFields: (n) => `Inspect Evidence · ${n} field${n > 1 ? "s" : ""}`,
      evProbeOnly: "Inspect Probe ID",
      emptyReport: "No diagnostic records available.",
      emptyFilter: "No entries match this filter. Switch back to All Layers to view the complete dossier.",
      noSection: "This layer is not present in the current report",
      enterPeerIp: "Please enter a peer LAN IP address first.",
      badPort: (tok) => `Port "${tok}" is outside the valid 1–65535 range.`,
      svcDisconnected: "Local Diagnostic Server Disconnected",
      svcDisconnectedDesc: "Make sure the tongle ui process is still running in your terminal.",
      stageSummary: (s) => `${s.ok} Clear · ${s.warn} Notice · ${s.fail} Blocked`,
      secStatusOk: (n) => `${n} Clear`,
      secStatusWarn: (n) => `${n} Notice`,
      secStatusFail: (n) => `${n} Blocked`,
      secStatusInfo: "Healthy",
      samplingState: "□ Probing",
      samplingName: "Scanning all five network layers read-only…",
      marks: { ok: "Clear", info: "Info", warn: "Notice", fail: "Blocked", skip: "Skipped" },
      jumps: { netinfo: "Uplink", peer: "LAN", proxy: "Proxy", nat: "NAT", tailscale: "Mesh" },
      cfgClash: "Clash / Mihomo Exclusion",
      cfgSingbox: "sing-box Exclusion",
    },
  };

  function T() {
    return I18N[state.lang] || I18N.zh;
  }

  const MARK_GLYPHS = {
    ok: { ch: "■", cls: "mark-ok" },
    info: { ch: "□", cls: "mark-info" },
    warn: { ch: "▲", cls: "mark-warn" },
    fail: { ch: "✕", cls: "mark-fail" },
    skip: { ch: "–", cls: "mark-skip" },
  };

  const CHECK_META = {
    netinfo: { order: 1, tag: "L1", layerIdx: 0, enTitle: "Network & Uplink" },
    peer: { order: 2, tag: "L2", layerIdx: 1, enTitle: "LAN Client Isolation" },
    proxy: { order: 3, tag: "L3", layerIdx: 2, enTitle: "Proxy & Split Routing" },
    nat: { order: 4, tag: "L4", layerIdx: 3, enTitle: "NAT & UDP Traversal" },
    tailscale: { order: 5, tag: "L5", layerIdx: 4, enTitle: "Tailscale Mesh" },
  };

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function visualUnits(ch) {
    return ch.charCodeAt(0) > 0x7f ? 2 : 1;
  }

  function truncateVisual(str, maxUnits) {
    const s = String(str || "");
    let used = 0;
    let out = "";
    for (const ch of s) {
      const w = visualUnits(ch);
      if (used + w > maxUnits) return out.replace(/[（(\s]+$/, "") + "…";
      out += ch;
      used += w;
    }
    return s;
  }

  function setRollButtonText(btn, text) {
    if (!btn) return;
    const roll = btn.querySelector(".roll-label");
    if (roll) {
      roll.setAttribute("data-text", text);
      const inner = roll.querySelector("span");
      if (inner) inner.textContent = text;
    } else {
      btn.textContent = text;
    }
  }

  function cleanRedactedTokensEn(str) {
    return String(str || "")
      .replace(/<公网IPv6>/g, "<Public IPv6>")
      .replace(/<公网IPv4>/g, "<Public IPv4>")
      .replace(/<主机名>/g, "<hostname>")
      .replace(/<私网IP>/g, "<private IP>")
      .replace(/（/g, " (")
      .replace(/）/g, ")")
      .replace(/：/g, ": ")
      .replace(/。/g, ".");
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2000);
  }

  async function copyText(text, label) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      showToast(label || T().copied);
      return true;
    } catch (_) {
      showToast(T().copyFail);
      return false;
    }
  }

  // =========================================================================
  // 字符乱码解码动效
  // =========================================================================
  const SCRAMBLE_GLYPHS = ":/-+<>[]#=*~01";
  const scrambleTimers = new WeakMap();

  function setScrambledText(el, finalText, frames = 16) {
    if (!el) return;
    const target = String(finalText == null ? "" : finalText);
    const prevTimer = scrambleTimers.get(el);
    if (prevTimer) cancelAnimationFrame(prevTimer);

    if (state.motionPaused || (mqlReduced && mqlReduced.matches)) {
      el.textContent = target;
      return;
    }

    const chars = Array.from(target);
    let frame = 0;

    function tick() {
      frame++;
      const settledCount = Math.floor((frame / frames) * chars.length);
      let out = "";
      for (let i = 0; i < chars.length; i++) {
        if (i < settledCount || chars[i] === " ") {
          out += chars[i];
        } else {
          out += SCRAMBLE_GLYPHS[(i * 7 + frame * 3) % SCRAMBLE_GLYPHS.length];
        }
      }
      el.textContent = out;
      if (frame < frames) {
        scrambleTimers.set(el, requestAnimationFrame(tick));
      } else {
        el.textContent = target;
        scrambleTimers.delete(el);
      }
    }
    scrambleTimers.set(el, requestAnimationFrame(tick));
  }

  // =========================================================================
  // 主题与语言静态文本同步
  // =========================================================================
  const ISO_DARK_PALETTE = {
    chamber: "#0B0E15",
    slabTop: "#151A24",
    slabLeft: "#0F131C",
    slabRight: "#090C12",
    baseTop: "#1F2635",
    baseLeft: "#151A25",
    baseRight: "#0B0E14",
    ink: "#F2F5FA",
    sub: "#B6C2D4",
    code: "#8FA0B8",
    guide: "rgba(242, 245, 250, 0.22)",
    cobalt: "#2974FF",
    cobaltLeft: "#1654CC",
    cobaltRight: "#0E3B94",
    warn: "#FFB020",
    fail: "#FF4D42",
    skip: "#687488",
  };

  function syncThemeUI() {
    const t = T();
    const dark = document.documentElement.getAttribute("data-theme") !== "light";
    const btn = document.getElementById("btn-theme");
    if (btn) btn.textContent = dark ? t.themeToLight : t.themeToDark;
  }

  function syncStaticLocaleUI() {
    const t = T();
    document.documentElement.setAttribute("lang", t.htmlLang);
    document.title = t.docTitle;

    const mapText = {
      "nav-brand-name": t.brand,
      "seal-title": t.sealTitle,
      "nav-link-stack": t.navStack,
      "nav-link-probe": t.navProbe,
      "nav-link-dossier": t.navDossier,
      "btn-lang": t.langSwitch,
      "pol-lbl-uplink": t.polUplink,
      "pol-lbl-proxy": t.polProxy,
      "pol-lbl-nat": t.polNat,
      "pol-lbl-ts": t.polTs,
      "probe-l2-title": t.probeL2Title,
      "probe-l2-desc": t.probeL2Desc,
      "probe-l5-title": t.probeL5Title,
      "filter-all": t.filterAll,
      "filter-attn": t.filterAttn,
      "filter-ok": t.filterOk,
      "btn-export-html": t.exportHtml,
      "btn-copy-json": t.copyJson,
      "foot-privacy": t.footPrivacy,
    };
    for (const [id, val] of Object.entries(mapText)) {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    }

    const redactBtn = document.getElementById("btn-redact");
    if (redactBtn) {
      redactBtn.setAttribute("aria-pressed", String(state.redact));
      redactBtn.textContent = state.redact ? t.redactOn : t.redactOff;
    }

    const staticFlag = document.getElementById("static-flag");
    if (staticFlag) {
      staticFlag.textContent = state.redact ? t.staticRedacted : t.staticRaw;
    }

    const peerIp = document.getElementById("peer-ip");
    if (peerIp) peerIp.placeholder = t.peerIpPh;
    const peerPorts = document.getElementById("peer-ports");
    if (peerPorts) peerPorts.placeholder = t.peerPortsPh;

    const tsStatus = document.getElementById("ts-ping-status");
    if (tsStatus && !state.busy) tsStatus.textContent = t.probeL5Desc;

    setRollButtonText(document.getElementById("btn-diagnose"), state.busy ? t.sampling : t.rerun);
    setRollButtonText(document.getElementById("btn-hero-probe"), t.heroProbeBtn);
    setRollButtonText(document.getElementById("btn-peer-run"), t.peerRun);
    setRollButtonText(document.getElementById("btn-ts-ping"), t.tsPingBtn);

    const motionBtn = document.getElementById("btn-motion");
    if (motionBtn) motionBtn.textContent = state.motionPaused ? t.resumeMeteor : t.pauseMeteor;

    const ghLink = document.getElementById("foot-github");
    if (ghLink) ghLink.setAttribute("aria-label", t.footGithubAria);

    syncThemeUI();
    syncEvidenceButtonState();
  }

  function initThemeAndLang() {
    let savedTheme = null;
    let savedLang = null;
    try {
      savedTheme = localStorage.getItem("tongle-theme-v2");
      savedLang = localStorage.getItem("tongle-lang");
    } catch (_) {}

    document.documentElement.setAttribute("data-theme", savedTheme === "light" ? "light" : "dark");
    state.lang = savedLang === "en" ? "en" : "zh";
    syncStaticLocaleUI();

    const themeBtn = document.getElementById("btn-theme");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
        const next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try { localStorage.setItem("tongle-theme-v2", next); } catch (_) {}
        syncThemeUI();
      });
    }

    const langBtn = document.getElementById("btn-lang");
    if (langBtn) {
      langBtn.addEventListener("click", () => {
        state.lang = state.lang === "zh" ? "en" : "zh";
        try { localStorage.setItem("tongle-lang", state.lang); } catch (_) {}
        syncStaticLocaleUI();
        if (state.report) {
          renderReport(state.report, { skipScramble: true });
        }
      });
    }
  }

  // =========================================================================
  // 业务数据推导 + 英文 Finding 完整本地化映射
  // =========================================================================
  function collectAllFindings(rep) {
    const map = {};
    if (!rep || !Array.isArray(rep.sections)) return map;
    for (const sec of rep.sections) {
      for (const f of sec.findings || []) {
        if (!map[f.id]) map[f.id] = [];
        map[f.id].push(f);
      }
    }
    return map;
  }

  function findEvidence(f, key) {
    if (!f || !Array.isArray(f.evidence)) return "";
    const hit = f.evidence.find((e) => e.key === key);
    return hit ? hit.value : "";
  }

  function computeSummary(rep) {
    const sum = { ok: 0, info: 0, warn: 0, fail: 0, skip: 0 };
    if (!rep || !Array.isArray(rep.sections)) return sum;
    for (const sec of rep.sections) {
      for (const f of sec.findings || []) {
        if (Object.prototype.hasOwnProperty.call(sum, f.severity)) sum[f.severity]++;
      }
    }
    return sum;
  }

  function worstSev(sum) {
    if (sum.fail > 0) return "fail";
    if (sum.warn > 0) return "warn";
    if (sum.ok > 0) return "ok";
    return "info";
  }

  function localizeFindingForEn(f) {
    const ev = (k) => cleanRedactedTokensEn(findEvidence(f, k));
    const id = f.id || "";
    const origFix = Array.isArray(f.fix) ? f.fix : [];
    const preserveCodeFixes = (enLeadList) => origFix.map((raw, i) => {
      const nl = raw.indexOf("\n");
      if (nl > 0) {
        const code = raw.slice(nl + 1);
        const lead = enLeadList[i] || "Add the following exclusion snippet to your proxy config:";
        return `${lead}\n${code}`;
      }
      return enLeadList[i] || cleanRedactedTokensEn(raw);
    });

    switch (id) {
      case "netinfo.online": {
        const m = (f.title || "").match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/);
        const nic = cleanRedactedTokensEn(m ? m[1] : (ev("iface") || "default NIC"));
        const gw = cleanRedactedTokensEn(m ? m[2] : (ev("gateway") || "unknown"));
        return { title: `Online via ${nic} (gateway ${gw})`, detail: "", fix: origFix };
      }
      case "netinfo.ifaces": {
        const cnt = (f.title || "").match(/\d+/);
        return {
          title: `${cnt ? cnt[0] : "Active"} connected network interface${cnt && cnt[0] === "1" ? "" : "s"}`,
          detail: cleanRedactedTokensEn(f.detail),
          fix: [],
        };
      }
      case "netinfo.ipv6_public":
        return {
          title: "Public IPv6 address active and reachable",
          detail: "When both peers have public IPv6, Tailscale and other P2P tools can typically establish direct connections with lower latency.",
          fix: [],
        };
      case "netinfo.ipv6_none":
        return {
          title: "No public IPv6 address detected",
          detail: "Only IPv4 is currently assigned; P2P direct traversal will rely on campus IPv4 NAT behavior.",
          fix: [],
        };
      case "netinfo.ipv6_unreachable":
        return {
          title: "IPv6 address present, but outbound IPv6 is unreachable",
          detail: "An IPv6 prefix is assigned locally, yet outbound probes could not reach public IPv6 hosts.",
          fix: [],
        };
      case "netinfo.no_default_route":
      case "netinfo.offline":
        return {
          title: "No active default internet route",
          detail: "Connect to campus Wi-Fi or Ethernet and complete captive portal authentication.",
          fix: [],
        };
      case "netinfo.multi_uplink":
        return {
          title: "Multiple active uplinks detected",
          detail: cleanRedactedTokensEn(f.detail),
          fix: [],
        };
      case "netinfo.cgnat_conflict":
        return {
          title: "Campus subnet overlaps 100.64.0.0/10 (CGNAT)",
          detail: "Your campus network assigns addresses in 100.64/10, which can overlap with Tailscale virtual IPs.",
          fix: [],
        };
      case "proxy.tun_detected": {
        const tun = cleanRedactedTokensEn((f.title || "").replace(/^检测到开启了代理 TUN 网卡：/, ""));
        const splitMatch = (f.detail || "").match(/承载了\s*(\d+)\s*条\s*TUN\s*拆分路由/);
        const det = splitMatch
          ? `Identified ${tun} carrying ${splitMatch[1]} TUN split routes.`
          : `Active proxy virtual tunnel interface (${tun}).`;
        return {
          title: `Proxy TUN interface detected: ${tun}`,
          detail: det,
          fix: [],
        };
      }
      case "proxy.no_tun":
        return { title: "No proxy TUN interface active", detail: "Traffic is using native OS routing directly.", fix: [] };
      case "proxy.ts_route_ok":
        return {
          title: "Tailscale virtual subnet (100.64.0.0/10) routes cleanly via Tailscale",
          detail: "",
          fix: [],
        };
      case "proxy.ts_route_hijacked":
        return {
          title: "Proxy TUN is hijacking Tailscale 100.64.0.0/10 traffic",
          detail: "Packets destined for Tailscale virtual IPs are entering the proxy TUN interface instead of Tailscale.",
          fix: preserveCodeFixes([
            "Exclude 100.64.0.0/10 in Clash / Mihomo TUN settings:",
            "Or exclude 100.64.0.0/10 in sing-box TUN inbound settings:",
          ]),
        };
      case "proxy.endpoint_via_tun":
        return {
          title: f.severity === "warn" ? "Outbound P2P endpoints are routed via proxy TUN" : "Proxy split-routing verified",
          detail: cleanRedactedTokensEn(f.detail),
          fix: preserveCodeFixes(["Bypass campus / peer subnets from proxy TUN routing."]),
        };
      case "proxy.magicdns_fakeip":
        return {
          title: "Tailscale MagicDNS may be affected by proxy Fake-IP",
          detail: "Add *.ts.net to your proxy fake-ip-filter list to keep MagicDNS resolution accurate.",
          fix: preserveCodeFixes(["Add Tailscale domains to fake-ip-filter:"]),
        };
      case "proxy.lan_captured":
        return {
          title: "Private LAN traffic is routed into proxy TUN",
          detail: "Exclude local campus RFC1918 subnets so direct LAN access bypasses the proxy.",
          fix: preserveCodeFixes(["Exclude private LAN subnets in your proxy TUN settings:"]),
        };
      case "nat.via_proxy": {
        const iface = ev("proxy_iface") || "TUN";
        return {
          title: "Proxy TUN active — real NAT probe skipped",
          detail: `STUN probes currently exit through ${iface}. Measuring now would test the proxy server instead of the campus network's true NAT behavior.`,
          fix: [
            "Temporarily turn off Clash / Mihomo / sing-box TUN mode and re-run to measure true campus NAT.",
            "Check the L3 Proxy & Split Routing section above (or run `tongle proxy-check`) to verify proxy coexistence.",
          ],
        };
      }
      case "nat.easy":
        return {
          title: "Easy NAT (Endpoint-Independent / Cone) — P2P friendly",
          detail: "External UDP port mappings remain consistent across STUN servers, allowing reliable direct hole-punching.",
          fix: [],
        };
      case "nat.hard":
        return {
          title: "Hard NAT (Symmetric) — direct hole-punching difficult",
          detail: "External UDP ports change per destination; direct P2P may fall back to DERP relays unless IPv6 or an easy-NAT peer is available.",
          fix: ["Prefer wired dorm Ethernet with public IPv6 if available, or connect to a peer behind an Easy NAT."],
        };
      case "nat.no_nat":
        return { title: "Public IPv4 without NAT", detail: "Direct inbound and outbound UDP traversal is fully open.", fix: [] };
      case "nat.udp_blocked":
        return {
          title: "Outbound UDP blocked by campus network",
          detail: "No STUN server responded over UDP. P2P hole-punching cannot succeed; connections will relay via DERP.",
          fix: ["Switch to wired Ethernet with public IPv6 if available, or accept TCP/HTTPS DERP relay mode."],
        };
      case "nat.single_server":
        return {
          title: "Outbound UDP reachable (single STUN server responded)",
          detail: "UDP egress works, though only one STUN server answered so Cone vs. Symmetric behavior could not be compared.",
          fix: [],
        };
      case "tailscale.self": {
        const name = ev("self_name") || "<hostname>";
        const ips = (f.title || "").match(/[（(](.+)[）)]/);
        const verMatch = (f.detail || "").match(/([\d.]+)/);
        return {
          title: `Local node ${name}${ips ? ` (${cleanRedactedTokensEn(ips[1])})` : ""}`,
          detail: verMatch ? `Tailscale client v${verMatch[1]} is online and healthy.` : "Tailscale client is running.",
          fix: [],
        };
      }
      case "tailscale.peer_direct": {
        const peer = ev("peer") || "<hostname>";
        const os = ev("os");
        const rtt = ev("rtt_ms");
        return {
          title: `${peer}${os ? ` (${os})` : ""}: Direct P2P connection${rtt ? ` (${rtt} ms)` : ""}`,
          detail: "",
          fix: [],
        };
      }
      case "tailscale.peer_relay":
      case "tailscale.peer_relay_lan": {
        const peer = ev("peer") || "<hostname>";
        const os = ev("os");
        const derp = ev("derp");
        return {
          title: `${peer}${os ? ` (${os})` : ""}: Relayed via DERP${derp ? ` (${derp})` : ""}`,
          detail: id === "tailscale.peer_relay_lan"
            ? "Both peers appear to be on the same campus network yet are relaying remotely—likely due to Wi-Fi client isolation or host firewall rules."
            : "Traffic is currently forwarded through a DERP relay rather than direct P2P.",
          fix: [],
        };
      }
      case "tailscale.peer_idle": {
        const peer = ev("peer") || "<hostname>";
        const os = ev("os");
        return {
          title: `${peer}${os ? ` (${os})` : ""}: Online (idle)`,
          detail: "Run Measure Live RTT in the probe bench above to wake the tunnel and test direct vs. relay path.",
          fix: [],
        };
      }
      case "tailscale.peer_offline": {
        const peer = ev("peer") || "<hostname>";
        return { title: `${peer}: Offline`, detail: "", fix: [] };
      }
      case "tailscale.not_installed":
        return { title: "Tailscale CLI not found", detail: "Install Tailscale to enable encrypted cross-subnet device mesh.", fix: [] };
      case "tailscale.not_running":
        return { title: "Tailscale client is not running", detail: "Start and sign in to Tailscale, then re-run diagnostics.", fix: [] };
      case "tailscale.no_peers":
        return { title: "No other Tailscale peers found", detail: "Sign in on a second device with the same tailnet account.", fix: [] };
      case "peer.proxy_arp":
        return {
          title: f.severity === "fail" ? "Gateway Proxy-ARP isolation detected (LAN peer blocked)" : "Gateway Proxy-ARP detected (L3 partially reachable)",
          detail: "The peer's MAC address matches the campus gateway, confirming L2 client isolation.",
          fix: ["Use Tailscale virtual IPs (100.64/10) instead of raw campus LAN IPs to reach this peer."],
        };
      case "peer.l2_ok":
        return { title: "Direct L2 LAN reachability confirmed (no client isolation)", detail: "", fix: [] };
      case "peer.arp_incomplete":
        return { title: "ARP resolution incomplete — peer unreachable on LAN", detail: "Target may be offline, on another VLAN, or isolated by the campus switch.", fix: [] };
      case "peer.port_open":
        return { title: `Target TCP port ${ev("port") || ""} is open`, detail: "", fix: [] };
      case "peer.port_closed":
        return { title: `Target TCP port ${ev("port") || ""} refused connection`, detail: "Host is reachable, but the service is not listening on that port.", fix: [] };
      case "peer.port_filtered":
        return { title: `Target TCP port ${ev("port") || ""} timed out (filtered)`, detail: "Check Windows Defender / macOS firewall rules on the target host.", fix: [] };
      default:
        return {
          title: cleanRedactedTokensEn(f.title),
          detail: cleanRedactedTokensEn(f.detail),
          fix: origFix.map((s) => cleanRedactedTokensEn(s)),
        };
    }
  }

  function deriveModel(rep) {
    const map = collectAllFindings(rep);
    const sum = computeSummary(rep);
    const osName = OS_LABELS[rep.os] || rep.os || "";
    const en = state.lang === "en";

    // 自然克制的工程结论表达（中英双语）
    let headline = en ? "Ready for Direct Connection" : "网络直连正常";
    let lead = en
      ? "Uplink, routing rules, and Tailscale tunnels are clear with no conflicts detected."
      : "物理出口、路由分流与 Tailscale 通道均无冲突，设备间可直接建立低延迟连接。";

    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      headline = en ? "No Internet Uplink" : "当前未接入外网";
      lead = en
        ? "No active default route found. Connect to campus Wi-Fi or Ethernet and complete captive portal login."
        : "系统未发现有效默认路由，请先连接校园网并完成网页认证。";
    } else if (map["proxy.ts_route_hijacked"]) {
      headline = en ? "Proxy TUN Capturing Tailscale" : "代理 TUN 接管了组网路由";
      lead = en
        ? "Traffic to 100.64/10 is routed into the proxy TUN interface. Add the exclusion snippet in L3 to restore connectivity."
        : "发往 100.64/10 的流量正进入代理虚拟网卡，按 L3 章节添加排除网段即可恢复直连。";
    } else if (map["peer.proxy_arp"] && map["peer.proxy_arp"][0].severity === "fail") {
      headline = en ? "Campus L2 Client Isolation" : "局域网存在网关设备隔离";
      lead = en
        ? "Gateway proxy ARP is blocking peer-to-peer LAN traffic. Connect over Tailscale virtual IPs instead."
        : "当前子网由网关代答 ARP，同网段设备无法直通，建议改用 Tailscale 虚拟网地址访问。";
    } else if (map["nat.udp_blocked"]) {
      headline = en ? "Outbound UDP Blocked" : "校园网限制了 UDP 出站";
      lead = en
        ? "Outbound STUN probes timed out, forcing DERP relays. Wired Ethernet with public IPv6 can bypass this restriction."
        : "STUN 探测包未获外网响应，当前仅能经中继转发；若宿舍有线网具备公网 IPv6，改插网线可直连。";
    } else if (sum.fail > 0) {
      headline = en ? `${sum.fail} Connectivity Issue${sum.fail > 1 ? "s" : ""} Found` : `检测到 ${sum.fail} 处连通阻塞`;
      lead = en
        ? "Bottlenecks are pinned to their exact protocol layers below. Follow the red chapters to resolve."
        : "异常已定位至对应协议层，请参考下方标红章节的处理步骤。";
    } else if (map["nat.via_proxy"] && sum.warn === 1) {
      headline = en ? "Online · Proxy Handling Egress" : "已联网，代理正接管外网出口";
      lead = en
        ? "Uplink and Tailscale split-routing look healthy. Real NAT detection was skipped while proxy TUN is active—disable TUN and re-run to inspect campus NAT."
        : "出口链路与 Tailscale 分流均正常；因代理 TUN 正在运行，已跳过真实 NAT 类型探测，关闭 TUN 后重测即可获取校园网真实映射。";
    } else if (map["tailscale.peer_relay_lan"]) {
      headline = en ? "Campus Peers Using DERP Relay" : "同校设备当前经中继转发";
      lead = en
        ? "Peers on the same campus network fell back to a remote DERP relay, typically due to Wi-Fi isolation or firewall rules."
        : "双方同处校园网但未建立 P2P 直连，通常与无线终端隔离或系统防火墙拦截有关。";
    } else if (sum.warn > 0) {
      headline = en ? `Connected with ${sum.warn} Notice${sum.warn > 1 ? "s" : ""}` : `基础连通正常，有 ${sum.warn} 项提醒`;
      lead = en
        ? "Core connectivity works. Review the amber notices below if latency feels high or P2P direct fails."
        : "核心通路未发现阻断；如需优化直连率或降低延迟，可核对下方提醒项。";
    }

    // L1: 物理出口
    const l0 = {
      code: "L1",
      name: en ? "Uplink NIC" : "物理出口",
      sub: `${osName} ${rep.arch || ""}`.trim(),
      sev: "info",
      section: "netinfo",
      summary: en ? "Inspect default uplink interface and dual-stack reachability" : "读取本机默认出口网卡与 IPv4/IPv6 双栈地址状态",
      metricVal: en ? "Pending" : "待检测",
      metricSub: en ? "Default uplink & dual-stack" : "默认出口与双栈状态",
    };
    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      l0.sev = "fail";
      l0.name = en ? "Offline" : "未联网";
      l0.sub = en ? "No default route" : "无默认路由";
      l0.summary = en ? "No active default route detected" : "未检测到有效外网默认路由";
      l0.metricVal = en ? "Offline" : "离线 / 无路由";
      l0.metricSub = en ? "Connect & authenticate campus network" : "请先完成校园网联网认证";
    } else if (map["netinfo.online"]) {
      l0.sev = "ok";
      const f = map["netinfo.online"][0];
      const m = (f.title || "").match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/);
      const rawNic = m ? m[1] : (en ? "Online" : "已联网");
      const nic = truncateVisual(en ? cleanRedactedTokensEn(rawNic) : rawNic, 16);
      const v6 = map["netinfo.ipv6_public"]
        ? (en ? "Public IPv6 OK" : "公网 IPv6 畅通")
        : map["netinfo.ipv6_unreachable"]
          ? (en ? "IPv6 unreachable" : "IPv6 外网不通")
          : (en ? "IPv4 only" : "仅 IPv4");
      l0.name = nic;
      l0.sub = v6;
      l0.summary = en ? localizeFindingForEn(f).title : f.title;
      l0.metricVal = nic;
      l0.metricSub = v6;
    }

    // L2: 校园网关
    const l1 = {
      code: "L2",
      name: en ? "Campus Gateway" : "校园网关",
      sub: en ? "L2 uplink clear" : "二层出口正常",
      sev: l0.sev === "fail" ? "fail" : "ok",
      section: "netinfo",
      summary: en ? "Default gateway reachability and L2 client isolation status" : "检测默认网关可达性与局域网同网段 ARP 隔离状态",
    };
    if (map["netinfo.online"]) {
      const m = (map["netinfo.online"][0].title || "").match(/网关\s+(.+)$/);
      if (m) l1.sub = en ? `GW ${m[1]}` : `网关 ${m[1]}`;
    }
    if (map["peer.proxy_arp"]) {
      const f = map["peer.proxy_arp"][0];
      l1.sev = f.severity;
      l1.name = f.severity === "fail" ? (en ? "Proxy-ARP Block" : "ARP 代答隔离") : (en ? "Proxy-ARP" : "网关代答");
      l1.sub = f.severity === "fail" ? (en ? "LAN peer isolated" : "同网段禁互访") : (en ? "L3 partially open" : "三层部分放行");
      l1.section = "peer";
      l1.summary = en ? localizeFindingForEn(f).title : f.title;
    } else if (map["peer.l2_ok"]) {
      l1.sev = "ok";
      l1.name = en ? "LAN Direct OK" : "局域网直通";
      l1.sub = map["peer.port_open"] ? (en ? "Service port open" : "服务端口已通") : (en ? "No L2 isolation" : "二层无隔离");
      l1.section = "peer";
      l1.summary = en ? localizeFindingForEn(map["peer.l2_ok"][0]).title : map["peer.l2_ok"][0].title;
    } else if (map["peer.arp_incomplete"]) {
      l1.sev = "fail";
      l1.name = en ? "ARP Incomplete" : "ARP 无应答";
      l1.sub = en ? "Peer offline/isolated" : "对端离线或隔离";
      l1.section = "peer";
      l1.summary = en ? localizeFindingForEn(map["peer.arp_incomplete"][0]).title : map["peer.arp_incomplete"][0].title;
    }

    const uplinkSev = (l0.sev === "fail" || l1.sev === "fail") ? "fail" : (l0.sev === "warn" || l1.sev === "warn") ? "warn" : l0.sev;
    const uplinkVal = l1.sev === "fail" ? l1.name : l0.metricVal;
    const uplinkSub = `${l0.metricSub} · ${l1.sub}`;

    // L3: 代理与路由分流
    const l2 = {
      code: "L3",
      name: en ? "Split Routing" : "代理分流",
      sub: en ? "No TUN active" : "未开启 TUN",
      sev: "ok",
      section: "proxy",
      summary: en ? "Checks whether Clash / Mihomo / sing-box hijacks Tailscale or LAN routes" : "检查 Clash / Mihomo / sing-box 是否抢占组网与内网路由",
      metricVal: en ? "Native Direct" : "原生直连",
      metricSub: en ? "No proxy TUN interface active" : "未检测到代理 TUN 网卡",
    };
    let bypass = { active: false, sev: "ok", tag: "DIRECT" };

    if (map["proxy.ts_route_hijacked"]) {
      l2.sev = "fail";
      l2.name = en ? "TUN Hijack" : "TUN 抢占组网";
      l2.sub = en ? "100.64/10 captured" : "100.64/10 被劫持";
      l2.summary = en ? localizeFindingForEn(map["proxy.ts_route_hijacked"][0]).title : map["proxy.ts_route_hijacked"][0].title;
      l2.metricVal = en ? "100.64 Hijacked" : "100.64/10 被抢";
      l2.metricSub = en ? "Add route-exclude-address" : "需添加 route-exclude-address";
      bypass = { active: true, sev: "fail", tag: "100.64 HIJACKED" };
    } else if (map["proxy.lan_captured"] || map["proxy.magicdns_fakeip"]) {
      const f = (map["proxy.magicdns_fakeip"] || map["proxy.lan_captured"])[0];
      l2.sev = "warn";
      l2.name = map["proxy.magicdns_fakeip"] ? (en ? "Fake-IP Risk" : "Fake-IP 污染") : (en ? "LAN via Proxy" : "内网进代理");
      l2.sub = en ? "Adjust exclusions" : "建议配置排除项";
      l2.summary = en ? localizeFindingForEn(f).title : f.title;
      l2.metricVal = l2.name;
      l2.metricSub = en ? "Proxy rules may intercept LAN/DNS" : "存在代理规则干扰风险";
    } else if (map["proxy.endpoint_via_tun"]) {
      const f = map["proxy.endpoint_via_tun"][0];
      l2.sev = f.severity;
      l2.name = f.severity === "warn" ? (en ? "Egress via TUN" : "打洞经 TUN") : (en ? "Split Route OK" : "拆分路由正常");
      l2.sub = f.severity === "warn" ? (en ? "May limit P2P" : "影响直连率") : (en ? "Mesh bypassed" : "组网已绕过");
      l2.summary = en ? localizeFindingForEn(f).title : f.title;
      l2.metricVal = l2.name;
      l2.metricSub = l2.sub;
    } else if (map["proxy.tun_detected"]) {
      const tun = map["proxy.tun_detected"][0].title.replace(/^检测到开启了代理 TUN 网卡：/, "");
      const tunShort = truncateVisual(tun, 12);
      l2.sev = "ok";
      l2.name = tunShort;
      l2.sub = map["proxy.ts_route_ok"] ? (en ? "100.64/10 bypassed" : "100.64/10 已绕过") : (en ? "TUN running" : "TUN 运行中");
      l2.summary = en ? localizeFindingForEn(map["proxy.tun_detected"][0]).title : map["proxy.tun_detected"][0].title;
      l2.metricVal = en ? `${tunShort} Split` : `${tunShort} 分流`;
      l2.metricSub = l2.sub;
    }
    if (map["proxy.ts_route_ok"] && bypass.sev !== "fail") {
      bypass = { active: true, sev: "ok", tag: "100.64 BYPASS OK" };
    }

    // L4: NAT 传输锥体
    const l3 = {
      code: "L4",
      name: en ? "NAT Cone" : "NAT 锥体",
      sub: en ? "Not probed" : "未探测",
      sev: "skip",
      section: "nat",
      summary: en ? "Multi-STUN UDP port mapping test for P2P hole-punching" : "通过多台 STUN 服务器实测校园网 UDP 端口映射规律",
      metricVal: en ? "Not Probed" : "未探测",
      metricSub: en ? "STUN check not executed" : "STUN 映射未执行",
    };
    if (map["nat.no_nat"]) {
      l3.sev = "ok"; l3.name = en ? "No NAT" : "公网无 NAT"; l3.sub = en ? "Open direct" : "开放直连";
      l3.metricVal = en ? "Public IPv4" : "公网直通"; l3.metricSub = en ? "No address translation" : "UDP 出站无地址转换";
    } else if (map["nat.easy"]) {
      l3.sev = "ok"; l3.name = en ? "Easy NAT" : "容易打洞"; l3.sub = en ? "Cone mapping" : "锥型映射稳定";
      l3.metricVal = en ? "Easy NAT (Cone)" : "容易打洞 (Cone)"; l3.metricSub = en ? "Consistent external port mapping" : "外部端口映射固定，利于直连";
    } else if (map["nat.hard"]) {
      l3.sev = "warn"; l3.name = en ? "Hard NAT" : "对称型 NAT"; l3.sub = en ? "Symmetric ports" : "端口随机变化";
      l3.metricVal = en ? "Symmetric NAT" : "对称型 NAT"; l3.metricSub = en ? "Port varies per destination" : "外部端口随目标变化，打洞较难";
    } else if (map["nat.udp_blocked"]) {
      l3.sev = "fail"; l3.name = en ? "UDP Blocked" : "UDP 被封锁"; l3.sub = en ? "DERP relay only" : "无法 P2P 打洞";
      l3.metricVal = en ? "UDP Blocked" : "UDP 出站被封"; l3.metricSub = en ? "Campus blocks outbound STUN" : "校园网阻断 STUN，仅能走中继";
    } else if (map["nat.via_proxy"]) {
      l3.sev = "warn"; l3.name = en ? "Skipped (Proxy)" : "代理接管跳过"; l3.sub = en ? "Disable TUN to probe" : "关 TUN 测真实值";
      l3.metricVal = en ? "Skipped via TUN" : "代理接管跳过"; l3.metricSub = en ? "Disable proxy TUN and re-run" : "关闭代理 TUN 后重测可得真实锥体";
    } else if (map["nat.single_server"]) {
      l3.sev = "info"; l3.name = en ? "UDP Reachable" : "UDP 出站正常"; l3.sub = en ? "1 STUN reply" : "单台 STUN 响应";
      l3.metricVal = en ? "UDP Open" : "UDP 可通行"; l3.metricSub = en ? "Single STUN server responded" : "仅单台 STUN 返回，未比对端口规律";
    }

    // L5: Tailscale 组网
    const l4 = {
      code: "L5",
      name: "Tailscale",
      sub: en ? "Not installed" : "未安装",
      sev: "skip",
      section: "tailscale",
      summary: en ? "Mesh node health, P2P direct paths, and DERP latency" : "检查虚拟组网状态、对端直连路径与 DERP 中继延迟",
      metricVal: en ? "Not Installed" : "未启用",
      metricSub: en ? "Tailscale CLI not detected" : "本机未安装客户端",
    };
    const directs = map["tailscale.peer_direct"] || [];
    const relays = (map["tailscale.peer_relay"] || []).concat(map["tailscale.peer_relay_lan"] || []);
    if (map["tailscale.not_running"]) {
      l4.sev = "warn"; l4.name = en ? "Stopped" : "客户端未启动"; l4.sub = en ? "Start & sign in" : "请先登录连接";
      l4.metricVal = en ? "Stopped" : "未启动"; l4.metricSub = en ? "Start client and re-run scan" : "启动客户端后点击重测";
    } else if (map["tailscale.self"]) {
      if (relays.length > 0) {
        l4.sev = "warn";
        l4.name = en ? `${directs.length} Direct / ${relays.length} Relay` : `${directs.length} 直连 / ${relays.length} 中继`;
        l4.sub = map["tailscale.peer_relay_lan"] ? (en ? "Campus peer relayed" : "同校流量绕中继") : (en ? "Using DERP" : "部分走 DERP");
        l4.metricVal = l4.name;
        l4.metricSub = l4.sub;
      } else if (directs.length > 0) {
        const rtt = findEvidence(directs[0], "rtt_ms");
        l4.sev = "ok";
        l4.name = en ? `${directs.length} Direct P2P` : `${directs.length} 台已直连`;
        l4.sub = rtt ? (en ? `RTT ${rtt} ms` : `往返 ${rtt} ms`) : (en ? "Direct tunnel OK" : "P2P 直连畅通");
        l4.metricVal = rtt
          ? (en ? `${directs.length} Direct · ${rtt}ms` : `${directs.length} 直连 · ${rtt}ms`)
          : (en ? `${directs.length} Direct P2P` : `${directs.length} 台 P2P 直连`);
        l4.metricSub = en ? "Encrypted end-to-end without relay" : "端到端加密直通无中继";
      } else if (map["tailscale.health"]) {
        l4.sev = "warn"; l4.name = en ? "Health Warning" : "健康检查告警"; l4.sub = en ? "Inspect L5 notes" : "查看状态提示";
        l4.metricVal = en ? "Health Notice" : "状态告警"; l4.metricSub = en ? "See L5 Tailscale section" : "请查看 L5 组网章节详情";
      } else if (map["tailscale.peer_idle"]) {
        const idleCnt = map["tailscale.peer_idle"].length;
        l4.sev = "info"; l4.name = en ? `${idleCnt} Online (Idle)` : `${idleCnt} 台在线空闲`; l4.sub = en ? "Ping to measure" : "可点发包实测";
        l4.metricVal = en ? `${idleCnt} Idle Peer${idleCnt > 1 ? "s" : ""}` : `${idleCnt} 台在线待机`;
        l4.metricSub = en ? "Use Measure Live RTT above" : "可在实测台发包唤醒测延迟";
      } else {
        l4.sev = "info"; l4.name = en ? "Node Ready" : "本机已入网";
        l4.sub = map["tailscale.peer_offline"] ? (en ? "Peers offline" : "对端当前离线") : (en ? "No peers yet" : "暂无其他设备");
        l4.metricVal = en ? "Local Online" : "本机在线"; l4.metricSub = l4.sub;
      }
    }

    const layers = [l0, l1, l2, l3, l4];
    let priorityIdx = layers.findIndex((x) => x.sev === "fail");
    if (priorityIdx < 0) priorityIdx = layers.findIndex((x) => x.sev === "warn");
    if (priorityIdx < 0) priorityIdx = l4.sev === "ok" ? 4 : 0;

    return {
      headline,
      lead,
      worst: worstSev(sum),
      sum,
      layers,
      priorityIdx,
      uplinkMetric: { val: uplinkVal, sub: uplinkSub, sev: uplinkSev },
      bypass,
    };
  }

  // =========================================================================
  // 第一幕背景：无轨迹深空流星尾画布 + 3D 视差蓝宝石追光
  // =========================================================================
  const meteorCanvas = document.getElementById("meteor-canvas");
  const heroStage = document.querySelector(".hero-stage");
  const isoChamber = document.getElementById("iso-chamber");
  const mctx = meteorCanvas ? meteorCanvas.getContext("2d") : null;
  let mw = 0;
  let mh = 0;
  let grainPattern = null;
  let meteors = [];
  let sparkMeteors = [];
  let lastFrameTs = 0;

  const tilt = { tx: 0, ty: 0, cx: 0, cy: 0 };

  function buildGrainPattern() {
    if (!mctx) return;
    const off = document.createElement("canvas");
    off.width = 88;
    off.height = 88;
    const octx = off.getContext("2d");
    if (!octx) return;
    const img = octx.createImageData(88, 88);
    const d = img.data;
    let seed = 0x5f3759df;
    for (let i = 0; i < d.length; i += 4) {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      const v = (seed >>> 24) & 0xff;
      d[i] = v;
      d[i + 1] = v;
      d[i + 2] = v;
      d[i + 3] = 7;
    }
    octx.putImageData(img, 0, 0);
    grainPattern = mctx.createPattern(off, "repeat");
  }

  function spawnMeteor(tier, initialSpread = false) {
    const angle = (155 + (Math.random() - 0.5) * 5) * (Math.PI / 180);
    const ux = Math.cos(angle);
    const uy = Math.sin(angle);

    let speed, tailLen, headRadius, alpha, tone;
    if (tier === "hero") {
      speed = 540 + Math.random() * 180;
      tailLen = 250 + Math.random() * 110;
      headRadius = 1.65;
      alpha = 0.92;
      tone = "cobalt";
    } else if (tier === "mid") {
      speed = 360 + Math.random() * 130;
      tailLen = 150 + Math.random() * 75;
      headRadius = 1.25;
      alpha = 0.68;
      tone = Math.random() < 0.22 ? "state" : "cobalt";
    } else {
      speed = 220 + Math.random() * 90;
      tailLen = 85 + Math.random() * 50;
      headRadius = 0.9;
      alpha = 0.38;
      tone = "ice";
    }

    let x, y, delay;
    if (initialSpread) {
      x = mw * (0.12 + Math.random() * 0.92);
      y = mh * (0.06 + Math.random() * 0.78);
      delay = 0;
    } else {
      if (Math.random() < 0.65) {
        x = mw * (0.2 + Math.random() * 0.95);
        y = -30 - Math.random() * 120;
      } else {
        x = mw + 30 + Math.random() * 120;
        y = mh * (Math.random() * 0.62);
      }
      delay = tier === "hero" ? Math.random() * 2.4 : Math.random() * 1.1;
    }

    return { x, y, ux, uy, speed, tailLen, headRadius, alpha, tone, tier, delay };
  }

  function seedMeteorField() {
    meteors = [
      spawnMeteor("hero", true),
      spawnMeteor("hero", false),
      spawnMeteor("mid", true),
      spawnMeteor("mid", true),
      spawnMeteor("mid", false),
      spawnMeteor("mid", false),
      spawnMeteor("far", true),
      spawnMeteor("far", true),
      spawnMeteor("far", true),
      spawnMeteor("far", false),
      spawnMeteor("far", false),
    ];
  }

  function layoutMeteorStage() {
    if (!meteorCanvas || !heroStage || !mctx) return;
    const rect = heroStage.getBoundingClientRect();
    mw = Math.max(320, Math.round(rect.width));
    mh = Math.max(420, Math.round(rect.height));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    meteorCanvas.width = Math.round(mw * dpr);
    meteorCanvas.height = Math.round(mh * dpr);
    mctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (!grainPattern) buildGrainPattern();
    if (meteors.length === 0) seedMeteorField();
    drawMeteorFrame(0);
  }

  function drawSingleMeteor(m, worst) {
    const tailX = m.x - m.ux * m.tailLen;
    const tailY = m.y - m.uy * m.tailLen;

    const inCopyBox = mw > 900
      ? (m.x < mw * 0.44 && m.y > 160 && m.y < mh - 70)
      : (m.y > 90 && m.y < 370);
    const localAlpha = m.alpha * (inCopyBox ? 0.34 : 1);
    if (localAlpha < 0.04) return;

    let midRGB = "56, 142, 255";
    let tailRGB = "22, 104, 255";
    if (m.tone === "state") {
      if (worst === "fail") {
        midRGB = "255, 105, 97";
        tailRGB = "217, 32, 24";
      } else if (worst === "warn") {
        midRGB = "255, 196, 76";
        tailRGB = "245, 158, 11";
      }
    } else if (m.tone === "ice") {
      midRGB = "168, 206, 255";
      tailRGB = "70, 128, 220";
    }

    const nx = -m.uy;
    const ny = m.ux;
    const r = m.headRadius;

    const grad = mctx.createLinearGradient(tailX, tailY, m.x, m.y);
    grad.addColorStop(0, `rgba(${tailRGB}, 0)`);
    grad.addColorStop(0.45, `rgba(${tailRGB}, ${(localAlpha * 0.22).toFixed(3)})`);
    grad.addColorStop(0.84, `rgba(${midRGB}, ${(localAlpha * 0.72).toFixed(3)})`);
    grad.addColorStop(1, `rgba(255, 255, 255, ${Math.min(1, localAlpha * 1.05).toFixed(3)})`);

    mctx.fillStyle = grad;
    mctx.beginPath();
    mctx.moveTo(tailX, tailY);
    mctx.lineTo(m.x + nx * r, m.y + ny * r);
    mctx.arc(m.x, m.y, r, Math.atan2(ny, nx), Math.atan2(-ny, -nx), false);
    mctx.closePath();
    mctx.fill();

    if (r >= 1.2) {
      const glowR = r * 5.2;
      const headGlow = mctx.createRadialGradient(m.x, m.y, 0, m.x, m.y, glowR);
      headGlow.addColorStop(0, `rgba(255, 255, 255, ${(localAlpha * 0.78).toFixed(3)})`);
      headGlow.addColorStop(0.35, `rgba(${midRGB}, ${(localAlpha * 0.34).toFixed(3)})`);
      headGlow.addColorStop(1, `rgba(${tailRGB}, 0)`);
      mctx.fillStyle = headGlow;
      mctx.beginPath();
      mctx.arc(m.x, m.y, glowR, 0, Math.PI * 2);
      mctx.fill();
    }
  }

  function drawMeteorFrame(ts) {
    if (!mctx || mw === 0 || mh === 0) return;
    const dt = lastFrameTs ? Math.min(0.05, (ts - lastFrameTs) * 0.001) : 0.016;
    lastFrameTs = ts;

    mctx.clearRect(0, 0, mw, mh);
    const worst = state.telemetry ? state.telemetry.worst : "info";

    for (let i = 0; i < meteors.length; i++) {
      const m = meteors[i];
      if (!state.motionPaused) {
        if (m.delay > 0) {
          m.delay -= dt;
          continue;
        }
        m.x += m.ux * m.speed * dt;
        m.y += m.uy * m.speed * dt;

        const tailTipX = m.x - m.ux * m.tailLen;
        const tailTipY = m.y - m.uy * m.tailLen;
        if (tailTipX < -60 || tailTipY > mh + 60) {
          meteors[i] = spawnMeteor(m.tier, false);
          continue;
        }
      } else if (m.delay > 0) {
        continue;
      }
      drawSingleMeteor(m, worst);
    }

    for (let j = sparkMeteors.length - 1; j >= 0; j--) {
      const sp = sparkMeteors[j];
      if (!state.motionPaused) {
        sp.life -= dt;
        if (sp.life <= 0) {
          sparkMeteors.splice(j, 1);
          continue;
        }
        sp.x += sp.ux * sp.speed * dt;
        sp.y += sp.uy * sp.speed * dt;
        sp.alpha = sp.maxAlpha * (sp.life / sp.maxLife);
      }
      drawSingleMeteor(sp, worst);
    }

    if (grainPattern) {
      mctx.fillStyle = grainPattern;
      mctx.fillRect(0, 0, mw, mh);
    }

    if (!state.motionPaused && isoChamber && mw > 1060) {
      tilt.cx += (tilt.tx - tilt.cx) * 0.09;
      tilt.cy += (tilt.ty - tilt.cy) * 0.09;
      if (Math.abs(tilt.cx) > 0.01 || Math.abs(tilt.cy) > 0.01) {
        isoChamber.style.transform = `rotateX(${tilt.cx.toFixed(2)}deg) rotateY(${tilt.cy.toFixed(2)}deg)`;
      } else {
        isoChamber.style.transform = "";
      }
    }

    if (!state.motionPaused) {
      requestAnimationFrame(drawMeteorFrame);
    }
  }

  function initMeteorAndInteractiveStage() {
    if (!heroStage || !meteorCanvas) return;
    if ("ResizeObserver" in window) {
      const ro = new ResizeObserver(() => layoutMeteorStage());
      ro.observe(heroStage);
    }
    window.addEventListener("resize", layoutMeteorStage);

    let lastSpawnAt = 0;
    heroStage.addEventListener("mousemove", (ev) => {
      const rect = heroStage.getBoundingClientRect();
      const nx = ev.clientX - rect.left;
      const ny = ev.clientY - rect.top;
      const dx = state.pointer.active ? nx - state.pointer.x : 0;
      const dy = state.pointer.active ? ny - state.pointer.y : 0;
      state.pointer.x = nx;
      state.pointer.y = ny;
      state.pointer.active = true;

      if (isoChamber && mw > 1060 && !state.motionPaused) {
        const cRect = isoChamber.getBoundingClientRect();
        isoChamber.style.setProperty("--spot-x", `${Math.round(ev.clientX - cRect.left)}px`);
        isoChamber.style.setProperty("--spot-y", `${Math.round(ev.clientY - cRect.top)}px`);
        const ux = ((ev.clientX - rect.left) / rect.width - 0.5) * 2;
        const uy = ((ev.clientY - rect.top) / rect.height - 0.5) * 2;
        tilt.ty = ux * 4.2;
        tilt.tx = -uy * 3.6;
      }

      const v = Math.hypot(dx, dy);
      const now = performance.now();
      if (!state.motionPaused && v > 18 && now - lastSpawnAt > 75 && sparkMeteors.length < 8) {
        lastSpawnAt = now;
        sparkMeteors.push({
          x: nx,
          y: ny,
          ux: dx / v,
          uy: dy / v,
          speed: 340 + Math.min(260, v * 5),
          tailLen: 70 + Math.min(90, v * 2.2),
          headRadius: 1.2,
          alpha: 0.72,
          maxAlpha: 0.72,
          life: 0.48,
          maxLife: 0.48,
          tone: "cobalt",
        });
      }
    });

    heroStage.addEventListener("mouseleave", () => {
      state.pointer.active = false;
      tilt.tx = 0;
      tilt.ty = 0;
    });

    heroStage.addEventListener("click", (ev) => {
      if (state.motionPaused) return;
      if (ev.target.closest("button, a, .iso-bezel")) return;
      const rect = heroStage.getBoundingClientRect();
      const angle = 155 * (Math.PI / 180);
      sparkMeteors.push({
        x: ev.clientX - rect.left + 90,
        y: ev.clientY - rect.top - 42,
        ux: Math.cos(angle),
        uy: Math.sin(angle),
        speed: 620,
        tailLen: 260,
        headRadius: 1.75,
        alpha: 0.95,
        maxAlpha: 0.95,
        life: 0.75,
        maxLife: 0.75,
        tone: "cobalt",
      });
    });

    const motionBtn = document.getElementById("btn-motion");
    if (motionBtn) {
      motionBtn.addEventListener("click", (ev) => {
        if (ev.detail > 0) motionBtn.blur();
        state.motionPaused = !state.motionPaused;
        motionBtn.textContent = state.motionPaused ? T().resumeMeteor : T().pauseMeteor;
        if (state.motionPaused && isoChamber) {
          isoChamber.style.transform = "";
        }
        if (!state.motionPaused) {
          lastFrameTs = 0;
          requestAnimationFrame(drawMeteorFrame);
        } else {
          drawMeteorFrame(0);
        }
      });
    }

    layoutMeteorStage();
    if (!state.motionPaused) requestAnimationFrame(drawMeteorFrame);
  }

  function initAwardMicroInteractions() {
    if (mqlReduced && mqlReduced.matches) return;

    document.querySelectorAll(".magnetic").forEach((btn) => {
      btn.addEventListener("mousemove", (ev) => {
        if (state.motionPaused || btn.disabled) return;
        const r = btn.getBoundingClientRect();
        const dx = (ev.clientX - (r.left + r.width / 2)) * 0.2;
        const dy = (ev.clientY - (r.top + r.height / 2)) * 0.26;
        btn.style.transform = `translate3d(${dx.toFixed(1)}px, ${dy.toFixed(1)}px, 0)`;
      });
      btn.addEventListener("mouseleave", () => {
        btn.style.transform = "";
      });
    });

    document.querySelectorAll(".polarity-strip .pol-cell, .spotlight-surface").forEach((el) => {
      el.addEventListener("mousemove", (ev) => {
        const r = el.getBoundingClientRect();
        el.style.setProperty("--mx", `${Math.round(ev.clientX - r.left)}px`);
        el.style.setProperty("--my", `${Math.round(ev.clientY - r.top)}px`);
      });
    });
  }

  // =========================================================================
  // 第一幕右翼：30° 等轴测五层硬件/协议分解图
  // =========================================================================
  function sevHex(sev) {
    switch (sev) {
      case "ok":
      case "info":
        return ISO_DARK_PALETTE.cobalt;
      case "warn":
        return ISO_DARK_PALETTE.warn;
      case "fail":
        return ISO_DARK_PALETTE.fail;
      default:
        return ISO_DARK_PALETTE.skip;
    }
  }

  function renderSlabMotif(idx, cx, cy, layer) {
    const P = ISO_DARK_PALETTE;
    const ik = P.ink;
    const cb = P.cobalt;
    const fl = P.fail;
    const wn = P.warn;

    if (idx === 0) {
      return `
        <polygon points="${cx},${cy - 21} ${cx + 40},${cy} ${cx},${cy + 21} ${cx - 40},${cy}" fill="none" stroke="${ik}" stroke-width="1.25"/>
        <polygon points="${cx - 15},${cy - 2} ${cx - 2},${cy - 9} ${cx + 11},${cy - 2} ${cx - 2},${cy + 5}" fill="${layer.sev === "fail" ? fl : cb}"/>
        <line x1="${cx + 11}" y1="${cy + 5}" x2="${cx + 27}" y2="${cy + 13}" stroke="${ik}" stroke-width="1.4"/>
      `;
    }
    if (idx === 1) {
      if (layer.sev === "fail") {
        return `<polygon points="${cx - 36},${cy - 17} ${cx + 36},${cy + 19} ${cx + 36},${cy + 3} ${cx - 36},${cy - 33}" fill="${fl}" fill-opacity="0.88" stroke="${ik}" stroke-width="1.3"/>`;
      }
      return `
        <line x1="${cx - 34}" y1="${cy}" x2="${cx + 34}" y2="${cy}" stroke="${ik}" stroke-width="1.2" stroke-dasharray="4 3"/>
        <circle cx="${cx - 19}" cy="${cy - 8}" r="3" fill="${cb}"/>
        <circle cx="${cx}" cy="${cy}" r="3" fill="${cb}"/>
        <circle cx="${cx + 19}" cy="${cy + 8}" r="3" fill="${cb}"/>
      `;
    }
    if (idx === 2) {
      const c = layer.sev === "fail" ? fl : layer.sev === "warn" ? wn : cb;
      return `
        <polygon points="${cx - 11},${cy - 22} ${cx + 42},${cy + 4} ${cx + 26},${cy + 12} ${cx - 26},${cy - 14}" fill="${c}" fill-opacity="0.24" stroke="${c}" stroke-width="1.35"/>
        <polygon points="${cx - 30},${cy - 11} ${cx + 22},${cy + 15} ${cx + 9},${cy + 22} ${cx - 43},${cy - 4}" fill="none" stroke="${ik}" stroke-width="1.2"/>
      `;
    }
    if (idx === 3) {
      if (layer.sev === "fail") {
        return `
          <line x1="${cx - 22}" y1="${cy - 11}" x2="${cx + 22}" y2="${cy + 11}" stroke="${fl}" stroke-width="2.2"/>
          <line x1="${cx + 22}" y1="${cy - 11}" x2="${cx - 22}" y2="${cy + 11}" stroke="${fl}" stroke-width="2.2"/>
        `;
      }
      const rx = layer.sev === "warn" ? 15 : 29;
      const ry = layer.sev === "warn" ? 7.5 : 14.5;
      const c = layer.sev === "warn" ? wn : cb;
      return `<polygon points="${cx},${cy - ry} ${cx + rx},${cy} ${cx},${cy + ry} ${cx - rx},${cy}" fill="${c}" fill-opacity="0.25" stroke="${c}" stroke-width="1.6"/>`;
    }
    const topInk = "#FFFFFF";
    return `
      <circle cx="${cx - 26}" cy="${cy}" r="3.8" fill="${topInk}"/>
      <circle cx="${cx + 26}" cy="${cy}" r="3.8" fill="${topInk}"/>
      <circle cx="${cx}" cy="${cy - 13}" r="3.2" fill="${topInk}"/>
      <line x1="${cx - 26}" y1="${cy}" x2="${cx + 26}" y2="${cy}" stroke="${topInk}" stroke-width="1.5" ${layer.sev === "warn" ? 'stroke-dasharray="3 3"' : ""}/>
      <line x1="${cx - 26}" y1="${cy}" x2="${cx}" y2="${cy - 13}" stroke="${topInk}" stroke-width="1.15"/>
      <line x1="${cx + 26}" y1="${cy}" x2="${cx}" y2="${cy - 13}" stroke="${topInk}" stroke-width="1.15"/>
    `;
  }

  function triggerSlabShockwave(svg, cx, cy, rx, ry, sev) {
    if (state.motionPaused || (mqlReduced && mqlReduced.matches)) return;
    const ns = "http://www.w3.org/2000/svg";
    const poly = document.createElementNS(ns, "polygon");
    poly.setAttribute("points", `${cx},${cy - ry} ${cx + rx},${cy} ${cx},${cy + ry} ${cx - rx},${cy}`);
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", sevHex(sev));
    poly.setAttribute("stroke-width", "2.2");
    poly.setAttribute("class", "iso-ripple");
    svg.appendChild(poly);
    setTimeout(() => poly.remove(), 650);
  }

  function renderIsometricStack(model) {
    const svg = document.getElementById("iso-svg");
    if (!svg || !model) return;
    const P = ISO_DARK_PALETTE;

    const bypassTag = document.getElementById("plate-bypass-tag");
    if (bypassTag && model.bypass) {
      bypassTag.textContent = model.bypass.tag;
      if (model.bypass.sev === "fail") {
        bypassTag.style.color = "#FF6B62";
        bypassTag.style.borderColor = "rgba(255, 77, 66, 0.4)";
        bypassTag.style.background = "rgba(255, 77, 66, 0.14)";
      } else {
        bypassTag.style.color = "";
        bypassTag.style.borderColor = "";
        bypassTag.style.background = "";
      }
    }

    const cx = 180;
    const rx = 82;
    const ry = 41;
    const dz = 12;
    const cys = [364, 293, 222, 151, 80];
    const activeFocus = state.hoverLayer >= 0 ? state.hoverLayer : state.selectedLayer;

    const parts = [];

    for (const c of [{ x: cx - rx, dy: 0 }, { x: cx + rx, dy: 0 }, { x: cx, dy: -ry }]) {
      parts.push(`<line x1="${c.x}" y1="${cys[4] + c.dy}" x2="${c.x}" y2="${cys[0] + c.dy}" stroke="${P.guide}" stroke-width="1" stroke-dasharray="3 4"/>`);
    }

    if (model.bypass && model.bypass.active) {
      const bCol = model.bypass.sev === "fail" ? P.fail : P.cobalt;
      const targetY = model.bypass.sev === "fail" ? cys[2] : cys[4];
      const pathD = `M ${cx - rx} ${cys[0]} L 48 ${cys[0]} L 48 ${targetY} L ${cx - rx} ${targetY}`;
      const midY = Math.round((cys[0] + targetY) / 2);
      parts.push(`
        <path d="${pathD}" fill="none" stroke="${bCol}" stroke-width="1.8" stroke-opacity="0.35"/>
        <path class="iso-packet" d="${pathD}" fill="none" stroke="${bCol}" stroke-width="2" stroke-dasharray="6 8"/>
        <rect x="20" y="${midY - 10}" width="56" height="19" rx="4" fill="${P.chamber}" stroke="${bCol}" stroke-width="1.2"/>
        <text x="48" y="${midY + 3.5}" text-anchor="middle" fill="#FFFFFF" font-family="monospace" font-size="10.5" font-weight="700">100.64</text>
      `);
    }

    for (let i = 0; i < 5; i++) {
      const cy = cys[i];
      const layer = model.layers[i];
      const isActive = activeFocus === i;

      if (i > 0) {
        const prev = model.layers[i - 1];
        const segCol = (prev.sev === "fail" || layer.sev === "fail") ? P.fail
          : (prev.sev === "warn" || layer.sev === "warn") ? P.warn : P.cobalt;
        parts.push(`
          <line x1="${cx}" y1="${cys[i - 1] - 11}" x2="${cx}" y2="${cy + dz + 8}" stroke="${segCol}" stroke-width="1.8" stroke-dasharray="4 4" class="iso-packet"/>
        `);
      }

      let topFill = P.slabTop;
      let leftFill = P.slabLeft;
      let rightFill = P.slabRight;
      let strokeCol = "rgba(242, 245, 250, 0.72)";

      if (layer.sev === "fail") {
        strokeCol = P.fail;
      } else if (layer.sev === "warn") {
        strokeCol = P.warn;
      } else if (i === 4 && layer.sev === "ok") {
        topFill = P.cobalt;
        leftFill = P.cobaltLeft;
        rightFill = P.cobaltRight;
        strokeCol = "#8AB4FF";
      } else if (i === 0) {
        topFill = P.baseTop;
        leftFill = P.baseLeft;
        rightFill = P.baseRight;
      }

      if (isActive && layer.sev !== "fail" && layer.sev !== "warn") {
        strokeCol = "#6CA2FF";
      }

      const pN = `${cx},${cy - ry}`;
      const pE = `${cx + rx},${cy}`;
      const pS = `${cx},${cy + ry}`;
      const pW = `${cx - rx},${cy}`;
      const leftFace = `${cx - rx},${cy} ${cx},${cy + ry} ${cx},${cy + ry + dz} ${cx - rx},${cy + dz}`;
      const rightFace = `${cx},${cy + ry} ${cx + rx},${cy} ${cx + rx},${cy + dz} ${cx},${cy + ry + dz}`;

      const mk = MARK_GLYPHS[layer.sev] || MARK_GLYPHS.info;
      const badgeColor = sevHex(layer.sev);
      const titleColor = layer.sev === "fail" ? "#FF5C52"
        : layer.sev === "warn" ? "#FFB833"
        : P.ink;

      parts.push(`
        <g class="iso-layer ${isActive ? "active" : ""}" data-idx="${i}" tabindex="0" role="button" aria-label="${esc(layer.code + " " + layer.name + ": " + layer.sub)}">
          <polygon points="${leftFace}" fill="${leftFill}" stroke="${strokeCol}" stroke-width="1.4" stroke-linejoin="round"/>
          <polygon points="${rightFace}" fill="${rightFill}" stroke="${strokeCol}" stroke-width="1.4" stroke-linejoin="round"/>
          <polygon class="slab-top" points="${pN} ${pE} ${pS} ${pW}" fill="${topFill}" stroke="${strokeCol}" stroke-width="1.5" stroke-linejoin="round"/>
          ${renderSlabMotif(i, cx, cy, layer)}
          <line x1="${cx + rx + 4}" y1="${cy}" x2="306" y2="${cy}" stroke="${isActive ? "#6CA2FF" : P.guide}" stroke-width="1.2"/>
          <text x="313" y="${cy + 3.5}" fill="${badgeColor}" font-family="monospace" font-size="11.5" font-weight="700">${mk.ch}</text>
          <text x="329" y="${cy + 3.5}" fill="${P.code}" font-family="monospace" font-size="11.5" font-weight="700">${esc(layer.code)}</text>
          <text x="352" y="${cy + 4}" fill="${titleColor}" font-size="13.5" font-weight="800">${esc(truncateVisual(layer.name, 18))}</text>
          <text x="329" y="${cy + 21}" fill="${P.sub}" font-size="12">${esc(truncateVisual(layer.sub, 24))}</text>
        </g>
      `);
    }

    svg.innerHTML = parts.join("");

    svg.querySelectorAll(".iso-layer").forEach((g) => {
      const idx = Number(g.getAttribute("data-idx"));
      g.addEventListener("mouseenter", () => {
        state.hoverLayer = idx;
        svg.classList.add("has-hover");
        updateLayerFocus(idx);
      });
      g.addEventListener("mouseleave", () => {
        state.hoverLayer = -1;
        svg.classList.remove("has-hover");
        updateLayerFocus(state.selectedLayer);
      });
      const activate = () => {
        state.selectedLayer = idx;
        updateLayerFocus(idx);
        renderIsometricStack(state.telemetry);
        triggerSlabShockwave(svg, cx, cys[idx], rx, ry, state.telemetry.layers[idx].sev);
        scrollToChapter(state.telemetry.layers[idx].section);
      };
      g.addEventListener("click", activate);
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          activate();
        }
      });
    });
  }

  function updateLayerFocus(idx) {
    const t = T();
    const box = document.getElementById("focus-readout");
    const codeEl = document.getElementById("focus-code");
    const stateEl = document.getElementById("focus-state");
    const nameEl = document.getElementById("focus-name");
    const heroFocusBtn = document.getElementById("btn-hero-focus");

    if (!box || !codeEl || !stateEl || !nameEl) return;

    if (state.busy) {
      box.setAttribute("data-sev", "info");
      codeEl.textContent = "L1–L5";
      stateEl.textContent = t.samplingState;
      nameEl.textContent = t.samplingName;
      return;
    }

    if (!state.telemetry) return;

    const effectiveIdx = idx >= 0 ? idx : state.telemetry.priorityIdx;
    const l = state.telemetry.layers[effectiveIdx] || state.telemetry.layers[0];
    const mk = MARK_GLYPHS[l.sev] || MARK_GLYPHS.info;
    const word = t.marks[l.sev] || t.marks.info;
    box.setAttribute("data-sev", l.sev);
    codeEl.textContent = `${l.code} · ${l.section.toUpperCase()}`;
    stateEl.textContent = `${mk.ch} ${word}`;
    nameEl.textContent = `${l.name} — ${l.sub}`;

    if (heroFocusBtn) {
      const pLayer = state.telemetry.layers[state.telemetry.priorityIdx];
      let label = t.heroFocusAll;
      if (pLayer && pLayer.sev === "fail") label = t.heroFocusFail(pLayer.code);
      else if (pLayer && pLayer.sev === "warn") label = t.heroFocusWarn(pLayer.code);
      setRollButtonText(heroFocusBtn, label);
    }
  }

  // =========================================================================
  // 第三幕：画册跨栏式卷宗渲染
  // =========================================================================
  function sortedSections(rep) {
    return (rep.sections || []).slice().sort((a, b) => {
      const oa = (CHECK_META[a.check_id] || { order: 99 }).order;
      const ob = (CHECK_META[b.check_id] || { order: 99 }).order;
      return oa - ob;
    });
  }

  function formatInlineCommands(text) {
    return esc(text).replace(/`([^`]+)`/g, (_, inner) => {
      return `<code class="inline-cmd" title="${esc(T().copyConfig)}" data-copy="${inner}">${inner}</code>`;
    });
  }

  function renderFixStep(stepText) {
    const t = T();
    const raw = String(stepText || "");
    const nl = raw.indexOf("\n");
    if (nl > 0) {
      const lead = raw.slice(0, nl).trim();
      const code = raw.slice(nl + 1).replace(/\s+$/, "");
      const lang = code.trim().startsWith('"') ? t.cfgSingbox : t.cfgClash;
      return `
        <div>${formatInlineCommands(lead)}</div>
        <div class="code-block">
          <div class="code-bar mono">
            <span>${esc(lang)}</span>
            <button type="button" class="code-copy" data-copy="${esc(code)}">${esc(t.copyConfig)}</button>
          </div>
          <pre><code>${esc(code)}</code></pre>
        </div>`;
    }
    return `<div>${formatInlineCommands(raw)}</div>`;
  }

  function sectionStats(sec) {
    const t = T();
    let fail = 0, warn = 0, ok = 0;
    for (const f of sec.findings || []) {
      if (f.severity === "fail") fail++;
      else if (f.severity === "warn") warn++;
      else if (f.severity === "ok") ok++;
    }
    const worst = fail > 0 ? "fail" : warn > 0 ? "warn" : ok > 0 ? "ok" : "info";
    let label = t.secStatusInfo;
    if (fail > 0) label = t.secStatusFail(fail);
    else if (warn > 0) label = t.secStatusWarn(warn);
    else if (ok > 0) label = t.secStatusOk(ok);
    return { worst, label };
  }

  function updatePolarityMark(id, sev) {
    const el = document.getElementById(id);
    if (!el) return;
    const mk = MARK_GLYPHS[sev] || MARK_GLYPHS.info;
    el.textContent = mk.ch;
    el.setAttribute("data-sev", sev);
  }

  function renderReport(rep, opts = {}) {
    if (!rep) return;
    const t = T();
    state.report = rep;
    const model = deriveModel(rep);
    state.telemetry = model;
    if (state.selectedLayer < 0) {
      state.selectedLayer = model.priorityIdx;
    }

    const totalMs = (rep.sections || []).reduce((acc, s) => acc + (s.elapsed_ms || 0), 0);
    const osName = OS_LABELS[rep.os] || rep.os || "";

    const verEl = document.getElementById("meta-version");
    if (verEl) verEl.textContent = rep.version || boot.version || "v0.1";

    const envEl = document.getElementById("meta-env");
    if (envEl) {
      envEl.textContent = `${osName.toUpperCase()} ${String(rep.arch || "").toUpperCase()}  ·  ${totalMs} MS`;
    }

    const stageMeta = document.getElementById("stage-meta");
    if (stageMeta) stageMeta.textContent = t.stageSummary(model.sum);

    const staticFlag = document.getElementById("static-flag");
    if (staticFlag) staticFlag.textContent = state.redact ? t.staticRedacted : t.staticRaw;

    const footerSchema = document.getElementById("footer-schema");
    if (footerSchema) footerSchema.textContent = `schema v${rep.schema_version || 1}`;

    const vb = document.getElementById("verdict-block");
    if (vb) vb.setAttribute("data-worst", model.worst);

    const titleEl = document.getElementById("verdict-title");
    const descEl = document.getElementById("verdict-desc");
    if (titleEl) titleEl.textContent = model.headline;
    if (descEl) descEl.textContent = model.lead;

    const setMetric = (id, val) => {
      const el = document.getElementById(id);
      if (!el) return;
      if (opts.skipScramble) el.textContent = val;
      else setScrambledText(el, val);
    };

    const [, , l2, l3, l4] = model.layers;
    setMetric("metric-uplink", model.uplinkMetric.val);
    const upSub = document.getElementById("metric-uplink-sub");
    if (upSub) upSub.textContent = model.uplinkMetric.sub;
    updatePolarityMark("px-uplink", model.uplinkMetric.sev);

    setMetric("metric-proxy", l2.metricVal);
    const prSub = document.getElementById("metric-proxy-sub");
    if (prSub) prSub.textContent = l2.metricSub;
    updatePolarityMark("px-proxy", l2.sev);

    setMetric("metric-nat", l3.metricVal);
    const natSub = document.getElementById("metric-nat-sub");
    if (natSub) natSub.textContent = l3.metricSub;
    updatePolarityMark("px-nat", l3.sev);

    setMetric("metric-ts", l4.metricVal);
    const tsSub = document.getElementById("metric-ts-sub");
    if (tsSub) tsSub.textContent = l4.metricSub;
    updatePolarityMark("px-ts", l4.sev);

    renderIsometricStack(model);
    updateLayerFocus(state.selectedLayer);
    renderLayerJumps(rep);
    renderSpreads(rep);
    if (state.motionPaused) drawMeteorFrame(0);
  }

  function setActiveIndexHighlight(checkID) {
    state.activeCheckID = checkID || "";
    document.querySelectorAll("#chapter-index .jump-chip").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-check-id") === state.activeCheckID);
    });
  }

  function renderLayerJumps(rep) {
    const t = T();
    const nav = document.getElementById("chapter-index");
    if (!nav) return;
    const sections = sortedSections(rep);
    const byId = {};
    for (const s of sections) byId[s.check_id] = s;

    const canonical = [
      { id: "netinfo", tag: "L1" },
      { id: "peer", tag: "L2" },
      { id: "proxy", tag: "L3" },
      { id: "nat", tag: "L4" },
      { id: "tailscale", tag: "L5" },
    ];

    nav.innerHTML = canonical
      .filter((c) => byId[c.id] || (c.id === "peer" && state.mode === "live"))
      .map((c) => {
        const sec = byId[c.id];
        const sev = sec ? sectionStats(sec).worst : "skip";
        const isAct = c.id === state.activeCheckID;
        return `
          <button type="button" class="jump-chip mono ${isAct ? "active" : ""}" data-check-id="${esc(c.id)}">
            <span class="jump-dot sev-${sev}" aria-hidden="true"></span>
            <span>${c.tag} ${esc(t.jumps[c.id] || c.id)}</span>
          </button>
        `;
      })
      .join("");

    nav.querySelectorAll(".jump-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = btn.getAttribute("data-check-id");
        const meta = CHECK_META[cid];
        if (meta && state.telemetry) {
          state.selectedLayer = meta.layerIdx;
          updateLayerFocus(meta.layerIdx);
          renderIsometricStack(state.telemetry);
        }
        scrollToChapter(cid);
      });
    });
  }

  function syncEvidenceButtonState() {
    const t = T();
    const evBtn = document.getElementById("btn-toggle-evidence");
    if (!evBtn) return;
    const all = document.querySelectorAll("#sections-stack details.ev-details");
    const allOpen = all.length > 0 && Array.prototype.every.call(all, (d) => d.open);
    state.evidenceExpanded = allOpen;
    evBtn.setAttribute("aria-expanded", String(allOpen));
    evBtn.textContent = allOpen ? t.evCollapseAll : t.evExpandAll;
  }

  function renderSpreads(rep) {
    const t = T();
    const en = state.lang === "en";
    const stack = document.getElementById("sections-stack");
    if (!stack) return;
    const sections = sortedSections(rep);
    if (sections.length === 0) {
      stack.innerHTML = `<div class="empty-note">${esc(t.emptyReport)}</div>`;
      return;
    }

    let html = "";
    let count = 0;

    sections.forEach((sec, secIdx) => {
      const list = (sec.findings || []).filter((f) => {
        if (state.filter === "attention") return f.severity === "fail" || f.severity === "warn";
        if (state.filter === "ok") return f.severity === "ok";
        return true;
      });
      if (list.length === 0) return;
      count += list.length;

      const meta = CHECK_META[sec.check_id] || { tag: `L${secIdx + 1}`, enTitle: sec.title };
      const secTitle = en ? (meta.enTitle || sec.title) : sec.title;
      const stats = sectionStats(sec);

      const cardsHTML = list.map((f) => {
        const loc = en ? localizeFindingForEn(f) : { title: f.title, detail: f.detail, fix: f.fix };
        const fixHTML = Array.isArray(loc.fix) && loc.fix.length > 0
          ? `<div class="fix-sheet">
               <div class="fix-heading">${esc(t.fixHeading)}</div>
               <ol class="fix-ol">${loc.fix.map((s) => `<li>${renderFixStep(s)}</li>`).join("")}</ol>
             </div>`
          : "";

        const evItems = Array.isArray(f.evidence) ? f.evidence : [];
        const evRows = [
          { key: "probe_id", value: f.id },
          ...evItems.map((e) => ({ key: e.key, value: en ? cleanRedactedTokensEn(e.value) : e.value })),
        ];
        const evSummaryLabel = evItems.length > 0 ? t.evFields(evItems.length) : t.evProbeOnly;

        const evHTML = `
          <details class="ev-details" ${state.evidenceExpanded ? "open" : ""}>
            <summary class="ev-summary mono">${esc(evSummaryLabel)}</summary>
            <div class="ev-table mono">
              ${evRows.map((e) => `<div class="ev-line"><span class="ev-k">${esc(e.key)}</span><span class="ev-v">${esc(e.value)}</span></div>`).join("")}
            </div>
          </details>`;

        return `
          <article class="dossier-card" data-sev="${esc(f.severity)}">
            <div class="card-top">
              <span class="card-beacon" aria-hidden="true"></span>
              <div class="card-main">
                <div class="card-title">${esc(loc.title)}</div>
                ${loc.detail ? `<p class="card-detail">${formatInlineCommands(loc.detail)}</p>` : ""}
                ${fixHTML}
                ${evHTML}
              </div>
            </div>
          </article>`;
      }).join("");

      html += `
        <section class="spread" data-check-id="${esc(sec.check_id)}" data-worst="${stats.worst}">
          <div class="spread-spine">
            <div class="spine-sticky">
              <div class="spine-code mono">${esc(meta.tag)}</div>
              <h2 class="spine-title">${esc(secTitle)}</h2>
              <div class="spine-meta mono">
                <span class="spine-badge">${esc(stats.label)}</span>
                <span>${sec.elapsed_ms || 0} ms</span>
              </div>
            </div>
          </div>
          <div class="spread-body">${cardsHTML}</div>
        </section>`;
    });

    if (count === 0) {
      stack.innerHTML = `<div class="empty-note">${esc(t.emptyFilter)}</div>`;
      return;
    }

    stack.innerHTML = html;
    syncEvidenceButtonState();

    stack.querySelectorAll("details.ev-details").forEach((d) => {
      d.addEventListener("toggle", syncEvidenceButtonState);
    });

    stack.querySelectorAll("[data-copy]").forEach((el) => {
      el.addEventListener("click", async () => {
        const text = el.getAttribute("data-copy") || "";
        const ok = await copyText(text, T().copiedClip);
        if (ok && el.classList.contains("code-copy")) {
          const prev = el.textContent;
          el.textContent = T().copied;
          setTimeout(() => { el.textContent = prev; }, 1500);
        }
      });
    });
  }

  function scrollToChapter(checkID) {
    if (!checkID) return;
    setActiveIndexHighlight(checkID);
    let el = document.querySelector(`.spread[data-check-id="${CSS.escape(checkID)}"]`);
    if (!el && state.filter !== "all" && state.report) {
      state.filter = "all";
      document.querySelectorAll("#filter-tabs .pill-filter").forEach((b) => {
        b.classList.toggle("active", b.getAttribute("data-filter") === "all");
      });
      renderSpreads(state.report);
      el = document.querySelector(`.spread[data-check-id="${CSS.escape(checkID)}"]`);
    }
    if (!el) {
      if (checkID === "peer") {
        const bench = document.getElementById("probe-bench");
        if (bench) {
          bench.scrollIntoView({ behavior: "smooth", block: "center" });
          const inp = document.getElementById("peer-ip");
          if (inp) setTimeout(() => inp.focus(), 220);
          return;
        }
      }
      showToast(T().noSection);
      return;
    }
    el.scrollIntoView({ behavior: "smooth", block: "start" });
    el.classList.remove("flash");
    void el.offsetWidth;
    el.classList.add("flash");
  }

  function mergeSectionReport(singleRep) {
    if (!singleRep || !Array.isArray(singleRep.sections) || singleRep.sections.length === 0) return;
    if (!state.report || !Array.isArray(state.report.sections)) {
      renderReport(singleRep);
      return;
    }
    const incoming = singleRep.sections[0];
    const nextSections = state.report.sections.slice();
    const idx = nextSections.findIndex((s) => s.check_id === incoming.check_id);
    if (idx >= 0) nextSections[idx] = incoming;
    else nextSections.push(incoming);

    const merged = {
      ...state.report,
      started_at: singleRep.started_at || state.report.started_at,
      sections: nextSections,
    };
    merged.summary = computeSummary(merged);
    renderReport(merged);
    setTimeout(() => scrollToChapter(incoming.check_id), 80);
  }

  // =========================================================================
  // 本地回环 API 通信与控件绑定
  // =========================================================================
  function setBusy(on, statusMsg) {
    const t = T();
    state.busy = on;
    ["btn-diagnose", "btn-peer-run", "btn-ts-ping", "btn-export-html"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.disabled = on;
    });
    const diagBtn = document.getElementById("btn-diagnose");
    if (diagBtn) setRollButtonText(diagBtn, on ? t.sampling : t.rerun);
    if (statusMsg) {
      const env = document.getElementById("meta-env");
      if (env) env.textContent = statusMsg;
    }
  }

  async function apiPost(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Tongle-Token": state.token,
      },
      body: JSON.stringify(payload || {}),
    });
    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      try {
        const errData = await res.json();
        if (errData && errData.error) msg = errData.error;
      } catch (_) {}
      throw new Error(msg);
    }
    return res;
  }

  async function runDiagnose(opts = {}) {
    if (state.mode !== "live" || state.busy) return;
    setBusy(true, "SAMPLING L1–L5 STACK…");
    updateLayerFocus(-1);
    try {
      const res = await apiPost("/api/diagnose", { redact: state.redact });
      const rep = await res.json();
      state.selectedLayer = -1;
      renderReport(rep);
      if (!opts.silent) {
        showToast(state.redact ? T().rerunDoneRedacted : T().rerunDoneRaw);
      }
    } catch (err) {
      showToast(err.message || "Error");
      if (!state.report) {
        const titleEl = document.getElementById("verdict-title");
        const descEl = document.getElementById("verdict-desc");
        if (titleEl) titleEl.textContent = T().svcDisconnected;
        if (descEl) descEl.textContent = err.message || T().svcDisconnectedDesc;
      }
    } finally {
      setBusy(false);
      updateLayerFocus(state.selectedLayer);
    }
  }

  async function runPeerProbe(ev) {
    ev.preventDefault();
    if (state.mode !== "live" || state.busy) return;
    const ipInput = document.getElementById("peer-ip");
    const portsInput = document.getElementById("peer-ports");
    const errEl = document.getElementById("peer-error");
    if (errEl) errEl.textContent = "";

    const target = (ipInput ? ipInput.value : "").trim();
    if (!target) {
      if (errEl) errEl.textContent = T().enterPeerIp;
      if (ipInput) ipInput.focus();
      return;
    }
    const portsRaw = (portsInput ? portsInput.value : "").trim();
    const ports = [];
    if (portsRaw) {
      for (const tok of portsRaw.split(/[,\s]+/)) {
        if (!tok) continue;
        const n = Number(tok);
        if (!Number.isInteger(n) || n < 1 || n > 65535) {
          if (errEl) errEl.textContent = T().badPort(tok);
          return;
        }
        ports.push(n);
      }
    }

    setBusy(true, "PROBING L2 PEER ISOLATION…");
    try {
      const res = await apiPost("/api/peer", { target, ports, redact: state.redact });
      const rep = await res.json();
      state.selectedLayer = 1;
      mergeSectionReport(rep);
      showToast(T().peerDone);
    } catch (err) {
      if (errEl) errEl.textContent = err.message || "Error";
    } finally {
      setBusy(false);
      updateLayerFocus(state.selectedLayer);
    }
  }

  async function runTSPing() {
    if (state.mode !== "live" || state.busy) return;
    const stEl = document.getElementById("ts-ping-status");
    if (stEl) stEl.textContent = T().probeL5Busy;
    setBusy(true, "PROBING L5 TAILSCALE RTT…");
    try {
      const res = await apiPost("/api/tailscale", { ping: true, redact: state.redact });
      const rep = await res.json();
      state.selectedLayer = 4;
      mergeSectionReport(rep);
      if (stEl) stEl.textContent = T().probeL5Done;
      showToast(T().tsDone);
    } catch (err) {
      if (stEl) stEl.textContent = err.message || "Error";
      showToast(err.message || "Error");
    } finally {
      setBusy(false);
      updateLayerFocus(state.selectedLayer);
    }
  }

  async function exportHTML() {
    if (state.mode !== "live" || !state.report || state.busy) return;
    try {
      const res = await apiPost("/api/export-html", { report: state.report, redacted: state.redact });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.redact ? "tongle-report-redacted.html" : "tongle-report.html";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(T().exportedHtml);
    } catch (err) {
      showToast(err.message || "Error");
    }
  }

  function wireControls() {
    const diagBtn = document.getElementById("btn-diagnose");
    if (diagBtn) diagBtn.addEventListener("click", () => runDiagnose({ silent: false }));

    const heroFocusBtn = document.getElementById("btn-hero-focus");
    if (heroFocusBtn) {
      heroFocusBtn.addEventListener("click", () => {
        if (!state.telemetry) {
          const anchor = document.getElementById("ledger-anchor");
          if (anchor) anchor.scrollIntoView({ behavior: "smooth" });
          return;
        }
        const targetLayer = state.telemetry.layers[state.telemetry.priorityIdx];
        if (targetLayer) {
          state.selectedLayer = state.telemetry.priorityIdx;
          updateLayerFocus(state.selectedLayer);
          renderIsometricStack(state.telemetry);
          scrollToChapter(targetLayer.section);
        }
      });
    }

    const heroProbeBtn = document.getElementById("btn-hero-probe");
    if (heroProbeBtn) {
      heroProbeBtn.addEventListener("click", () => {
        const bench = document.getElementById("probe-bench");
        if (bench) bench.scrollIntoView({ behavior: "smooth", block: "center" });
        const inp = document.getElementById("peer-ip");
        if (inp) setTimeout(() => inp.focus(), 260);
      });
    }

    const exportBtn = document.getElementById("btn-export-html");
    if (exportBtn) exportBtn.addEventListener("click", exportHTML);

    const copyJsonBtn = document.getElementById("btn-copy-json");
    if (copyJsonBtn) {
      copyJsonBtn.addEventListener("click", () => {
        if (!state.report) return;
        copyText(JSON.stringify(state.report, null, 2), state.redact ? T().copiedRedactedJson : T().copiedRawJson);
      });
    }

    const redactBtn = document.getElementById("btn-redact");
    if (redactBtn) {
      redactBtn.addEventListener("click", () => {
        if (state.busy) return;
        state.redact = !state.redact;
        redactBtn.setAttribute("aria-pressed", String(state.redact));
        redactBtn.textContent = state.redact ? T().redactOn : T().redactOff;
        runDiagnose({ silent: false });
      });
    }

    document.querySelectorAll(".capsule-nav button").forEach((b) => {
      b.addEventListener("click", (ev) => {
        if (ev.detail > 0) b.blur();
      });
    });

    const veilTriggerEl = document.querySelector(".dossier-bar") || document.getElementById("ledger-anchor");
    const syncScrollState = () => {
      if (veilTriggerEl) {
        const top = veilTriggerEl.getBoundingClientRect().top;
        document.body.classList.toggle("scrolled-ledger", top <= 76);
      }
      const spreads = document.querySelectorAll(".spread[data-check-id]");
      let current = "";
      spreads.forEach((sp) => {
        if (sp.getBoundingClientRect().top <= 140) {
          current = sp.getAttribute("data-check-id") || current;
        }
      });
      if (current && current !== state.activeCheckID) {
        setActiveIndexHighlight(current);
      }
    };
    window.addEventListener("scroll", syncScrollState, { passive: true });
    syncScrollState();

    document.querySelectorAll(".polarity-strip .pol-cell").forEach((cell) => {
      cell.addEventListener("click", () => {
        const layerRef = Number(cell.getAttribute("data-layer-ref"));
        if (!Number.isNaN(layerRef) && state.telemetry) {
          state.selectedLayer = layerRef;
          updateLayerFocus(layerRef);
          renderIsometricStack(state.telemetry);
        }
        scrollToChapter(cell.getAttribute("data-jump"));
      });
    });

    const tabs = document.getElementById("filter-tabs");
    if (tabs) {
      tabs.querySelectorAll(".pill-filter").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.filter = btn.getAttribute("data-filter") || "all";
          tabs.querySelectorAll(".pill-filter").forEach((b) => b.classList.toggle("active", b === btn));
          if (state.report) renderSpreads(state.report);
        });
      });
    }

    const evBtn = document.getElementById("btn-toggle-evidence");
    if (evBtn) {
      evBtn.addEventListener("click", () => {
        const expand = evBtn.getAttribute("aria-expanded") !== "true";
        document.querySelectorAll("#sections-stack details.ev-details").forEach((d) => {
          d.open = expand;
        });
        syncEvidenceButtonState();
      });
    }

    const peerForm = document.getElementById("peer-form");
    if (peerForm) peerForm.addEventListener("submit", runPeerProbe);

    const tsBtn = document.getElementById("btn-ts-ping");
    if (tsBtn) tsBtn.addEventListener("click", runTSPing);
  }

  initThemeAndLang();
  initMeteorAndInteractiveStage();
  initAwardMicroInteractions();
  wireControls();

  if (state.mode === "static" && state.report) {
    renderReport(state.report);
  } else if (state.mode === "live") {
    const verEl = document.getElementById("meta-version");
    if (verEl && boot.version) verEl.textContent = boot.version;
    runDiagnose({ silent: true });
  }
})();
