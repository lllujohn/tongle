(() => {
  "use strict";

  const bootEl = document.getElementById("tongle-bootstrap");
  let boot = { mode: "static", redacted: true, report: null };
  try {
    boot = JSON.parse(bootEl ? bootEl.textContent : "{}");
  } catch (e) {
    console.error("初始化数据解析失败：", e);
  }

  const state = {
    mode: boot.mode === "live" ? "live" : "static",
    token: boot.token || "",
    redact: typeof boot.default_redact === "boolean" ? boot.default_redact : !!boot.redacted,
    report: boot.report || null,
    filter: "all",
    evidenceExpanded: false,
    busy: false,
  };

  document.body.setAttribute("data-mode", state.mode);

  const OS_LABELS = { darwin: "macOS", windows: "Windows", linux: "Linux" };

  const SEV_ICON = {
    ok: {
      tone: "tone-green",
      svg: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
    },
    info: {
      tone: "tone-blue",
      svg: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16"/><circle cx="12" cy="8" r="0.6" fill="currentColor"/></svg>`,
    },
    warn: {
      tone: "tone-orange",
      svg: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><circle cx="12" cy="17" r="0.6" fill="currentColor"/></svg>`,
    },
    fail: {
      tone: "tone-red",
      svg: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
    },
    skip: {
      tone: "tone-gray",
      svg: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
    },
  };

  // Clean SF-Symbol inspired icons for spatial map medallions
  const NODE_GLYPHS = {
    device: `<rect x="-13" y="-9" width="26" height="16" rx="2.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M-16 10.5 H16" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>`,
    gateway: `<rect x="-13" y="-2" width="26" height="11" rx="3" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M-6 -2 V-8 M6 -2 V-10" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="-7" cy="3.5" r="1.4" fill="currentColor"/><circle cx="-2" cy="3.5" r="1.4" fill="currentColor"/>`,
    proxy: `<path d="M-11 -6 L0 -12 L11 -6 L0 0 Z M-11 2 L0 8 L11 2 M-11 7 L0 13 L11 7" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"/>`,
    nat: `<circle cx="0" cy="0" r="12" fill="none" stroke="currentColor" stroke-width="1.8"/><ellipse cx="0" cy="0" rx="5.5" ry="12" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M-12 0 H12" stroke="currentColor" stroke-width="1.5"/>`,
    tailscale: `<circle cx="-7" cy="-7" r="2.8" fill="currentColor"/><circle cx="7" cy="-7" r="2.8" fill="currentColor"/><circle cx="-7" cy="7" r="2.8" fill="currentColor"/><circle cx="7" cy="7" r="2.8" fill="currentColor"/><circle cx="0" cy="0" r="2.4" fill="currentColor" opacity="0.45"/><path d="M-4.2 -7 H4.2 M-7 -4.2 V4.2 M7 -4.2 V4.2 M-4.2 7 H4.2" stroke="currentColor" stroke-width="1.5" opacity="0.6"/>`,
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
      if (used + w > maxUnits) return out.replace(/[（(\s·]+$/, "") + "…";
      out += ch;
      used += w;
    }
    return s;
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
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
      showToast(label || "已复制到剪贴板");
      return true;
    } catch (_) {
      showToast("复制失败，请手动复制");
      return false;
    }
  }

  // Sliding pill thumb updater for Apple segmented controls
  function syncSegmentedThumb(groupEl) {
    if (!groupEl) return;
    const thumb = groupEl.querySelector(".seg-thumb");
    const active = groupEl.querySelector(".seg-opt.active");
    if (!thumb || !active) return;
    thumb.style.width = `${active.offsetWidth}px`;
    thumb.style.transform = `translateX(${active.offsetLeft - 2}px)`;
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem("tongle-theme"); } catch (_) {}
    if (saved === "dark" || saved === "light") {
      document.documentElement.setAttribute("data-theme", saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      document.documentElement.setAttribute("data-theme", "dark");
    }
    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
        const next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try { localStorage.setItem("tongle-theme", next); } catch (_) {}
      });
    }
  }

  function initParallaxAndReveal() {
    const stage = document.getElementById("hero-stage");
    const wrap = document.getElementById("sculpture-wrap");
    if (stage && wrap && window.matchMedia("(pointer: fine)").matches) {
      stage.addEventListener("mousemove", (ev) => {
        const rect = stage.getBoundingClientRect();
        const nx = (ev.clientX - rect.left) / rect.width - 0.5;
        const ny = (ev.clientY - rect.top) / rect.height - 0.5;
        wrap.style.animationPlayState = "paused";
        wrap.style.transform = `rotateY(${(nx * 10).toFixed(2)}deg) rotateX(${(-ny * 8).toFixed(2)}deg) translateY(-4px)`;
      });
      stage.addEventListener("mouseleave", () => {
        wrap.style.transform = "";
        wrap.style.animationPlayState = "running";
      });
    }

    const targets = document.querySelectorAll(".reveal");
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver((entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add("in");
            io.unobserve(e.target);
          }
        }
      }, { threshold: 0.06 });
      targets.forEach((el) => io.observe(el));
    } else {
      targets.forEach((el) => el.classList.add("in"));
    }
  }

  function setBusy(on, label) {
    state.busy = on;
    document.body.classList.toggle("busy", on);
    const radar = document.getElementById("radar-waves");
    if (radar) radar.classList.toggle("active", on);
    ["btn-diagnose", "btn-peer-run", "btn-ts-ping", "btn-export-html"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.disabled = on;
    });
    const diagLabel = document.getElementById("btn-diagnose-label");
    if (diagLabel) diagLabel.textContent = on ? "正在体检…" : "重新体检";
    if (label) {
      const env = document.getElementById("meta-env");
      if (env) env.textContent = label;
    }
  }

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

  function formatTimeShort(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatInlineCommands(text) {
    return esc(text).replace(/`([^`]+)`/g, (_, inner) => {
      return `<code class="inline-cmd" title="点击复制" data-copy="${inner}">${inner}</code>`;
    });
  }

  function renderFixStep(stepText) {
    const raw = String(stepText || "");
    const nl = raw.indexOf("\n");
    if (nl > 0) {
      const lead = raw.slice(0, nl).trim();
      const code = raw.slice(nl + 1).replace(/\s+$/, "");
      const lang = code.trim().startsWith('"') ? "sing-box" : "Mihomo / Clash";
      return `
        <div>${formatInlineCommands(lead)}</div>
        <div class="mac-code">
          <div class="mac-code-bar">
            <div class="mac-dots"><i></i><i></i><i></i><span class="mac-code-lang mono">${esc(lang)}</span></div>
            <button type="button" class="mac-copy-btn" data-copy="${esc(code)}">复制配置</button>
          </div>
          <pre><code>${esc(code)}</code></pre>
        </div>`;
    }
    return `<div>${formatInlineCommands(raw)}</div>`;
  }

  function deriveTelemetry(rep) {
    const map = collectAllFindings(rep);
    const osName = OS_LABELS[rep.os] || rep.os || "";

    // 1. Device & uplink
    let uplinkSev = "info";
    let uplinkVal = "本机网卡";
    let uplinkSub = `${osName} ${rep.arch || ""}`.trim();
    let v6Sub = "";

    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      uplinkSev = "fail";
      uplinkVal = "未联网";
      uplinkSub = map["netinfo.offline"] ? "无活跃网卡" : "无默认路由";
    } else if (map["netinfo.online"]) {
      uplinkSev = "ok";
      const f = map["netinfo.online"][0];
      const titleMatch = (f.title || "").match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/);
      if (titleMatch) {
        uplinkVal = titleMatch[1];
        uplinkSub = `网关 ${titleMatch[2]}`;
      } else {
        uplinkVal = f.title.replace(/^已联网：出口网卡\s*/, "").split("，")[0];
      }
    } else if (map["netinfo.gateway_error"]) {
      uplinkSev = "warn";
      uplinkVal = "路由异常";
    }

    if (map["netinfo.ipv6_public"]) v6Sub = "IPv6 连通";
    else if (map["netinfo.ipv6_unreachable"]) v6Sub = "IPv6 异常";
    else if (map["netinfo.ipv6_none"]) v6Sub = "仅 IPv4";

    // 2. Gateway / L2
    let gwSev = uplinkSev === "fail" ? "fail" : "ok";
    let gwTitle = uplinkSev === "fail" ? "无网关" : "校园网关";
    let gwSub = v6Sub || (uplinkSev === "fail" ? "请先接入网络" : "出口正常");
    let gwSection = "netinfo";

    if (map["peer.proxy_arp"]) {
      const f = map["peer.proxy_arp"][0];
      gwSev = f.severity;
      gwTitle = f.severity === "fail" ? "网关隔离" : "ARP 代答";
      gwSub = f.severity === "fail" ? "Proxy ARP 拦截" : "部分端口可达";
      gwSection = "peer";
    } else if (map["peer.l2_ok"]) {
      gwSev = "ok";
      gwTitle = "局域网互通";
      gwSub = map["peer.port_open"] ? "端口开放直连" : map["peer.port_filtered"] ? "检查防火墙" : "二层可达";
      gwSection = "peer";
    } else if (map["peer.arp_incomplete"]) {
      gwSev = "fail";
      gwTitle = "ARP 无回应";
      gwSub = "离线或被隔离";
      gwSection = "peer";
    } else if (map["peer.route_via_tunnel"]) {
      gwSev = "warn";
      gwTitle = "局域网走代理";
      gwSub = "建议绕过内网";
      gwSection = "peer";
    } else if (map["netinfo.cgnat_conflict"]) {
      gwSev = "warn";
      gwTitle = "网段冲突";
      gwSub = "100.64 重叠";
    }

    // 3. Proxy TUN
    let proxySev = "ok";
    let proxyTitle = "直通无代理";
    let proxySub = "未开启 TUN 模式";
    let tsArcSev = "ok";
    let tsArcLabel = "";

    if (map["proxy.ts_route_hijacked"]) {
      proxySev = "fail";
      proxyTitle = "代理劫持";
      proxySub = "100.64/10 被抢走";
      tsArcSev = "fail";
      tsArcLabel = "100.64/10 虚拟通道被代理 TUN 劫持";
    } else if (map["proxy.lan_captured"] || map["proxy.magicdns_fakeip"]) {
      proxySev = "warn";
      proxyTitle = map["proxy.magicdns_fakeip"] ? "Fake-IP 劫持" : "内网进代理";
      proxySub = map["proxy.magicdns_fakeip"] ? "需加 +.ts.net" : "建议绕过局域网";
    } else if (map["proxy.endpoint_via_tun"]) {
      const f = map["proxy.endpoint_via_tun"][0];
      proxySev = f.severity;
      proxyTitle = f.severity === "warn" ? "出口走代理" : "代理分流";
      proxySub = f.severity === "warn" ? "默认路由走 TUN" : "正常绕过直连";
    } else if (map["proxy.tun_detected"]) {
      const f = map["proxy.tun_detected"][0];
      const tunName = f.title.replace(/^检测到开启了代理 TUN 网卡：/, "");
      proxySev = "ok";
      proxyTitle = `TUN · ${truncateVisual(tunName, 12)}`;
      proxySub = map["proxy.ts_route_ok"] ? "分流正常" : "已识别虚拟网卡";
    } else if (!map["proxy.no_tun"] && !map["proxy.ts_route_ok"]) {
      proxySev = "skip";
      proxyTitle = "未检测代理";
      proxySub = "—";
    }

    if (map["proxy.ts_route_ok"] && tsArcSev !== "fail") {
      tsArcSev = "ok";
      tsArcLabel = "Tailscale 100.64/10 虚拟通道直通";
    }

    // 4. NAT / UDP
    let natSev = "skip";
    let natTitle = "未检测 NAT";
    let natSub = "—";
    if (map["nat.no_nat"]) {
      natSev = "ok";
      natTitle = "公网无 NAT";
      natSub = "直连条件极佳";
    } else if (map["nat.easy"]) {
      natSev = "ok";
      natTitle = "容易打洞";
      const ev = (map["nat.easy"][0].evidence || [])[0];
      natSub = ev ? ev.value : "端口映射稳定";
    } else if (map["nat.hard"]) {
      natSev = "warn";
      natTitle = "对称型 NAT";
      natSub = "较难打洞";
    } else if (map["nat.udp_blocked"]) {
      natSev = "fail";
      natTitle = "UDP 被封";
      natSub = "无法 P2P 打洞";
    } else if (map["nat.via_proxy"]) {
      natSev = "warn";
      natTitle = "代理跳过";
      natSub = "关 TUN 测真实 NAT";
    } else if (map["nat.single_server"]) {
      natSev = "info";
      natTitle = "UDP 畅通";
      natSub = "仅单节点响应";
    } else if (map["nat.dns_failed"]) {
      natSev = "warn";
      natTitle = "STUN 解析失败";
      natSub = "请检查 DNS";
    }

    // 5. Tailscale
    let tsSev = "skip";
    let tsTitle = "未启用";
    let tsSub = "未安装 Tailscale";
    const directList = map["tailscale.peer_direct"] || [];
    const relayList = (map["tailscale.peer_relay"] || []).concat(map["tailscale.peer_relay_lan"] || []);
    const hasTS = Boolean(map["tailscale.self"]);

    if (map["tailscale.not_running"]) {
      tsSev = "warn";
      tsTitle = "未运行";
      tsSub = "请打开客户端";
    } else if (hasTS) {
      if (relayList.length > 0) {
        tsSev = "warn";
        tsTitle = `${directList.length} 直连 · ${relayList.length} 中继`;
        tsSub = map["tailscale.peer_relay_lan"] ? "同网段绕中继" : "走 DERP 中继";
      } else if (directList.length > 0) {
        tsSev = "ok";
        const rtt = findEvidence(directList[0], "rtt_ms");
        tsTitle = `${directList.length} 台直连`;
        tsSub = rtt ? `实测 ${rtt} ms` : "P2P 通道畅通";
      } else if (map["tailscale.health"]) {
        tsSev = "warn";
        tsTitle = "存在告警";
        tsSub = "查看下方提示";
      } else if (map["tailscale.peer_idle"]) {
        tsSev = "info";
        tsTitle = "设备空闲";
        tsSub = "点 Ping 实测";
      } else {
        tsSev = "info";
        tsTitle = "已就绪";
        tsSub = map["tailscale.peer_offline"] ? "对端均离线" : "无其他设备";
      }
    }

    return {
      uplink: { glyph: "device", sev: uplinkSev, title: uplinkVal, sub: uplinkSub, section: "netinfo" },
      gw: { glyph: "gateway", sev: gwSev, title: gwTitle, sub: gwSub, section: gwSection },
      proxy: { glyph: "proxy", sev: proxySev, title: proxyTitle, sub: proxySub, section: "proxy" },
      nat: { glyph: "nat", sev: natSev, title: natTitle, sub: natSub, section: "nat" },
      ts: { glyph: "tailscale", sev: tsSev, title: tsTitle, sub: tsSub, section: "tailscale" },
      tsArc: { show: hasTS || Boolean(map["proxy.ts_route_hijacked"]) || Boolean(map["proxy.ts_route_ok"]), sev: tsArcSev, label: tsArcLabel },
    };
  }

  function toneColor(sev) {
    switch (sev) {
      case "ok": return "var(--green)";
      case "warn": return "var(--orange)";
      case "fail": return "var(--red)";
      case "info": return "var(--blue)";
      default: return "var(--gray)";
    }
  }

  function toneSoft(sev) {
    switch (sev) {
      case "ok": return "var(--green-soft)";
      case "warn": return "var(--orange-soft)";
      case "fail": return "var(--red-soft)";
      case "info": return "var(--blue-soft)";
      default: return "var(--gray-soft)";
    }
  }

  // Apple AirPort Utility-inspired Spatial Network Map with gliding light pearls
  function renderSpatialMap(tel) {
    const mount = document.getElementById("topology-mount");
    if (!mount) return;

    const nodes = [tel.uplink, tel.gw, tel.proxy, tel.nat, tel.ts];
    const xs = [104, 297, 490, 683, 876];
    const cy = 114;
    const r = 34;

    let beams = "";
    for (let i = 0; i < nodes.length - 1; i++) {
      const x1 = xs[i] + r + 8;
      const x2 = xs[i + 1] - r - 8;
      const worst = (nodes[i].sev === "fail" || nodes[i + 1].sev === "fail") ? "fail"
        : (nodes[i].sev === "warn" || nodes[i + 1].sev === "warn") ? "warn"
        : (nodes[i].sev === "skip" || nodes[i + 1].sev === "skip") ? "skip" : "ok";
      const col = toneColor(worst);
      const pid = `beam-${i}`;
      beams += `<path id="${pid}" d="M ${x1} ${cy} L ${x2} ${cy}" fill="none" stroke="var(--hairline-strong)" stroke-width="2" stroke-linecap="round"/>`;

      if (worst === "fail") {
        const mx = (x1 + x2) / 2;
        beams += `<path d="M ${x1} ${cy} L ${x2} ${cy}" fill="none" stroke="${col}" stroke-width="2" stroke-dasharray="4 5" opacity="0.7"/>`;
        beams += `<circle cx="${mx}" cy="${cy}" r="9" fill="var(--surface)" stroke="${col}" stroke-width="1.6"/>
          <path d="M${mx - 3} ${cy - 3} L${mx + 3} ${cy + 3} M${mx + 3} ${cy - 3} L${mx - 3} ${cy + 3}" stroke="${col}" stroke-width="1.7" stroke-linecap="round"/>`;
      } else if (worst === "ok" || worst === "info") {
        const begin = `${(i * 0.45).toFixed(2)}s`;
        beams += `<path d="M ${x1} ${cy} L ${x2} ${cy}" fill="none" stroke="${col}" stroke-width="2" opacity="0.35"/>`;
        beams += `<circle cx="-20" cy="-20" r="3.4" fill="${col}" opacity="0">
          <animateMotion dur="2.2s" begin="${begin}" repeatCount="indefinite" path="M ${x1} ${cy} L ${x2} ${cy}"/>
          <animate attributeName="opacity" values="0;0.95;0.95;0" keyTimes="0;0.12;0.88;1" dur="2.2s" begin="${begin}" repeatCount="indefinite"/>
        </circle>`;
      } else if (worst === "warn") {
        beams += `<path d="M ${x1} ${cy} L ${x2} ${cy}" fill="none" stroke="${col}" stroke-width="2" class="ap-beam-dash" opacity="0.78"/>`;
      }
    }

    let arc = "";
    if (tel.tsArc.show && tel.tsArc.label) {
      const col = toneColor(tel.tsArc.sev);
      const soft = toneSoft(tel.tsArc.sev);
      const arcPath = `M ${xs[0]} ${cy - r - 6} C ${xs[0]} 24, ${xs[4]} 24, ${xs[4]} ${cy - r - 6}`;
      arc += `<path d="${arcPath}" fill="none" stroke="${col}" stroke-width="1.7" stroke-dasharray="${tel.tsArc.sev === "ok" ? "5 5" : "4 4"}" opacity="0.62"/>`;
      if (tel.tsArc.sev === "ok") {
        arc += `<circle cx="-20" cy="-20" r="3.5" fill="${col}" opacity="0">
          <animateMotion dur="3.8s" repeatCount="indefinite" path="${arcPath}"/>
          <animate attributeName="opacity" values="0;0.95;0.95;0" keyTimes="0;0.08;0.92;1" dur="3.8s" repeatCount="indefinite"/>
        </circle>`;
      }
      arc += `
        <rect x="358" y="18" width="264" height="26" rx="13" fill="var(--surface)"/>
        <rect x="358" y="18" width="264" height="26" rx="13" fill="${soft}"/>
        <text x="490" y="35" text-anchor="middle" fill="${col}" font-size="11.5" font-weight="600" font-family="var(--font-sans)">${esc(tel.tsArc.label)}</text>
      `;
    }

    let medallions = "";
    nodes.forEach((n, i) => {
      const cx = xs[i];
      const col = toneColor(n.sev);
      const soft = toneSoft(n.sev);
      medallions += `
        <g class="ap-node" data-scroll="${esc(n.section)}" tabindex="0" role="button" aria-label="定位到 ${esc(n.title)}">
          <g class="ap-squircle">
            <rect x="${cx - r}" y="${cy - r}" width="${r * 2}" height="${r * 2}" rx="20" fill="var(--surface)" stroke="${n.sev === "fail" || n.sev === "warn" ? col : "var(--hairline-strong)"}" stroke-width="${n.sev === "fail" || n.sev === "warn" ? "1.6" : "1.1"}"/>
            <rect x="${cx - r + 5}" y="${cy - r + 5}" width="${r * 2 - 10}" height="${r * 2 - 10}" rx="15" fill="${soft}" opacity="0.65"/>
            <g transform="translate(${cx}, ${cy})" style="color:${col}">${NODE_GLYPHS[n.glyph]}</g>
            <circle cx="${cx + r - 6}" cy="${cy - r + 6}" r="5.5" fill="var(--surface)"/>
            <circle cx="${cx + r - 6}" cy="${cy - r + 6}" r="3.6" fill="${col}"/>
          </g>
          <text x="${cx}" y="${cy + r + 24}" text-anchor="middle" fill="var(--text)" font-size="13.5" font-weight="600" font-family="var(--font-display)">${esc(truncateVisual(n.title, 18))}</text>
          <text x="${cx}" y="${cy + r + 44}" text-anchor="middle" fill="var(--text-2)" font-size="11.5" font-family="var(--font-sans)">${esc(truncateVisual(n.sub, 20))}</text>
        </g>`;
    });

    mount.innerHTML = `<svg class="airport-svg" viewBox="0 0 980 212" xmlns="http://www.w3.org/2000/svg">${arc}${beams}${medallions}</svg>`;

    mount.querySelectorAll(".ap-node").forEach((el) => {
      const jump = () => scrollToSection(el.getAttribute("data-scroll"));
      el.addEventListener("click", jump);
      el.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          jump();
        }
      });
    });
  }

  function scrollToSection(checkID) {
    if (!checkID) return;
    const card = document.querySelector(`.group-card[data-check-id="${CSS.escape(checkID)}"]`);
    if (!card) {
      showToast("当前报告中暂无该分项");
      return;
    }
    card.scrollIntoView({ behavior: "smooth", block: "center" });
    card.classList.remove("flash");
    void card.offsetWidth;
    card.classList.add("flash");
  }

  function renderReport(rep) {
    if (!rep) return;
    state.report = rep;
    const sum = computeSummary(rep);
    const worst = worstSev(sum);
    const totalMs = (rep.sections || []).reduce((acc, s) => acc + (s.elapsed_ms || 0), 0);
    const osName = OS_LABELS[rep.os] || rep.os || "";

    const verEl = document.getElementById("meta-version");
    if (verEl) verEl.textContent = rep.version || boot.version || "";

    const envEl = document.getElementById("meta-env");
    if (envEl) {
      const t = formatTimeShort(rep.started_at);
      envEl.textContent = `${osName} ${rep.arch || ""}${t ? ` · ${t}` : ""}`.trim();
    }

    const pillText = document.getElementById("status-pill-text");
    if (pillText) {
      pillText.textContent = state.mode === "live"
        ? (state.redact ? "脱敏保护已开启 · 仅本机运行" : "本机原值视图 · 仅本机运行")
        : (state.redact ? "离线交互报告 · 已脱敏" : "离线交互报告 · 未脱敏");
    }

    const staticPrivacy = document.getElementById("static-privacy-badge");
    if (staticPrivacy) {
      staticPrivacy.className = `privacy-chip static-only ${state.redact ? "redacted" : "raw"}`;
      staticPrivacy.textContent = state.redact ? "已脱敏" : "未脱敏";
    }

    const footerSchema = document.getElementById("footer-schema");
    if (footerSchema) footerSchema.textContent = `${rep.version || ""} · schema v${rep.schema_version || 1}`.trim();

    // Hero copy & aura
    const hero = document.getElementById("hero");
    if (hero) hero.setAttribute("data-worst", worst);

    const titleEl = document.getElementById("verdict-title");
    const descEl = document.getElementById("verdict-desc");
    if (sum.fail > 0) {
      titleEl.textContent = `发现 ${sum.fail} 项连接阻塞`;
      descEl.textContent = `已为你定位到根因，另有 ${sum.warn} 项提醒、${sum.ok} 项正常。按下方步骤处理即可恢复。`;
    } else if (sum.warn > 0) {
      titleEl.textContent = `基础连通可用，有 ${sum.warn} 项提醒`;
      descEl.textContent = `共通过 ${sum.ok} 项核心检测。如果远程桌面偏卡或打洞不顺，可优先核对提醒项。`;
    } else {
      titleEl.textContent = `网络畅通，${sum.ok} 项核心正常`;
      descEl.textContent = `未发现代理抢占路由、校园网阻塞或 UDP 封锁，多设备互联条件良好。`;
    }

    // Apple product-spec inline callout strip
    const specsEl = document.getElementById("hero-specs");
    if (specsEl) {
      const items = [
        { val: String(sum.ok), lbl: "项正常", tone: "tone-ok", filter: "ok" },
      ];
      if (sum.warn > 0) items.push({ val: String(sum.warn), lbl: "项提醒", tone: "tone-warn", filter: "attention" });
      if (sum.fail > 0) items.push({ val: String(sum.fail), lbl: "项阻塞", tone: "tone-fail", filter: "attention" });
      items.push({ val: `${totalMs} ms`, lbl: "体检耗时", tone: "", filter: "all" });

      specsEl.innerHTML = items.map((it, idx) => `
        ${idx > 0 ? `<span class="spec-sep" aria-hidden="true"></span>` : ""}
        <div class="spec-item" data-jump-filter="${it.filter}">
          <span class="spec-val mono ${it.tone}">${esc(it.val)}</span>
          <span class="spec-lbl">${esc(it.lbl)}</span>
        </div>`).join("");

      specsEl.querySelectorAll(".spec-item").forEach((el) => {
        el.addEventListener("click", () => {
          const targetFilter = el.getAttribute("data-jump-filter");
          if (targetFilter) applyFilter(targetFilter);
          const sec = document.querySelector(".details-header");
          if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
        });
      });
    }

    // Apple Watch-style health ring
    const scoredTotal = Math.max(1, sum.ok + sum.warn + sum.fail);
    const ratio = sum.ok / scoredTotal;
    const circumference = 2 * Math.PI * 16;
    const ring = document.getElementById("ring-progress");
    const scoreEl = document.getElementById("health-score");
    const capEl = document.getElementById("health-caption");
    if (ring) {
      ring.style.stroke = toneColor(worst);
      ring.style.strokeDashoffset = String(circumference * (1 - Math.max(0.08, ratio)));
    }
    if (scoreEl) scoreEl.textContent = `${sum.ok} / ${scoredTotal}`;
    if (capEl) capEl.textContent = sum.fail > 0 ? "存在阻塞" : sum.warn > 0 ? "基本可用" : "全部通畅";

    const tel = deriveTelemetry(rep);
    renderSpatialMap(tel);
    renderSections(rep);
  }

  function renderSections(rep) {
    const stack = document.getElementById("sections-stack");
    if (!stack) return;
    const sections = rep.sections || [];
    if (sections.length === 0) {
      stack.innerHTML = `<div class="glass-card empty-card">暂无诊断数据</div>`;
      return;
    }

    let html = "";
    let count = 0;

    for (const sec of sections) {
      const findings = (sec.findings || []).filter((f) => {
        if (state.filter === "attention") return f.severity === "fail" || f.severity === "warn";
        if (state.filter === "ok") return f.severity === "ok";
        return true;
      });
      if (findings.length === 0) continue;
      count += findings.length;

      const rows = findings.map((f) => {
        const sv = SEV_ICON[f.severity] || SEV_ICON.info;
        const fixHTML = Array.isArray(f.fix) && f.fix.length > 0
          ? `<div class="fix-panel">
               <div class="fix-title">建议操作</div>
               <ol class="fix-steps">${f.fix.map((step) => `<li>${renderFixStep(step)}</li>`).join("")}</ol>
             </div>`
          : "";
        const evHTML = Array.isArray(f.evidence) && f.evidence.length > 0
          ? `<div class="ev-wrap ${state.evidenceExpanded ? "open" : ""}">
               <button type="button" class="ev-trigger" aria-expanded="${state.evidenceExpanded}">
                 <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>
                 <span>技术依据（${f.evidence.length} 项）</span>
               </button>
               <div class="ev-body">
                 <div class="ev-inner">
                   <div class="ev-grid mono">
                     ${f.evidence.map((e) => `<div class="ev-row"><span class="ev-k">${esc(e.key)}</span><span class="ev-v">${esc(e.value)}</span></div>`).join("")}
                   </div>
                 </div>
               </div>
             </div>`
          : "";

        return `
          <article class="finding-item">
            <span class="finding-medallion ${sv.tone}" aria-hidden="true">${sv.svg}</span>
            <div class="finding-body">
              <div class="finding-head">
                <div class="finding-title">${esc(f.title)}</div>
                <span class="finding-rule mono">${esc(f.id)}</span>
              </div>
              ${f.detail ? `<p class="finding-detail">${formatInlineCommands(f.detail)}</p>` : ""}
              ${fixHTML}
              ${evHTML}
            </div>
          </article>`;
      }).join("");

      html += `
        <section class="group-card" data-check-id="${esc(sec.check_id)}">
          <header class="group-head">
            <div class="group-head-left">
              <span class="group-title">${esc(sec.title)}</span>
            </div>
            <span class="group-time mono">${sec.elapsed_ms || 0} ms</span>
          </header>
          <div>${rows}</div>
        </section>`;
    }

    if (count === 0) {
      stack.innerHTML = `<div class="glass-card empty-card">当前筛选条件下没有匹配的诊断项，切回「全部」可查看完整结果。</div>`;
      return;
    }

    stack.innerHTML = html;

    // Smooth accordion toggles
    stack.querySelectorAll(".ev-trigger").forEach((btn) => {
      btn.addEventListener("click", () => {
        const wrap = btn.closest(".ev-wrap");
        if (!wrap) return;
        const open = wrap.classList.toggle("open");
        btn.setAttribute("aria-expanded", String(open));
      });
    });

    // Copy buttons
    stack.querySelectorAll("[data-copy]").forEach((el) => {
      el.addEventListener("click", async () => {
        const text = el.getAttribute("data-copy") || "";
        const ok = await copyText(text, "已复制到剪贴板");
        if (ok && el.classList.contains("mac-copy-btn")) {
          const old = el.textContent;
          el.textContent = "已复制";
          setTimeout(() => { el.textContent = old; }, 1600);
        }
      });
    });
  }

  function applyFilter(nextFilter) {
    state.filter = nextFilter || "all";
    const group = document.getElementById("filter-pills");
    if (group) {
      group.querySelectorAll(".seg-opt").forEach((b) => {
        b.classList.toggle("active", b.getAttribute("data-filter") === state.filter);
      });
      syncSegmentedThumb(group);
    }
    if (state.report) renderSections(state.report);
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
    setTimeout(() => scrollToSection(incoming.check_id), 90);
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
      let msg = `请求失败 (${res.status})`;
      try {
        const errData = await res.json();
        if (errData && errData.error) msg = errData.error;
      } catch (_) {}
      throw new Error(msg);
    }
    return res;
  }

  async function runDiagnose() {
    if (state.mode !== "live" || state.busy) return;
    setBusy(true, "正在体检…");
    try {
      const res = await apiPost("/api/diagnose", { redact: state.redact });
      const rep = await res.json();
      renderReport(rep);
      showToast(state.redact ? "体检完成（已脱敏）" : "体检完成（本机原值）");
    } catch (err) {
      showToast(err.message || "体检执行失败");
      if (!state.report) {
        const t = document.getElementById("verdict-title");
        const d = document.getElementById("verdict-desc");
        if (t) t.textContent = "未能完成本次体检";
        if (d) d.textContent = err.message || "请确认本机 tongle 服务正在运行。";
      }
    } finally {
      setBusy(false);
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
      if (errEl) errEl.textContent = "请输入对方设备的局域网 IP 地址。";
      return;
    }
    const portsRaw = (portsInput ? portsInput.value : "").trim();
    const ports = [];
    if (portsRaw) {
      for (const tok of portsRaw.split(/[,\s]+/)) {
        if (!tok) continue;
        const n = Number(tok);
        if (!Number.isInteger(n) || n < 1 || n > 65535) {
          if (errEl) errEl.textContent = `端口「${tok}」无效，请输入 1–65535 的数字，用逗号分隔。`;
          return;
        }
        ports.push(n);
      }
    }

    setBusy(true, "正在探测同网段设备…");
    try {
      const res = await apiPost("/api/peer", { target, ports, redact: state.redact });
      const rep = await res.json();
      mergeSectionReport(rep);
      showToast("设备隔离探测完成");
    } catch (err) {
      if (errEl) errEl.textContent = err.message || "探测失败";
    } finally {
      setBusy(false);
    }
  }

  async function runTSPing() {
    if (state.mode !== "live" || state.busy) return;
    const stEl = document.getElementById("ts-ping-status");
    if (stEl) stEl.textContent = "正在实测打洞与往返延迟…";
    setBusy(true, "正在执行 Tailscale Ping…");
    try {
      const res = await apiPost("/api/tailscale", { ping: true, redact: state.redact });
      const rep = await res.json();
      mergeSectionReport(rep);
      if (stEl) stEl.textContent = `最近实测 ${formatTimeShort(rep.started_at)}`;
      showToast("延迟实测完成");
    } catch (err) {
      if (stEl) stEl.textContent = err.message || "实测失败";
      showToast(err.message || "实测失败");
    } finally {
      setBusy(false);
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
      showToast("已导出离线交互报告");
    } catch (err) {
      showToast(err.message || "导出失败");
    }
  }

  function wireControls() {
    const diagBtn = document.getElementById("btn-diagnose");
    if (diagBtn) diagBtn.addEventListener("click", runDiagnose);

    const exportBtn = document.getElementById("btn-export-html");
    if (exportBtn) exportBtn.addEventListener("click", exportHTML);

    const copyJsonBtn = document.getElementById("btn-copy-json");
    if (copyJsonBtn) {
      copyJsonBtn.addEventListener("click", () => {
        if (!state.report) return;
        copyText(JSON.stringify(state.report, null, 2), state.redact ? "已复制脱敏 JSON" : "已复制 JSON");
      });
    }

    const redactGroup = document.getElementById("redact-toggle");
    if (redactGroup) {
      const sync = () => {
        redactGroup.querySelectorAll(".seg-opt").forEach((b) => {
          b.classList.toggle("active", (b.getAttribute("data-redact") === "true") === state.redact);
        });
        syncSegmentedThumb(redactGroup);
      };
      requestAnimationFrame(sync);
      window.addEventListener("resize", () => syncSegmentedThumb(redactGroup));
      redactGroup.querySelectorAll(".seg-opt").forEach((b) => {
        b.addEventListener("click", () => {
          const next = b.getAttribute("data-redact") === "true";
          if (next === state.redact || state.busy) return;
          state.redact = next;
          sync();
          runDiagnose();
        });
      });
    }

    const filterGroup = document.getElementById("filter-pills");
    if (filterGroup) {
      requestAnimationFrame(() => syncSegmentedThumb(filterGroup));
      window.addEventListener("resize", () => syncSegmentedThumb(filterGroup));
      filterGroup.querySelectorAll(".seg-opt").forEach((pill) => {
        pill.addEventListener("click", () => applyFilter(pill.getAttribute("data-filter") || "all"));
      });
    }

    const evBtn = document.getElementById("btn-toggle-evidence");
    if (evBtn) {
      evBtn.addEventListener("click", () => {
        state.evidenceExpanded = !state.evidenceExpanded;
        evBtn.textContent = state.evidenceExpanded ? "收起技术依据" : "展开技术依据";
        document.querySelectorAll(".ev-wrap").forEach((w) => {
          w.classList.toggle("open", state.evidenceExpanded);
          const btn = w.querySelector(".ev-trigger");
          if (btn) btn.setAttribute("aria-expanded", String(state.evidenceExpanded));
        });
      });
    }

    const peerForm = document.getElementById("peer-form");
    if (peerForm) peerForm.addEventListener("submit", runPeerProbe);

    const tsBtn = document.getElementById("btn-ts-ping");
    if (tsBtn) tsBtn.addEventListener("click", runTSPing);
  }

  initTheme();
  initParallaxAndReveal();
  wireControls();

  if (state.mode === "static" && state.report) {
    renderReport(state.report);
  } else if (state.mode === "live") {
    const verEl = document.getElementById("meta-version");
    if (verEl && boot.version) verEl.textContent = boot.version;
    runDiagnose();
  }
})();
