(() => {
  "use strict";

  const bootEl = document.getElementById("tongle-bootstrap");
  let boot = { mode: "static", redacted: true, report: null };
  try {
    boot = JSON.parse(bootEl ? bootEl.textContent : "{}");
  } catch (e) {
    console.error("无法解析初始化数据：", e);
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
  const SEV_META = {
    ok: { label: "正常", cls: "sev-ok", rank: 0 },
    info: { label: "提示", cls: "sev-info", rank: 1 },
    warn: { label: "提醒", cls: "sev-warn", rank: 2 },
    fail: { label: "问题", cls: "sev-fail", rank: 3 },
    skip: { label: "跳过", cls: "sev-skip", rank: -1 },
  };

  const SECTION_ICONS = {
    netinfo: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>`,
    nat: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
    proxy: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/><line x1="4" y1="4" x2="9" y2="9"/></svg>`,
    tailscale: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="18" r="2.5"/><line x1="8.5" y1="6" x2="15.5" y2="6"/><line x1="6" y1="8.5" x2="6" y2="15.5"/><line x1="18" y1="8.5" x2="18" y2="15.5"/><line x1="8.5" y1="18" x2="15.5" y2="18"/></svg>`,
    peer: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="8" height="7" rx="1.5"/><rect x="14" y="13" width="8" height="7" rx="1.5"/><path d="M10 7.5h4a2 2 0 0 1 2 2V13"/><path d="M14 16.5h-4a2 2 0 0 1-2-2V11"/></svg>`,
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
      if (used + w > maxUnits) {
        return out.replace(/[（(\s·]+$/, "") + "…";
      }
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
      showToast("复制失败，请手动选中复制");
      return false;
    }
  }

  // Theme initialization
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

  function setBusy(on, statusMsg) {
    state.busy = on;
    const rail = document.getElementById("progress-rail");
    if (rail) rail.classList.toggle("active", on);
    ["btn-diagnose", "btn-peer-run", "btn-ts-ping", "btn-export-html"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.disabled = on;
    });
    if (statusMsg) {
      const env = document.getElementById("meta-env");
      if (env) env.textContent = statusMsg;
    }
  }

  function collectAllFindings(rep) {
    const map = {};
    const list = [];
    if (!rep || !Array.isArray(rep.sections)) return { map, list };
    for (const sec of rep.sections) {
      for (const f of sec.findings || []) {
        list.push({ ...f, _section: sec.check_id });
        if (!map[f.id]) map[f.id] = [];
        map[f.id].push(f);
      }
    }
    return { map, list };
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
        if (Object.prototype.hasOwnProperty.call(sum, f.severity)) {
          sum[f.severity]++;
        }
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

  function formatDateTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  // Inline code & YAML code-block formatter for Fix steps
  function renderFixStep(stepText) {
    const raw = String(stepText || "");
    const nl = raw.indexOf("\n");
    if (nl > 0) {
      const lead = raw.slice(0, nl).trim();
      const code = raw.slice(nl + 1).replace(/\s+$/, "");
      const lang = code.trim().startsWith('"') ? "JSON / sing-box" : "YAML / Mihomo";
      return `
        <div>${formatInlineCommands(lead)}</div>
        <div class="code-card">
          <div class="code-card-head mono">
            <span>${esc(lang)}</span>
            <button type="button" class="code-copy-btn" data-copy="${esc(code)}">复制配置</button>
          </div>
          <pre><code>${esc(code)}</code></pre>
        </div>`;
    }
    return `<div>${formatInlineCommands(raw)}</div>`;
  }

  function formatInlineCommands(text) {
    const escaped = esc(text);
    return escaped.replace(/`([^`]+)`/g, (_, inner) => {
      return `<code class="inline-cmd" title="点击复制" data-copy="${inner}">${inner}</code>`;
    });
  }

  // Derive 5-station telemetry model for SVG schematic + KPI strip
  function deriveTelemetry(rep) {
    const { map } = collectAllFindings(rep);
    const osName = OS_LABELS[rep.os] || rep.os || "—";

    // 1. Device & uplink
    let uplinkSev = "info";
    let uplinkVal = "未知出口";
    let uplinkSub = `${osName} ${rep.arch || ""}`.trim();
    let v6Pill = "IPv6 未检";
    let v6Sev = "info";

    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      uplinkSev = "fail";
      uplinkVal = "未连接网络";
      uplinkSub = map["netinfo.offline"] ? "无活跃物理网卡" : "无默认路由";
    } else if (map["netinfo.online"]) {
      uplinkSev = "ok";
      const f = map["netinfo.online"][0];
      const titleMatch = (f.title || "").match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/);
      if (titleMatch) {
        uplinkVal = titleMatch[1];
        uplinkSub = `网关 ${titleMatch[2]}`;
      } else {
        const defEv = findEvidence(f, "default_route");
        const m = defEv.match(/dev\s+(.+?)(?:\s+metric|$)/);
        uplinkVal = m ? m[1] : f.title.replace(/^已联网：出口网卡\s*/, "").split("，")[0];
        const gwM = defEv.match(/via\s+(\S+)/);
        uplinkSub = gwM ? `网关 ${gwM[1]}` : `${osName} ${rep.arch || ""}`;
      }
    } else if (map["netinfo.gateway_error"]) {
      uplinkSev = "warn";
      uplinkVal = "路由读取异常";
      uplinkSub = `${osName} ${rep.arch || ""}`.trim();
    }

    if (map["netinfo.ipv6_public"]) {
      v6Pill = "IPv6 连通";
      v6Sev = "ok";
    } else if (map["netinfo.ipv6_unreachable"]) {
      v6Pill = "IPv6 异常";
      v6Sev = "warn";
    } else if (map["netinfo.ipv6_none"]) {
      v6Pill = "仅 IPv4";
      v6Sev = "info";
    }

    // 2. Gateway / L2 isolation
    let gwSev = uplinkSev === "fail" ? "fail" : "ok";
    let gwTitle = uplinkSev === "fail" ? "无网关" : "校园网关";
    let gwSub = uplinkSev === "fail" ? "请先接入校园网" : "未测二层隔离";
    let gwSection = "netinfo";

    if (map["peer.proxy_arp"]) {
      const f = map["peer.proxy_arp"][0];
      gwSev = f.severity;
      gwTitle = f.severity === "fail" ? "Proxy ARP 隔离" : "ARP代答·三层通";
      gwSub = f.severity === "fail" ? "二层局域网受阻" : "部分端口可达";
      gwSection = "peer";
    } else if (map["peer.l2_ok"]) {
      gwSev = "ok";
      gwTitle = "二层局域网互通";
      gwSub = map["peer.port_open"] ? "端口开放可直连" : map["peer.port_filtered"] ? "注意对方防火墙" : "可直达对端 MAC";
      gwSection = "peer";
    } else if (map["peer.arp_incomplete"]) {
      gwSev = "fail";
      gwTitle = "ARP 无回应";
      gwSub = "对端离线或被隔离";
      gwSection = "peer";
    } else if (map["peer.route_via_tunnel"]) {
      gwSev = "warn";
      gwTitle = "局域网被代理劫持";
      gwSub = "请开启绕过局域网";
      gwSection = "peer";
    } else if (map["netinfo.cgnat_conflict"]) {
      gwSev = "warn";
      gwTitle = "100.64 网段冲突";
      gwSub = "与 Tailscale 重叠";
    } else if (map["netinfo.multi_uplink"]) {
      gwSev = "info";
      gwTitle = "多网卡并存";
      gwSub = "注意默认路由优先级";
    }

    // 3. Proxy TUN layer
    let proxySev = "ok";
    let proxyTitle = "无代理 TUN";
    let proxySub = "流量直出物理网卡";
    let tsArcSev = "ok";
    let tsArcLabel = "";

    if (map["proxy.ts_route_hijacked"]) {
      proxySev = "fail";
      proxyTitle = "代理劫持虚拟网";
      proxySub = "100.64/10 被 TUN 抢走";
      tsArcSev = "fail";
      tsArcLabel = "100.64/10 被代理 TUN 劫持";
    } else if (map["proxy.lan_captured"] || map["proxy.magicdns_fakeip"]) {
      proxySev = "warn";
      proxyTitle = map["proxy.magicdns_fakeip"] ? "MagicDNS Fake-IP" : "局域网被代理接管";
      proxySub = map["proxy.magicdns_fakeip"] ? "需加 +.ts.net 白名单" : "建议绕过局域网";
    } else if (map["proxy.endpoint_via_tun"]) {
      const f = map["proxy.endpoint_via_tun"][0];
      proxySev = f.severity;
      proxyTitle = f.severity === "warn" ? "打洞出口走 TUN" : "TUN 拆分路由";
      proxySub = f.severity === "warn" ? "默认路由指向代理" : "已安全绕过或直连";
    } else if (map["proxy.tun_detected"]) {
      const f = map["proxy.tun_detected"][0];
      const tunName = f.title.replace(/^检测到开启了代理 TUN 网卡：/, "");
      proxySev = "ok";
      proxyTitle = `TUN: ${truncateVisual(tunName, 14)}`;
      proxySub = map["proxy.ts_route_ok"] ? "100.64/10 正常分流" : "已识别代理虚拟网卡";
    } else if (!map["proxy.no_tun"] && !map["proxy.ts_route_ok"]) {
      proxySev = "skip";
      proxyTitle = "未检测代理";
      proxySub = "—";
    }

    if (map["proxy.ts_route_ok"] && tsArcSev !== "fail") {
      tsArcSev = "ok";
      tsArcLabel = "Tailscale 100.64/10 虚拟通道正常直通";
    }

    // 4. NAT / UDP traversal
    let natSev = "skip";
    let natTitle = "未检测 NAT";
    let natSub = "—";
    if (map["nat.no_nat"]) {
      natSev = "ok";
      natTitle = "公网 IPv4 无 NAT";
      natSub = "直连条件极佳";
    } else if (map["nat.easy"]) {
      natSev = "ok";
      natTitle = "NAT 容易打洞";
      const ev = (map["nat.easy"][0].evidence || [])[0];
      natSub = ev ? ev.value : "映射端口稳定一致";
    } else if (map["nat.hard"]) {
      natSev = "warn";
      natTitle = "对称型 NAT";
      natSub = "较难打洞，易走中继";
    } else if (map["nat.udp_blocked"]) {
      natSev = "fail";
      natTitle = "UDP 出站被封";
      natSub = "无法 P2P 打洞";
    } else if (map["nat.via_proxy"]) {
      natSev = "warn";
      natTitle = "代理 TUN 跳过";
      natSub = "关 TUN 后测真实 NAT";
    } else if (map["nat.single_server"]) {
      natSev = "info";
      natTitle = "UDP 畅通（单样本）";
      natSub = "仅 1 台 STUN 响应";
    } else if (map["nat.dns_failed"]) {
      natSev = "warn";
      natTitle = "STUN 域名失败";
      natSub = "无法解析探测服务器";
    }

    // 5. Tailscale mesh peers
    let tsSev = "skip";
    let tsTitle = "未启用 Tailscale";
    let tsSub = "可安装用于跨隔离直连";
    const directList = map["tailscale.peer_direct"] || [];
    const relayList = (map["tailscale.peer_relay"] || []).concat(map["tailscale.peer_relay_lan"] || []);
    const hasTS = Boolean(map["tailscale.self"]);

    if (map["tailscale.not_installed"]) {
      tsSev = "skip";
      tsTitle = "未安装 Tailscale";
      tsSub = "未使用组网工具";
    } else if (map["tailscale.not_running"]) {
      tsSev = "warn";
      tsTitle = "Tailscale 未运行";
      tsSub = "请打开或登录客户端";
    } else if (hasTS) {
      if (relayList.length > 0) {
        tsSev = "warn";
        tsTitle = `${directList.length} 直连 · ${relayList.length} 中继`;
        tsSub = map["tailscale.peer_relay_lan"] ? "同校园网绕中继" : "部分设备走 DERP";
      } else if (directList.length > 0) {
        tsSev = "ok";
        const rtt = findEvidence(directList[0], "rtt_ms");
        tsTitle = `${directList.length} 台在线直连`;
        tsSub = rtt ? `实测延迟 ${rtt} ms` : "P2P 直连畅通";
      } else if (map["tailscale.health"]) {
        tsSev = "warn";
        tsTitle = "客户端存在告警";
        tsSub = "请查看健康提示";
      } else if (map["tailscale.peer_idle"]) {
        tsSev = "info";
        tsTitle = "在线设备空闲";
        tsSub = "可点「逐台 Ping」实测";
      } else {
        tsSev = "info";
        tsTitle = "暂无在线对端";
        tsSub = map["tailscale.peer_offline"] ? "其余设备当前离线" : "等待其他设备登录";
      }
    }

    return {
      uplink: { sev: uplinkSev, title: uplinkVal, sub: uplinkSub, v6Pill, v6Sev, section: "netinfo" },
      gw: { sev: gwSev, title: gwTitle, sub: gwSub, section: gwSection },
      proxy: { sev: proxySev, title: proxyTitle, sub: proxySub, section: "proxy" },
      nat: { sev: natSev, title: natTitle, sub: natSub, section: "nat" },
      ts: { sev: tsSev, title: tsTitle, sub: tsSub, section: "tailscale" },
      tsArc: { show: hasTS || Boolean(map["proxy.ts_route_hijacked"]) || Boolean(map["proxy.ts_route_ok"]), sev: tsArcSev, label: tsArcLabel },
    };
  }

  function sevColorVar(sev) {
    switch (sev) {
      case "ok": return "var(--ok)";
      case "warn": return "var(--warn)";
      case "fail": return "var(--fail)";
      case "info": return "var(--info)";
      default: return "var(--skip)";
    }
  }

  function sevBgVar(sev) {
    switch (sev) {
      case "ok": return "var(--ok-bg)";
      case "warn": return "var(--warn-bg)";
      case "fail": return "var(--fail-bg)";
      case "info": return "var(--info-bg)";
      default: return "var(--skip-bg)";
    }
  }

  function renderTopology(tel) {
    const mount = document.getElementById("topology-mount");
    if (!mount) return;

    const nodes = [
      { key: "DEVICE", badge: tel.uplink.v6Pill, badgeSev: tel.uplink.v6Sev, ...tel.uplink },
      { key: "GATEWAY · L2", badge: tel.gw.sev === "fail" ? "被隔离" : tel.gw.sev === "ok" ? "正常" : "注意", badgeSev: tel.gw.sev, ...tel.gw },
      { key: "PROXY TUN", badge: tel.proxy.sev === "fail" ? "劫持" : tel.proxy.sev === "warn" ? "提醒" : tel.proxy.sev === "ok" ? "正常" : "跳过", badgeSev: tel.proxy.sev, ...tel.proxy },
      { key: "NAT · UDP", badge: tel.nat.sev === "ok" ? "可打洞" : tel.nat.sev === "fail" ? "受阻" : tel.nat.sev === "warn" ? "受限" : "跳过", badgeSev: tel.nat.sev, ...tel.nat },
      { key: "TAILSCALE", badge: tel.ts.sev === "ok" ? "直连" : tel.ts.sev === "warn" ? "需关注" : tel.ts.sev === "info" ? "在线" : "未启用", badgeSev: tel.ts.sev, ...tel.ts },
    ];

    const cardW = 176;
    const cardH = 114;
    const startX = 20;
    const gap = 40;
    const cardY = 74;
    const midY = cardY + cardH / 2;

    let linksSVG = "";
    for (let i = 0; i < nodes.length - 1; i++) {
      const x1 = startX + i * (cardW + gap) + cardW;
      const x2 = x1 + gap;
      const worst = (nodes[i].sev === "fail" || nodes[i + 1].sev === "fail") ? "fail"
        : (nodes[i].sev === "warn" || nodes[i + 1].sev === "warn") ? "warn"
        : (nodes[i].sev === "skip" || nodes[i + 1].sev === "skip") ? "skip" : "ok";
      const col = sevColorVar(worst);
      const animCls = worst === "ok" || worst === "info" ? "topo-flow" : "";
      linksSVG += `<line x1="${x1}" y1="${midY}" x2="${x2}" y2="${midY}" stroke="${col}" stroke-width="2" ${animCls ? `class="${animCls}"` : `stroke-dasharray="${worst === "skip" ? "3 4" : "5 4"}"`} opacity="${worst === "skip" ? "0.45" : "0.85"}"/>`;
      if (worst === "fail") {
        const cx = (x1 + x2) / 2;
        linksSVG += `<circle cx="${cx}" cy="${midY}" r="7" fill="var(--surface)" stroke="var(--fail)" stroke-width="1.6"/>
          <path d="M${cx - 2.6} ${midY - 2.6} L${cx + 2.6} ${midY + 2.6} M${cx + 2.6} ${midY - 2.6} L${cx - 2.6} ${midY + 2.6}" stroke="var(--fail)" stroke-width="1.6" stroke-linecap="round"/>`;
      } else {
        linksSVG += `<polygon points="${x2 - 1},${midY} ${x2 - 7},${midY - 4} ${x2 - 7},${midY + 4}" fill="${col}" opacity="${worst === "skip" ? "0.45" : "0.9"}"/>`;
      }
    }

    let arcSVG = "";
    if (tel.tsArc.show && tel.tsArc.label) {
      const ax1 = startX + cardW / 2;
      const ax2 = startX + 4 * (cardW + gap) + cardW / 2;
      const acol = sevColorVar(tel.tsArc.sev);
      const abg = sevBgVar(tel.tsArc.sev);
      const midX = (ax1 + ax2) / 2;
      arcSVG = `
        <path d="M ${ax1} ${cardY} C ${ax1} 18, ${ax2} 18, ${ax2} ${cardY}" fill="none" stroke="${acol}" stroke-width="1.7" class="${tel.tsArc.sev === "ok" ? "topo-flow" : ""}" stroke-dasharray="5 5" opacity="0.82"/>
        <rect x="${midX - 134}" y="12" width="268" height="24" rx="12" fill="var(--surface)" stroke="${acol}" stroke-width="1.1"/>
        <rect x="${midX - 134}" y="12" width="268" height="24" rx="12" fill="${abg}"/>
        <text x="${midX}" y="28" text-anchor="middle" fill="${acol}" font-size="11.5" font-weight="600" font-family="var(--font-sans)">${esc(tel.tsArc.label)}</text>
      `;
    }

    let nodesSVG = "";
    nodes.forEach((n, idx) => {
      const x = startX + idx * (cardW + gap);
      const col = sevColorVar(n.sev);
      const bCol = sevColorVar(n.badgeSev);
      const bBg = sevBgVar(n.badgeSev);
      const pillText = truncateVisual(n.badge, 12);
      const pillUnits = Array.from(pillText).reduce((acc, ch) => acc + visualUnits(ch), 0);
      const pillW = Math.min(84, Math.max(46, pillUnits * 5.8 + 18));
      nodesSVG += `
        <g class="topo-node" data-scroll="${esc(n.section)}" tabindex="0" role="button" aria-label="定位到 ${esc(n.title)}">
          <rect class="topo-card-rect" x="${x}" y="${cardY}" width="${cardW}" height="${cardH}" rx="12" fill="var(--surface)" stroke="${n.sev === "fail" || n.sev === "warn" ? col : "var(--border-strong)"}" stroke-width="${n.sev === "fail" || n.sev === "warn" ? "1.5" : "1.1"}"/>
          <rect x="${x + 1}" y="${cardY + 1}" width="${cardW - 2}" height="4" rx="2" fill="${col}" opacity="0.9"/>
          <text x="${x + 14}" y="${cardY + 25}" fill="var(--text-muted)" font-size="9.5" font-weight="600" letter-spacing="0.08em" font-family="var(--font-mono)">${esc(n.key)}</text>
          <rect x="${x + cardW - pillW - 12}" y="${cardY + 13}" width="${pillW}" height="18" rx="9" fill="${bBg}"/>
          <text x="${x + cardW - pillW / 2 - 12}" y="${cardY + 25.5}" text-anchor="middle" fill="${bCol}" font-size="10" font-weight="650" font-family="var(--font-sans)">${esc(pillText)}</text>
          <text x="${x + 14}" y="${cardY + 62}" fill="var(--text)" font-size="13.5" font-weight="700" font-family="var(--font-display)">${esc(truncateVisual(n.title, 19))}</text>
          <text x="${x + 14}" y="${cardY + 86}" fill="var(--text-secondary)" font-size="11.5" font-family="var(--font-sans)">${esc(truncateVisual(n.sub, 22))}</text>
          <circle cx="${x + 18}" cy="${cardY + cardH - 12}" r="3.5" fill="${col}"/>
          <text x="${x + 27}" y="${cardY + cardH - 8.5}" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">${esc(n.section)}</text>
        </g>`;
    });

    mount.innerHTML = `<svg class="topo-svg" viewBox="0 0 1080 206" xmlns="http://www.w3.org/2000/svg">${arcSVG}${linksSVG}${nodesSVG}</svg>`;

    mount.querySelectorAll(".topo-node").forEach((el) => {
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
    const card = document.querySelector(`.section-card[data-check-id="${CSS.escape(checkID)}"]`);
    if (!card) {
      showToast(`当前报告中暂无「${checkID}」分项`);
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
    const total = sum.ok + sum.info + sum.warn + sum.fail + sum.skip;

    // Header meta
    const verEl = document.getElementById("meta-version");
    if (verEl) verEl.textContent = rep.version || boot.version || "v0.1";
    const osName = OS_LABELS[rep.os] || rep.os || "";
    const totalMs = (rep.sections || []).reduce((acc, s) => acc + (s.elapsed_ms || 0), 0);
    const envEl = document.getElementById("meta-env");
    if (envEl) {
      envEl.textContent = `${osName} ${rep.arch || ""} · ${rep.command || "diagnose"} · ${state.redact ? "已脱敏" : "原值视图"}`;
    }
    const modeText = document.getElementById("mode-badge-text");
    if (modeText) {
      modeText.textContent = state.mode === "live" ? "仅本机回环 · 零遥测" : "离线单文件报告";
    }
    const staticPrivacy = document.getElementById("static-privacy-badge");
    if (staticPrivacy) {
      staticPrivacy.className = `static-privacy-badge static-only ${state.redact ? "redacted" : "raw"}`;
      staticPrivacy.textContent = state.redact ? "已脱敏 · 可安全分享" : "未脱敏 · 仅限本机查看";
    }
    const schemaEl = document.getElementById("footer-schema");
    if (schemaEl) schemaEl.textContent = `schema v${rep.schema_version || 1} · ${rep.version || ""}`;

    // Hero verdict
    const heroCard = document.getElementById("hero-card");
    if (heroCard) heroCard.setAttribute("data-worst", worst);

    const timeEl = document.getElementById("hero-time");
    if (timeEl) timeEl.textContent = `${formatDateTime(rep.started_at)} · 累计耗时 ${totalMs} ms`;

    const titleEl = document.getElementById("verdict-title");
    const descEl = document.getElementById("verdict-desc");
    if (sum.fail > 0) {
      titleEl.textContent = `发现 ${sum.fail} 项关键阻塞问题，已定位到具体原因`;
      descEl.textContent = `另有 ${sum.warn} 项提醒、${sum.ok} 项正常。建议先查看下方标红卡片里的「怎么办」步骤。`;
    } else if (sum.warn > 0) {
      titleEl.textContent = `基础连通可用，但有 ${sum.warn} 项提醒建议排查`;
      descEl.textContent = `共检测通过 ${sum.ok} 项正常指标。若远程桌面延迟偏高或打洞困难，请按提醒项逐条核对。`;
    } else {
      titleEl.textContent = `网络状态通畅，${sum.ok} 项核心检测全部正常`;
      descEl.textContent = `未发现明显的代理劫持、隔离阻塞或 UDP 封锁问题，多设备互联条件良好。`;
    }

    // Stacked bar & counts
    const barEl = document.getElementById("summary-bar");
    const countsEl = document.getElementById("summary-counts");
    if (barEl && countsEl) {
      const segs = [
        ["ok", sum.ok, "正常"],
        ["info", sum.info, "提示"],
        ["warn", sum.warn, "提醒"],
        ["fail", sum.fail, "问题"],
        ["skip", sum.skip, "跳过"],
      ];
      barEl.innerHTML = segs
        .filter(([, n]) => n > 0)
        .map(([k, n]) => `<span class="bar-seg ${k}" style="width:${(n / Math.max(1, total)) * 100}%"></span>`)
        .join("");
      countsEl.innerHTML = segs
        .filter(([, n]) => n > 0)
        .map(([k, n, lbl]) => `<span class="count-chip"><i class="dot dot-${k}"></i><strong>${n}</strong> ${lbl}</span>`)
        .join("");
    }

    // KPI tiles + SVG topology
    const tel = deriveTelemetry(rep);
    const kpiGrid = document.getElementById("kpi-grid");
    if (kpiGrid) {
      const kpis = [
        { label: "出口网卡与 IPv6", val: tel.uplink.title, sub: `${tel.uplink.sub} · ${tel.uplink.v6Pill}`, sev: tel.uplink.sev, target: "netinfo" },
        { label: "NAT 与打洞能力", val: tel.nat.title, sub: tel.nat.sub, sev: tel.nat.sev, target: "nat" },
        { label: "代理分流状态", val: tel.proxy.title, sub: tel.proxy.sub, sev: tel.proxy.sev, target: "proxy" },
        { label: "组网与设备互通", val: tel.gw.section === "peer" ? tel.gw.title : tel.ts.title, sub: tel.gw.section === "peer" ? tel.gw.sub : tel.ts.sub, sev: tel.gw.section === "peer" ? tel.gw.sev : tel.ts.sev, target: tel.gw.section === "peer" ? "peer" : "tailscale" },
      ];
      kpiGrid.innerHTML = kpis.map((k) => `
        <div class="kpi-tile" data-scroll="${esc(k.target)}">
          <div class="kpi-head">
            <span class="kpi-label">${esc(k.label)}</span>
            <i class="dot dot-${esc(k.sev)}"></i>
          </div>
          <div class="kpi-value" title="${esc(k.val)}">${esc(k.val)}</div>
          <div class="kpi-sub mono" title="${esc(k.sub)}">${esc(k.sub)}</div>
        </div>`).join("");
      kpiGrid.querySelectorAll(".kpi-tile").forEach((el) => {
        el.addEventListener("click", () => scrollToSection(el.getAttribute("data-scroll")));
      });
    }

    renderTopology(tel);
    renderSections(rep);
  }

  function renderSections(rep) {
    const stack = document.getElementById("sections-stack");
    if (!stack) return;
    const sections = rep.sections || [];
    if (sections.length === 0) {
      stack.innerHTML = `<div class="panel empty-state">暂无诊断数据</div>`;
      return;
    }

    let html = "";
    let shownFindings = 0;

    for (const sec of sections) {
      const findings = (sec.findings || []).filter((f) => {
        if (state.filter === "attention") return f.severity === "fail" || f.severity === "warn";
        if (state.filter === "ok") return f.severity === "ok";
        return true;
      });
      if (findings.length === 0) continue;
      shownFindings += findings.length;

      const icon = SECTION_ICONS[sec.check_id] || SECTION_ICONS.netinfo;
      const rowsHTML = findings.map((f) => {
        const meta = SEV_META[f.severity] || SEV_META.info;
        const fixHTML = Array.isArray(f.fix) && f.fix.length > 0
          ? `<div class="fix-box">
               <div class="fix-label">怎么办</div>
               <ol class="fix-list">${f.fix.map((step) => `<li>${renderFixStep(step)}</li>`).join("")}</ol>
             </div>`
          : "";
        const evHTML = Array.isArray(f.evidence) && f.evidence.length > 0
          ? `<details class="evidence-details" ${state.evidenceExpanded ? "open" : ""}>
               <summary class="mono">查看技术依据（${f.evidence.length} 项）</summary>
               <table class="evidence-table mono">
                 <tbody>${f.evidence.map((e) => `<tr><td class="ev-key">${esc(e.key)}</td><td class="ev-val">${esc(e.value)}</td></tr>`).join("")}</tbody>
               </table>
             </details>`
          : "";

        return `
          <article class="finding-row" data-sev="${esc(f.severity)}">
            <div class="finding-top">
              <div class="finding-title-wrap">
                <span class="sev-badge ${meta.cls}">${meta.label}</span>
                <div class="finding-title">${esc(f.title)}</div>
              </div>
              <span class="rule-id mono">${esc(f.id)}</span>
            </div>
            ${f.detail ? `<p class="finding-detail">${formatInlineCommands(f.detail)}</p>` : ""}
            ${fixHTML}
            ${evHTML}
          </article>`;
      }).join("");

      html += `
        <section class="section-card" data-check-id="${esc(sec.check_id)}">
          <header class="section-head">
            <div class="section-head-left">
              <span class="section-icon" aria-hidden="true">${icon}</span>
              <span class="section-title">${esc(sec.title)}</span>
              <span class="section-id mono">${esc(sec.check_id)}</span>
            </div>
            <span class="section-elapsed mono">${sec.elapsed_ms || 0} ms</span>
          </header>
          <div class="findings-list">${rowsHTML}</div>
        </section>`;
    }

    if (shownFindings === 0) {
      stack.innerHTML = `<div class="panel empty-state">当前筛选条件下没有匹配的结论，可切换回「全部」查看完整体检项。</div>`;
      return;
    }

    stack.innerHTML = html;

    // Bind copy buttons & inline command copy
    stack.querySelectorAll("[data-copy]").forEach((el) => {
      el.addEventListener("click", async () => {
        const text = el.getAttribute("data-copy") || "";
        const ok = await copyText(text, "已复制到剪贴板");
        if (ok && el.classList.contains("code-copy-btn")) {
          const old = el.textContent;
          el.textContent = "已复制 ✓";
          setTimeout(() => { el.textContent = old; }, 1600);
        }
      });
    });
  }

  // Merge a single-section report (peer / tailscale --ping) into current live report
  function mergeSectionReport(singleRep) {
    if (!singleRep || !Array.isArray(singleRep.sections) || singleRep.sections.length === 0) return;
    if (!state.report || !Array.isArray(state.report.sections)) {
      renderReport(singleRep);
      return;
    }
    const incoming = singleRep.sections[0];
    const nextSections = state.report.sections.slice();
    const idx = nextSections.findIndex((s) => s.check_id === incoming.check_id);
    if (idx >= 0) {
      nextSections[idx] = incoming;
    } else {
      nextSections.push(incoming);
    }
    const merged = {
      ...state.report,
      started_at: singleRep.started_at || state.report.started_at,
      sections: nextSections,
    };
    merged.summary = computeSummary(merged);
    renderReport(merged);
    setTimeout(() => scrollToSection(incoming.check_id), 80);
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
    setBusy(true, "正在体检网卡、IPv6、NAT、代理与 Tailscale…");
    try {
      const res = await apiPost("/api/diagnose", { redact: state.redact });
      const rep = await res.json();
      renderReport(rep);
      showToast(state.redact ? "体检完成（已脱敏）" : "体检完成（本机原值）");
    } catch (err) {
      showToast(err.message || "体检执行失败");
      const titleEl = document.getElementById("verdict-title");
      const descEl = document.getElementById("verdict-desc");
      if (titleEl && !state.report) titleEl.textContent = "体检请求未能完成";
      if (descEl && !state.report) descEl.textContent = err.message || "请检查本地服务是否仍在运行。";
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

    setBusy(true, `正在探测同网段设备隔离状态…`);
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
    if (stEl) stEl.textContent = "正在逐台 Ping 实测打洞与延迟…";
    setBusy(true, "正在执行 Tailscale --ping 实测…");
    try {
      const res = await apiPost("/api/tailscale", { ping: true, redact: state.redact });
      const rep = await res.json();
      mergeSectionReport(rep);
      if (stEl) stEl.textContent = `最近实测：${formatDateTime(rep.started_at)}`;
      showToast("Tailscale 延迟实测完成");
    } catch (err) {
      if (stEl) stEl.textContent = err.message || "实测失败";
      showToast(err.message || "Tailscale 实测失败");
    } finally {
      setBusy(false);
    }
  }

  async function exportHTML() {
    if (state.mode !== "live" || !state.report || state.busy) return;
    try {
      const res = await apiPost("/api/export-html", {
        report: state.report,
        redacted: state.redact,
      });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.redact ? "tongle-report-redacted.html" : "tongle-report.html";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("已导出离线交互式 HTML 报告");
    } catch (err) {
      showToast(err.message || "导出 HTML 失败");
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
        copyText(JSON.stringify(state.report, null, 2), state.redact ? "已复制脱敏 JSON" : "已复制 JSON 报告");
      });
    }

    const redactGroup = document.getElementById("redact-toggle");
    if (redactGroup) {
      const syncRedactUI = () => {
        redactGroup.querySelectorAll(".seg-btn").forEach((b) => {
          const val = b.getAttribute("data-redact") === "true";
          b.classList.toggle("active", val === state.redact);
        });
      };
      syncRedactUI();
      redactGroup.querySelectorAll(".seg-btn").forEach((b) => {
        b.addEventListener("click", () => {
          const next = b.getAttribute("data-redact") === "true";
          if (next === state.redact || state.busy) return;
          state.redact = next;
          syncRedactUI();
          runDiagnose();
        });
      });
    }

    const filterGroup = document.getElementById("filter-pills");
    if (filterGroup) {
      filterGroup.querySelectorAll(".filter-pill").forEach((pill) => {
        pill.addEventListener("click", () => {
          state.filter = pill.getAttribute("data-filter") || "all";
          filterGroup.querySelectorAll(".filter-pill").forEach((p) => p.classList.toggle("active", p === pill));
          if (state.report) renderSections(state.report);
        });
      });
    }

    const evBtn = document.getElementById("btn-toggle-evidence");
    if (evBtn) {
      evBtn.addEventListener("click", () => {
        state.evidenceExpanded = !state.evidenceExpanded;
        evBtn.textContent = state.evidenceExpanded ? "收起全部依据" : "展开全部依据";
        document.querySelectorAll(".evidence-details").forEach((d) => {
          d.open = state.evidenceExpanded;
        });
      });
    }

    const peerForm = document.getElementById("peer-form");
    if (peerForm) peerForm.addEventListener("submit", runPeerProbe);

    const tsBtn = document.getElementById("btn-ts-ping");
    if (tsBtn) tsBtn.addEventListener("click", runTSPing);
  }

  initTheme();
  wireControls();

  if (state.mode === "static" && state.report) {
    renderReport(state.report);
  } else if (state.mode === "live") {
    const verEl = document.getElementById("meta-version");
    if (verEl && boot.version) verEl.textContent = boot.version;
    runDiagnose();
  }
})();
