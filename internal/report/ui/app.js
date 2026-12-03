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
    telemetry: null,
    selectedIdx: -1,
    hoverIdx: -1,
    pointer: { x: -999, y: -999, active: false },
    filter: "all",
    evidenceExpanded: false,
    busy: false,
  };

  document.body.setAttribute("data-mode", state.mode);

  const OS_LABELS = { darwin: "macOS", windows: "Windows", linux: "Linux" };
  const MARKS = {
    ok: { ch: "■", cls: "mark-ok" },
    info: { ch: "◆", cls: "mark-info" },
    warn: { ch: "▲", cls: "mark-warn" },
    fail: { ch: "✕", cls: "mark-fail" },
    skip: { ch: "–", cls: "mark-skip" },
  };

  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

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
      showToast(label || "已复制");
      return true;
    } catch (_) {
      showToast("复制失败，请手动复制");
      return false;
    }
  }

  // Theme management + live canvas palette sync
  let palette = {};
  function refreshPalette() {
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    palette = dark
      ? {
          bg: "#101113",
          grid: "rgba(236, 233, 226, 0.06)",
          rule: "rgba(236, 233, 226, 0.16)",
          ink: "#ECE9E2",
          muted: "#6E6B64",
          klein: "#3D7BFF",
          pass: "#28C77A",
          caution: "#F59E0B",
          fault: "#F85149",
          skip: "#5A5D64",
        }
      : {
          bg: "#ECE8DF",
          grid: "rgba(20, 20, 19, 0.055)",
          rule: "rgba(20, 20, 19, 0.16)",
          ink: "#141413",
          muted: "#858178",
          klein: "#0047FF",
          pass: "#0B7A4B",
          caution: "#C45500",
          fault: "#D61F19",
          skip: "#8C887E",
        };
    const btn = document.getElementById("btn-theme");
    if (btn) btn.textContent = dark ? "亮底" : "暗底";
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem("tongle-theme"); } catch (_) {}
    if (saved === "dark" || saved === "light") {
      document.documentElement.setAttribute("data-theme", saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      document.documentElement.setAttribute("data-theme", "dark");
    }
    refreshPalette();

    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
        const next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try { localStorage.setItem("tongle-theme", next); } catch (_) {}
        refreshPalette();
      });
    }
  }

  function setBusy(on, statusMsg) {
    state.busy = on;
    ["btn-diagnose", "btn-peer-run", "btn-ts-ping", "btn-export-html"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.disabled = on;
    });
    const diagBtn = document.getElementById("btn-diagnose");
    if (diagBtn) diagBtn.textContent = on ? "采样中…" : "重测一遍";
    if (statusMsg) {
      const env = document.getElementById("meta-env");
      if (env) env.textContent = statusMsg;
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
      const lang = code.trim().startsWith('"') ? "sing-box 配置" : "Clash / Mihomo 配置";
      return `
        <div>${formatInlineCommands(lead)}</div>
        <div class="code-block">
          <div class="code-bar mono">
            <span>${esc(lang)}</span>
            <button type="button" class="code-copy" data-copy="${esc(code)}">复制配置</button>
          </div>
          <pre><code>${esc(code)}</code></pre>
        </div>`;
    }
    return `<div>${formatInlineCommands(raw)}</div>`;
  }

  // Build conversational human headline + 5-station signal model
  function deriveModel(rep) {
    const map = collectAllFindings(rep);
    const sum = computeSummary(rep);
    const osName = OS_LABELS[rep.os] || rep.os || "";

    // Human headline grounded in exact bottleneck
    let headline = "通了。";
    let lead = "网卡、路由和组网通道都没发现打架或拦截，多设备可以直接互联。";

    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      headline = "还没连上网。";
      lead = "系统里没有可用的外网出口，请先连好校园 Wi-Fi 或插好网线并完成认证。";
    } else if (map["proxy.ts_route_hijacked"]) {
      headline = "代理把组网流量抢走了。";
      lead = "发往 Tailscale 虚拟网的包正掉进代理 TUN 网卡里。把下面那段排除配置粘进代理软件就能通。";
    } else if (map["peer.proxy_arp"] && map["peer.proxy_arp"][0].severity === "fail") {
      headline = "同网段被学校网关拦了。";
      lead = "校园网开启了网关 ARP 代答（设备隔离），局域网没法直接互连，请改走 Tailscale 组网地址。";
    } else if (map["nat.udp_blocked"]) {
      headline = "学校封了 UDP 出站。";
      lead = "P2P 打洞包发不出去，设备之间只能走中继转发；如果宿舍有线网有 IPv6，插网线会快很多。";
    } else if (sum.fail > 0) {
      headline = `卡住了，有 ${sum.fail} 处阻塞。`;
      lead = "已经定位到具体卡在哪一跳，照着下面标红条目的步骤改就行。";
    } else if (map["nat.via_proxy"] && sum.warn === 1) {
      headline = "能连，但代理开着。";
      lead = "外网探测包正经过代理 TUN 网卡，暂时测不出学校真实的 NAT 类型；不过 Tailscale 虚拟通道已正常分流。";
    } else if (map["tailscale.peer_relay_lan"]) {
      headline = "同在学校，却绕了远路。";
      lead = "两台设备明明在同一个校园网，流量却绕去远程中继了，多半是校园 Wi-Fi 隔离或防火墙挡了打洞包。";
    } else if (sum.warn > 0) {
      headline = `能用，有 ${sum.warn} 处小隐患。`;
      lead = "基础连通没问题；如果感觉远程桌面延迟偏高或打洞不稳，可以核对下面的提醒项。";
    }

    // 5 stations along the signal bench
    let s0 = { code: "01", name: "本机网卡", sub: `${osName} ${rep.arch || ""}`.trim(), sev: "info", section: "netinfo", summary: "读取本机出口网卡与 IPv6 状态" };
    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      s0.sev = "fail";
      s0.name = "未联网";
      s0.sub = "无默认出口";
      s0.summary = "未检测到有效默认路由";
    } else if (map["netinfo.online"]) {
      s0.sev = "ok";
      const f = map["netinfo.online"][0];
      const m = (f.title || "").match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/);
      s0.name = m ? truncateVisual(m[1], 14) : "已联网";
      s0.sub = map["netinfo.ipv6_public"] ? "公网 IPv6 畅通" : map["netinfo.ipv6_unreachable"] ? "IPv6 不通外网" : "仅 IPv4";
      s0.summary = f.title;
    }

    let s1 = { code: "02", name: "校园网关", sub: "出口路由正常", sev: s0.sev === "fail" ? "fail" : "ok", section: "netinfo", summary: "校园网二层网关与同网段互通状态" };
    if (map["netinfo.online"]) {
      const m = (map["netinfo.online"][0].title || "").match(/网关\s+(.+)$/);
      if (m) s1.sub = `网关 ${m[1]}`;
    }
    if (map["peer.proxy_arp"]) {
      const f = map["peer.proxy_arp"][0];
      s1.sev = f.severity;
      s1.name = f.severity === "fail" ? "网关代答隔离" : "ARP 代答";
      s1.sub = f.severity === "fail" ? "局域网被拦截" : "三层部分放行";
      s1.section = "peer";
      s1.summary = f.title;
    } else if (map["peer.l2_ok"]) {
      s1.sev = "ok";
      s1.name = "局域网直通";
      s1.sub = map["peer.port_open"] ? "服务端口可达" : "二层未被隔离";
      s1.section = "peer";
      s1.summary = map["peer.l2_ok"][0].title;
    } else if (map["peer.arp_incomplete"]) {
      s1.sev = "fail";
      s1.name = "ARP 无应答";
      s1.sub = "对端离线或隔离";
      s1.section = "peer";
      s1.summary = map["peer.arp_incomplete"][0].title;
    }

    let s2 = { code: "03", name: "代理分流", sub: "未开 TUN", sev: "ok", section: "proxy", summary: "检查 Clash / Mihomo / sing-box 是否抢占组网路由" };
    let bypassArc = { active: false, sev: "ok", label: "" };
    if (map["proxy.ts_route_hijacked"]) {
      s2.sev = "fail";
      s2.name = "TUN 劫持";
      s2.sub = "100.64/10 被抢";
      s2.summary = map["proxy.ts_route_hijacked"][0].title;
      bypassArc = { active: true, sev: "fail", label: "100.64/10 被代理截获" };
    } else if (map["proxy.lan_captured"] || map["proxy.magicdns_fakeip"]) {
      s2.sev = "warn";
      s2.name = map["proxy.magicdns_fakeip"] ? "Fake-IP 污染" : "内网进代理";
      s2.sub = "建议调整排除项";
      s2.summary = (map["proxy.magicdns_fakeip"] || map["proxy.lan_captured"])[0].title;
    } else if (map["proxy.endpoint_via_tun"]) {
      const f = map["proxy.endpoint_via_tun"][0];
      s2.sev = f.severity;
      s2.name = f.severity === "warn" ? "出口走 TUN" : "拆分路由";
      s2.sub = f.severity === "warn" ? "打洞包经过代理" : "组网已正常绕过";
      s2.summary = f.title;
    } else if (map["proxy.tun_detected"]) {
      const tun = map["proxy.tun_detected"][0].title.replace(/^检测到开启了代理 TUN 网卡：/, "");
      s2.sev = "ok";
      s2.name = truncateVisual(tun, 12);
      s2.sub = map["proxy.ts_route_ok"] ? "组网流量已绕过" : "已开启代理 TUN";
      s2.summary = map["proxy.tun_detected"][0].title;
    }
    if (map["proxy.ts_route_ok"] && bypassArc.sev !== "fail") {
      bypassArc = { active: true, sev: "ok", label: "100.64/10 虚拟通道直通" };
    }

    let s3 = { code: "04", name: "NAT 打洞", sub: "未探测", sev: "skip", section: "nat", summary: "探测校园网 UDP 出站与公网端口映射规律" };
    if (map["nat.no_nat"]) {
      s3.sev = "ok"; s3.name = "公网无 NAT"; s3.sub = "直连极佳"; s3.summary = map["nat.no_nat"][0].title;
    } else if (map["nat.easy"]) {
      s3.sev = "ok"; s3.name = "容易打洞"; s3.sub = "端口映射固定"; s3.summary = map["nat.easy"][0].title;
    } else if (map["nat.hard"]) {
      s3.sev = "warn"; s3.name = "对称型 NAT"; s3.sub = "打洞较难"; s3.summary = map["nat.hard"][0].title;
    } else if (map["nat.udp_blocked"]) {
      s3.sev = "fail"; s3.name = "UDP 被封"; s3.sub = "只能走中继"; s3.summary = map["nat.udp_blocked"][0].title;
    } else if (map["nat.via_proxy"]) {
      s3.sev = "warn"; s3.name = "代理已跳过"; s3.sub = "关 TUN 测真实值"; s3.summary = map["nat.via_proxy"][0].title;
    } else if (map["nat.single_server"]) {
      s3.sev = "info"; s3.name = "UDP 可通"; s3.sub = "单台服务器响应"; s3.summary = map["nat.single_server"][0].title;
    }

    let s4 = { code: "05", name: "Tailscale", sub: "未安装", sev: "skip", section: "tailscale", summary: "组网对端直连、中继与延迟状态" };
    const directs = map["tailscale.peer_direct"] || [];
    const relays = (map["tailscale.peer_relay"] || []).concat(map["tailscale.peer_relay_lan"] || []);
    if (map["tailscale.not_running"]) {
      s4.sev = "warn"; s4.name = "Tailscale 未开"; s4.sub = "请启动客户端"; s4.summary = map["tailscale.not_running"][0].title;
    } else if (map["tailscale.self"]) {
      if (relays.length > 0) {
        s4.sev = "warn";
        s4.name = `${directs.length} 直连 / ${relays.length} 中继`;
        s4.sub = map["tailscale.peer_relay_lan"] ? "同校却绕中继" : "走 DERP 转发";
        s4.summary = relays[0].title;
      } else if (directs.length > 0) {
        const rtt = findEvidence(directs[0], "rtt_ms");
        s4.sev = "ok";
        s4.name = `${directs.length} 台已直连`;
        s4.sub = rtt ? `往返 ${rtt} ms` : "P2P 直连畅通";
        s4.summary = directs[0].title;
      } else if (map["tailscale.health"]) {
        s4.sev = "warn"; s4.name = "客户端告警"; s4.sub = "查看健康提示"; s4.summary = map["tailscale.health"][0].title;
      } else if (map["tailscale.peer_idle"]) {
        s4.sev = "info"; s4.name = "在线空闲"; s4.sub = "可点测真实延迟"; s4.summary = map["tailscale.peer_idle"][0].title;
      } else {
        s4.sev = "info"; s4.name = "本机已就绪"; s4.sub = map["tailscale.peer_offline"] ? "对端当前离线" : "暂无其他设备"; s4.summary = map["tailscale.self"][0].title;
      }
    }

    return {
      headline,
      lead,
      worst: worstSev(sum),
      sum,
      stations: [s0, s1, s2, s3, s4],
      bypassArc,
    };
  }

  // =========================================================================
  // 60fps Interactive HTML5 <canvas> Signal Oscilloscope & Topology Bench
  // =========================================================================
  const canvas = document.getElementById("signal-canvas");
  const canvasWrap = document.getElementById("canvas-wrap");
  const stationsLayer = document.getElementById("stations-layer");
  let ctx2d = canvas ? canvas.getContext("2d") : null;
  let cw = 0;
  let ch = 0;
  let stationCoords = [];

  function sevHex(sev) {
    switch (sev) {
      case "ok": return palette.pass;
      case "info": return palette.klein;
      case "warn": return palette.caution;
      case "fail": return palette.fault;
      default: return palette.skip;
    }
  }

  function layoutStage() {
    if (!canvas || !canvasWrap || !ctx2d) return;
    const rect = canvasWrap.getBoundingClientRect();
    cw = Math.max(300, rect.width);
    ch = Math.max(260, rect.height);
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(cw * dpr);
    canvas.height = Math.round(ch * dpr);
    ctx2d.setTransform(dpr, 0, 0, dpr, 0, 0);

    const padX = Math.max(54, cw * 0.11);
    const usableW = cw - padX * 2;
    const baseY = Math.round(ch * 0.52);
    stationCoords = [0, 1, 2, 3, 4].map((i) => ({
      x: padX + (usableW * i) / 4,
      y: baseY,
    }));
    positionStationPins();
  }

  function renderStationPins() {
    if (!stationsLayer || !state.telemetry) return;
    stationsLayer.innerHTML = state.telemetry.stations.map((st, idx) => `
      <button type="button" class="station-pin ${state.selectedIdx === idx ? "selected" : ""}" data-idx="${idx}">
        <span class="pin-index">${esc(st.code)}</span>
        <span class="pin-name">${esc(st.name)}</span>
        <span class="pin-sub">${esc(st.sub)}</span>
      </button>
    `).join("");

    stationsLayer.querySelectorAll(".station-pin").forEach((btn) => {
      const idx = Number(btn.getAttribute("data-idx"));
      btn.addEventListener("mouseenter", () => {
        state.hoverIdx = idx;
        updateFocusReadout(idx);
      });
      btn.addEventListener("mouseleave", () => {
        state.hoverIdx = -1;
        updateFocusReadout(state.selectedIdx);
      });
      btn.addEventListener("click", () => {
        state.selectedIdx = idx;
        stationsLayer.querySelectorAll(".station-pin").forEach((b, j) => b.classList.toggle("selected", j === idx));
        updateFocusReadout(idx);
        const st = state.telemetry.stations[idx];
        if (st) scrollToChapter(st.section);
      });
    });
    positionStationPins();
  }

  function positionStationPins() {
    if (!stationsLayer || stationCoords.length === 0) return;
    const pins = stationsLayer.querySelectorAll(".station-pin");
    pins.forEach((pin, idx) => {
      const pt = stationCoords[idx];
      if (!pt) return;
      pin.style.left = `${pt.x}px`;
      pin.style.top = `${pt.y + 22}px`;
    });
  }

  function updateFocusReadout(idx) {
    const nameEl = document.getElementById("focus-name");
    const detailEl = document.getElementById("focus-detail");
    if (!nameEl || !detailEl || !state.telemetry) return;
    if (idx >= 0 && state.telemetry.stations[idx]) {
      const st = state.telemetry.stations[idx];
      nameEl.textContent = `${st.code} ${st.name}`;
      detailEl.textContent = st.summary;
    } else {
      nameEl.textContent = state.busy ? "正在实时采样" : "信号拓扑总览";
      detailEl.textContent = state.busy ? "正在并发探测本机各层路由与连通状态…" : "悬停查看单跳状态，点击任意站点定位右侧详情";
    }
  }

  function drawCornerCross(x, y) {
    ctx2d.beginPath();
    ctx2d.moveTo(x - 5, y);
    ctx2d.lineTo(x + 5, y);
    ctx2d.moveTo(x, y - 5);
    ctx2d.lineTo(x, y + 5);
    ctx2d.stroke();
  }

  function drawStageFrame(ts) {
    if (!ctx2d || cw === 0 || ch === 0) return;
    const t = reducedMotion ? 0 : ts * 0.001;
    ctx2d.clearRect(0, 0, cw, ch);

    // 1. Subtle architectural registration marks + bottom ruler scale
    ctx2d.strokeStyle = palette.rule;
    ctx2d.lineWidth = 1;
    const m = 20;
    drawCornerCross(m, m);
    drawCornerCross(cw - m, m);
    drawCornerCross(m, ch - m);
    drawCornerCross(cw - m, ch - m);

    // Millimeter ruler ticks along bottom
    ctx2d.beginPath();
    for (let x = 28; x < cw - 28; x += 12) {
      const tall = ((x - 28) / 12) % 5 === 0 ? 7 : 3.5;
      ctx2d.moveTo(x, ch - 10);
      ctx2d.lineTo(x, ch - 10 - tall);
    }
    ctx2d.stroke();

    if (stationCoords.length < 5) return;
    const baseY = stationCoords[0].y;

    // Subtle horizontal datum axis
    ctx2d.strokeStyle = palette.grid;
    ctx2d.beginPath();
    ctx2d.moveTo(0, baseY);
    ctx2d.lineTo(cw, baseY);
    ctx2d.stroke();

    // Pointer Vernier hairlines when hovering canvas
    if (state.pointer.active) {
      ctx2d.strokeStyle = palette.grid;
      ctx2d.beginPath();
      ctx2d.moveTo(state.pointer.x, 0);
      ctx2d.lineTo(state.pointer.x, ch);
      ctx2d.stroke();
    }

    const tel = state.telemetry;
    const stations = tel ? tel.stations : null;

    // If busy / initial scanning: sweeping carrier radar wave across whole bench
    if (state.busy || !stations) {
      ctx2d.strokeStyle = palette.klein;
      ctx2d.lineWidth = 1.8;
      ctx2d.beginPath();
      const xStart = stationCoords[0].x;
      const xEnd = stationCoords[4].x;
      for (let x = xStart; x <= xEnd; x += 3) {
        const u = (x - xStart) / Math.max(1, xEnd - xStart);
        const env = Math.sin(u * Math.PI);
        const y = baseY + Math.sin(x * 0.045 - t * 6.5) * 18 * env;
        if (x === xStart) ctx2d.moveTo(x, y);
        else ctx2d.lineTo(x, y);
      }
      ctx2d.stroke();
    } else {
      // 2. Overhead parabolic 100.64/10 virtual channel arc (Station 0 -> Station 4)
      if (tel.bypassArc && tel.bypassArc.active) {
        const p0 = stationCoords[0];
        const p4 = stationCoords[4];
        const midX = (p0.x + p4.x) / 2;
        const ctrlY = Math.max(36, baseY - Math.min(148, ch * 0.34));
        const arcColor = tel.bypassArc.sev === "fail" ? palette.fault : palette.pass;

        ctx2d.save();
        ctx2d.strokeStyle = arcColor;
        ctx2d.lineWidth = 1.5;
        ctx2d.setLineDash(tel.bypassArc.sev === "fail" ? [4, 5] : [6, 5]);
        if (!reducedMotion && tel.bypassArc.sev !== "fail") {
          ctx2d.lineDashOffset = -t * 22;
        }
        ctx2d.globalAlpha = 0.72;
        ctx2d.beginPath();
        ctx2d.moveTo(p0.x, p0.y - 10);
        ctx2d.quadraticCurveTo(midX, ctrlY, p4.x, p4.y - 10);
        ctx2d.stroke();
        ctx2d.restore();

        // Gliding pulse along the quadratic bezier arc
        if (!reducedMotion && tel.bypassArc.sev === "ok") {
          const u = (t * 0.28) % 1;
          const inv = 1 - u;
          const px = inv * inv * p0.x + 2 * inv * u * midX + u * u * p4.x;
          const py = inv * inv * (p0.y - 10) + 2 * inv * u * ctrlY + u * u * (p4.y - 10);
          ctx2d.fillStyle = arcColor;
          ctx2d.beginPath();
          ctx2d.arc(px, py, 3.2, 0, Math.PI * 2);
          ctx2d.fill();
        }

        // Crisp architectural label at apex of quadratic curve (u = 0.5 -> y = 0.5*(p0.y-10) + 0.5*ctrlY)
        const apexY = 0.5 * (p0.y - 10) + 0.5 * ctrlY;
        ctx2d.font = `600 11.5px ${getComputedStyle(document.body).fontFamily}`;
        const label = tel.bypassArc.label;
        const tw = ctx2d.measureText(label).width;
        ctx2d.fillStyle = palette.bg;
        ctx2d.fillRect(midX - tw / 2 - 8, apexY - 11, tw + 16, 20);
        ctx2d.fillStyle = arcColor;
        ctx2d.textAlign = "center";
        ctx2d.textBaseline = "middle";
        ctx2d.fillText(label, midX, apexY);
      }

      // 3. Segment-by-segment physical carrier waves + traveling packets
      for (let i = 0; i < 4; i++) {
        const a = stationCoords[i];
        const b = stationCoords[i + 1];
        const sA = stations[i].sev;
        const sB = stations[i + 1].sev;
        const segSev = (sA === "fail" || sB === "fail") ? "fail"
          : (sA === "warn" || sB === "warn") ? "warn"
          : (sA === "skip" || sB === "skip") ? "skip" : "ok";

        const col = segSev === "ok" ? palette.klein : sevHex(segSev);
        const segLen = b.x - a.x;

        // Subtle baseline guide
        ctx2d.strokeStyle = palette.rule;
        ctx2d.lineWidth = 1;
        ctx2d.beginPath();
        ctx2d.moveTo(a.x, a.y);
        ctx2d.lineTo(b.x, b.y);
        ctx2d.stroke();

        if (segSev === "skip") {
          ctx2d.save();
          ctx2d.strokeStyle = palette.skip;
          ctx2d.setLineDash([3, 5]);
          ctx2d.beginPath();
          ctx2d.moveTo(a.x + 10, a.y);
          ctx2d.lineTo(b.x - 10, b.y);
          ctx2d.stroke();
          ctx2d.restore();
          continue;
        }

        if (segSev === "fail") {
          // Blocked segment: standing wave hits vertical barrier wall mid-segment and reflects
          const wallX = a.x + segLen * 0.62;
          ctx2d.strokeStyle = col;
          ctx2d.lineWidth = 1.7;
          ctx2d.beginPath();
          for (let x = a.x + 8; x <= wallX; x += 2.5) {
            const u = (x - a.x) / (wallX - a.x);
            const standing = Math.sin(u * Math.PI * 3) * Math.cos(t * 7) * 11 * Math.sin(u * Math.PI);
            const y = baseY + standing;
            if (x === a.x + 8) ctx2d.moveTo(x, y);
            else ctx2d.lineTo(x, y);
          }
          ctx2d.stroke();

          // Hard interception barrier bar
          ctx2d.lineWidth = 2;
          ctx2d.beginPath();
          ctx2d.moveTo(wallX, baseY - 15);
          ctx2d.lineTo(wallX, baseY + 15);
          ctx2d.stroke();
          continue;
        }

        // Healthy ('ok') or Caution ('warn') live harmonic carrier wave
        const ampBase = segSev === "warn" ? 7.5 : 10;
        const freq = segSev === "warn" ? 0.085 : 0.055;
        const speed = segSev === "warn" ? 3.2 : 5.2;

        // Secondary ghost harmonic
        ctx2d.strokeStyle = col;
        ctx2d.globalAlpha = 0.24;
        ctx2d.lineWidth = 1.2;
        ctx2d.beginPath();
        for (let x = a.x + 8; x <= b.x - 8; x += 3) {
          const u = (x - a.x) / segLen;
          const env = Math.sin(u * Math.PI);
          const ptrBoost = state.pointer.active ? Math.max(0, 1 - Math.hypot(x - state.pointer.x, baseY - state.pointer.y) / 110) * 9 : 0;
          const y = baseY + Math.sin(x * freq * 1.4 - t * speed * 0.7 + i) * (ampBase + ptrBoost) * env;
          if (x === a.x + 8) ctx2d.moveTo(x, y);
          else ctx2d.lineTo(x, y);
        }
        ctx2d.stroke();

        // Primary coherent carrier wave
        ctx2d.globalAlpha = 0.9;
        ctx2d.lineWidth = 1.75;
        ctx2d.save();
        if (segSev === "warn") ctx2d.setLineDash([5, 4]);
        ctx2d.beginPath();
        for (let x = a.x + 8; x <= b.x - 8; x += 2.5) {
          const u = (x - a.x) / segLen;
          const env = Math.sin(u * Math.PI);
          const ptrBoost = state.pointer.active ? Math.max(0, 1 - Math.hypot(x - state.pointer.x, baseY - state.pointer.y) / 110) * 11 : 0;
          const y = baseY + Math.sin(x * freq - t * speed + i * 0.9) * (ampBase + ptrBoost) * env;
          if (x === a.x + 8) ctx2d.moveTo(x, y);
          else ctx2d.lineTo(x, y);
        }
        ctx2d.stroke();
        ctx2d.restore();
        ctx2d.globalAlpha = 1;

        // Discrete traveling signal pulse riding along the carrier
        if (!reducedMotion) {
          const u = ((t * (segSev === "warn" ? 0.36 : 0.58)) + i * 0.23) % 1;
          const px = a.x + 8 + u * (segLen - 16);
          const env = Math.sin(u * Math.PI);
          const py = baseY + Math.sin(px * freq - t * speed + i * 0.9) * ampBase * env;
          ctx2d.fillStyle = col;
          ctx2d.beginPath();
          ctx2d.arc(px, py, 3.2, 0, Math.PI * 2);
          ctx2d.fill();
        }
      }
    }

    // 4. Station anchor nodes (architectural precision targets)
    for (let i = 0; i < 5; i++) {
      const pt = stationCoords[i];
      const st = stations ? stations[i] : null;
      const col = st ? (st.sev === "ok" && i === 0 ? palette.klein : sevHex(st.sev)) : palette.muted;
      const active = i === state.hoverIdx || i === state.selectedIdx;

      // Vertical tick stem to label
      ctx2d.strokeStyle = palette.rule;
      ctx2d.lineWidth = 1;
      ctx2d.beginPath();
      ctx2d.moveTo(pt.x, pt.y + 8);
      ctx2d.lineTo(pt.x, pt.y + 20);
      ctx2d.stroke();

      if (active) {
        ctx2d.strokeStyle = palette.klein;
        ctx2d.lineWidth = 1.4;
        ctx2d.beginPath();
        ctx2d.arc(pt.x, pt.y, 13, 0, Math.PI * 2);
        ctx2d.stroke();
      }

      // Outer crisp ring
      ctx2d.fillStyle = palette.bg;
      ctx2d.strokeStyle = col;
      ctx2d.lineWidth = 2;
      ctx2d.beginPath();
      ctx2d.arc(pt.x, pt.y, 7.5, 0, Math.PI * 2);
      ctx2d.fill();
      ctx2d.stroke();

      // Inner solid core
      ctx2d.fillStyle = col;
      ctx2d.beginPath();
      ctx2d.arc(pt.x, pt.y, 3.2, 0, Math.PI * 2);
      ctx2d.fill();
    }

    if (!reducedMotion) {
      requestAnimationFrame(drawStageFrame);
    }
  }

  function initStageEvents() {
    if (!canvas || !canvasWrap) return;
    const ro = "ResizeObserver" in window ? new ResizeObserver(() => {
      layoutStage();
      if (reducedMotion) drawStageFrame(0);
    }) : null;
    if (ro) ro.observe(canvasWrap);
    window.addEventListener("resize", layoutStage);

    canvas.addEventListener("mousemove", (ev) => {
      const rect = canvas.getBoundingClientRect();
      state.pointer.x = ev.clientX - rect.left;
      state.pointer.y = ev.clientY - rect.top;
      state.pointer.active = true;

      // Snap hover if near a station node
      let near = -1;
      for (let i = 0; i < stationCoords.length; i++) {
        if (Math.hypot(state.pointer.x - stationCoords[i].x, state.pointer.y - stationCoords[i].y) < 28) {
          near = i;
          break;
        }
      }
      if (near !== state.hoverIdx) {
        state.hoverIdx = near;
        canvas.style.cursor = near >= 0 ? "pointer" : "crosshair";
        updateFocusReadout(near >= 0 ? near : state.selectedIdx);
      }
    });

    canvas.addEventListener("mouseleave", () => {
      state.pointer.active = false;
      state.hoverIdx = -1;
      updateFocusReadout(state.selectedIdx);
    });

    canvas.addEventListener("click", () => {
      if (state.hoverIdx >= 0 && state.telemetry) {
        state.selectedIdx = state.hoverIdx;
        if (stationsLayer) {
          stationsLayer.querySelectorAll(".station-pin").forEach((b, j) => b.classList.toggle("selected", j === state.selectedIdx));
        }
        updateFocusReadout(state.selectedIdx);
        scrollToChapter(state.telemetry.stations[state.selectedIdx].section);
      }
    });

    layoutStage();
    requestAnimationFrame(drawStageFrame);
  }

  function scrollToChapter(checkID) {
    if (!checkID) return;
    const el = document.querySelector(`.chapter[data-check-id="${CSS.escape(checkID)}"]`);
    if (!el) {
      showToast("当前筛选下未显示该章节");
      return;
    }
    el.scrollIntoView({ behavior: "smooth", block: "start" });
    el.classList.remove("flash");
    void el.offsetWidth;
    el.classList.add("flash");
  }

  // =========================================================================
  // Right-Pane Editorial Ledger Rendering
  // =========================================================================
  function renderReport(rep) {
    if (!rep) return;
    state.report = rep;
    const model = deriveModel(rep);
    state.telemetry = model;

    const totalMs = (rep.sections || []).reduce((acc, s) => acc + (s.elapsed_ms || 0), 0);
    const osName = OS_LABELS[rep.os] || rep.os || "";

    const verEl = document.getElementById("meta-version");
    if (verEl) verEl.textContent = rep.version || boot.version || "v0.1";

    const envEl = document.getElementById("meta-env");
    if (envEl) {
      envEl.textContent = `${osName} ${rep.arch || ""}  /  耗时 ${totalMs} ms`;
    }

    const stageMeta = document.getElementById("stage-meta");
    if (stageMeta) {
      stageMeta.textContent = `${model.sum.ok} 正常  ${model.sum.warn} 提醒  ${model.sum.fail} 阻塞`;
    }

    const staticFlag = document.getElementById("static-flag");
    if (staticFlag) {
      staticFlag.textContent = state.redact ? "离线脱敏报告" : "离线原值报告";
    }

    const footerSchema = document.getElementById("footer-schema");
    if (footerSchema) footerSchema.textContent = `schema v${rep.schema_version || 1}`;

    const vb = document.getElementById("verdict-block");
    if (vb) vb.setAttribute("data-worst", model.worst);

    const titleEl = document.getElementById("verdict-title");
    const descEl = document.getElementById("verdict-desc");
    if (titleEl) titleEl.textContent = model.headline;
    if (descEl) descEl.textContent = model.lead;

    renderStationPins();
    updateFocusReadout(state.selectedIdx);
    renderChapters(rep);
    if (reducedMotion) drawStageFrame(0);
  }

  function renderChapters(rep) {
    const stack = document.getElementById("sections-stack");
    if (!stack) return;
    const sections = rep.sections || [];
    if (sections.length === 0) {
      stack.innerHTML = `<div class="empty-note">暂无诊断记录。</div>`;
      return;
    }

    let html = "";
    let count = 0;

    for (const sec of sections) {
      const list = (sec.findings || []).filter((f) => {
        if (state.filter === "attention") return f.severity === "fail" || f.severity === "warn";
        if (state.filter === "ok") return f.severity === "ok";
        return true;
      });
      if (list.length === 0) continue;
      count += list.length;

      const entriesHTML = list.map((f) => {
        const mk = MARKS[f.severity] || MARKS.info;
        const fixHTML = Array.isArray(f.fix) && f.fix.length > 0
          ? `<div class="fix-sheet">
               <div class="fix-heading">处理步骤</div>
               <ol class="fix-ol">${f.fix.map((s) => `<li>${renderFixStep(s)}</li>`).join("")}</ol>
             </div>`
          : "";
        const evHTML = Array.isArray(f.evidence) && f.evidence.length > 0
          ? `<div class="ev-drawer ${state.evidenceExpanded ? "open" : ""}">
               <button type="button" class="ev-btn" aria-expanded="${state.evidenceExpanded}">${state.evidenceExpanded ? "[-]" : "[+]"} 原始依据 (${f.evidence.length})</button>
               <div class="ev-table mono">
                 ${f.evidence.map((e) => `<div class="ev-line"><span class="ev-k">${esc(e.key)}</span><span class="ev-v">${esc(e.value)}</span></div>`).join("")}
               </div>
             </div>`
          : "";

        return `
          <article class="entry" data-sev="${esc(f.severity)}">
            <span class="entry-mark ${mk.cls}" aria-hidden="true">${mk.ch}</span>
            <div class="entry-main">
              <div class="entry-head">
                <div class="entry-title">${esc(f.title)}</div>
                <span class="entry-id mono">${esc(f.id)}</span>
              </div>
              ${f.detail ? `<p class="entry-detail">${formatInlineCommands(f.detail)}</p>` : ""}
              ${fixHTML}
              ${evHTML}
            </div>
          </article>`;
      }).join("");

      html += `
        <section class="chapter" data-check-id="${esc(sec.check_id)}">
          <header class="chapter-head">
            <h2 class="chapter-title">${esc(sec.title)}</h2>
            <span class="chapter-ms mono">${sec.elapsed_ms || 0} ms</span>
          </header>
          <div>${entriesHTML}</div>
        </section>`;
    }

    if (count === 0) {
      stack.innerHTML = `<div class="empty-note">当前筛选条件下没有对应条目，切回「全部条目」可查看完整结果。</div>`;
      return;
    }

    stack.innerHTML = html;

    stack.querySelectorAll(".ev-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const drawer = btn.closest(".ev-drawer");
        if (!drawer) return;
        const open = drawer.classList.toggle("open");
        btn.setAttribute("aria-expanded", String(open));
        btn.textContent = btn.textContent.replace(/^\[\+\]|^\[-\]/, open ? "[-]" : "[+]");
      });
    });

    stack.querySelectorAll("[data-copy]").forEach((el) => {
      el.addEventListener("click", async () => {
        const text = el.getAttribute("data-copy") || "";
        const ok = await copyText(text, "已复制到剪贴板");
        if (ok && el.classList.contains("code-copy")) {
          const prev = el.textContent;
          el.textContent = "已复制";
          setTimeout(() => { el.textContent = prev; }, 1500);
        }
      });
    });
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
    setBusy(true, "正在采样各层网络状态…");
    updateFocusReadout(-1);
    try {
      const res = await apiPost("/api/diagnose", { redact: state.redact });
      const rep = await res.json();
      renderReport(rep);
      showToast(state.redact ? "重测完成（已隐藏敏感信息）" : "重测完成（本机原值）");
    } catch (err) {
      showToast(err.message || "诊断请求失败");
      if (!state.report) {
        const t = document.getElementById("verdict-title");
        const d = document.getElementById("verdict-desc");
        if (t) t.textContent = "连接本地服务失败。";
        if (d) d.textContent = err.message || "请确认终端里的 tongle ui 仍在运行。";
      }
    } finally {
      setBusy(false);
      updateFocusReadout(state.selectedIdx);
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
      if (errEl) errEl.textContent = "请先填入对方设备的局域网 IP。";
      return;
    }
    const portsRaw = (portsInput ? portsInput.value : "").trim();
    const ports = [];
    if (portsRaw) {
      for (const tok of portsRaw.split(/[,\s]+/)) {
        if (!tok) continue;
        const n = Number(tok);
        if (!Number.isInteger(n) || n < 1 || n > 65535) {
          if (errEl) errEl.textContent = `端口「${tok}」超出 1–65535 范围。`;
          return;
        }
        ports.push(n);
      }
    }

    setBusy(true, "正在探测同网段隔离状态…");
    try {
      const res = await apiPost("/api/peer", { target, ports, redact: state.redact });
      const rep = await res.json();
      state.selectedIdx = 1;
      mergeSectionReport(rep);
      showToast("同网段探测完成");
    } catch (err) {
      if (errEl) errEl.textContent = err.message || "探测失败";
    } finally {
      setBusy(false);
      updateFocusReadout(state.selectedIdx);
    }
  }

  async function runTSPing() {
    if (state.mode !== "live" || state.busy) return;
    const stEl = document.getElementById("ts-ping-status");
    if (stEl) stEl.textContent = "正在向在线设备发包实测往返延迟…";
    setBusy(true, "正在执行 Tailscale Ping…");
    try {
      const res = await apiPost("/api/tailscale", { ping: true, redact: state.redact });
      const rep = await res.json();
      state.selectedIdx = 4;
      mergeSectionReport(rep);
      if (stEl) stEl.textContent = "已完成在线设备真实延迟采样";
      showToast("延迟实测完成");
    } catch (err) {
      if (stEl) stEl.textContent = err.message || "实测失败";
      showToast(err.message || "实测失败");
    } finally {
      setBusy(false);
      updateFocusReadout(state.selectedIdx);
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
      showToast("已导出单文件网页报告");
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

    const redactBtn = document.getElementById("btn-redact");
    if (redactBtn) {
      const sync = () => {
        redactBtn.setAttribute("aria-pressed", String(state.redact));
        redactBtn.textContent = state.redact ? "已隐藏敏感信息" : "显示本机原值";
      };
      sync();
      redactBtn.addEventListener("click", () => {
        if (state.busy) return;
        state.redact = !state.redact;
        sync();
        runDiagnose();
      });
    }

    const tabs = document.getElementById("filter-tabs");
    if (tabs) {
      tabs.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.filter = btn.getAttribute("data-filter") || "all";
          tabs.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
          if (state.report) renderChapters(state.report);
        });
      });
    }

    const evBtn = document.getElementById("btn-toggle-evidence");
    if (evBtn) {
      evBtn.addEventListener("click", () => {
        state.evidenceExpanded = !state.evidenceExpanded;
        evBtn.textContent = state.evidenceExpanded ? "收起原始依据" : "展开原始依据";
        document.querySelectorAll(".ev-drawer").forEach((d) => {
          d.classList.toggle("open", state.evidenceExpanded);
          const b = d.querySelector(".ev-btn");
          if (b) {
            b.setAttribute("aria-expanded", String(state.evidenceExpanded));
            b.textContent = b.textContent.replace(/^\[\+\]|^\[-\]/, state.evidenceExpanded ? "[-]" : "[+]");
          }
        });
      });
    }

    const peerForm = document.getElementById("peer-form");
    if (peerForm) peerForm.addEventListener("submit", runPeerProbe);

    const tsBtn = document.getElementById("btn-ts-ping");
    if (tsBtn) tsBtn.addEventListener("click", runTSPing);
  }

  initTheme();
  initStageEvents();
  wireControls();

  if (state.mode === "static" && state.report) {
    renderReport(state.report);
  } else if (state.mode === "live") {
    const verEl = document.getElementById("meta-version");
    if (verEl && boot.version) verEl.textContent = boot.version;
    runDiagnose();
  }
})();
