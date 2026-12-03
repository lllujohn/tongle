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
  const mqlDark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  const state = {
    mode: boot.mode === "live" ? "live" : "static",
    token: boot.token || "",
    redact: typeof boot.default_redact === "boolean" ? boot.default_redact : !!boot.redacted,
    report: boot.report || null,
    telemetry: null,
    selectedLayer: -1,
    hoverLayer: -1,
    activeCheckID: "",
    filter: "all",
    evidenceExpanded: false,
    busy: false,
    userPinnedTheme: false,
    motionPaused: mqlReduced ? mqlReduced.matches : false,
    pointer: { x: -999, y: -999, vx: 0, vy: 0, active: false },
  };

  document.body.setAttribute("data-mode", state.mode);

  const OS_LABELS = { darwin: "macOS", windows: "Windows", linux: "Linux" };

  const MARKS = {
    ok: { ch: "■", cls: "mark-ok", word: "通路正常" },
    info: { ch: "□", cls: "mark-info", word: "状态信息" },
    warn: { ch: "▲", cls: "mark-warn", word: "需留意" },
    fail: { ch: "✕", cls: "mark-fail", word: "链路阻塞" },
    skip: { ch: "–", cls: "mark-skip", word: "已跳过" },
  };

  const CHECK_META = {
    netinfo: { order: 1, tag: "L1", layerIdx: 0 },
    peer: { order: 2, tag: "L2", layerIdx: 1 },
    proxy: { order: 3, tag: "L3", layerIdx: 2 },
    nat: { order: 4, tag: "L4", layerIdx: 3 },
    tailscale: { order: 5, tag: "L5", layerIdx: 4 },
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

  // =========================================================================
  // 字符乱码解码动效（Monospace Glyph-Scramble Decoder）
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
  // 主题极性与系统色彩偏好同步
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
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    const btn = document.getElementById("btn-theme");
    if (btn) btn.textContent = dark ? "亮底" : "暗底";
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem("tongle-theme"); } catch (_) {}
    if (saved === "dark" || saved === "light") {
      state.userPinnedTheme = true;
      document.documentElement.setAttribute("data-theme", saved);
    } else if (mqlDark && mqlDark.matches) {
      document.documentElement.setAttribute("data-theme", "dark");
    }
    syncThemeUI();

    if (mqlDark && mqlDark.addEventListener) {
      mqlDark.addEventListener("change", (ev) => {
        if (!state.userPinnedTheme) {
          document.documentElement.setAttribute("data-theme", ev.matches ? "dark" : "light");
          syncThemeUI();
        }
      });
    }

    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.addEventListener("click", () => {
        state.userPinnedTheme = true;
        const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
        const next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try { localStorage.setItem("tongle-theme", next); } catch (_) {}
        syncThemeUI();
      });
    }
  }

  // =========================================================================
  // 业务数据推导：统一 L1–L5 模型与自动瓶颈聚焦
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

  function deriveModel(rep) {
    const map = collectAllFindings(rep);
    const sum = computeSummary(rep);
    const osName = OS_LABELS[rep.os] || rep.os || "";

    let headline = "全链路通了。";
    let lead = "出口网卡、分流路由与组网通道均无冲突或拦截，跨设备可直接低延迟互联。";

    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      headline = "还没连上外网。";
      lead = "本机没有可用的默认路由出口，请先连接校园 Wi-Fi 或插好网线并完成门户认证。";
    } else if (map["proxy.ts_route_hijacked"]) {
      headline = "代理抢走了组网流量。";
      lead = "发往 Tailscale 100.64/10 的数据包正掉进代理 TUN 虚拟网卡。复制下方 L3 排除配置粘贴即可恢复。";
    } else if (map["peer.proxy_arp"] && map["peer.proxy_arp"][0].severity === "fail") {
      headline = "同网段被网关隔离了。";
      lead = "校园网开启了网关 ARP 代答，局域网设备无法直接互访，请改用 Tailscale 虚拟组网 IP 连接。";
    } else if (map["nat.udp_blocked"]) {
      headline = "校园网封了 UDP 出站。";
      lead = "P2P 打洞包被外网出口拦截，只能降级走 DERP 中继；若宿舍有线口提供公网 IPv6，插网线可直连。";
    } else if (sum.fail > 0) {
      headline = `链路受阻，${sum.fail} 处故障。`;
      lead = "已在 L1–L5 协议栈中标出阻塞层，按下方标红章节的步骤逐条调整即可。";
    } else if (map["nat.via_proxy"] && sum.warn === 1) {
      headline = "能连，但代理开着。";
      lead = "外网探测包正经过代理 TUN 网卡，暂时测不出学校真实 NAT 锥体；Tailscale 组网流量已正常绕过代理。";
    } else if (map["tailscale.peer_relay_lan"]) {
      headline = "同在学校，却绕了远路。";
      lead = "两台设备同处校园网却走了异地 DERP 中继，多半是无线隔离或系统防火墙挡住了直连打洞。";
    } else if (sum.warn > 0) {
      headline = `基本畅通，${sum.warn} 处提醒。`;
      lead = "基础连通正常；若远程桌面偶发卡顿或无法直连，请查看下方标黄提醒层。";
    }

    const l0 = {
      code: "L1",
      name: "物理出口",
      sub: `${osName} ${rep.arch || ""}`.trim(),
      sev: "info",
      section: "netinfo",
      summary: "读取本机默认出口网卡与 IPv4/IPv6 双栈地址状态",
      metricVal: "待检测",
      metricSub: "默认出口与双栈状态",
    };
    if (map["netinfo.no_default_route"] || map["netinfo.offline"]) {
      l0.sev = "fail";
      l0.name = "未联网";
      l0.sub = "无默认路由";
      l0.summary = "未检测到有效外网默认路由";
      l0.metricVal = "离线 / 无路由";
      l0.metricSub = "请先完成校园网联网认证";
    } else if (map["netinfo.online"]) {
      l0.sev = "ok";
      const f = map["netinfo.online"][0];
      const m = (f.title || "").match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/);
      const nic = m ? truncateVisual(m[1], 14) : "已联网";
      const v6 = map["netinfo.ipv6_public"] ? "公网 IPv6 畅通" : map["netinfo.ipv6_unreachable"] ? "IPv6 外网不通" : "仅 IPv4";
      l0.name = nic;
      l0.sub = v6;
      l0.summary = f.title;
      l0.metricVal = nic;
      l0.metricSub = v6;
    }

    const l1 = {
      code: "L2",
      name: "校园网关",
      sub: "二层出口正常",
      sev: l0.sev === "fail" ? "fail" : "ok",
      section: "netinfo",
      summary: "检测默认网关可达性与局域网同网段 ARP 隔离状态",
    };
    if (map["netinfo.online"]) {
      const m = (map["netinfo.online"][0].title || "").match(/网关\s+(.+)$/);
      if (m) l1.sub = `网关 ${m[1]}`;
    }
    if (map["peer.proxy_arp"]) {
      const f = map["peer.proxy_arp"][0];
      l1.sev = f.severity;
      l1.name = f.severity === "fail" ? "ARP 代答隔离" : "网关代答";
      l1.sub = f.severity === "fail" ? "同网段禁互访" : "三层部分放行";
      l1.section = "peer";
      l1.summary = f.title;
    } else if (map["peer.l2_ok"]) {
      l1.sev = "ok";
      l1.name = "局域网直通";
      l1.sub = map["peer.port_open"] ? "服务端口已通" : "二层无隔离";
      l1.section = "peer";
      l1.summary = map["peer.l2_ok"][0].title;
    } else if (map["peer.arp_incomplete"]) {
      l1.sev = "fail";
      l1.name = "ARP 无应答";
      l1.sub = "对端离线或隔离";
      l1.section = "peer";
      l1.summary = map["peer.arp_incomplete"][0].title;
    }

    const uplinkSev = (l0.sev === "fail" || l1.sev === "fail") ? "fail" : (l0.sev === "warn" || l1.sev === "warn") ? "warn" : l0.sev;
    const uplinkVal = l1.sev === "fail" ? l1.name : l0.metricVal;
    const uplinkSub = `${l0.metricSub} · ${l1.sub}`;

    const l2 = {
      code: "L3",
      name: "代理分流",
      sub: "未开启 TUN",
      sev: "ok",
      section: "proxy",
      summary: "检查 Clash / Mihomo / sing-box 是否抢占组网与内网路由",
      metricVal: "原生直连",
      metricSub: "未检测到代理 TUN 网卡",
    };
    let bypass = { active: false, sev: "ok", tag: "DIRECT // NO TUN" };

    if (map["proxy.ts_route_hijacked"]) {
      l2.sev = "fail";
      l2.name = "TUN 抢占组网";
      l2.sub = "100.64/10 被劫持";
      l2.summary = map["proxy.ts_route_hijacked"][0].title;
      l2.metricVal = "100.64/10 被抢";
      l2.metricSub = "需添加 route-exclude-address";
      bypass = { active: true, sev: "fail", tag: "100.64 HIJACKED" };
    } else if (map["proxy.lan_captured"] || map["proxy.magicdns_fakeip"]) {
      l2.sev = "warn";
      l2.name = map["proxy.magicdns_fakeip"] ? "Fake-IP 污染" : "内网进代理";
      l2.sub = "建议配置排除项";
      l2.summary = (map["proxy.magicdns_fakeip"] || map["proxy.lan_captured"])[0].title;
      l2.metricVal = l2.name;
      l2.metricSub = "存在代理规则干扰风险";
    } else if (map["proxy.endpoint_via_tun"]) {
      const f = map["proxy.endpoint_via_tun"][0];
      l2.sev = f.severity;
      l2.name = f.severity === "warn" ? "打洞经 TUN" : "拆分路由正常";
      l2.sub = f.severity === "warn" ? "影响直连率" : "组网已绕过";
      l2.summary = f.title;
      l2.metricVal = l2.name;
      l2.metricSub = l2.sub;
    } else if (map["proxy.tun_detected"]) {
      const tun = map["proxy.tun_detected"][0].title.replace(/^检测到开启了代理 TUN 网卡：/, "");
      const tunShort = truncateVisual(tun, 12);
      l2.sev = "ok";
      l2.name = tunShort;
      l2.sub = map["proxy.ts_route_ok"] ? "100.64/10 已绕过" : "TUN 运行中";
      l2.summary = map["proxy.tun_detected"][0].title;
      l2.metricVal = `${tunShort} 分流`;
      l2.metricSub = l2.sub;
    }
    if (map["proxy.ts_route_ok"] && bypass.sev !== "fail") {
      bypass = { active: true, sev: "ok", tag: "100.64 BYPASS OK" };
    }

    const l3 = {
      code: "L4",
      name: "NAT 锥体",
      sub: "未探测",
      sev: "skip",
      section: "nat",
      summary: "通过多台 STUN 服务器实测校园网 UDP 端口映射规律",
      metricVal: "未探测",
      metricSub: "STUN 映射未执行",
    };
    if (map["nat.no_nat"]) {
      l3.sev = "ok"; l3.name = "公网无 NAT"; l3.sub = "开放直连"; l3.summary = map["nat.no_nat"][0].title;
      l3.metricVal = "公网直通"; l3.metricSub = "UDP 出站无地址转换";
    } else if (map["nat.easy"]) {
      l3.sev = "ok"; l3.name = "容易打洞"; l3.sub = "锥型映射稳定"; l3.summary = map["nat.easy"][0].title;
      l3.metricVal = "容易打洞 (Cone)"; l3.metricSub = "外部端口映射固定，利于直连";
    } else if (map["nat.hard"]) {
      l3.sev = "warn"; l3.name = "对称型 NAT"; l3.sub = "端口随机变化"; l3.summary = map["nat.hard"][0].title;
      l3.metricVal = "对称型 NAT"; l3.metricSub = "外部端口随目标变化，打洞较难";
    } else if (map["nat.udp_blocked"]) {
      l3.sev = "fail"; l3.name = "UDP 被封锁"; l3.sub = "无法 P2P 打洞"; l3.summary = map["nat.udp_blocked"][0].title;
      l3.metricVal = "UDP 出站被封"; l3.metricSub = "校园网阻断 STUN，仅能走中继";
    } else if (map["nat.via_proxy"]) {
      l3.sev = "warn"; l3.name = "代理已接管"; l3.sub = "关 TUN 测真实值"; l3.summary = map["nat.via_proxy"][0].title;
      l3.metricVal = "代理接管跳过"; l3.metricSub = "关闭代理 TUN 后重测可得真实锥体";
    } else if (map["nat.single_server"]) {
      l3.sev = "info"; l3.name = "UDP 出站正常"; l3.sub = "单台 STUN 响应"; l3.summary = map["nat.single_server"][0].title;
      l3.metricVal = "UDP 可通行"; l3.metricSub = "仅单台 STUN 返回，未比对端口规律";
    }

    const l4 = {
      code: "L5",
      name: "Tailscale",
      sub: "未安装",
      sev: "skip",
      section: "tailscale",
      summary: "检查虚拟组网状态、对端直连路径与 DERP 中继延迟",
      metricVal: "未启用",
      metricSub: "本机未安装客户端",
    };
    const directs = map["tailscale.peer_direct"] || [];
    const relays = (map["tailscale.peer_relay"] || []).concat(map["tailscale.peer_relay_lan"] || []);
    if (map["tailscale.not_running"]) {
      l4.sev = "warn"; l4.name = "客户端未启动"; l4.sub = "请先登录连接"; l4.summary = map["tailscale.not_running"][0].title;
      l4.metricVal = "未启动"; l4.metricSub = "启动客户端后点击重测";
    } else if (map["tailscale.self"]) {
      if (relays.length > 0) {
        l4.sev = "warn";
        l4.name = `${directs.length} 直连 / ${relays.length} 中继`;
        l4.sub = map["tailscale.peer_relay_lan"] ? "同校流量绕中继" : "部分走 DERP";
        l4.summary = relays[0].title;
        l4.metricVal = l4.name;
        l4.metricSub = l4.sub;
      } else if (directs.length > 0) {
        const rtt = findEvidence(directs[0], "rtt_ms");
        l4.sev = "ok";
        l4.name = `${directs.length} 台已直连`;
        l4.sub = rtt ? `往返 ${rtt} ms` : "P2P 直连畅通";
        l4.summary = directs[0].title;
        l4.metricVal = rtt ? `${directs.length} 直连 · ${rtt}ms` : `${directs.length} 台 P2P 直连`;
        l4.metricSub = "端到端加密直通无中继";
      } else if (map["tailscale.health"]) {
        l4.sev = "warn"; l4.name = "健康检查告警"; l4.sub = "查看状态提示"; l4.summary = map["tailscale.health"][0].title;
        l4.metricVal = "状态告警"; l4.metricSub = "请查看 L5 组网章节详情";
      } else if (map["tailscale.peer_idle"]) {
        const idleCnt = map["tailscale.peer_idle"].length;
        l4.sev = "info"; l4.name = `${idleCnt} 台在线空闲`; l4.sub = "可点发包实测"; l4.summary = map["tailscale.peer_idle"][0].title;
        l4.metricVal = `${idleCnt} 台在线待机`; l4.metricSub = "可在实测台发包唤醒测延迟";
      } else {
        l4.sev = "info"; l4.name = "本机已入网"; l4.sub = map["tailscale.peer_offline"] ? "对端当前离线" : "暂无其他设备"; l4.summary = map["tailscale.self"][0].title;
        l4.metricVal = "本机在线"; l4.metricSub = l4.sub;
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
  // 第一幕背景：无轨迹深空流星尾画布 + 鼠标交互微流星（#meteor-canvas）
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

  // 3D 视差阻尼状态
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

  // 生成一颗无预显轨道、带指数收窄彗尾的流星
  function spawnMeteor(tier, initialSpread = false) {
    // 统一优雅天顶倾角（右上 -> 左下，约 153°~159°，平行秩序感且绝不杂乱）
    const angle = (155 + (Math.random() - 0.5) * 5) * (Math.PI / 180);
    const ux = Math.cos(angle); // < 0
    const uy = Math.sin(angle); // > 0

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
      // 从画布上方或右侧边缘外悄然划入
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

    // 正文阅读区域自动柔化亮度，确保中文主副标题绝对清晰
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

    // 法向量构造真针尖水滴形流星尾（宽度与透明度双重渐隐，绝无生硬线段感）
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

    // 流星头部微星冕辉光（仅在亮流星上绘制，克制精致）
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

    // 更新并绘制主流星群（零轨道线残留）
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

    // 鼠标快速划过或点击时激发的交互微流星尾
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

    // 同步 3D 视差阻尼倾角（GPU transform）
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

      // 右翼蓝图舱 3D 视差与边缘追光坐标
      if (isoChamber && mw > 1060 && !state.motionPaused) {
        const cRect = isoChamber.getBoundingClientRect();
        isoChamber.style.setProperty("--spot-x", `${Math.round(ev.clientX - cRect.left)}px`);
        isoChamber.style.setProperty("--spot-y", `${Math.round(ev.clientY - cRect.top)}px`);
        const ux = ((ev.clientX - rect.left) / rect.width - 0.5) * 2;
        const uy = ((ev.clientY - rect.top) / rect.height - 0.5) * 2;
        tilt.ty = ux * 4.2;
        tilt.tx = -uy * 3.6;
      }

      // 鼠标快速挥动时沿运动矢量逸出精致微流星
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

    // 点击舞台空白处可激发一颗高亮度信号流星划过夜空
    heroStage.addEventListener("click", (ev) => {
      if (state.motionPaused) return;
      if (ev.target.closest("button, a, .iso-chamber")) return;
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
      const syncMotionLabel = () => {
        motionBtn.textContent = state.motionPaused ? "恢复流星" : "暂停流星";
      };
      syncMotionLabel();
      motionBtn.addEventListener("click", (ev) => {
        if (ev.detail > 0) motionBtn.blur();
        state.motionPaused = !state.motionPaused;
        syncMotionLabel();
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

  // =========================================================================
  // 磁吸按钮（Magnetic Pull）与四色极性块追光交互
  // =========================================================================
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

    document.querySelectorAll(".polarity-strip .pol-cell").forEach((cell) => {
      cell.addEventListener("mousemove", (ev) => {
        const r = cell.getBoundingClientRect();
        cell.style.setProperty("--mx", `${Math.round(ev.clientX - r.left)}px`);
        cell.style.setProperty("--my", `${Math.round(ev.clientY - r.top)}px`);
      });
    });
  }

  // =========================================================================
  // 第一幕右翼：融合式暗底等轴测五层硬件/协议分解图（#iso-svg）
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
      bypassTag.style.color = model.bypass.sev === "fail" ? P.fail : model.bypass.active ? "#78A9FF" : "";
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
        <rect x="20" y="${midY - 10}" width="56" height="19" fill="${P.chamber}" stroke="${bCol}" stroke-width="1.2"/>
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

      const mk = MARKS[layer.sev] || MARKS.info;
      const badgeColor = sevHex(layer.sev);
      const titleColor = layer.sev === "fail" ? "#FF5C52"
        : layer.sev === "warn" ? "#FFB833"
        : P.ink;

      parts.push(`
        <g class="iso-layer ${isActive ? "active" : ""}" data-idx="${i}" tabindex="0" role="button" aria-label="${esc(layer.code + " " + layer.name + "：" + layer.sub)}">
          <polygon points="${leftFace}" fill="${leftFill}" stroke="${strokeCol}" stroke-width="1.4" stroke-linejoin="round"/>
          <polygon points="${rightFace}" fill="${rightFill}" stroke="${strokeCol}" stroke-width="1.4" stroke-linejoin="round"/>
          <polygon class="slab-top" points="${pN} ${pE} ${pS} ${pW}" fill="${topFill}" stroke="${strokeCol}" stroke-width="1.5" stroke-linejoin="round"/>
          ${renderSlabMotif(i, cx, cy, layer)}
          <line x1="${cx + rx + 4}" y1="${cy}" x2="306" y2="${cy}" stroke="${isActive ? "#6CA2FF" : P.guide}" stroke-width="1.2"/>
          <text x="313" y="${cy + 3.5}" fill="${badgeColor}" font-family="monospace" font-size="11.5" font-weight="700">${mk.ch}</text>
          <text x="329" y="${cy + 3.5}" fill="${P.code}" font-family="monospace" font-size="11.5" font-weight="700">${esc(layer.code)}</text>
          <text x="352" y="${cy + 4}" fill="${titleColor}" font-size="13.5" font-weight="800">${esc(truncateVisual(layer.name, 16))}</text>
          <text x="329" y="${cy + 21}" fill="${P.sub}" font-size="12">${esc(truncateVisual(layer.sub, 22))}</text>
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
    const box = document.getElementById("focus-readout");
    const codeEl = document.getElementById("focus-code");
    const stateEl = document.getElementById("focus-state");
    const nameEl = document.getElementById("focus-name");
    const heroFocusBtn = document.getElementById("btn-hero-focus");

    if (!box || !codeEl || !stateEl || !nameEl) return;

    if (state.busy) {
      box.setAttribute("data-sev", "info");
      codeEl.textContent = "L1–L5 // 采样中";
      stateEl.textContent = "□ 并发探测";
      nameEl.textContent = "正在只读扫描本机五层协议状态…";
      return;
    }

    if (!state.telemetry) return;

    const effectiveIdx = idx >= 0 ? idx : state.telemetry.priorityIdx;
    const l = state.telemetry.layers[effectiveIdx] || state.telemetry.layers[0];
    const mk = MARKS[l.sev] || MARKS.info;
    box.setAttribute("data-sev", l.sev);
    codeEl.textContent = `${l.code} // ${l.section.toUpperCase()}`;
    stateEl.textContent = `${mk.ch} ${mk.word}`;
    nameEl.textContent = `${l.name} — ${l.sub}`;

    if (heroFocusBtn) {
      const pLayer = state.telemetry.layers[state.telemetry.priorityIdx];
      let label = "查看完整诊断单";
      if (pLayer && pLayer.sev === "fail") {
        label = `定位 ${pLayer.code} 阻塞与修复步骤`;
      } else if (pLayer && pLayer.sev === "warn") {
        label = `查看 ${pLayer.code} 提醒详情`;
      }
      setRollButtonText(heroFocusBtn, label);
    }
  }

  // =========================================================================
  // 诊断章节、滚动进场建筑顶线动效、目录与四色极性通栏
  // =========================================================================
  let chapterObserver = null;
  if ("IntersectionObserver" in window && !(mqlReduced && mqlReduced.matches)) {
    chapterObserver = new IntersectionObserver((entries) => {
      entries.forEach((en) => {
        if (en.isIntersecting) {
          en.target.classList.add("is-visible");
          chapterObserver.unobserve(en.target);
        }
      });
    }, { threshold: 0.08 });
  }

  function sortedSections(rep) {
    return (rep.sections || []).slice().sort((a, b) => {
      const oa = (CHECK_META[a.check_id] || { order: 99 }).order;
      const ob = (CHECK_META[b.check_id] || { order: 99 }).order;
      return oa - ob;
    });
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
      const lang = code.trim().startsWith('"') ? "sing-box 排除配置" : "Clash / Mihomo 排除配置";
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

  function sectionWorstSev(sec) {
    let hasWarn = false;
    let hasOk = false;
    for (const f of sec.findings || []) {
      if (f.severity === "fail") return "fail";
      if (f.severity === "warn") hasWarn = true;
      if (f.severity === "ok") hasOk = true;
    }
    if (hasWarn) return "warn";
    if (hasOk) return "ok";
    return "info";
  }

  function updatePolarityMark(id, sev) {
    const el = document.getElementById(id);
    if (!el) return;
    const mk = MARKS[sev] || MARKS.info;
    el.textContent = mk.ch;
    el.setAttribute("data-sev", sev);
  }

  function renderReport(rep) {
    if (!rep) return;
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
      envEl.textContent = `${osName.toUpperCase()} ${String(rep.arch || "").toUpperCase()}  //  ${totalMs} MS`;
    }

    const stageMeta = document.getElementById("stage-meta");
    if (stageMeta) {
      stageMeta.textContent = `${model.sum.ok} 通路 · ${model.sum.warn} 提醒 · ${model.sum.fail} 阻塞`;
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

    const [, , l2, l3, l4] = model.layers;
    setScrambledText(document.getElementById("metric-uplink"), model.uplinkMetric.val);
    const upSub = document.getElementById("metric-uplink-sub");
    if (upSub) upSub.textContent = model.uplinkMetric.sub;
    updatePolarityMark("px-uplink", model.uplinkMetric.sev);

    setScrambledText(document.getElementById("metric-proxy"), l2.metricVal);
    const prSub = document.getElementById("metric-proxy-sub");
    if (prSub) prSub.textContent = l2.metricSub;
    updatePolarityMark("px-proxy", l2.sev);

    setScrambledText(document.getElementById("metric-nat"), l3.metricVal);
    const natSub = document.getElementById("metric-nat-sub");
    if (natSub) natSub.textContent = l3.metricSub;
    updatePolarityMark("px-nat", l3.sev);

    setScrambledText(document.getElementById("metric-ts"), l4.metricVal);
    const tsSub = document.getElementById("metric-ts-sub");
    if (tsSub) tsSub.textContent = l4.metricSub;
    updatePolarityMark("px-ts", l4.sev);

    renderIsometricStack(model);
    updateLayerFocus(state.selectedLayer);
    renderChapterIndex(rep);
    renderChapters(rep);
    if (state.motionPaused) drawMeteorFrame(0);
  }

  function setActiveIndexHighlight(checkID) {
    state.activeCheckID = checkID || "";
    document.querySelectorAll("#chapter-index .idx-item").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-check-id") === state.activeCheckID);
    });
  }

  function renderChapterIndex(rep) {
    const idxNav = document.getElementById("chapter-index");
    if (!idxNav) return;
    const sections = sortedSections(rep);
    if (!state.activeCheckID && sections.length > 0) {
      state.activeCheckID = sections[0].check_id;
    }

    const byId = {};
    for (const s of sections) byId[s.check_id] = s;
    const canonical = [
      { id: "netinfo", tag: "L1", fallbackTitle: "网络基础" },
      { id: "peer", tag: "L2", fallbackTitle: "同网段隔离" },
      { id: "proxy", tag: "L3", fallbackTitle: "代理冲突" },
      { id: "nat", tag: "L4", fallbackTitle: "NAT 与 UDP" },
      { id: "tailscale", tag: "L5", fallbackTitle: "Tailscale 连接" },
    ];

    idxNav.innerHTML = canonical
      .filter((c) => byId[c.id] || (c.id === "peer" && state.mode === "live"))
      .map((c) => {
        const sec = byId[c.id];
        const sev = sec ? sectionWorstSev(sec) : "info";
        const mk = sec ? (MARKS[sev] || MARKS.info) : { ch: "□", cls: "mark-skip", word: "点击下方输入 IP 实测" };
        const title = sec ? sec.title : `${c.fallbackTitle}（待实测）`;
        const isAct = c.id === state.activeCheckID;
        return `
          <button type="button" class="idx-item ${isAct ? "active" : ""}" data-check-id="${esc(c.id)}">
            <span class="idx-num mono">${c.tag}</span>
            <span class="idx-title">${esc(title)}</span>
            <span class="idx-mark mono ${mk.cls}" title="${mk.word}">${mk.ch}</span>
          </button>
        `;
      })
      .join("");

    idxNav.querySelectorAll(".idx-item").forEach((btn) => {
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

  function renderChapters(rep) {
    const stack = document.getElementById("sections-stack");
    if (!stack) return;
    const sections = sortedSections(rep);
    if (sections.length === 0) {
      stack.innerHTML = `<div class="empty-note">暂无诊断记录。</div>`;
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

      const meta = CHECK_META[sec.check_id] || { tag: `L${secIdx + 1}` };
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
               <button type="button" class="ev-btn mono" aria-expanded="${state.evidenceExpanded}">${state.evidenceExpanded ? "[-]" : "[+]"} 原始依据 (${f.evidence.length})</button>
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
        <section class="chapter ${chapterObserver && !state.motionPaused ? "will-reveal" : ""}" data-check-id="${esc(sec.check_id)}">
          <header class="chapter-head">
            <div class="chapter-title-wrap">
              <span class="chapter-num mono">${esc(meta.tag)}</span>
              <h2 class="chapter-title">${esc(sec.title)}</h2>
            </div>
            <span class="chapter-ms mono">${sec.elapsed_ms || 0} ms</span>
          </header>
          <div>${entriesHTML}</div>
        </section>`;
    });

    if (count === 0) {
      stack.innerHTML = `<div class="empty-note">当前筛选条件下没有对应条目，切回「全部条目」可查看完整结果。</div>`;
      return;
    }

    stack.innerHTML = html;

    if (chapterObserver && !state.motionPaused) {
      stack.querySelectorAll(".chapter.will-reveal").forEach((ch) => chapterObserver.observe(ch));
    }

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

  function scrollToChapter(checkID) {
    if (!checkID) return;
    setActiveIndexHighlight(checkID);
    let el = document.querySelector(`.chapter[data-check-id="${CSS.escape(checkID)}"]`);
    if (!el && state.filter !== "all" && state.report) {
      state.filter = "all";
      document.querySelectorAll("#filter-tabs .filter-btn").forEach((b) => {
        b.classList.toggle("active", b.getAttribute("data-filter") === "all");
      });
      renderChapters(state.report);
      el = document.querySelector(`.chapter[data-check-id="${CSS.escape(checkID)}"]`);
    }
    if (!el) {
      if (checkID === "peer") {
        const bench = document.getElementById("probe-bench");
        if (bench) {
          bench.scrollIntoView({ behavior: "smooth", block: "center" });
          const inp = document.getElementById("peer-ip");
          if (inp) inp.focus();
          return;
        }
      }
      showToast("当前报告未包含该章节");
      return;
    }
    el.classList.add("is-visible");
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
    state.busy = on;
    ["btn-diagnose", "btn-peer-run", "btn-ts-ping", "btn-export-html"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.disabled = on;
    });
    const diagBtn = document.getElementById("btn-diagnose");
    if (diagBtn) setRollButtonText(diagBtn, on ? "采样中…" : "重测");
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
      let msg = `请求失败 (${res.status})`;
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
        showToast(state.redact ? "重测完成（已隐藏敏感信息）" : "重测完成（显示本机原值）");
      }
    } catch (err) {
      showToast(err.message || "诊断请求失败");
      if (!state.report) {
        const t = document.getElementById("verdict-title");
        const d = document.getElementById("verdict-desc");
        if (t) t.textContent = "本地诊断服务已断开。";
        if (d) d.textContent = err.message || "请确认终端中的 tongle ui 进程仍在运行。";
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
      if (errEl) errEl.textContent = "请先填入对方设备的局域网 IP。";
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
          if (errEl) errEl.textContent = `端口「${tok}」超出 1–65535 有效范围。`;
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
      showToast("L2 同网段隔离探测完成");
    } catch (err) {
      if (errEl) errEl.textContent = err.message || "探测失败";
    } finally {
      setBusy(false);
      updateLayerFocus(state.selectedLayer);
    }
  }

  async function runTSPing() {
    if (state.mode !== "live" || state.busy) return;
    const stEl = document.getElementById("ts-ping-status");
    if (stEl) stEl.textContent = "正在向在线设备发包实测往返延迟…";
    setBusy(true, "PROBING L5 TAILSCALE RTT…");
    try {
      const res = await apiPost("/api/tailscale", { ping: true, redact: state.redact });
      const rep = await res.json();
      state.selectedLayer = 4;
      mergeSectionReport(rep);
      if (stEl) stEl.textContent = "已完成在线设备真实往返延迟采样。";
      showToast("L5 Tailscale 真实延迟实测完成");
    } catch (err) {
      if (stEl) stEl.textContent = err.message || "实测失败";
      showToast(err.message || "实测失败");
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
      showToast("已导出单文件离线报告");
    } catch (err) {
      showToast(err.message || "导出失败");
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
        copyText(JSON.stringify(state.report, null, 2), state.redact ? "已复制脱敏 JSON" : "已复制原值 JSON");
      });
    }

    const redactBtn = document.getElementById("btn-redact");
    if (redactBtn) {
      const sync = () => {
        redactBtn.setAttribute("aria-pressed", String(state.redact));
        redactBtn.textContent = state.redact ? "已脱敏" : "显示原值";
      };
      sync();
      redactBtn.addEventListener("click", () => {
        if (state.busy) return;
        state.redact = !state.redact;
        sync();
        runDiagnose({ silent: false });
      });
    }

    document.querySelectorAll(".capsule-nav button").forEach((b) => {
      b.addEventListener("click", (ev) => {
        if (ev.detail > 0) b.blur();
      });
    });

    const workspaceEl = document.getElementById("ledger-anchor");
    const syncScrollState = () => {
      if (workspaceEl) {
        const top = workspaceEl.getBoundingClientRect().top;
        document.body.classList.toggle("scrolled-ledger", top <= 72);
      }
      const chapters = document.querySelectorAll(".chapter[data-check-id]");
      let current = "";
      chapters.forEach((ch) => {
        if (ch.getBoundingClientRect().top <= 130) {
          current = ch.getAttribute("data-check-id") || current;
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
      tabs.querySelectorAll(".filter-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.filter = btn.getAttribute("data-filter") || "all";
          tabs.querySelectorAll(".filter-btn").forEach((b) => b.classList.toggle("active", b === btn));
          if (state.report) renderChapters(state.report);
        });
      });
    }

    const evBtn = document.getElementById("btn-toggle-evidence");
    if (evBtn) {
      evBtn.addEventListener("click", () => {
        state.evidenceExpanded = !state.evidenceExpanded;
        evBtn.textContent = state.evidenceExpanded ? "[-] 收起依据" : "[+] 展开依据";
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
