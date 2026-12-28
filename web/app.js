(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    tab: "pool",
    selectedId: null,
    selectedEndpoint: "",
    selectedDetail: null,
    checkedIds: new Set(),
    lastLogId: 0,
    isRunning: false,
    pubRunning: false,
    subRunning: false,
    pollTimer: null,
    sourcesKey: "",
    currentItems: [],
    gatewaysCache: [],
    gwEndpoints: [],
    gwMeta: { countries: [], protocols: [], sources: [], pinned_nodes: [] },
    gwPinGroup: "all",
    showAllCountries: false,
    fpDraft: { mode: "direct", subscription_name: "", proxy_id: null, custom_url: "", apply_to_sources: true, apply_to_subscriptions: true },
    fpData: { subscriptions: [], nodes: [] },
    testingIds: new Set(),
    testingGwIds: new Set(),
    subSchedDirty: false,
  };

  const CN_COUNTRY_NAMES = {
    US: "美国", JP: "日本", HK: "香港", TW: "台湾", SG: "新加坡", KR: "韩国", CN: "中国",
    GB: "英国", DE: "德国", FR: "法国", NL: "荷兰", RU: "俄罗斯", UA: "乌克兰", PL: "波兰",
    IT: "意大利", ES: "西班牙", SE: "瑞典", CH: "瑞士", AT: "奥地利", BE: "比利时", CZ: "捷克",
    RO: "罗马尼亚", BG: "保加利亚", PT: "葡萄牙", IE: "爱尔兰", GR: "希腊", DK: "丹麦",
    HU: "匈牙利", FI: "芬兰", NO: "挪威", SK: "斯洛伐克", HR: "克罗地亚", RS: "塞尔维亚",
    MD: "摩尔多瓦", BY: "白俄罗斯", AL: "阿尔巴尼亚", TR: "土耳其",
    ID: "印尼", VN: "越南", TH: "泰国", MY: "马来西亚", PH: "菲律宾", IN: "印度",
    PK: "巴基斯坦", BD: "孟加拉", KH: "柬埔寨", MN: "蒙古", KG: "吉尔吉斯", AU: "澳大利亚",
    NZ: "新西兰", CA: "加拿大", MX: "墨西哥", BR: "巴西", AR: "阿根廷", VE: "委内瑞拉",
    CL: "智利", CO: "哥伦比亚", PE: "秘鲁", EC: "厄瓜多尔",
    ZA: "南非", EG: "埃及", NG: "尼日利亚", KE: "肯尼亚", UG: "乌干达", MG: "马达加斯加",
    BW: "博茨瓦纳", MA: "摩洛哥", AE: "阿联酋", SA: "沙特", IL: "以色列", AZ: "阿塞拜疆",
    PS: "巴勒斯坦", IR: "伊朗", IQ: "伊拉克",
  };

  function fmtCountryLabel(cc, fallbackName = "") {
    return CN_COUNTRY_NAMES[cc] || fallbackName || cc;
  }

  const REGION_PRESETS = {
    apac: "ID,VN,KR,TH,PK,MN,HK,KH,KG,IN,BD,SG,JP,TW,MY,PH,CN,AU,NZ",
    eu: "RU,UA,NL,TR,PL,GB,DE,AL,FR,ES,IT,SE,FI,NO,CH,AT,BE,CZ,RO,BG,PT,IE,GR,DK,HU,SK,HR,RS,MD,BY",
    amer: "US,MX,CA,BR,AR,VE,CL,CO,PE,EC,UY,PY,BO,CR,PA",
    na: "US,CA,MX",
    mea: "ZA,UG,PS,NG,MG,KE,BW,AZ,AE,EG,MA,SA,IL,IR,IQ,JO,KW,QA,OM,BH,TN,DZ,GH,TZ,ET,SN",
  };

  const DEFAULT_COL_WIDTHS = {
    check: 34,
    addr: 220,
    proto: 76,
    status: 72,
    latency: 80,
    anon: 68,
    res: 78,
    exit: 170,
    source: 150,
    actions: 102,
  };
  const COL_WIDTHS_KEY = "rpp_col_widths_v1";

  function loadColWidths() {
    try {
      const saved = JSON.parse(localStorage.getItem(COL_WIDTHS_KEY) || "{}");
      if (saved && typeof saved === "object") {
        return { ...DEFAULT_COL_WIDTHS, ...saved };
      }
    } catch {}
    return { ...DEFAULT_COL_WIDTHS };
  }

  function saveColWidths(widths) {
    try { localStorage.setItem(COL_WIDTHS_KEY, JSON.stringify(widths)); } catch {}
  }

  function applyColWidths(widths) {
    const table = $("proxy-table");
    if (!table) return;
    let totalW = 0;
    table.querySelectorAll("thead th[data-col]").forEach((th) => {
      const key = th.dataset.col;
      const w = Math.max(key === "check" ? 32 : 48, Math.round(Number(widths[key] || DEFAULT_COL_WIDTHS[key] || 100)));
      th.style.width = `${w}px`;
      totalW += w;
    });
    table.style.width = `${totalW}px`;
  }

  function initColumnResizers() {
    const table = $("proxy-table");
    if (!table) return;
    let widths = loadColWidths();
    applyColWidths(widths);
    table.querySelectorAll("thead th.resizable").forEach((th) => {
      const key = th.dataset.col;
      if (th.querySelector(".col-resizer")) return;
      const handle = document.createElement("div");
      handle.className = "col-resizer";
      handle.title = "拖动调整列宽（双击恢复默认宽度）";
      th.appendChild(handle);

      handle.addEventListener("dblclick", (e) => {
        e.stopPropagation();
        widths = { ...DEFAULT_COL_WIDTHS };
        applyColWidths(widths);
        saveColWidths(widths);
        toast("列宽已恢复默认");
      });

      handle.addEventListener("mousedown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const startX = e.clientX;
        const startW = th.getBoundingClientRect().width;
        handle.classList.add("is-dragging");

        const onMove = (ev) => {
          const nextW = Math.max(48, Math.round(startW + (ev.clientX - startX)));
          widths[key] = nextW;
          applyColWidths(widths);
        };
        const onUp = () => {
          handle.classList.remove("is-dragging");
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
          saveColWidths(widths);
        };
        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
      });
    });
  }

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, 2800);
  }

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[m]);
  }

  async function copyText(text, label = "已复制") {
    const val = String(text ?? "");
    if (!val) return toast("没有可复制的内容");
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(val);
        const preview = val.includes("\n") ? `${val.split("\n").length} 条节点` : val;
        toast(`${label}: ${preview}`);
        return;
      }
    } catch {}
    // Fallback for plain HTTP LAN access (e.g. http://<LAN_IP>:8765)
    try {
      const ta = document.createElement("textarea");
      ta.value = val;
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      ta.style.top = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      if (ok) {
        const preview = val.includes("\n") ? `${val.split("\n").length} 条节点` : val;
        toast(`${label}: ${preview}`);
        return;
      }
    } catch {}
    toast("复制失败，请手动复制");
  }

  function formatProxyCopyLine(r) {
    if (r.bridge_port) {
      const label = r.node_name ? ` # [${r.protocol}] ${r.node_name}` : "";
      return `http://127.0.0.1:${r.bridge_port}${label}`;
    }
    if (r.username && r.password) {
      return `${r.protocol}://${r.username}:${r.password}@${r.host}:${r.port}`;
    }
    return `${r.protocol}://${r.host}:${r.port}`;
  }

  function updateCopySelectedBtn() {
    const btn = $("btn-copy-selected");
    if (!btn) return;
    const n = state.checkedIds.size;
    btn.textContent = n > 0 ? `复制选中 (${n})` : "复制选中";
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok && !data.error && !data.message) {
      throw new Error(`HTTP ${res.status}`);
    }
    return data;
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $("btn-theme").textContent = theme === "dark" ? "浅色模式" : "深色模式";
    localStorage.setItem("rpp_theme", theme);
  }

  function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tab === tab);
    });
    $("view-pool").hidden = tab !== "pool";
    $("view-gateways").hidden = tab !== "gateways";
    $("view-subscriptions").hidden = tab !== "subscriptions";
    if (tab === "gateways") refreshGateways();
    if (tab === "subscriptions") refreshSubscriptions();
  }

  function fmtStatusBadge(s) {
    const map = { valid: "可用", pending: "待验证", expired: "已过期", failed: "已失效" };
    return `<span class="badge badge-${esc(s)}">${map[s] || esc(s)}</span>`;
  }

  function fmtAnon(a) {
    return ({ elite: "高匿", anonymous: "匿名", transparent: "透明", unknown: "未知" })[a] || a || "未知";
  }

  function fmtResType(t) {
    if (t === "residential") return `<span class="badge badge-res">住宅</span>`;
    if (t === "isp") return `<span class="badge badge-res">ISP</span>`;
    if (t === "mobile") return `<span class="badge badge-res">移动</span>`;
    if (t === "datacenter") return `<span class="badge badge-dc">机房</span>`;
    return `<span class="muted-small">未识别</span>`;
  }

  function fmtLatency(ms) {
    if (ms == null) return "—";
    const cls = ms < 800 ? "lat-fast" : ms < 2000 ? "lat-mid" : "lat-slow";
    return `<span class="${cls}">${ms} ms</span>`;
  }

  function fmtInterval(sec) {
    if (sec <= 0) return "不限";
    if (sec % 3600 === 0) return `${sec / 3600} 小时`;
    if (sec >= 60) return `${Math.round(sec / 60)} 分钟`;
    return `${sec} 秒`;
  }

  function fmtCountdown(sec) {
    if (sec == null) return "";
    const total = Math.max(0, Math.floor(sec));
    if (total >= 3600) {
      const h = Math.floor(total / 3600);
      const m = Math.floor((total % 3600) / 60);
      return `${h}小时${String(m).padStart(2, "0")}分`;
    }
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${m}:${String(s).padStart(2, "0")}`;
  }

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v <= 0) return "0 B";
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(2)} MB`;
    return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function fmtMode(m) {
    return ({ rotate: "轮换", fastest: "最快优先", sticky: "粘性固定", session: "会话粘性", pinned: "锁定单节点" })[m] || m;
  }

  function fmtOrigin(o) {
    return ({ all: "公开+订阅", public: "仅公开池", subscription: "仅订阅" })[o] || o;
  }

  function getFilterParams() {
    const p = new URLSearchParams();
    const q = $("filter-q").value.trim();
    const origin = $("filter-origin").value;
    const proto = $("filter-protocol").value;
    const status = $("filter-status").value;
    const anon = $("filter-anonymity").value;
    const res = $("filter-residential").value;
    const src = $("filter-source").value;
    const country = $("filter-country").value;
    if (q) p.set("q", q);
    if (origin) p.set("origin", origin);
    if (proto) p.set("protocol", proto);
    if (status) p.set("status", status);
    if (anon) p.set("anonymity", anon);
    if (res) p.set("residential", res);
    if (src) p.set("source", src);
    if (country) p.set("country", country);
    p.set("limit", "300");
    return p;
  }

  // ---------- Renderers ----------
  function renderMihomoStatus(mh) {
    if (!mh) return;
    const dot = $("mihomo-dot");
    const pill = $("sub-mihomo-pill");
    if (!mh.available) {
      dot.className = "sched-dot";
      $("mihomo-title").textContent = "Mihomo 边车：未检测到 mihomo.exe";
      $("mihomo-meta").textContent = "普通 HTTP/SOCKS 订阅仍可用；如需转发 vless/vmess/hy2 请放置 mihomo.exe 到 data/bin/";
      pill.className = "sidecar-pill";
      pill.textContent = "未找到 mihomo.exe";
      return;
    }
    if (mh.running) {
      dot.className = "sched-dot on";
      $("mihomo-title").textContent = `Mihomo 边车：运行中（桥接 ${mh.node_count} 个加密节点）`;
      $("mihomo-meta").textContent = `PID ${mh.pid} · 控制端口 ${mh.controller_port}`;
      pill.className = "sidecar-pill on";
      pill.textContent = `Mihomo 运行中 · ${mh.node_count} 节点`;
    } else {
      dot.className = "sched-dot";
      $("mihomo-title").textContent = mh.node_count > 0 ? "Mihomo 边车：已停止" : "Mihomo 边车：待命（无加密节点）";
      $("mihomo-meta").textContent = mh.last_error || mh.binary_path || "";
      pill.className = "sidecar-pill";
      pill.textContent = "Mihomo 待命";
    }
  }

  function renderState(data) {
    const s = data.stats || {};
    $("kpi-valid").textContent = s.valid ?? 0;
    $("kpi-residential").textContent = s.residential ?? 0;
    $("kpi-pending").textContent = s.pending ?? 0;
    $("kpi-expired").textContent = s.expired ?? 0;
    $("kpi-failed").textContent = s.failed ?? 0;
    $("kpi-latency").textContent = s.avg_latency_ms != null ? `${s.avg_latency_ms} ms` : "—";

    $("tab-badge-gw").textContent = `${data.gateways_running ?? 0}/${data.gateways_total ?? 0}`;
    $("tab-badge-sub").textContent = data.subscriptions_count ?? 0;
    const fpBtn = $("btn-fetch-proxy");
    if (fpBtn && data.fetch_proxy) {
      const fpActive = data.fetch_proxy.mode && data.fetch_proxy.mode !== "direct";
      fpBtn.classList.toggle("is-active", fpActive);
      fpBtn.textContent = `前置: ${data.fetch_proxy.label || "直连"}`;
    }
    renderMihomoStatus(data.mihomo);

    const lanes = data.lanes || {};
    const pubLane = lanes.public || {
      running: Boolean(data.running),
      phase: data.phase,
      task_label: data.task_label,
      done: data.done,
      total: data.total,
      last_finished_at: data.last_finished_at,
      last_summary: data.last_summary,
    };
    const subLane = lanes.sub || { running: false, done: 0, total: 0, phase: "空闲", task_label: "" };

    state.pubRunning = Boolean(pubLane.running);
    state.subRunning = Boolean(subLane.running);
    state.isRunning = state.pubRunning || state.subRunning;

    const pill = $("top-status-pill");
    pill.classList.toggle("is-running", state.isRunning);
    pill.classList.toggle("is-ok", !state.isRunning && (s.valid || 0) > 0);
    $("top-status-text").textContent = (state.pubRunning && state.subRunning)
      ? "双队列并行"
      : (state.pubRunning ? "公开池运行中" : (state.subRunning ? "订阅测速中" : "空闲"));

    const runBtn = $("btn-run-pipeline");
    runBtn.disabled = state.pubRunning;
    runBtn.textContent = state.pubRunning ? "自动流水线运行中…" : "运行自动流水线";
    // Dual-lane: verify-selected stays enabled whenever at least one lane is free!
    $("btn-verify-selected").disabled = state.pubRunning && state.subRunning;
    $("btn-verify-all").disabled = state.pubRunning;
    $("btn-cancel").disabled = !state.isRunning;
    const subProbeBtn = $("btn-sub-probe-all");
    if (subProbeBtn) {
      subProbeBtn.disabled = state.subRunning;
      subProbeBtn.textContent = state.subRunning ? "订阅测速中…" : "立即测速全部订阅";
    }

    const sc = data.scheduler || {};
    $("sched-dot").classList.toggle("on", Boolean(sc.enabled));
    $("btn-sched-start").disabled = Boolean(sc.enabled);
    $("btn-sched-stop").disabled = !sc.enabled;
    if (sc.enabled) {
      $("sched-title").textContent = `定时调度：运行中 · 每 ${sc.interval_minutes} 分钟`;
      const cd = sc.next_run_in_seconds != null ? `（${fmtCountdown(sc.next_run_in_seconds)} 后）` : "";
      $("sched-sub").textContent = `下次轮询：${sc.next_run_at || "计算中"}${cd}；公开池与订阅测速已分离为双队列，互不阻塞。`;
    } else {
      $("sched-title").textContent = "定时调度：已停止";
      $("sched-sub").textContent = "点击「启动调度」按固定周期自动执行；公开池与订阅测速已分离为双队列，可并行运行。";
    }

    const pDone = pubLane.done || 0;
    const pTotal = pubLane.total || 0;
    const pPct = pTotal > 0 ? Math.min(100, Math.round((pDone / pTotal) * 100)) : 0;
    const sDone = subLane.done || 0;
    const sTotal = subLane.total || 0;
    const sPct = sTotal > 0 ? Math.min(100, Math.round((sDone / sTotal) * 100)) : 0;

    if (state.pubRunning) {
      $("progress-text").textContent = `[公开池] ${pubLane.task_label || "任务"} · ${pubLane.phase || "执行中"}`;
      $("progress-pct").textContent = pTotal > 0 ? `${pPct}%` : "";
      $("progress-fill").style.width = `${pTotal > 0 ? pPct : 15}%`;
    } else if (state.subRunning) {
      $("progress-text").textContent = `[订阅队列] ${subLane.task_label || "订阅测速"} · ${subLane.phase || "执行中"}`;
      $("progress-pct").textContent = sTotal > 0 ? `${sPct}%` : "";
      $("progress-fill").style.width = `${sTotal > 0 ? sPct : 15}%`;
    } else {
      const msg = data.last_summary
        ? `上次完成 ${data.last_finished_at || ""} · ${data.last_summary}`
        : `当前空闲 · 并发 ${data.concurrency} / 超时 ${data.timeout_seconds}s · 出口网关运行 ${data.gateways_running ?? 0} 个`;
      $("progress-text").textContent = msg;
      $("progress-pct").textContent = "";
      $("progress-fill").style.width = pTotal > 0 && pDone === pTotal ? "100%" : "0%";
    }

    const subProg = $("sub-lane-progress");
    if (subProg) {
      // Show dedicated green sub-lane bar when BOTH queues are running in parallel
      subProg.hidden = !(state.pubRunning && state.subRunning);
      if (!subProg.hidden) {
        $("sub-progress-text").textContent = `[订阅队列 · 并行] ${subLane.task_label || "订阅测速"} · ${subLane.phase || "执行中"}`;
        $("sub-progress-pct").textContent = sTotal > 0 ? `${sPct}%` : "";
        $("sub-progress-fill").style.width = `${sTotal > 0 ? sPct : 15}%`;
      }
    }

    if (state.pubRunning && state.subRunning) {
      $("footer-left").textContent = `双队列并行：公开池 ${pubLane.phase || ""} | 订阅 ${subLane.phase || ""}`;
    } else if (state.pubRunning) {
      $("footer-left").textContent = `正在执行：${pubLane.task_label || "任务"} · ${pubLane.phase || ""}`;
    } else if (state.subRunning) {
      $("footer-left").textContent = `正在执行：${subLane.task_label || "订阅测速"} · ${subLane.phase || ""}`;
    } else {
      $("footer-left").textContent = data.last_summary
        ? `上次完成 ${data.last_finished_at || ""} · ${data.last_summary}`
        : `当前空闲 · 并发 ${data.concurrency} / 超时 ${data.timeout_seconds}s · 出口网关运行 ${data.gateways_running ?? 0} 个`;
    }

    $("footer-db").textContent = `数据库 ${data.db_path || "—"}`;
    $("footer-time").textContent = `当前时间 ${data.server_time || "—"}`;
  }

  function renderSources(payload) {
    const sources = payload.sources || [];
    const subs = payload.subscriptions || [];
    const chips = payload.chips || { origins: {}, protocols: [] };
    const collectible = sources.filter((x) => x.collectible).length;
    const skipped = sources.length - collectible;
    $("sources-summary").textContent = `${sources.length} 个来源 · ${collectible} 个可采集`;

    const notice = $("sources-notice");
    if (collectible === 0) {
      notice.className = "notice-banner";
      notice.textContent = `${sources.length} 个来源均未启用或合规声明不完整，不会被采集。`;
    } else {
      notice.className = "notice-banner is-ok";
      notice.textContent = `已启用 ${collectible} 个可采集来源${skipped > 0 ? `，另跳过 ${skipped} 个未启用或待完善来源` : ""}。`;
    }

    const curSrc = $("filter-source").value;
    const curProto = $("filter-protocol").value;
    const curOrigin = $("filter-origin").value;
    const curStatus = $("filter-status").value;
    const curRes = $("filter-residential").value;
    const curCountry = $("filter-country").value;

    // 1. Render top dynamic category chips (All / Public Pool / ONE button per subscription / Quick toggles)
    const pubTotal = (chips.origins?.public?.total) || 0;
    const subTotal = (chips.origins?.subscription?.total) || 0;
    const allTotal = pubTotal + subTotal;
    const srcButtons = [];
    srcButtons.push(`<button class="chip-btn ${(!curOrigin && !curSrc) ? "is-active" : ""}" data-chip-origin="" data-chip-source="" type="button">全部 <span class="chip-count">${allTotal}</span></button>`);
    srcButtons.push(`<button class="chip-btn ${(curOrigin === "public" && !curSrc) ? "is-active" : ""}" data-chip-origin="public" data-chip-source="" type="button">公开池 <span class="chip-count">${pubTotal}</span></button>`);
    for (const sb of subs) {
      const active = curSrc === sb.source_id ? "is-active" : "";
      srcButtons.push(`<button class="chip-btn is-sub ${active}" data-chip-origin="subscription" data-chip-source="${esc(sb.source_id)}" type="button" title="订阅：${esc(sb.name)}">${esc(sb.name)} <span class="chip-count">${sb.db_total ?? 0}</span></button>`);
    }
    srcButtons.push(`<span class="chip-sep"></span>`);
    srcButtons.push(`<button class="chip-btn is-ok-toggle ${curStatus === "valid" ? "is-active" : ""}" data-chip-toggle="valid" type="button">仅可用</button>`);
    srcButtons.push(`<button class="chip-btn is-ok-toggle ${curRes === "residential_any" ? "is-active" : ""}" data-chip-toggle="residential" type="button">住宅/ISP</button>`);
    $("chip-bar-sources").innerHTML = srcButtons.join("");

    // 2. Render dynamic protocol chips (HTTP / HTTPS / SOCKS5 / SOCKS4 / VMESS / VLESS / TROJAN / HYSTERIA2...)
    const protoOrder = ["http", "https", "socks5", "socks4", "vmess", "vless", "trojan", "ss", "hysteria2", "tuic", "anytls"];
    const pItems = (chips.protocols || []).slice().sort((a, b) => {
      const ia = protoOrder.indexOf(a.protocol);
      const ib = protoOrder.indexOf(b.protocol);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
    const protoButtons = [`<button class="chip-btn ${!curProto ? "is-active" : ""}" data-chip-proto="" type="button">全部协议</button>`];
    for (const pi of pItems) {
      const active = curProto === pi.protocol ? "is-active" : "";
      protoButtons.push(`<button class="chip-btn ${active}" data-chip-proto="${esc(pi.protocol)}" type="button">${esc(pi.protocol.toUpperCase())} <span class="chip-count">${pi.total}</span></button>`);
    }
    $("chip-bar-protocols").innerHTML = protoButtons.join("");

    // 2.5 Render dynamic country chips (All countries + top 30 countries with Chinese name, ISO code & count)
    const cBar = $("chip-bar-countries");
    const cSel = $("filter-country");
    const cItems = chips.countries || [];
    if (cSel) {
      const cOpts = [`<option value="">全部地区</option>`].concat(
        cItems.map((c) => `<option value="${esc(c.cc)}">${esc(fmtCountryLabel(c.cc, c.cn))} (${esc(c.cc)})</option>`)
      );
      cSel.innerHTML = cOpts.join("");
      if (curCountry) cSel.value = curCountry;
    }
    if (cBar) {
      const cButtons = [`<button class="chip-btn ${!curCountry ? "is-active" : ""}" data-chip-country="" type="button">全部地区</button>`];
      for (const c of cItems) {
        const active = curCountry === c.cc ? "is-active" : "";
        const label = fmtCountryLabel(c.cc, c.cn);
        cButtons.push(`<button class="chip-btn ${active}" data-chip-country="${esc(c.cc)}" type="button" title="${esc(label)} (${esc(c.cc)}) · 可用 ${c.valid ?? 0} / 总计 ${c.total ?? 0}">${esc(label)} <span class="chip-count">${esc(c.cc)}</span> <span class="chip-count">${c.total ?? 0}</span></button>`);
      }
      cBar.innerHTML = cButtons.join("");
    }

    // 3. Render left source cards with clickable HTTP / HTTPS / SOCKS5 / SOCKS4 mini pills
    const list = $("sources-list");
    list.innerHTML = sources.map((src) => {
      const runInfo = src.last_run_at
        ? `上次: ${esc(src.last_run_at.slice(11))} · 抓 ${src.fetched} / 收 ${src.accepted} / 拒 ${src.rejected}`
        : "上次采集: 尚未采集";
      const errHtml = !src.collectible
        ? `<div class="source-meta">状态: ${esc(src.validation_errors.join("、"))}</div>`
        : (src.last_error ? `<div class="source-err">失败: ${esc(src.last_error)}</div>` : "");
      const byProto = src.by_protocol || {};
      const protoKeys = Object.keys(byProto).sort((a, b) => {
        const ia = protoOrder.indexOf(a);
        const ib = protoOrder.indexOf(b);
        return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      });
      const protoPillsHtml = protoKeys.length > 0
        ? `<div class="src-proto-pills">` +
          protoKeys.map((pk) => {
            const pcnt = byProto[pk].total ?? 0;
            const isAct = (curSrc === src.id && curProto === pk) ? "is-active" : "";
            return `<button class="src-proto-pill ${isAct}" data-src-proto-source="${esc(src.id)}" data-src-proto="${esc(pk)}" type="button" title="查看 ${esc(src.id)} 的 ${esc(pk.toUpperCase())} 节点">${esc(pk)} ${pcnt}</button>`;
          }).join("") +
          `</div>`
        : "";
      return `
        <div class="source-card ${src.collectible ? "is-active" : ""}">
          <div class="source-card-top">
            <div class="source-id" style="cursor:pointer" data-src-proto-source="${esc(src.id)}" data-src-proto="" title="点击查看此来源全部节点">${esc(src.id)}</div>
            <button class="source-toggle-btn ${src.enabled ? "on" : ""}" data-toggle-src="${esc(src.id)}" data-enabled="${src.enabled ? "1" : "0"}" type="button">${src.enabled ? "已启用" : "未启用"}</button>
          </div>
          <div class="source-meta">${esc(src.type)} · 间隔 ≥ ${fmtInterval(src.min_interval_seconds)} · 上限 ${src.max_per_source}</div>
          <div class="source-meta">${src.terms_url ? `<a href="${esc(src.terms_url)}" target="_blank" rel="noreferrer" style="color:var(--primary);text-decoration:none;">条款/仓库链接</a>` : "条款链接: 未填写"}</div>
          ${errHtml}
          ${protoPillsHtml}
          <div class="source-stats">
            <span>${runInfo}</span>
            ${src.db_total > 0 ? `<span>池内 ${src.db_total} (可用 ${src.db_valid})</span>` : ""}
          </div>
        </div>
      `;
    }).join("");

    const srcSel = $("filter-source");
    const prev = srcSel.value;
    const allNames = Array.from(new Set([...sources.map((s) => s.id), ...(payload.db_sources || [])]));
    const nextKey = allNames.join("|");
    if (nextKey !== state.sourcesKey) {
      state.sourcesKey = nextKey;
      srcSel.innerHTML = `<option value="">全部来源</option>` +
        allNames.map((id) => `<option value="${esc(id)}">${esc(id)}</option>`).join("");
      if (allNames.includes(prev)) srcSel.value = prev;
    }
  }

  function renderProxies(payload) {
    const items = payload.items || [];
    const total = payload.total || 0;
    state.currentItems = items;
    $("table-count").textContent = `显示 ${items.length} / ${total} 条`;

    const tbody = $("proxy-tbody");
    const empty = $("table-empty");
    const spinner = $("table-spinner");

    if (items.length === 0) {
      tbody.innerHTML = "";
      empty.style.display = "flex";
      if (state.isRunning) {
        spinner.hidden = false;
        $("empty-title").textContent = "正在处理…";
        $("empty-desc").textContent = "后台正在采集或验证代理，进度会实时显示在表格与日志中。";
      } else {
        spinner.hidden = true;
        $("empty-title").textContent = total === 0 ? "暂无代理数据" : "没有匹配的代理";
        $("empty-desc").textContent = total === 0
          ? "点击上方「运行自动流水线」开始从已启用来源采集并验证代理，或在「订阅管理」导入节点。"
          : "请尝试放宽筛选条件或点击「重置筛选」。";
      }
      return;
    }

    empty.style.display = "none";
    tbody.innerHTML = items.map((r) => {
      const checked = state.checkedIds.has(r.id) ? "checked" : "";
      const selected = state.selectedId === r.id ? "is-selected" : "";
      const loc = [r.country_code, r.city].filter(Boolean).join(" · ");
      const exitStr = [loc, r.exit_ip].filter(Boolean).join(" / ") || "—";
      const addr = r.node_name ? `${r.node_name} (${r.host}:${r.port})` : `${r.host}:${r.port}`;
      const isTesting = state.testingIds.has(r.id);
      return `
        <tr data-id="${r.id}" class="${selected}">
          <td class="col-check"><input type="checkbox" class="row-check" data-id="${r.id}" ${checked} /></td>
          <td class="mono" title="${esc(addr)}">${esc(addr)}</td>
          <td><span class="badge badge-proto">${esc(r.protocol)}</span></td>
          <td>${fmtStatusBadge(r.status)}</td>
          <td>${fmtLatency(r.latency_ms)}</td>
          <td>${esc(fmtAnon(r.anonymity))}</td>
          <td>${fmtResType(r.residential_type)}</td>
          <td class="mono" title="${esc(exitStr)}">${esc(exitStr)}</td>
          <td class="muted-small" title="${esc(r.source_id)}">${esc(r.source_id)}</td>
          <td><div style="display:flex;gap:4px"><button class="row-test-btn" data-test-id="${r.id}" type="button" ${isTesting ? "disabled" : ""}>${isTesting ? "测速中" : "测试"}</button><button class="row-copy-btn" data-copy-id="${r.id}" type="button" title="复制连接地址">复制</button></div></td>
        </tr>
      `;
    }).join("");
  }

  function renderGateways(payload) {
    renderMihomoStatus(payload.mihomo);
    if (payload.meta) state.gwMeta = payload.meta;
    if (Array.isArray(payload.endpoints)) state.gwEndpoints = payload.endpoints;
    const list = payload.gateways || [];
    state.gatewaysCache = list;
    const grid = $("gateways-grid");
    if (list.length === 0) {
      grid.innerHTML = `<div class="toolbar-card"><div class="empty-title">还没有配置出口端口</div><div class="empty-desc">点击右上角「+ 新增出口端口」创建你的第一个本地转发入口。</div></div>`;
      return;
    }
    grid.innerHTML = list.map((g) => {
      const rawHost = g.bind_host || g.listen_host || "127.0.0.1";
      const isAllIfaces = (rawHost === "0.0.0.0" || rawHost === "::" || rawHost === "*");
      const displayHost = isAllIfaces ? window.location.hostname : rawHost;
      const epList = (isAllIfaces && state.gwEndpoints && state.gwEndpoints.length > 0)
        ? state.gwEndpoints
        : [{ key: "default", label: isAllIfaces ? "访问" : "本地", host: displayHost }];
      const epRowsHtml = epList.map((ep) => {
        const epAddr = `${ep.host}:${g.listen_port}`;
        const hUrl = `http://${epAddr}`;
        const sUrl = `socks5://${epAddr}`;
        return `
          <div class="gw-ep-row">
            <span class="gw-ep-tag gw-ep-${esc(ep.key)}">${esc(ep.label)}</span>
            <span class="mono gw-ep-addr" title="${esc(epAddr)}">${esc(epAddr)}</span>
            <div class="gw-copy-group">
              <button class="btn-text gw-copy-btn" data-copy="${esc(hUrl)}" type="button" title="复制 ${esc(hUrl)}">HTTP</button>
              <button class="btn-text gw-copy-btn" data-copy="${esc(sUrl)}" type="button" title="复制 ${esc(sUrl)}">SOCKS5</button>
            </div>
          </div>
        `;
      }).join("");
      const pinnedObj = g.pinned_proxy_id
        ? (state.gwMeta.pinned_nodes || []).find((n) => Number(n.id) === Number(g.pinned_proxy_id))
        : null;
      const pinnedLabel = g.pinned_proxy_id
        ? `锁定:${pinnedObj ? (pinnedObj.node_name || `${pinnedObj.host}:${pinnedObj.port}`) : `ID ${g.pinned_proxy_id}`}`
        : "";
      const tags = [
        fmtMode(g.mode),
        g.mode === "pinned" ? "" : fmtOrigin(g.origin_filter),
        g.rotate_interval_minutes > 0 ? `每${g.rotate_interval_minutes}分换IP` : "",
        g.next_rotate_in_seconds != null ? `剩余${fmtCountdown(g.next_rotate_in_seconds)}` : "",
        g.session_count > 0 ? `会话:${g.session_count}` : "",
        g.protocol_filter ? `协议:${g.protocol_filter}` : "",
        g.anonymity_filter ? `匿名:${fmtAnon(g.anonymity_filter)}` : "",
        g.residential_filter ? `属性:${g.residential_filter === "residential_any" ? "住宅/ISP" : g.residential_filter}` : "",
        g.country_filter ? `地区:${g.country_filter}` : "",
        g.max_latency_ms > 0 ? `≤${g.max_latency_ms}ms` : "",
        g.source_filter ? `源:${g.source_filter}` : "",
        pinnedLabel,
      ].filter(Boolean);
      return `
        <div class="gw-card ${g.running ? "is-running" : ""}">
          <div class="gw-head">
            <div>
              <div class="gw-title">
                <span class="sched-dot ${g.running ? "on" : ""}" style="margin-top:0"></span>
                <span>${esc(g.name)}</span>
              </div>
              <div class="muted-small">匹配可用节点：<b>${g.pool_match_count ?? 0}</b> 个 · 活跃连接 ${g.active_conns ?? 0}</div>
            </div>
            <span class="badge ${g.running ? "badge-valid" : "badge-pending"}">${g.running ? "监听中" : "已停止"}</span>
          </div>

          <div class="gw-port-box gw-ep-box">${epRowsHtml}</div>

          <div class="gw-tags">${tags.map((t) => `<span class="gw-tag">${esc(t)}</span>`).join("")}</div>

          <div class="gw-stats">
            <div class="gw-stat-cell"><div class="gw-stat-k">请求数</div><div class="gw-stat-v">${g.total_requests ?? 0}</div></div>
            <div class="gw-stat-cell"><div class="gw-stat-k">成功 / 失败</div><div class="gw-stat-v">${g.success_requests ?? 0} / ${g.failed_requests ?? 0}</div></div>
            <div class="gw-stat-cell"><div class="gw-stat-k">当前出口</div><div class="gw-stat-v mono">${esc(g.last_exit_ip || "—")}</div></div>
          </div>
          <div class="muted-small" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
            <span>流量：<b>↑ ${fmtBytes(g.bytes_up)}</b> / <b>↓ ${fmtBytes(g.bytes_down)}</b>${g.blocked_requests > 0 ? ` · <span style="color:var(--warn)">拦截 ${g.blocked_requests}</span>` : ""}</span>
            <button class="btn-text" style="padding:0 4px;font-size:11px" data-gw-iplogs="${g.id}" data-gw-name="${esc(g.name)}" type="button">IP记录</button>
          </div>

          ${g.last_test_ok === true
            ? `<div class="detail-last-banner ok" style="margin:0">实测可用 · ${g.last_test_latency_ms ?? "—"} ms · ${esc(g.last_exit_ip || "")} ${g.last_test_location ? `(${esc(g.last_test_location)} · ${esc(g.last_test_type || "")})` : ""} · ${esc(g.last_test_at || "")}</div>`
            : (g.last_test_ok === false
                ? `<div class="detail-last-banner fail" style="margin:0">实测失败 · ${esc(g.last_test_error || "")} · ${esc(g.last_test_at || "")}</div>`
                : "")}
          ${g.last_upstream ? `<div class="muted-small">当前/最近上游：<code>${esc(g.last_upstream)}</code>${g.last_used_at ? ` (${esc(g.last_used_at)})` : ""}</div>` : ""}
          ${g.listen_error ? `<div class="source-err">监听失败：${esc(g.listen_error)}</div>` : (g.last_error ? `<div class="muted-small" style="color:var(--danger)">最近错误：${esc(g.last_error)}</div>` : "")}

          <div class="gw-actions">
            <div class="gw-actions-left">
              ${g.running
                ? `<button class="btn" data-gw-stop="${g.id}" type="button">停止</button>`
                : `<button class="btn btn-primary" data-gw-start="${g.id}" type="button">启动</button>`}
              <button class="btn" data-gw-test="${g.id}" type="button" ${state.testingGwIds.has(g.id) ? "disabled" : ""} title="实际通过此端口测一次 HTTP + HTTPS 连通性与出口 IP">${state.testingGwIds.has(g.id) ? "测试中…" : "测试"}</button>
              <button class="btn" data-gw-rotate="${g.id}" type="button" title="立即切换到另一个不同出口 IP">换 IP</button>
              <button class="btn" data-gw-edit="${g.id}" type="button">编辑</button>
            </div>
            <button class="btn-text" style="color:var(--danger)" data-gw-del="${g.id}" type="button">删除</button>
          </div>
        </div>
      `;
    }).join("");
  }

  function renderSubscriptions(payload) {
    renderMihomoStatus(payload.mihomo);
    const sc = payload.schedule;
    if (sc) {
      const pSel = $("sub-sched-probe");
      const uSel = $("sub-sched-update");
      const statusEl = $("sub-sched-status");
      if (!state.subSchedDirty && document.activeElement !== pSel && pSel) {
        const pv = String(sc.probe_interval_minutes ?? 60);
        if (!Array.from(pSel.options).some((o) => o.value === pv)) {
          pSel.insertAdjacentHTML("beforeend", `<option value="${esc(pv)}">每 ${esc(pv)} 分钟</option>`);
        }
        pSel.value = pv;
      }
      if (!state.subSchedDirty && document.activeElement !== uSel && uSel) {
        const uv = String(sc.update_interval_hours ?? 24);
        if (!Array.from(uSel.options).some((o) => o.value === uv)) {
          uSel.insertAdjacentHTML("beforeend", `<option value="${esc(uv)}">每 ${esc(uv)} 小时</option>`);
        }
        uSel.value = uv;
      }
      if (statusEl) {
        const pTxt = sc.probe_interval_minutes > 0
          ? `自动测速：每 ${sc.probe_interval_minutes} 分钟（${sc.next_probe_in_seconds != null ? `${fmtCountdown(sc.next_probe_in_seconds)} 后` : "待排期"}）`
          : "自动测速：已关闭";
        const uTxt = sc.update_interval_hours > 0
          ? `自动更新：每 ${sc.update_interval_hours} 小时（${sc.next_update_in_seconds != null ? `${fmtCountdown(sc.next_update_in_seconds)} 后` : "待排期"}）`
          : "自动更新：已关闭";
        statusEl.textContent = `${pTxt}  ·  ${uTxt}`;
      }
    }
    const list = payload.subscriptions || [];
    const box = $("subscriptions-list");
    if (list.length === 0) {
      box.innerHTML = `<div class="empty-state" style="padding:28px"><div class="empty-title">暂无已导入订阅</div><div class="empty-desc">在上方填写订阅链接或直接粘贴 Clash YAML / Base64 / 节点链接后点击「解析并导入」。</div></div>`;
      return;
    }
    box.innerHTML = list.map((s) => `
      <div class="sub-item">
        <div style="min-width:0;flex:1">
          <div style="font-weight:700;font-size:13px">${esc(s.name)} <span class="badge ${s.last_ok === 0 ? "badge-failed" : "badge-valid"}">${s.last_ok === 0 ? "失败" : "正常"}</span></div>
          <div class="sub-item-meta">${s.url ? esc(s.url) : "（粘贴导入的静态内容）"}</div>
          <div class="sub-item-meta">池内节点 <b>${s.db_total ?? 0}</b> · 可用 <b>${s.db_valid ?? 0}</b> · 上次解析 ${s.last_count ?? 0} 条 · 更新于 ${esc(s.last_updated_at || "—")}</div>
          ${s.last_error ? `<div class="source-err">${esc(s.last_error)}</div>` : ""}
        </div>
        <div class="gw-actions-left">
          ${s.url ? `<button class="btn" data-sub-refresh="${s.id}" type="button">刷新</button>` : ""}
          <button class="btn-text" style="color:var(--danger)" data-sub-del="${s.id}" type="button">删除</button>
        </div>
      </div>
    `).join("");
  }

  function renderDetailObj(d) {
    const ep = d.bridge_port
      ? `http://127.0.0.1:${d.bridge_port}`
      : (d.username && d.password
          ? `${d.protocol}://${d.username}:${d.password}@${d.host}:${d.port}`
          : `${d.protocol}://${d.host}:${d.port}`);
    state.selectedEndpoint = ep;
    state.selectedDetail = d;
    const setExitBtn = $("btn-set-exit");
    if (setExitBtn) {
      setExitBtn.disabled = false;
      const existingGw = (state.gatewaysCache || []).find(
        (g) => g.mode === "pinned" && Number(g.pinned_proxy_id) === Number(d.id)
      );
      if (existingGw) {
        setExitBtn.textContent = `查看出口 :${existingGw.listen_port}`;
        setExitBtn.title = `已存在固定出口「${existingGw.name}」(端口 ${existingGw.listen_port})，点击跳转到出口网关`;
      } else {
        setExitBtn.textContent = "设为出口";
        setExitBtn.title = "为当前节点一键创建固定对外出口端口（Pinned 锁定），创建后跳转到「出口网关」";
      }
    }
    const tBtn = $("btn-test-detail");
    tBtn.disabled = state.testingIds.has(d.id);
    tBtn.textContent = state.testingIds.has(d.id) ? "测速中…" : "测试";

    const hist = d.history || [];
    let lastBanner = "";
    if (hist.length > 0) {
      const h0 = hist[0];
      if (h0.ok) {
        lastBanner = `<div class="detail-last-banner ok">最近成功 · ${h0.latency_ms ?? "—"} ms · ${esc((h0.checked_at || "").slice(5))}</div>`;
      } else {
        lastBanner = `<div class="detail-last-banner fail">最近失败 · ${esc(h0.error || "failed")} · ${esc((h0.checked_at || "").slice(5))}</div>`;
      }
    }

    const histHtml = hist.length
      ? hist.map((h) => `
          <div class="hist-item">
            <span>${esc((h.checked_at || "").slice(5))} · ${h.ok ? `<b style="color:var(--ok)">成功</b>` : `<b style="color:var(--danger)">失败</b>`}</span>
            <span class="mono">${h.ok ? `${h.latency_ms ?? "—"} ms` : esc((h.error || "").slice(0, 26))}</span>
          </div>
        `).join("")
      : `<div class="muted-small">暂无探测记录</div>`;

    $("detail-body").innerHTML = `
      ${lastBanner}
      <div class="detail-endpoint">${esc(ep)}</div>
      <div class="kv-list">
        <div class="kv-k">节点 ID</div><div class="kv-v mono">${d.id}</div>
        ${d.node_name ? `<div class="kv-k">节点名</div><div class="kv-v">${esc(d.node_name)}</div>` : ""}
        <div class="kv-k">协议</div><div class="kv-v"><span class="badge badge-proto">${esc(d.protocol)}</span></div>
        ${d.bridge_port ? `<div class="kv-k">内部桥接</div><div class="kv-v mono">127.0.0.1:${d.bridge_port} <span class="muted-small">（仅容器内，对外请点右上「设为出口」）</span></div>` : ""}
        <div class="kv-k">状态</div><div class="kv-v">${fmtStatusBadge(d.status)}</div>
        <div class="kv-k">延迟</div><div class="kv-v">${fmtLatency(d.latency_ms)}</div>
        <div class="kv-k">匿名度</div><div class="kv-v">${esc(fmtAnon(d.anonymity))}</div>
        <div class="kv-k">出口属性</div><div class="kv-v">${fmtResType(d.residential_type)}</div>
        <div class="kv-k">出口 IP</div><div class="kv-v mono">${esc(d.exit_ip || "—")}</div>
        <div class="kv-k">地区</div><div class="kv-v">${esc([d.country_name || d.country_code, d.region, d.city].filter(Boolean).join(" / ") || "—")}</div>
        <div class="kv-k">ASN</div><div class="kv-v">${esc(d.asn || "—")}</div>
        <div class="kv-k">ISP / 组织</div><div class="kv-v">${esc(d.isp || d.org || "—")}</div>
        <div class="kv-k">来源</div><div class="kv-v">${esc(d.source_id)}</div>
        <div class="kv-k">成功 / 失败</div><div class="kv-v">${d.success_count ?? 0} / ${d.fail_count ?? 0}</div>
        <div class="kv-k">最近探测</div><div class="kv-v">${esc(d.last_checked_at || "—")}</div>
        <div class="kv-k">过期时间</div><div class="kv-v">${esc(d.expires_at || "—")}</div>
        ${d.last_error ? `<div class="kv-k">最后错误</div><div class="kv-v" style="color:var(--danger)">${esc(d.last_error)}</div>` : ""}
      </div>
      <div class="hist-title">验证历史（最近 20 次）</div>
      ${histHtml}
    `;
  }

  async function loadDetail(id) {
    if (!id) return;
    try {
      const d = await api(`/api/proxies/${id}`);
      renderDetailObj(d);
    } catch (err) {
      toast(`加载详情失败: ${err.message}`);
    }
  }

  async function testSingleProxy(id) {
    if (!id || state.testingIds.has(id)) return;
    state.testingIds.add(id);
    // Immediate button feedback in table & detail pane
    document.querySelectorAll(`[data-test-id="${id}"]`).forEach((b) => {
      b.disabled = true;
      b.textContent = "测速中";
    });
    if (state.selectedId === id) {
      const tBtn = $("btn-test-detail");
      tBtn.disabled = true;
      tBtn.textContent = "测速中…";
    }
    try {
      const res = await api("/api/proxies/test", {
        method: "POST",
        body: JSON.stringify({ id }),
      });
      toast(res.message || (res.ok ? "测试成功" : "测试失败"));
      state.selectedId = id;
      if (res.detail) renderDetailObj(res.detail);
      await refreshAll(true);
    } catch (err) {
      toast(`测试异常: ${err.message}`);
    } finally {
      state.testingIds.delete(id);
      if (state.selectedId === id) {
        const tBtn = $("btn-test-detail");
        tBtn.disabled = false;
        tBtn.textContent = "测试";
      }
      document.querySelectorAll(`[data-test-id="${id}"]`).forEach((b) => {
        b.disabled = false;
        b.textContent = "测试";
      });
    }
  }

  function appendLogs(logs) {
    if (!logs || logs.length === 0) return;
    const box = $("log-box");
    const frag = document.createDocumentFragment();
    for (const lg of logs) {
      state.lastLogId = Math.max(state.lastLogId, lg.id || 0);
      const div = document.createElement("div");
      div.className = `log-line ${lg.level || "INFO"}`;
      const t = (lg.ts || "").slice(11);
      div.textContent = `${t} ${String(lg.level || "INFO").padEnd(5)} ${lg.message}`;
      frag.appendChild(div);
    }
    box.appendChild(frag);
    while (box.childElementCount > 600) {
      box.removeChild(box.firstElementChild);
    }
    if ($("log-autoscroll").checked) {
      box.scrollTop = box.scrollHeight;
    }
  }

  // ---------- Refresh Loops ----------
  async function refreshGateways() {
    try { renderGateways(await api("/api/gateways")); } catch {}
  }

  async function refreshSubscriptions() {
    try { renderSubscriptions(await api("/api/subscriptions")); } catch {}
  }

  async function refreshAll(includeSources = true) {
    try {
      const qs = getFilterParams().toString();
      const tasks = [
        api("/api/state"),
        api(`/api/proxies?${qs}`),
        api(`/api/logs?after_id=${state.lastLogId}&limit=200`),
      ];
      if (includeSources) tasks.push(api("/api/sources"));
      const [st, pr, lg, sr] = await Promise.all(tasks);
      renderState(st);
      renderProxies(pr);
      appendLogs(lg.logs);
      if (sr) renderSources(sr);
      if (state.tab === "gateways") await refreshGateways();
      if (state.tab === "subscriptions") await refreshSubscriptions();
    } catch {}
  }

  function schedulePoll() {
    clearTimeout(state.pollTimer);
    const delay = state.isRunning ? 1000 : 2800;
    state.pollTimer = setTimeout(async () => {
      await refreshAll(true);
      schedulePoll();
    }, delay);
  }

  function parseCsvList(str, upper = false) {
    return (str || "")
      .split(",")
      .map((s) => (upper ? s.trim().toUpperCase() : s.trim()))
      .filter(Boolean);
  }

  function renderGwPickerChips() {
    const meta = state.gwMeta || { countries: [], protocols: [], sources: [] };
    const origin = $("gw-origin").value || "public";
    const selProtos = new Set(parseCsvList($("gw-proto").value.toLowerCase()));
    const selCountries = new Set(parseCsvList($("gw-country").value, true));
    const selSources = new Set(parseCsvList($("gw-source").value));

    const protos = meta.protocols || [];
    $("gw-proto-chips").innerHTML = protos.length
      ? protos.map((p) => {
          const cnt = origin === "public" ? p.valid_public : origin === "subscription" ? p.valid_sub : p.valid_all;
          const act = selProtos.has(p.protocol) ? "is-active" : "";
          return `<button class="chip-btn ${act}" type="button" data-pick-proto="${esc(p.protocol)}">${esc(p.protocol.toUpperCase())} <span class="chip-count">${cnt ?? 0}</span></button>`;
        }).join("")
      : `<span class="muted-small">暂无协议数据</span>`;

    const countriesAll = (meta.countries || []).slice().sort((a, b) => {
      const ca = origin === "public" ? a.valid_public : origin === "subscription" ? a.valid_sub : a.valid_all;
      const cb = origin === "public" ? b.valid_public : origin === "subscription" ? b.valid_sub : b.valid_all;
      return (cb - ca) || (b.total - a.total);
    });
    const countries = state.showAllCountries
      ? countriesAll
      : countriesAll.filter((c) => {
          const cnt = origin === "public" ? c.valid_public : origin === "subscription" ? c.valid_sub : c.valid_all;
          return cnt > 0 || selCountries.has(c.cc);
        });
    const togBtn = $("btn-gw-toggle-all-countries");
    if (togBtn) {
      togBtn.textContent = state.showAllCountries
        ? "仅看有可用节点的国家"
        : `显示全部国家 (${countriesAll.length})`;
    }
    $("gw-country-chips").innerHTML = countries.length
      ? countries.map((c) => {
          const cnt = origin === "public" ? c.valid_public : origin === "subscription" ? c.valid_sub : c.valid_all;
          const act = selCountries.has(c.cc) ? "is-active" : "";
          const cnLabel = fmtCountryLabel(c.cc, c.cn);
          return `<button class="chip-btn ${act}" type="button" data-pick-country="${esc(c.cc)}" title="${esc(c.cn || cnLabel)} (${esc(c.cc)})">${esc(cnLabel)} <span class="muted-small" style="color:inherit;opacity:.75">${esc(c.cc)}</span> <span class="chip-count">${cnt ?? 0}</span></button>`;
        }).join("")
      : `<span class="muted-small">当前范围暂无可用国家，可点右上角「显示全部国家」</span>`;

    // Highlight active region preset button when its exact country set is selected
    const selKey = Array.from(selCountries).sort().join(",");
    document.querySelectorAll("#gw-region-presets [data-gw-region]").forEach((btn) => {
      const k = btn.dataset.gwRegion;
      if (k === "clear") {
        btn.classList.remove("is-active");
        return;
      }
      const presetKey = (REGION_PRESETS[k] || "").split(",").sort().join(",");
      btn.classList.toggle("is-active", Boolean(selKey) && selKey === presetKey);
    });

    const sources = (meta.sources || []).filter((s) => origin === "all" || s.origin === origin);
    $("gw-source-chips").innerHTML = sources.length
      ? sources.map((s) => {
          const act = selSources.has(s.source_id) ? "is-active" : "";
          return `<button class="chip-btn ${act}" type="button" data-pick-source="${esc(s.source_id)}">${esc(s.source_id)} <span class="chip-count">${s.valid ?? 0}</span></button>`;
        }).join("")
      : `<span class="muted-small">暂无来源数据</span>`;

    renderGwPinPicker();
  }

  function renderGwPinPicker() {
    const groupBox = $("gw-pin-group-chips");
    const nodeBox = $("gw-pin-node-chips");
    const selLabel = $("gw-pin-selected-label");
    if (!groupBox || !nodeBox) return;

    const allNodes = state.gwMeta.pinned_nodes || [];
    const curPid = Number($("gw-pinned").value || 0);
    const q = ($("gw-pin-search")?.value || "").trim().toLowerCase();

    // Collect subscription groups dynamically
    const subSources = Array.from(new Set(allNodes.filter((n) => n.origin === "subscription").map((n) => n.source_id))).sort();
    const groups = [
      { key: "all", label: "全部" },
      ...subSources.map((sid) => ({ key: sid, label: sid.replace(/^sub:/, "") })),
      { key: "public", label: "公开池可用" },
    ];
    if (!groups.some((g) => g.key === state.gwPinGroup)) state.gwPinGroup = "all";

    groupBox.innerHTML = groups.map((g) => {
      const cnt = g.key === "all"
        ? allNodes.length
        : (g.key === "public"
            ? allNodes.filter((n) => n.origin !== "subscription").length
            : allNodes.filter((n) => n.source_id === g.key).length);
      const act = state.gwPinGroup === g.key ? "is-active" : "";
      return `<button class="chip-btn ${act}" type="button" data-gw-pin-group="${esc(g.key)}">${esc(g.label)} <span class="chip-count">${cnt}</span></button>`;
    }).join("");

    const filtered = allNodes.filter((n) => {
      if (state.gwPinGroup === "public" && n.origin === "subscription") return false;
      if (state.gwPinGroup !== "all" && state.gwPinGroup !== "public" && n.source_id !== state.gwPinGroup) return false;
      if (q) {
        const hay = `${n.id} ${n.node_name || ""} ${n.host || ""} ${n.country_code || ""} ${n.protocol || ""} ${n.source_id || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).slice(0, 160);

    const statusLabelMap = { valid: "可用", pending: "待测", expired: "过期", failed: "失效" };
    nodeBox.innerHTML = filtered.length
      ? filtered.map((n) => {
          const st = ["valid", "pending", "expired", "failed"].includes(n.status) ? n.status : "pending";
          const act = curPid && Number(n.id) === curPid ? "is-active" : "";
          const label = n.node_name || `${n.host}:${n.port}`;
          const badge = st === "valid" ? `${n.latency_ms ?? "—"}ms` : (statusLabelMap[st] || st);
          const cc = n.country_code ? `${n.country_code} ` : "";
          return `<button class="chip-btn fp-node-${st} ${act}" type="button" data-gw-pin-node="${n.id}" title="#${n.id} · ${esc(n.protocol)} · ${esc(n.source_id)} · ${esc(statusLabelMap[st] || st)}"><span class="fp-status-dot"></span>${esc(label)} <span class="chip-count">${esc(cc)}${esc(badge)}</span></button>`;
        }).join("")
      : `<span class="muted-small">没有匹配的节点</span>`;

    if (selLabel) {
      if (curPid > 0) {
        const hit = allNodes.find((n) => Number(n.id) === curPid);
        selLabel.textContent = hit
          ? `已锁定 #${curPid}：${hit.node_name || `${hit.host}:${hit.port}`} (${hit.protocol}${hit.latency_ms != null ? ` · ${hit.latency_ms}ms` : ""})`
          : `已锁定节点 ID #${curPid}`;
        selLabel.style.color = "var(--ok)";
      } else {
        selLabel.textContent = "未锁定节点（按上方筛选条件轮换/调度）";
        selLabel.style.color = "";
      }
    }
  }

  // ---------- Modals ----------
  function openGwModal(existing = null) {
    $("gw-error").hidden = true;
    $("gw-modal-title").textContent = existing ? `编辑出口端口 · ${existing.listen_port}` : "新增出口端口";
    $("gw-id").value = existing ? existing.id : "";
    $("gw-name").value = existing ? existing.name : "";
    const maxPort = state.gatewaysCache.reduce((m, g) => Math.max(m, Number(g.listen_port) || 0), 18087);
    $("gw-port").value = existing ? existing.listen_port : (maxPort + 1);
    $("gw-host").value = existing ? (existing.bind_host || existing.listen_host) : "0.0.0.0";
    $("gw-mode").value = existing ? existing.mode : "rotate";
    $("gw-origin").value = existing ? existing.origin_filter : "public";
    $("gw-anon").value = existing ? existing.anonymity_filter : "";
    $("gw-res").value = existing ? existing.residential_filter : "";
    $("gw-proto").value = existing ? existing.protocol_filter : "";
    $("gw-country").value = existing ? existing.country_filter : "";
    $("gw-maxlat").value = existing ? existing.max_latency_ms : 0;
    $("gw-retries").value = existing ? existing.max_retries : 3;
    $("gw-pinned").value = existing && existing.pinned_proxy_id ? existing.pinned_proxy_id : "";
    $("gw-rotmin").value = existing ? (existing.rotate_interval_minutes || 0) : 0;
    $("gw-source").value = existing ? existing.source_filter : "";
    if ($("gw-pin-search")) $("gw-pin-search").value = "";
    if (existing && existing.pinned_proxy_id) {
      const hit = (state.gwMeta.pinned_nodes || []).find((n) => Number(n.id) === Number(existing.pinned_proxy_id));
      state.gwPinGroup = hit ? (hit.origin === "subscription" ? hit.source_id : "public") : "all";
    } else {
      state.gwPinGroup = "all";
    }
    renderGwPickerChips();
    $("gw-modal").hidden = false;
  }

  async function openIpLogsModal(gatewayId = 0, gwName = "") {
    state.ipLogsGwId = Number(gatewayId || 0);
    $("iplogs-title").textContent = state.ipLogsGwId > 0 ? `IP 变更记录 · ${gwName || `#${state.ipLogsGwId}`}` : "出口 IP 变更记录（全部端口）";
    $("iplogs-modal").hidden = false;
    await loadIpLogs();
  }

  async function loadIpLogs() {
    const box = $("iplogs-body");
    try {
      const gid = Number(state.ipLogsGwId || 0);
      const res = await api(`/api/gateways/ip-logs?limit=200&gateway_id=${gid}`);
      const logs = res.logs || [];
      if (!logs.length) {
        box.innerHTML = `<div class="empty-state" style="padding:26px"><div class="empty-desc">暂无 IP 变更记录（执行换 IP、网关测试或 sticky 节点切换时会自动记录）</div></div>`;
        return;
      }
      box.innerHTML = logs.map((lg) => `
        <div class="hist-item" style="margin:0;border-radius:0;border-bottom:1px solid var(--border);padding:8px 10px;align-items:center">
          <div style="min-width:0;flex:1">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <span class="mono" style="color:var(--text-soft)">${esc((lg.ts || "").slice(5))}</span>
              <span class="badge badge-proto">${esc(lg.listen_port ? `:${lg.listen_port}` : "")} ${esc(lg.gateway_name || "")}</span>
              <span class="badge ${lg.ok ? "badge-valid" : "badge-failed"}">${esc(lg.reason || "切换")}</span>
            </div>
            <div class="mono" style="margin-top:3px;font-size:11.5px;overflow-wrap:anywhere">
              ${esc(lg.old_ip || "—")} → <b>${esc(lg.new_ip || "—")}</b>
              ${lg.node_label ? ` <span class="muted-small">· ${esc(lg.node_label)}</span>` : ""}
              ${lg.detail ? ` <span class="muted-small">(${esc(lg.detail)})</span>` : ""}
            </div>
          </div>
        </div>
      `).join("");
    } catch (e) {
      box.innerHTML = `<div class="source-err" style="padding:12px">加载失败: ${esc(e.message)}</div>`;
    }
  }

  // ---------- Events ----------
  function renderFpModal() {
    const d = state.fpDraft;
    const isSubMode = d.mode === "subscription" || d.mode === "node";
    document.querySelectorAll("#fp-mode-chips [data-fp-mode]").forEach((btn) => {
      const m = btn.dataset.fpMode;
      const act = m === "sub_pick" ? isSubMode : m === d.mode;
      btn.classList.toggle("is-active", act);
    });
    $("fp-sub-group").hidden = !isSubMode;
    $("fp-node-group").hidden = !isSubMode;
    $("fp-custom-group").hidden = d.mode !== "custom";
    $("fp-custom-url").value = d.custom_url || "";
    $("fp-apply-sources").checked = Boolean(d.apply_to_sources);
    $("fp-apply-subs").checked = Boolean(d.apply_to_subscriptions);

    const subs = state.fpData.subscriptions || [];
    const allNodes = state.fpData.nodes || [];
    // If editing an existing single node and subscription_name wasn't saved, infer it from the node
    if (isSubMode && !d.subscription_name && d.proxy_id) {
      const match = allNodes.find((n) => Number(n.id) === Number(d.proxy_id));
      if (match) d.subscription_name = match.subscription_name;
    }
    if (isSubMode && !d.subscription_name && subs.length > 0) {
      d.subscription_name = subs[0].name;
    }

    $("fp-sub-chips").innerHTML = subs.length
      ? [
          ...subs.map((s) => {
            const act = d.subscription_name === s.name ? "is-active" : "";
            return `<button class="chip-btn ${act}" type="button" data-fp-sub="${esc(s.name)}">${esc(s.name)} <span class="chip-count">可用 ${s.db_valid ?? 0}/${s.db_total ?? 0}</span></button>`;
          }),
        ].join("")
      : `<span class="muted-small">暂无已导入订阅</span>`;

    // Strictly filter nodes to the selected subscription!
    const filteredNodes = allNodes
      .filter((n) => !d.subscription_name || n.subscription_name === d.subscription_name)
      .slice()
      .sort((a, b) => {
        const av = a.status === "valid" ? 0 : 1;
        const bv = b.status === "valid" ? 0 : 1;
        return (av - bv) || ((a.latency_ms ?? 99999) - (b.latency_ms ?? 99999));
      });

    const statusLabelMap = { valid: "可用", pending: "待测", expired: "过期", failed: "失效" };
    const statusCount = { valid: 0, pending: 0, expired: 0, failed: 0 };
    filteredNodes.forEach((n) => {
      if (statusCount[n.status] != null) statusCount[n.status] += 1;
    });

    const legendHtml = `
      <span class="fp-legend">
        <span class="fp-legend-item"><span class="fp-status-dot" style="background:var(--ok)"></span>可用 ${statusCount.valid}</span>
        <span class="fp-legend-item"><span class="fp-status-dot" style="background:var(--primary)"></span>待测 ${statusCount.pending}</span>
        <span class="fp-legend-item"><span class="fp-status-dot" style="background:var(--warn)"></span>过期 ${statusCount.expired}</span>
        <span class="fp-legend-item"><span class="fp-status-dot" style="background:var(--danger)"></span>失效 ${statusCount.failed}</span>
      </span>
    `;
    $("fp-node-label").innerHTML = d.subscription_name
      ? `第 2 步：选择 [${esc(d.subscription_name)}] 的节点（共 ${filteredNodes.length} 个）${legendHtml}`
      : `第 2 步：选择节点${legendHtml}`;

    const autoBtnAct = d.mode === "subscription" ? "is-active" : "";
    const autoBtn = d.subscription_name
      ? `<button class="chip-btn ${autoBtnAct}" type="button" data-fp-auto="1">自动（选该订阅最快可用节点）</button>`
      : "";

    $("fp-node-chips").innerHTML = filteredNodes.length
      ? autoBtn + filteredNodes.map((n) => {
          const st = ["valid", "pending", "expired", "failed"].includes(n.status) ? n.status : "pending";
          const act = d.mode === "node" && Number(d.proxy_id) === Number(n.id) ? "is-active" : "";
          const badge = st === "valid" ? `${n.latency_ms ?? "—"}ms` : (statusLabelMap[st] || st);
          return `<button class="chip-btn fp-node-${st} ${act}" type="button" data-fp-node="${n.id}" title="${esc(statusLabelMap[st] || st)} · ${esc(n.protocol)} · ${esc(n.node_name)}"><span class="fp-status-dot"></span>${esc(n.node_name)} <span class="chip-count">${esc(n.country_code || "")} ${esc(badge)}</span></button>`;
        }).join("")
      : `<span class="muted-small">该订阅下暂无已桥接节点</span>`;
  }

  async function openFpModal() {
    try {
      const res = await api("/api/fetch-proxy");
      state.fpData = { subscriptions: res.subscriptions || [], nodes: res.nodes || [] };
      state.fpDraft = { ...(res.config || state.fpDraft) };
      $("fp-test-banner").hidden = true;
      renderFpModal();
      $("fp-modal").hidden = false;
    } catch (e) {
      toast(`加载前置代理设置失败: ${e.message}`);
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("btn-theme").addEventListener("click", () => {
      applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
    });

    $("btn-refresh").addEventListener("click", () => {
      refreshAll(true).then(() => toast("已刷新"));
    });

    $("btn-run-pipeline").addEventListener("click", async () => {
      try {
        const res = await api("/api/actions/run", { method: "POST" });
        toast(res.message || "已启动自动流水线");
        await refreshAll(true);
        schedulePoll();
      } catch (e) { toast(e.message); }
    });

    $("btn-verify-selected").addEventListener("click", async () => {
      const ids = Array.from(state.checkedIds);
      if (!ids.length) {
        if (state.selectedId) ids.push(state.selectedId);
        else return toast("请先勾选或选中要验证的代理");
      }
      try {
        const res = await api("/api/actions/verify-selected", { method: "POST", body: JSON.stringify({ ids }) });
        toast(res.message || "已开始验证选中项");
        await refreshAll(false);
        schedulePoll();
      } catch (e) { toast(e.message); }
    });

    $("btn-copy-selected").addEventListener("click", async () => {
      const ids = Array.from(state.checkedIds);
      if (!ids.length && state.selectedId) ids.push(state.selectedId);
      if (!ids.length) return toast("请先勾选要复制的节点");
      // Map checked IDs from currentItems first; fetch missing ones via API if filtered out
      const byId = new Map(state.currentItems.map((it) => [Number(it.id), it]));
      const lines = [];
      for (const id of ids) {
        let row = byId.get(Number(id));
        if (!row) {
          try { row = await api(`/api/proxies/${id}`); } catch {}
        }
        if (row) lines.push(formatProxyCopyLine(row));
      }
      if (!lines.length) return toast("未找到可复制的节点");
      copyText(lines.join("\n"), `已复制 ${lines.length} 条`);
    });

    $("btn-verify-all").addEventListener("click", async () => {
      try {
        const res = await api("/api/actions/verify-all", { method: "POST" });
        toast(res.message || "已开始验证全部");
        await refreshAll(false);
        schedulePoll();
      } catch (e) { toast(e.message); }
    });

    $("btn-clear-failed").addEventListener("click", async () => {
      const btn = $("btn-clear-failed");
      const src = $("filter-source").value || "";
      const originFilter = $("filter-origin").value || "";
      // Safe default: only clear public failed nodes unless the user explicitly selected a subscription view
      let origin = "public";
      let scopeDesc = "公开池（不会删除你的订阅节点）";
      if (src.startsWith("sub:")) {
        origin = "subscription";
        scopeDesc = `订阅 ${src.slice(4)}`;
      } else if (originFilter === "subscription") {
        origin = "subscription";
        scopeDesc = "所有订阅节点";
      } else if (src) {
        origin = "public";
        scopeDesc = `公开来源 ${src}`;
      }
      btn.disabled = true;
      try {
        const pre = await api("/api/proxies/clear-failed", {
          method: "POST",
          body: JSON.stringify({ origin, source: src, dry_run: true }),
        });
        const cnt = Number(pre.count || 0);
        if (cnt <= 0) {
          toast(`当前范围（${scopeDesc}）没有已失效节点`);
          return;
        }
        if (!window.confirm(`确定清理 ${cnt} 条已失效节点吗？\n范围：${scopeDesc}`)) {
          return;
        }
        const res = await api("/api/proxies/clear-failed", {
          method: "POST",
          body: JSON.stringify({ origin, source: src }),
        });
        toast(res.message || `已清理 ${res.deleted || 0} 条`);
        state.checkedIds.clear();
        updateCopySelectedBtn();
        await refreshAll(true);
      } catch (e) {
        toast(`清理失败: ${e.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-cancel").addEventListener("click", async () => {
      try {
        const res = await api("/api/actions/cancel", { method: "POST", body: JSON.stringify({ lane: "all" }) });
        toast(res.message || "已发送取消信号");
        await refreshAll(false);
      } catch (e) { toast(e.message); }
    });
    const cancelSubBtn = $("btn-cancel-sub");
    if (cancelSubBtn) {
      cancelSubBtn.addEventListener("click", async () => {
        try {
          const res = await api("/api/actions/cancel", { method: "POST", body: JSON.stringify({ lane: "sub" }) });
          toast(res.message || "已取消订阅测速");
          await refreshAll(false);
        } catch (e) { toast(e.message); }
      });
    }

    $("btn-sched-start").addEventListener("click", async () => {
      try {
        const iv = parseInt($("sched-interval").value, 10) || 15;
        await api("/api/scheduler/start", { method: "POST", body: JSON.stringify({ interval_minutes: iv }) });
        toast(`定时调度已启动（每 ${iv} 分钟）`);
        await refreshAll(true);
        schedulePoll();
      } catch (e) { toast(e.message); }
    });

    $("btn-sched-stop").addEventListener("click", async () => {
      try {
        await api("/api/scheduler/stop", { method: "POST" });
        toast("定时调度已停止");
        await refreshAll(false);
      } catch (e) { toast(e.message); }
    });

    let qTimer;
    $("filter-q").addEventListener("input", () => {
      clearTimeout(qTimer);
      qTimer = setTimeout(() => refreshAll(false), 180);
    });
    for (const id of ["filter-origin", "filter-protocol", "filter-status", "filter-anonymity", "filter-residential", "filter-source", "filter-country"]) {
      $(id).addEventListener("change", () => refreshAll(false));
    }
    $("btn-reset-filters").addEventListener("click", () => {
      for (const id of ["filter-q", "filter-origin", "filter-protocol", "filter-status", "filter-anonymity", "filter-residential", "filter-source", "filter-country"]) {
        $(id).value = "";
      }
      refreshAll(false);
    });

    $("check-all").addEventListener("change", (e) => {
      if (e.target.checked) state.currentItems.forEach((r) => state.checkedIds.add(r.id));
      else state.currentItems.forEach((r) => state.checkedIds.delete(r.id));
      updateCopySelectedBtn();
      renderProxies({ items: state.currentItems, total: state.currentItems.length });
    });

    $("proxy-tbody").addEventListener("click", (e) => {
      const cp = e.target.closest("[data-copy-id]");
      if (cp) {
        e.stopPropagation();
        const id = Number(cp.dataset.copyId);
        const row = state.currentItems.find((it) => Number(it.id) === id);
        if (row) copyText(formatProxyCopyLine(row), "已复制");
        return;
      }
      const tb = e.target.closest("[data-test-id]");
      if (tb) {
        e.stopPropagation();
        const id = Number(tb.dataset.testId);
        state.selectedId = id;
        document.querySelectorAll("#proxy-tbody tr.is-selected").forEach((el) => el.classList.remove("is-selected"));
        const tr = tb.closest("tr");
        if (tr) tr.classList.add("is-selected");
        testSingleProxy(id);
        return;
      }
      const cb = e.target.closest(".row-check");
      if (cb) {
        const id = Number(cb.dataset.id);
        if (cb.checked) state.checkedIds.add(id);
        else state.checkedIds.delete(id);
        updateCopySelectedBtn();
        return;
      }
      const tr = e.target.closest("tr[data-id]");
      if (!tr) return;
      const id = Number(tr.dataset.id);
      state.selectedId = id;
      document.querySelectorAll("#proxy-tbody tr.is-selected").forEach((el) => el.classList.remove("is-selected"));
      tr.classList.add("is-selected");
      loadDetail(id);
    });

    $("btn-test-detail").addEventListener("click", () => {
      if (state.selectedId) testSingleProxy(state.selectedId);
    });

    $("sources-list").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-toggle-src]");
      if (btn) {
        const id = btn.dataset.toggleSrc;
        const next = btn.dataset.enabled !== "1";
        try {
          const res = await api("/api/sources/toggle", { method: "POST", body: JSON.stringify({ id, enabled: next }) });
          toast(res.message || `${id} 已${next ? "启用" : "停用"}`);
          await refreshAll(true);
        } catch (err) { toast(err.message); }
        return;
      }
      const sp = e.target.closest("[data-src-proto-source]");
      if (sp) {
        const sid = sp.dataset.srcProtoSource || "";
        const proto = sp.dataset.srcProto || "";
        $("filter-origin").value = "";
        $("filter-source").value = sid;
        $("filter-protocol").value = proto;
        switchTab("pool");
        await refreshAll(true);
      }
    });

    // Top dynamic category chip bars
    $("chip-bar-sources").addEventListener("click", async (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      if (btn.dataset.chipToggle === "valid") {
        $("filter-status").value = $("filter-status").value === "valid" ? "" : "valid";
      } else if (btn.dataset.chipToggle === "residential") {
        $("filter-residential").value = $("filter-residential").value === "residential_any" ? "" : "residential_any";
      } else {
        $("filter-origin").value = btn.dataset.chipOrigin ?? "";
        $("filter-source").value = btn.dataset.chipSource ?? "";
      }
      await refreshAll(true);
    });

    $("chip-bar-protocols").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-chip-proto]");
      if (!btn) return;
      $("filter-protocol").value = btn.dataset.chipProto ?? "";
      await refreshAll(true);
    });

    $("chip-bar-countries").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-chip-country]");
      if (!btn) return;
      $("filter-country").value = btn.dataset.chipCountry ?? "";
      await refreshAll(true);
    });

    // Gateways events
    $("btn-add-gateway").addEventListener("click", () => openGwModal(null));
    $("btn-open-ip-logs").addEventListener("click", () => openIpLogsModal(0, ""));
    $("btn-refresh-iplogs").addEventListener("click", loadIpLogs);
    $("btn-clear-iplogs").addEventListener("click", async () => {
      await api("/api/gateways/ip-logs/clear", { method: "POST" });
      toast("已清空 IP 变更记录");
      await loadIpLogs();
    });
    $("gw-origin").addEventListener("change", renderGwPickerChips);
    $("gw-proto").addEventListener("input", renderGwPickerChips);
    $("gw-country").addEventListener("input", renderGwPickerChips);
    $("gw-source").addEventListener("input", renderGwPickerChips);

    $("gw-proto-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-pick-proto]");
      if (!btn) return;
      const val = btn.dataset.pickProto;
      const s = new Set(parseCsvList($("gw-proto").value.toLowerCase()));
      if (s.has(val)) s.delete(val); else s.add(val);
      $("gw-proto").value = Array.from(s).join(",");
      renderGwPickerChips();
    });

    $("gw-country-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-pick-country]");
      if (!btn) return;
      const val = btn.dataset.pickCountry;
      const s = new Set(parseCsvList($("gw-country").value, true));
      if (s.has(val)) s.delete(val); else s.add(val);
      $("gw-country").value = Array.from(s).join(",");
      renderGwPickerChips();
    });

    $("gw-source-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-pick-source]");
      if (!btn) return;
      const val = btn.dataset.pickSource;
      const s = new Set(parseCsvList($("gw-source").value));
      if (s.has(val)) s.delete(val); else s.add(val);
      $("gw-source").value = Array.from(s).join(",");
      renderGwPickerChips();
    });

    $("gw-pin-group-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-gw-pin-group]");
      if (!btn) return;
      state.gwPinGroup = btn.dataset.gwPinGroup || "all";
      renderGwPinPicker();
    });
    $("gw-pin-search").addEventListener("input", renderGwPinPicker);
    $("gw-pinned").addEventListener("input", () => {
      if (Number($("gw-pinned").value || 0) > 0) $("gw-mode").value = "pinned";
      renderGwPinPicker();
    });
    $("btn-gw-clear-pin").addEventListener("click", () => {
      $("gw-pinned").value = "";
      if ($("gw-mode").value === "pinned") $("gw-mode").value = "rotate";
      renderGwPinPicker();
    });
    $("gw-pin-node-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-gw-pin-node]");
      if (!btn) return;
      const pid = Number(btn.dataset.gwPinNode);
      const cur = Number($("gw-pinned").value || 0);
      if (cur === pid) {
        $("gw-pinned").value = "";
        if ($("gw-mode").value === "pinned") $("gw-mode").value = "rotate";
      } else {
        $("gw-pinned").value = String(pid);
        $("gw-mode").value = "pinned";
        const hit = (state.gwMeta.pinned_nodes || []).find((n) => Number(n.id) === pid);
        if (hit) {
          const curName = $("gw-name").value.trim();
          if (!curName || curName.startsWith("锁定 · ")) {
            $("gw-name").value = `锁定 · ${hit.node_name || `${hit.host}:${hit.port}`}`;
          }
        }
      }
      renderGwPinPicker();
    });

    $("gw-region-presets").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-gw-region]");
      if (!btn) return;
      const key = btn.dataset.gwRegion;
      $("gw-country").value = key === "clear" ? "" : (REGION_PRESETS[key] || "");
      renderGwPickerChips();
    });

    $("btn-gw-toggle-all-countries").addEventListener("click", () => {
      state.showAllCountries = !state.showAllCountries;
      renderGwPickerChips();
    });
    $("btn-restart-mihomo").addEventListener("click", async () => {
      const res = await api("/api/mihomo/restart", { method: "POST" });
      renderMihomoStatus(res.mihomo);
      toast(res.ok ? "Mihomo 边车已重载" : (res.mihomo?.last_error || "重载失败"));
    });

    $("gateways-grid").addEventListener("click", async (e) => {
      const cp = e.target.closest("[data-copy]");
      if (cp) return copyText(cp.dataset.copy, "已复制");
      const st = e.target.closest("[data-gw-start]");
      if (st) {
        const res = await api("/api/gateways/start", { method: "POST", body: JSON.stringify({ id: Number(st.dataset.gwStart) }) });
        toast(res.message || "已启动");
        return refreshGateways();
      }
      const sp = e.target.closest("[data-gw-stop]");
      if (sp) {
        const res = await api("/api/gateways/stop", { method: "POST", body: JSON.stringify({ id: Number(sp.dataset.gwStop) }) });
        toast(res.message || "已停止");
        return refreshGateways();
      }
      const ts = e.target.closest("[data-gw-test]");
      if (ts) {
        const gid = Number(ts.dataset.gwTest);
        if (state.testingGwIds.has(gid)) return;
        state.testingGwIds.add(gid);
        ts.disabled = true;
        ts.textContent = "测试中…";
        try {
          const res = await api("/api/gateways/test", { method: "POST", body: JSON.stringify({ id: gid }) });
          toast(res.message || (res.ok ? "测试成功" : "测试失败"));
        } catch (err) {
          toast(`测试异常: ${err.message}`);
        } finally {
          state.testingGwIds.delete(gid);
          await refreshGateways();
        }
        return;
      }
      const rt = e.target.closest("[data-gw-rotate]");
      if (rt) {
        const res = await api("/api/gateways/rotate", { method: "POST", body: JSON.stringify({ id: Number(rt.dataset.gwRotate) }) });
        toast(res.message || (res.ok ? "已切换新出口" : "切换失败"));
        return refreshGateways();
      }
      const ed = e.target.closest("[data-gw-edit]");
      if (ed) {
        const found = state.gatewaysCache.find((x) => Number(x.id) === Number(ed.dataset.gwEdit));
        if (found) openGwModal(found);
        return;
      }
      const dl = e.target.closest("[data-gw-del]");
      if (dl) {
        const res = await api("/api/gateways/delete", { method: "POST", body: JSON.stringify({ id: Number(dl.dataset.gwDel) }) });
        toast(res.message || "已删除");
        return refreshGateways();
      }
      const il = e.target.closest("[data-gw-iplogs]");
      if (il) {
        return openIpLogsModal(Number(il.dataset.gwIplogs), il.dataset.gwName || "");
      }
    });

    $("btn-save-gw").addEventListener("click", async () => {
      const errBox = $("gw-error");
      const gid = $("gw-id").value;
      const body = {
        id: gid ? Number(gid) : undefined,
        name: $("gw-name").value.trim(),
        listen_host: $("gw-host").value.trim() || "127.0.0.1",
        listen_port: Number($("gw-port").value),
        mode: $("gw-mode").value,
        origin_filter: $("gw-origin").value,
        anonymity_filter: $("gw-anon").value,
        residential_filter: $("gw-res").value,
        protocol_filter: $("gw-proto").value.trim(),
        country_filter: $("gw-country").value.trim(),
        max_latency_ms: Number($("gw-maxlat").value) || 0,
        max_retries: Number($("gw-retries").value) || 3,
        pinned_proxy_id: $("gw-pinned").value ? Number($("gw-pinned").value) : null,
        rotate_interval_minutes: Number($("gw-rotmin").value) || 0,
        source_filter: $("gw-source").value.trim(),
      };
      try {
        const res = await api(gid ? "/api/gateways/update" : "/api/gateways", {
          method: "POST",
          body: JSON.stringify(body),
        });
        if (!res.ok) {
          errBox.textContent = res.message || res.error || "保存失败";
          errBox.hidden = false;
          return;
        }
        $("gw-modal").hidden = true;
        toast(res.message || "已保存");
        await refreshGateways();
        await refreshAll(false);
      } catch (e) {
        errBox.textContent = e.message;
        errBox.hidden = false;
      }
    });

    // Subscriptions events
    $("sub-sched-probe").addEventListener("change", () => { state.subSchedDirty = true; });
    $("sub-sched-update").addEventListener("change", () => { state.subSchedDirty = true; });
    $("btn-save-sub-sched").addEventListener("click", async () => {
      const btn = $("btn-save-sub-sched");
      btn.disabled = true;
      try {
        const res = await api("/api/subscriptions/schedule", {
          method: "POST",
          body: JSON.stringify({
            probe_interval_minutes: Number($("sub-sched-probe").value) || 0,
            update_interval_hours: Number($("sub-sched-update").value) || 0,
          }),
        });
        state.subSchedDirty = false;
        toast(res.message || "订阅自动维护设置已保存");
        await refreshSubscriptions();
      } catch (e) {
        toast(`保存失败: ${e.message}`);
      } finally {
        btn.disabled = false;
      }
    });
    $("btn-sub-probe-all").addEventListener("click", async () => {
      const btn = $("btn-sub-probe-all");
      btn.disabled = true;
      try {
        const res = await api("/api/subscriptions/probe-all", { method: "POST" });
        toast(res.message || (res.ok ? "已开始测速全部订阅节点" : "启动失败"));
        await refreshAll(true);
        schedulePoll();
      } catch (e) {
        toast(`启动失败: ${e.message}`);
      } finally {
        btn.disabled = false;
      }
    });
    $("btn-sub-refresh-all").addEventListener("click", async () => {
      const btn = $("btn-sub-refresh-all");
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "更新中…";
      try {
        const res = await api("/api/subscriptions/refresh-all", { method: "POST" });
        toast(res.message || (res.ok ? "全部订阅已更新" : "更新失败"));
        await refreshSubscriptions();
        await refreshAll(true);
        schedulePoll();
      } catch (e) {
        toast(`更新失败: ${e.message}`);
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    $("btn-import-sub").addEventListener("click", async () => {
      const btn = $("btn-import-sub");
      btn.disabled = true;
      btn.textContent = "解析中…";
      try {
        const res = await api("/api/subscriptions/import", {
          method: "POST",
          body: JSON.stringify({
            name: $("sub-name").value.trim(),
            url: $("sub-url").value.trim(),
            content: $("sub-content").value.trim(),
            auto_probe: $("sub-auto-probe").checked,
          }),
        });
        toast(res.message || (res.ok ? "导入成功" : "导入失败"));
        if (res.ok) {
          $("sub-content").value = "";
          await refreshSubscriptions();
          await refreshAll(true);
          schedulePoll();
        }
      } catch (e) {
        toast(`导入失败: ${e.message}`);
      } finally {
        btn.disabled = false;
        btn.textContent = "解析并导入";
      }
    });

    $("subscriptions-list").addEventListener("click", async (e) => {
      const rf = e.target.closest("[data-sub-refresh]");
      if (rf) {
        toast("正在刷新订阅…");
        const res = await api("/api/subscriptions/refresh", { method: "POST", body: JSON.stringify({ id: Number(rf.dataset.subRefresh), auto_probe: true }) });
        toast(res.message || "已刷新");
        await refreshSubscriptions();
        return refreshAll(true);
      }
      const dl = e.target.closest("[data-sub-del]");
      if (dl) {
        const res = await api("/api/subscriptions/delete", { method: "POST", body: JSON.stringify({ id: Number(dl.dataset.subDel) }) });
        toast(res.message || "已删除");
        await refreshSubscriptions();
        return refreshAll(true);
      }
    });

    $("btn-set-exit").addEventListener("click", async () => {
      const d = state.selectedDetail;
      if (!d || !d.id) return;
      const btn = $("btn-set-exit");
      btn.disabled = true;
      try {
        const gwRes = await api("/api/gateways");
        const gws = gwRes.gateways || [];
        state.gatewaysCache = gws;
        if (gwRes.meta) state.gwMeta = gwRes.meta;
        if (Array.isArray(gwRes.endpoints)) state.gwEndpoints = gwRes.endpoints;

        const existing = gws.find(
          (g) => g.mode === "pinned" && Number(g.pinned_proxy_id) === Number(d.id)
        );
        if (existing) {
          toast(`已存在出口「${existing.name}」(:${existing.listen_port})，已跳转至出口网关`);
          switchTab("gateways");
          renderDetailObj(d);
          return;
        }

        const usedPorts = new Set(gws.map((g) => Number(g.listen_port)));
        let nextPort = Math.max(18087, ...usedPorts) + 1;
        while (usedPorts.has(nextPort) && nextPort < 65000) nextPort += 1;
        const name = (d.node_name ? String(d.node_name).trim() : `${d.protocol} ${d.host}:${d.port}`).slice(0, 32);

        const res = await api("/api/gateways", {
          method: "POST",
          body: JSON.stringify({
            name,
            listen_host: "0.0.0.0",
            listen_port: nextPort,
            enabled: true,
            mode: "pinned",
            origin_filter: d.origin || "subscription",
            anonymity_filter: "",
            residential_filter: "",
            protocol_filter: "",
            country_filter: "",
            source_filter: "",
            max_latency_ms: 0,
            max_retries: 3,
            pinned_proxy_id: Number(d.id),
            rotate_interval_minutes: 0,
          }),
        });
        if (!res.ok) {
          toast(res.message || "创建出口失败");
          return;
        }
        toast(`已创建出口「${name}」(:${nextPort})，已在出口网关启用`);
        await refreshAll(false);
        await refreshGateways();
        renderDetailObj(d);
        switchTab("gateways");
      } catch (e) {
        toast(`创建出口失败: ${e.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-clear-logs").addEventListener("click", async () => {
      await api("/api/logs/clear", { method: "POST" });
      $("log-box").innerHTML = "";
      state.lastLogId = 0;
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => { $(btn.dataset.closeModal).hidden = true; });
    });

    $("btn-open-export").addEventListener("click", () => { $("export-modal").hidden = false; });
    $("btn-do-export").addEventListener("click", () => {
      const p = getFilterParams();
      p.set("scope", $("export-scope").value);
      p.set("format", $("export-format").value);
      window.location.href = `/api/export?${p.toString()}`;
      $("export-modal").hidden = true;
      toast("正在下载导出文件");
    });

    $("btn-edit-toml").addEventListener("click", async () => {
      try {
        const res = await api("/api/sources/raw");
        $("toml-path-label").textContent = res.path || "sources.toml";
        $("toml-editor").value = res.content || "";
        $("toml-error").hidden = true;
        $("toml-modal").hidden = false;
      } catch (e) { toast(e.message); }
    });

    $("btn-save-toml").addEventListener("click", async () => {
      const errBox = $("toml-error");
      try {
        const res = await api("/api/sources/raw", { method: "POST", body: JSON.stringify({ content: $("toml-editor").value }) });
        if (!res.ok) {
          errBox.textContent = res.message || "保存失败";
          errBox.hidden = false;
          return;
        }
        $("toml-modal").hidden = true;
        toast(res.message || "已保存并重载");
        await refreshAll(true);
      } catch (e) {
        errBox.textContent = e.message;
        errBox.hidden = false;
      }
    });

    $("btn-open-toml-os").addEventListener("click", () => {
      api("/api/sources/open", { method: "POST", body: JSON.stringify({ target: "config" }) });
    });

    $("btn-open-data").addEventListener("click", () => {
      api("/api/sources/open", { method: "POST", body: JSON.stringify({ target: "data" }) });
    });

    // Fetch Proxy modal events
    $("btn-fetch-proxy").addEventListener("click", openFpModal);
    $("fp-mode-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-fp-mode]");
      if (!btn) return;
      const m = btn.dataset.fpMode;
      if (m === "sub_pick") {
        if (state.fpDraft.mode !== "subscription" && state.fpDraft.mode !== "node") {
          state.fpDraft.mode = "subscription";
        }
      } else {
        state.fpDraft.mode = m;
      }
      renderFpModal();
    });
    $("fp-sub-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-fp-sub]");
      if (!btn) return;
      state.fpDraft.subscription_name = btn.dataset.fpSub;
      // Switching subscription resets node selection back to auto-fastest under the new subscription
      state.fpDraft.mode = "subscription";
      state.fpDraft.proxy_id = null;
      renderFpModal();
    });
    $("fp-node-chips").addEventListener("click", (e) => {
      const autoBtn = e.target.closest("[data-fp-auto]");
      if (autoBtn) {
        state.fpDraft.mode = "subscription";
        state.fpDraft.proxy_id = null;
        renderFpModal();
        return;
      }
      const btn = e.target.closest("[data-fp-node]");
      if (!btn) return;
      state.fpDraft.mode = "node";
      state.fpDraft.proxy_id = Number(btn.dataset.fpNode);
      renderFpModal();
    });
    $("fp-custom-url").addEventListener("input", () => {
      state.fpDraft.custom_url = $("fp-custom-url").value.trim();
    });
    $("fp-apply-sources").addEventListener("change", () => {
      state.fpDraft.apply_to_sources = $("fp-apply-sources").checked;
    });
    $("fp-apply-subs").addEventListener("change", () => {
      state.fpDraft.apply_to_subscriptions = $("fp-apply-subs").checked;
    });
    $("btn-test-fp").addEventListener("click", async () => {
      const btn = $("btn-test-fp");
      const banner = $("fp-test-banner");
      btn.disabled = true;
      btn.textContent = "测试中…";
      try {
        const res = await api("/api/fetch-proxy/test", { method: "POST", body: JSON.stringify(state.fpDraft) });
        banner.hidden = false;
        banner.className = `detail-last-banner ${res.ok ? "ok" : "fail"}`;
        banner.textContent = res.message || (res.ok ? "测试成功" : "测试失败");
      } catch (e) {
        banner.hidden = false;
        banner.className = "detail-last-banner fail";
        banner.textContent = `测试失败: ${e.message}`;
      } finally {
        btn.disabled = false;
        btn.textContent = "测试前置代理";
      }
    });
    $("btn-save-fp").addEventListener("click", async () => {
      try {
        state.fpDraft.custom_url = $("fp-custom-url").value.trim();
        const res = await api("/api/fetch-proxy", { method: "POST", body: JSON.stringify(state.fpDraft) });
        toast(res.message || (res.ok ? "已保存" : "保存失败"));
        if (res.ok) {
          $("fp-modal").hidden = true;
          await refreshAll(false);
        }
      } catch (e) {
        toast(`保存失败: ${e.message}`);
      }
    });
  }

  applyTheme(localStorage.getItem("rpp_theme") || "light");
  initColumnResizers();
  bindEvents();
  refreshAll(true).then(schedulePoll);
})();
