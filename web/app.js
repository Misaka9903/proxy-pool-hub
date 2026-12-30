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
    testingSentCnIds: new Set(),
    testingGwIds: new Set(),
    subSchedDirty: false,
    page: 1,
    pageSize: (() => {
      const n = Number(localStorage.getItem("rpp_page_size_v1") || 50);
      return [20, 50, 100, 200].includes(n) ? n : 50;
    })(),
    totalItems: 0,
    sortCol: "",
    sortDir: "asc",
    colVis: null,
    rowMenuProxyId: null,
    lastStats: {},
    sourcesPayload: null,
    colFilters: { proto: [], status: [], anon: [], res: [], exit: [], sent_cn: [], source: [], maxLatency: 0 },
    activeFilterCol: null,
    subDrawerId: null,
    subDrawerDetail: null,
    subFilterProtos: [],
  };

  const TABLE_COLS = [
    { key: "proto", label: "协议" },
    { key: "status", label: "状态" },
    { key: "latency", label: "延迟" },
    { key: "anon", label: "匿名度" },
    { key: "res", label: "出口属性" },
    { key: "exit", label: "地区 / 出口 IP" },
    { key: "sent_cn", label: "送中 (G/M)" },
    { key: "source", label: "来源" },
    { key: "actions", label: "操作" },
  ];
  const COL_VIS_KEY = "rpp_col_vis_v1";
  const PAGE_SIZE_KEY = "rpp_page_size_v1";

  function loadColVis() {
    const def = {};
    TABLE_COLS.forEach((c) => { def[c.key] = true; });
    try {
      const saved = JSON.parse(localStorage.getItem(COL_VIS_KEY) || "{}");
      if (saved && typeof saved === "object") {
        TABLE_COLS.forEach((c) => {
          if (typeof saved[c.key] === "boolean") def[c.key] = saved[c.key];
        });
      }
    } catch {}
    return def;
  }

  function saveColVis(vis) {
    try { localStorage.setItem(COL_VIS_KEY, JSON.stringify(vis)); } catch {}
  }
  state.colVis = loadColVis();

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
    check: 40,
    addr: 290,
    proto: 90,
    status: 88,
    latency: 92,
    anon: 78,
    res: 90,
    exit: 215,
    sent_cn: 122,
    source: 170,
    actions: 138,
  };
  const COL_WIDTHS_KEY = "rpp_col_widths_v3";

  function loadColWidths() {
    try {
      const saved = JSON.parse(localStorage.getItem(COL_WIDTHS_KEY) || "null");
      if (saved && typeof saved === "object" && Object.keys(saved).length > 0) {
        return { ...saved, check: 40 };
      }
    } catch {}
    return null;
  }

  function saveColWidths(widths) {
    try {
      if (widths) localStorage.setItem(COL_WIDTHS_KEY, JSON.stringify(widths));
      else localStorage.removeItem(COL_WIDTHS_KEY);
    } catch {}
  }

  function clearColWidths() {
    try { localStorage.removeItem(COL_WIDTHS_KEY); } catch {}
  }

  function isColVisible(key) {
    if (key === "check" || key === "addr") return true;
    return state.colVis ? state.colVis[key] !== false : true;
  }

  function applyColVisibilityClasses() {
    const table = $("proxy-table");
    if (!table) return;
    table.querySelectorAll("thead th[data-col], tbody td[data-col]").forEach((cell) => {
      cell.classList.toggle("col-hidden", !isColVisible(cell.dataset.col));
    });
  }

  function updateTableStickyShadow() {
    const el = $("table-scroll");
    if (!el) return;
    const hasMoreRight = (el.scrollWidth - el.clientWidth - el.scrollLeft) > 2;
    el.classList.toggle("has-right-shadow", hasMoreRight);
  }

  function applyColWidths(widths) {
    const table = $("proxy-table");
    if (!table) return;
    applyColVisibilityClasses();
    const allThs = Array.from(table.querySelectorAll("thead th[data-col]"));
    // Default shadcn/ui natural auto layout: no forced pixel widths, no dumping surplus into addr
    if (!widths) {
      table.classList.remove("is-custom-widths");
      table.style.width = "";
      allThs.forEach((th) => {
        th.style.width = "";
      });
      requestAnimationFrame(updateTableStickyShadow);
      return;
    }
    table.classList.add("is-custom-widths");
    const visibleThs = allThs.filter((th) => isColVisible(th.dataset.col));
    const nonActionVisible = visibleThs.filter((th) => th.dataset.col !== "actions" && th.dataset.col !== "check");
    const fillerKey = nonActionVisible.length > 0
      ? nonActionVisible[nonActionVisible.length - 1].dataset.col
      : (visibleThs.length > 0 ? visibleThs[visibleThs.length - 1].dataset.col : null);
    let sumW = 0;
    allThs.forEach((th) => {
      const key = th.dataset.col;
      if (!isColVisible(key)) {
        th.style.width = "";
        return;
      }
      const w = key === "check"
        ? 40
        : (key === "actions"
            ? 138
            : Math.max(56, Math.round(Number(widths[key] || DEFAULT_COL_WIDTHS[key] || 110))));
      sumW += w;
      th.style.width = key === fillerKey ? "" : `${w}px`;
    });
    table.style.width = `${sumW}px`;
    requestAnimationFrame(updateTableStickyShadow);
  }

  const FILTER_FUNNEL_SVG = `<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.2 3.2h11.6L9.4 8.3v3.8l-2.8 1.4V8.3L2.2 3.2z"/></svg>`;
  const FILTER_TITLES = {
    addr: "筛选代理地址 / 节点",
    proto: "筛选协议",
    status: "筛选状态",
    latency: "筛选延迟上限",
    anon: "筛选匿名度",
    res: "筛选出口属性",
    exit: "筛选国家 / 地区",
    sent_cn: "筛选送中状态 (G/M)",
    source: "筛选来源 / 订阅",
  };

  function getColFilterCount(col) {
    if (col === "addr") return $("filter-q")?.value.trim() ? 1 : 0;
    if (col === "latency") return state.colFilters.maxLatency > 0 ? 1 : 0;
    return (state.colFilters[col] || []).length;
  }

  function renderFilterButtons() {
    document.querySelectorAll(".dt-filter-btn[data-filter-col]").forEach((btn) => {
      const col = btn.dataset.filterCol;
      const cnt = getColFilterCount(col);
      btn.classList.toggle("is-filtered", cnt > 0);
      if (col === "latency" && state.colFilters.maxLatency > 0) {
        btn.innerHTML = `${FILTER_FUNNEL_SVG}<span class="dt-filter-count">≤${state.colFilters.maxLatency}</span>`;
      } else if (cnt > 1) {
        btn.innerHTML = `${FILTER_FUNNEL_SVG}<span class="dt-filter-count">${cnt}</span>`;
      } else {
        btn.innerHTML = FILTER_FUNNEL_SVG;
      }
    });
  }

  function syncTopControlsFromColFilters() {
    const map = [
      ["filter-protocol", "proto"],
      ["filter-status", "status"],
      ["filter-anonymity", "anon"],
      ["filter-residential", "res"],
      ["filter-country", "exit"],
      ["filter-sent-cn", "sent_cn"],
      ["filter-source", "source"],
    ];
    for (const [id, key] of map) {
      const el = $(id);
      if (!el) continue;
      const arr = state.colFilters[key] || [];
      el.value = arr.length === 1 ? arr[0] : "";
    }
    renderFilterButtons();
  }

  function closeColFilterMenu() {
    const m = $("col-filter-menu");
    if (m) m.hidden = true;
    state.activeFilterCol = null;
  }

  function getColFilterOptions(col) {
    const chips = state.sourcesPayload?.chips || {};
    const stats = state.lastStats || {};
    if (col === "proto") {
      const protoOrder = ["http", "https", "socks5", "socks4", "vmess", "vless", "trojan", "ss", "hysteria2", "tuic", "anytls"];
      const byVal = new Map();
      (chips.protocols || []).forEach((p) => {
        byVal.set(p.protocol, { value: p.protocol, label: p.protocol.toUpperCase(), count: p.total ?? 0 });
      });
      (state.colFilters.proto || []).forEach((v) => {
        if (!byVal.has(v)) byVal.set(v, { value: v, label: v.toUpperCase(), count: 0 });
      });
      return Array.from(byVal.values()).sort((a, b) => {
        const ia = protoOrder.indexOf(a.value);
        const ib = protoOrder.indexOf(b.value);
        return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      });
    }
    if (col === "status") {
      return [
        { value: "valid", label: "可用", count: stats.valid ?? 0, dot: "var(--ok)" },
        { value: "pending", label: "待验证", count: stats.pending ?? 0, dot: "var(--primary)" },
        { value: "expired", label: "已过期", count: stats.expired ?? 0, dot: "var(--warn)" },
        { value: "failed", label: "已失效", count: stats.failed ?? 0, dot: "var(--danger)" },
      ];
    }
    if (col === "anon") {
      return [
        { value: "elite", label: "高匿 (Elite)" },
        { value: "anonymous", label: "匿名 (Anonymous)" },
        { value: "transparent", label: "透明 (Transparent)" },
        { value: "unknown", label: "未知" },
      ];
    }
    if (col === "res") {
      return [
        { value: "residential_any", label: "住宅 / ISP / 移动" },
        { value: "isp", label: "仅 ISP" },
        { value: "mobile", label: "仅移动网络" },
        { value: "datacenter", label: "机房 (Datacenter)" },
        { value: "unknown", label: "未识别" },
      ];
    }
    if (col === "exit") {
      const byCc = new Map();
      (chips.countries || []).forEach((c) => {
        byCc.set(c.cc, { value: c.cc, label: `${fmtCountryLabel(c.cc, c.cn)} (${c.cc})`, count: c.total ?? 0 });
      });
      (state.colFilters.exit || []).forEach((cc) => {
        if (!byCc.has(cc)) byCc.set(cc, { value: cc, label: `${fmtCountryLabel(cc)} (${cc})`, count: 0 });
      });
      return Array.from(byCc.values());
    }
    if (col === "sent_cn") {
      const sc = chips.sent_cn || {};
      return [
        { value: "clean", label: "双正常 (未送中)", count: sc.clean ?? 0, dot: "var(--ok)" },
        { value: "partial", label: "半送中 (G/M 其一 CN)", count: sc.partial ?? 0, dot: "var(--warn)" },
        { value: "both", label: "全送中 (G/M 均 CN)", count: sc.both ?? 0, dot: "var(--danger)" },
        { value: "google_cn", label: "Google 送中 (YT=CN)", count: sc.google_cn ?? 0, dot: "var(--danger)" },
        { value: "meta_cn", label: "Meta 送中 (IG=CN)", count: sc.meta_cn ?? 0, dot: "var(--danger)" },
        { value: "unknown", label: "未知 / 未检测", count: sc.unknown ?? 0, dot: "var(--text-soft)" },
      ];
    }
    if (col === "source") {
      const bySid = new Map();
      (state.sourcesPayload?.subscriptions || []).forEach((sb) => {
        bySid.set(sb.source_id, { value: sb.source_id, label: `[订阅] ${sb.name}`, count: sb.db_total ?? 0 });
      });
      (state.sourcesPayload?.sources || []).forEach((s) => {
        if (!bySid.has(s.id)) bySid.set(s.id, { value: s.id, label: s.id, count: s.db_total ?? 0 });
      });
      (state.sourcesPayload?.db_sources || []).forEach((sid) => {
        if (!bySid.has(sid)) bySid.set(sid, { value: sid, label: sid, count: null });
      });
      (state.colFilters.source || []).forEach((sid) => {
        if (!bySid.has(sid)) bySid.set(sid, { value: sid, label: sid, count: 0 });
      });
      return Array.from(bySid.values());
    }
    return [];
  }

  function renderColFilterBody(col) {
    const titleEl = $("col-filter-title");
    const clearBtn = $("btn-col-filter-clear");
    const body = $("col-filter-body");
    if (!body) return;
    if (titleEl) titleEl.textContent = FILTER_TITLES[col] || "筛选";
    if (clearBtn) clearBtn.hidden = getColFilterCount(col) === 0;

    if (col === "addr") {
      const cur = $("filter-q")?.value || "";
      body.innerHTML = `<input class="input dt-filter-search" id="col-filter-addr-input" type="search" placeholder="输入 IP / 节点名 / 端口 / 备注…" value="${esc(cur)}" style="margin-bottom:0" />`;
      const inp = $("col-filter-addr-input");
      let t;
      inp.addEventListener("input", () => {
        $("filter-q").value = inp.value;
        renderFilterButtons();
        if (clearBtn) clearBtn.hidden = !inp.value.trim();
        clearTimeout(t);
        t = setTimeout(() => { state.page = 1; refreshAll(true); }, 180);
      });
      setTimeout(() => { inp.focus(); }, 20);
      return;
    }

    if (col === "latency") {
      const cur = Number(state.colFilters.maxLatency || 0);
      const presets = [0, 300, 800, 2000, 5000];
      body.innerHTML = `
        <div class="dt-filter-presets">
          ${presets.map((v) => `<button class="chip-btn ${cur === v ? "is-active" : ""}" data-lat-preset="${v}" type="button">${v === 0 ? "不限" : `≤ ${v}ms`}</button>`).join("")}
        </div>
        <div style="display:flex;align-items:center;gap:6px">
          <input class="input" id="col-filter-lat-input" type="number" min="0" step="50" placeholder="自定义上限 ms" value="${cur > 0 ? cur : ""}" style="flex:1;height:30px;font-size:12px" />
          <button class="btn btn-sm btn-primary" id="btn-apply-lat-filter" type="button">应用</button>
        </div>
      `;
      body.querySelectorAll("[data-lat-preset]").forEach((pbtn) => {
        pbtn.addEventListener("click", () => {
          state.colFilters.maxLatency = Number(pbtn.dataset.latPreset) || 0;
          state.page = 1;
          renderFilterButtons();
          renderColFilterBody("latency");
          refreshAll(true);
        });
      });
      const applyCustom = () => {
        const val = Math.max(0, Number($("col-filter-lat-input")?.value || 0));
        state.colFilters.maxLatency = Number.isFinite(val) ? Math.round(val) : 0;
        state.page = 1;
        renderFilterButtons();
        renderColFilterBody("latency");
        refreshAll(true);
      };
      $("btn-apply-lat-filter").addEventListener("click", applyCustom);
      $("col-filter-lat-input").addEventListener("keydown", (e) => {
        if (e.key === "Enter") applyCustom();
      });
      return;
    }

    const opts = getColFilterOptions(col);
    const needSearch = col === "exit" || col === "source" || opts.length > 8;
    body.innerHTML = `
      ${needSearch ? `<input class="input dt-filter-search" id="col-filter-search" type="search" placeholder="搜索选项…" />` : ""}
      <div class="dt-filter-list" id="col-filter-list"></div>
    `;
    const listEl = $("col-filter-list");
    const renderList = (kw = "") => {
      const q = kw.trim().toLowerCase();
      const selected = new Set(state.colFilters[col] || []);
      const filtered = q
        ? opts.filter((o) => `${o.label} ${o.value}`.toLowerCase().includes(q))
        : opts;
      listEl.innerHTML = filtered.length
        ? filtered.map((o) => `
            <label class="dt-menu-item dt-menu-check dt-filter-opt">
              <span class="dt-filter-opt-left">
                <input type="checkbox" data-cf-val="${esc(o.value)}" ${selected.has(o.value) ? "checked" : ""} />
                ${o.dot ? `<span class="status-dot" style="background:${o.dot};margin-right:0"></span>` : ""}
                <span style="overflow:hidden;text-overflow:ellipsis">${esc(o.label)}</span>
              </span>
              ${o.count != null ? `<span class="dt-filter-opt-cnt">${o.count}</span>` : ""}
            </label>
          `).join("")
        : `<div class="muted-small" style="padding:10px 8px;text-align:center">无匹配项</div>`;
    };
    renderList("");
    const searchEl = $("col-filter-search");
    if (searchEl) {
      searchEl.addEventListener("input", () => renderList(searchEl.value));
      setTimeout(() => { searchEl.focus(); }, 20);
    }
    listEl.addEventListener("change", (e) => {
      const cb = e.target.closest("[data-cf-val]");
      if (!cb) return;
      const val = cb.dataset.cfVal;
      const set = new Set(state.colFilters[col] || []);
      if (cb.checked) set.add(val);
      else set.delete(val);
      state.colFilters[col] = Array.from(set);
      state.page = 1;
      syncTopControlsFromColFilters();
      if (clearBtn) clearBtn.hidden = getColFilterCount(col) === 0;
      refreshAll(true);
    });
  }

  function openColFilterMenu(btn, col) {
    const menu = $("col-filter-menu");
    if (!menu) return;
    if (!menu.hidden && state.activeFilterCol === col) {
      closeColFilterMenu();
      return;
    }
    closeColVisMenu();
    closeRowActionMenu();
    state.activeFilterCol = col;
    renderColFilterBody(col);
    menu.hidden = false;
    menu.style.visibility = "hidden";
    menu.style.left = "0px";
    menu.style.top = "0px";
    const br = btn.getBoundingClientRect();
    const mr = menu.getBoundingClientRect();
    let left = br.left;
    if (left + mr.width > window.innerWidth - 8) left = window.innerWidth - mr.width - 8;
    if (left < 8) left = 8;
    let top = br.bottom + 6;
    if (top + mr.height > window.innerHeight - 8) {
      top = Math.max(8, br.top - mr.height - 6);
    }
    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
    menu.style.visibility = "visible";
  }

  function renderSortHeaders() {
    const iconUnsorted = `<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5.5 6.2L8 3.7l2.5 2.5M5.5 9.8L8 12.3l2.5-2.5"/></svg>`;
    const iconAsc = `<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M8 12.5V3.5M4.5 7L8 3.5 11.5 7"/></svg>`;
    const iconDesc = `<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3.5v9M4.5 9L8 12.5 11.5 9"/></svg>`;
    document.querySelectorAll(".dt-sort-btn[data-sort-col]").forEach((btn) => {
      const col = btn.dataset.sortCol;
      const active = state.sortCol === col;
      btn.classList.toggle("is-sorted", active);
      const ic = btn.querySelector(".dt-sort-icon");
      if (ic) ic.innerHTML = active ? (state.sortDir === "asc" ? iconAsc : iconDesc) : iconUnsorted;
    });
  }

  function renderColVisMenu() {
    const box = $("col-vis-list");
    if (!box) return;
    box.innerHTML = TABLE_COLS.map((c) => {
      const checked = isColVisible(c.key) ? "checked" : "";
      return `<label class="dt-menu-item dt-menu-check"><input type="checkbox" data-col-vis="${esc(c.key)}" ${checked} /><span>${esc(c.label)}</span></label>`;
    }).join("");
  }

  function closeColVisMenu() {
    const m = $("col-vis-menu");
    if (m) m.hidden = true;
  }

  function closeRowActionMenu() {
    const m = $("row-action-menu");
    if (m) m.hidden = true;
    state.rowMenuProxyId = null;
  }

  function openRowActionMenu(btn, id) {
    const menu = $("row-action-menu");
    if (!menu) return;
    if (!menu.hidden && state.rowMenuProxyId === id) {
      closeRowActionMenu();
      return;
    }
    state.rowMenuProxyId = id;
    menu.hidden = false;
    menu.style.visibility = "hidden";
    menu.style.left = "0px";
    menu.style.top = "0px";
    const br = btn.getBoundingClientRect();
    const mr = menu.getBoundingClientRect();
    let left = br.right - mr.width;
    if (left < 8) left = 8;
    if (left + mr.width > window.innerWidth - 8) left = window.innerWidth - mr.width - 8;
    let top = br.bottom + 4;
    if (top + mr.height > window.innerHeight - 8) {
      top = Math.max(8, br.top - mr.height - 4);
    }
    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
    menu.style.visibility = "visible";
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
      handle.title = "拖动调整列宽（双击恢复自动适配）";
      th.appendChild(handle);

      handle.addEventListener("dblclick", (e) => {
        e.stopPropagation();
        widths = null;
        clearColWidths();
        applyColWidths(null);
        toast("已恢复自动适配列宽");
      });

      handle.addEventListener("mousedown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        // Always sync from storage so reset button clears any cached drag state
        widths = loadColWidths();
        // First manual drag snapshots actual rendered widths so nothing jumps or bounces
        if (!widths) {
          widths = {};
          table.querySelectorAll("thead th[data-col]").forEach((t) => {
            const k = t.dataset.col;
            widths[k] = k === "check" ? 40 : Math.max(56, Math.round(t.getBoundingClientRect().width));
          });
          applyColWidths(widths);
        }
        const startX = e.clientX;
        const startW = th.getBoundingClientRect().width;
        handle.classList.add("is-dragging");

        const onMove = (ev) => {
          const nextW = Math.max(56, Math.round(startW + (ev.clientX - startX)));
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
    const n = state.checkedIds.size;
    if (btn) btn.textContent = n > 0 ? `复制选中 (${n})` : "复制选中";
    const cnBtn = $("btn-check-sent-cn");
    if (cnBtn) cnBtn.textContent = n > 0 ? `检测送中 (${n})` : "检测送中";
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && data.auth_required) {
      const ov = $("login-overlay");
      if (ov) ov.hidden = false;
      const err = new Error("需要登录");
      err.authRequired = true;
      throw err;
    }
    if (!res.ok && !data.error && !data.message) {
      throw new Error(`HTTP ${res.status}`);
    }
    return data;
  }

  const TAB_META = {
    pool: { title: "代理池", sub: "公开代理采集、双重校验、订阅节点汇总与多端口出口绑定。" },
    gateways: { title: "出口网关", sub: "热生效多端口 HTTP/HTTPS 与 SOCKS5 自适应转发，支持主备故障转移与三种地址复制。" },
    subscriptions: { title: "订阅管理", sub: "支持 Clash YAML、Base64、多协议 URI 批量导入与定时自动维护。" },
    sources: { title: "来源管理", sub: "统一管理 sources.toml 中的公开采集源开关、协议分类与历史统计。" },
    logs: { title: "实时日志", sub: "查看后台双队列调度、探测、订阅更新与网关运行的实时输出。" },
    fetchproxy: { title: "拉取前置代理", sub: "仅用于拉取公开代理来源与外部订阅链接，不影响全局网络、节点探测或出口网关。" },
    settings: { title: "通知与安全", sub: "配置 Webhook / Telegram 异常告警推送，以及可选的面板登录密码与出口代理鉴权。" },
  };

  function openDetailDrawer() {
    const dr = $("detail-drawer");
    const bd = $("detail-drawer-backdrop");
    if (dr) dr.hidden = false;
    if (bd) bd.hidden = false;
  }

  function closeDetailDrawer() {
    const dr = $("detail-drawer");
    const bd = $("detail-drawer-backdrop");
    if (dr) dr.hidden = true;
    if (bd) bd.hidden = true;
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const tb = $("btn-theme");
    if (tb) tb.textContent = theme === "dark" ? "浅色" : "深色";
    localStorage.setItem("rpp_theme", theme);
  }

  function switchTab(tab) {
    if (!TAB_META[tab]) tab = "pool";
    state.tab = tab;
    document.querySelectorAll(".nav-tab, .nav-item[data-tab]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tab === tab);
    });
    for (const key of ["pool", "gateways", "subscriptions", "sources", "logs", "fetchproxy", "settings"]) {
      const view = $(`view-${key}`);
      if (view) view.hidden = tab !== key;
    }
    const meta = TAB_META[tab];
    if ($("page-title")) $("page-title").textContent = meta.title;
    if ($("page-subtitle")) $("page-subtitle").textContent = meta.sub;
    if (tab !== "pool") closeDetailDrawer();
    if (tab === "gateways") refreshGateways();
    if (tab === "subscriptions") refreshSubscriptions();
    if (tab === "fetchproxy") refreshFetchProxy();
    if (tab === "settings") refreshSettings();
    if (tab === "logs") {
      const lb = $("log-box");
      if (lb && $("log-autoscroll")?.checked) lb.scrollTop = lb.scrollHeight;
    }
  }

  function fmtStatusBadge(s) {
    const map = { valid: "可用", pending: "待验证", expired: "已过期", failed: "已失效" };
    return `<span class="badge badge-${esc(s)}"><span class="status-dot"></span>${map[s] || esc(s)}</span>`;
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

  function fmtSentCnBadge(st) {
    const map = {
      clean: ["双正常", "badge-sent-clean"],
      partial: ["半送中", "badge-sent-partial"],
      both: ["全送中", "badge-sent-both"],
      unknown: ["未测", "badge-sent-unknown"],
    };
    const [label, cls] = map[st] || map.unknown;
    return `<span class="badge ${cls}">${label}</span>`;
  }

  function fmtRegionMiniTag(prefix, code, err = "") {
    if (!code) {
      if (err) return `<span class="region-tag is-cn" title="${esc(err)}">${prefix}:✕</span>`;
      return `<span class="region-tag is-unk">${prefix}:—</span>`;
    }
    const c = String(code).toUpperCase();
    const cls = c === "CN" ? "is-cn" : "is-ok";
    return `<span class="region-tag ${cls}">${prefix}:${esc(c)}</span>`;
  }

  function fmtSentCnCell(r) {
    const g = r.google_region || "";
    const m = r.meta_region || "";
    const ge = r.google_error || "";
    const me = r.meta_error || "";
    const st = r.sent_cn || ((g === "CN" && m === "CN") ? "both" : ((g === "CN" || m === "CN") ? "partial" : ((g && m) ? "clean" : "unknown")));
    const checkedAt = r.sent_cn_checked_at ? `检测于 ${r.sent_cn_checked_at}` : "尚未检测送中";
    const gTip = g || (ge ? `失败(${ge})` : "未知");
    const mTip = m || (me ? `失败(${me})` : "未知");
    const tip = `${checkedAt} · Google(YouTube GL): ${gTip} · Meta(Instagram): ${mTip}`;
    const badgeLabel = (st === "unknown" && (g || m || ge || me || r.sent_cn_checked_at))
      ? `<span class="badge badge-sent-unknown">未知</span>`
      : fmtSentCnBadge(st);
    return `
      <div class="sent-cn-cell" title="${esc(tip)}">
        ${badgeLabel}
        <div class="sent-cn-regions">${fmtRegionMiniTag("G", g, ge)}${fmtRegionMiniTag("M", m, me)}</div>
      </div>
    `;
  }

  function fmtExcludeSentCn(val) {
    return ({
      any: "排除已知送中",
      google: "排除Google送中",
      meta: "排除Meta送中",
      strict_clean: "仅双正常(G/M)",
    })[val] || "";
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

  function getFilterParams(forExport = false) {
    const p = new URLSearchParams();
    const q = $("filter-q").value.trim();
    const origin = $("filter-origin").value;
    const proto = (state.colFilters.proto || []).join(",") || $("filter-protocol").value;
    const status = (state.colFilters.status || []).join(",") || $("filter-status").value;
    const anon = (state.colFilters.anon || []).join(",") || $("filter-anonymity").value;
    const res = (state.colFilters.res || []).join(",") || $("filter-residential").value;
    const src = (state.colFilters.source || []).join(",") || $("filter-source").value;
    const country = (state.colFilters.exit || []).join(",") || $("filter-country").value;
    const sentCn = (state.colFilters.sent_cn || []).join(",") || ($("filter-sent-cn")?.value || "");
    if (q) p.set("q", q);
    if (origin) p.set("origin", origin);
    if (proto) p.set("protocol", proto);
    if (status) p.set("status", status);
    if (anon) p.set("anonymity", anon);
    if (res) p.set("residential", res);
    if (src) p.set("source", src);
    if (country) p.set("country", country);
    if (sentCn) p.set("sent_cn", sentCn);
    if (state.colFilters.maxLatency > 0) p.set("max_latency", String(state.colFilters.maxLatency));
    const sortParam = state.sortCol ? `${state.sortCol}_${state.sortDir}` : "latency_asc";
    p.set("sort", sortParam);
    if (!forExport) {
      p.set("limit", String(state.pageSize));
      p.set("offset", String(Math.max(0, (state.page - 1) * state.pageSize)));
    }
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
    state.lastStats = s;
    $("kpi-valid").textContent = s.valid ?? 0;
    $("kpi-residential").textContent = s.residential ?? 0;
    $("kpi-pending").textContent = s.pending ?? 0;
    $("kpi-expired").textContent = s.expired ?? 0;
    $("kpi-failed").textContent = s.failed ?? 0;
    $("kpi-latency").textContent = s.avg_latency_ms != null ? `${s.avg_latency_ms} ms` : "—";

    $("tab-badge-gw").textContent = `${data.gateways_running ?? 0}/${data.gateways_total ?? 0}`;
    $("tab-badge-sub").textContent = data.subscriptions_count ?? 0;
    if ($("nav-badge-pool")) $("nav-badge-pool").textContent = s.valid ?? 0;
    if ($("nav-badge-sources")) $("nav-badge-sources").textContent = data.sources_collectible ?? 0;
    if ($("pool-inline-badge")) {
      const latTxt = s.avg_latency_ms != null ? ` · 平均 ${s.avg_latency_ms}ms` : "";
      $("pool-inline-badge").textContent = `● 可用 ${s.valid ?? 0} / 总计 ${s.total ?? 0} · 住宅/ISP ${s.residential ?? 0}${latTxt}`;
    }
    if ($("sidebar-status-dot")) {
      $("sidebar-status-dot").classList.toggle("on", (data.gateways_running ?? 0) > 0);
    }
    if ($("sidebar-status-text")) {
      $("sidebar-status-text").textContent = `网关运行中 · ${data.gateways_running ?? 0}/${data.gateways_total ?? 0} 端口`;
    }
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
    const pubLbl = pubLane.task_label || "";
    runBtn.textContent = state.pubRunning
      ? (pubLbl.includes("流水线") || pubLbl.includes("调度") ? "自动流水线运行中…" : `${pubLbl || "公开池任务"}中…`)
      : "运行自动流水线";
    // Dual-lane: verify-selected stays enabled whenever at least one lane is free!
    $("btn-verify-selected").disabled = state.pubRunning && state.subRunning;
    if ($("btn-check-sent-cn")) $("btn-check-sent-cn").disabled = state.pubRunning && state.subRunning;
    const retryBtn = $("btn-retry-sent-cn-unknown");
    if (retryBtn) {
      const unkCnt = Number(s.sent_cn_unknown_checked || 0);
      retryBtn.hidden = unkCnt <= 0;
      retryBtn.disabled = state.pubRunning && state.subRunning;
      retryBtn.textContent = unkCnt > 0 ? `重测未知 (${unkCnt})` : "重测未知";
    }
    if ($("chk-auto-sent-cn") && data.probe_options) {
      $("chk-auto-sent-cn").checked = Boolean(data.probe_options.auto_check_sent_cn);
    }
    if ($("sel-sent-cn-recheck") && data.probe_options && document.activeElement !== $("sel-sent-cn-recheck")) {
      const rv = String(data.probe_options.sent_cn_recheck_hours ?? 0);
      if (Array.from($("sel-sent-cn-recheck").options).some((o) => o.value === rv)) {
        $("sel-sent-cn-recheck").value = rv;
      }
    }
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
    state.sourcesPayload = payload;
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

    const curSrcList = state.colFilters.source || [];
    const curProtoList = state.colFilters.proto || [];
    const curOrigin = $("filter-origin").value;
    const curStatusList = state.colFilters.status || [];
    const curResList = state.colFilters.res || [];
    const curCountryList = state.colFilters.exit || [];
    const curCountry = curCountryList.length === 1 ? curCountryList[0] : $("filter-country").value;

    // 1. Render top dynamic category chips (All / Public Pool / ONE button per subscription / Quick toggles)
    const pubTotal = (chips.origins?.public?.total) || 0;
    const subTotal = (chips.origins?.subscription?.total) || 0;
    const allTotal = pubTotal + subTotal;
    const srcButtons = [];
    srcButtons.push(`<button class="chip-btn ${(!curOrigin && curSrcList.length === 0) ? "is-active" : ""}" data-chip-origin="" data-chip-source="" type="button">全部 <span class="chip-count">${allTotal}</span></button>`);
    srcButtons.push(`<button class="chip-btn ${(curOrigin === "public" && curSrcList.length === 0) ? "is-active" : ""}" data-chip-origin="public" data-chip-source="" type="button">公开池 <span class="chip-count">${pubTotal}</span></button>`);
    for (const sb of subs) {
      const active = curSrcList.includes(sb.source_id) ? "is-active" : "";
      srcButtons.push(`<button class="chip-btn is-sub ${active}" data-chip-origin="subscription" data-chip-source="${esc(sb.source_id)}" type="button" title="订阅：${esc(sb.name)}">${esc(sb.name)} <span class="chip-count">${sb.db_total ?? 0}</span></button>`);
    }
    srcButtons.push(`<span class="chip-sep"></span>`);
    srcButtons.push(`<button class="chip-btn is-ok-toggle ${curStatusList.includes("valid") ? "is-active" : ""}" data-chip-toggle="valid" type="button">仅可用</button>`);
    srcButtons.push(`<button class="chip-btn is-ok-toggle ${curResList.includes("residential_any") ? "is-active" : ""}" data-chip-toggle="residential" type="button">住宅/ISP</button>`);
    const curSentCnList = state.colFilters.sent_cn || [];
    const scCleanCnt = chips.sent_cn?.clean ?? 0;
    srcButtons.push(`<button class="chip-btn is-ok-toggle ${curSentCnList.includes("clean") ? "is-active" : ""}" data-chip-toggle="sent_clean" type="button" title="仅看 Google 与 Meta 均非 CN 的节点">双正常(未送中)${scCleanCnt > 0 ? ` <span class="chip-count">${scCleanCnt}</span>` : ""}</button>`);
    $("chip-bar-sources").innerHTML = srcButtons.join("");

    // 2. Render dynamic protocol chips (HTTP / HTTPS / SOCKS5 / SOCKS4 / VMESS / VLESS / TROJAN / HYSTERIA2...)
    const protoOrder = ["http", "https", "socks5", "socks4", "vmess", "vless", "trojan", "ss", "hysteria2", "tuic", "anytls"];
    const pMap = new Map((chips.protocols || []).map((pi) => [pi.protocol, pi]));
    curProtoList.forEach((pv) => {
      if (!pMap.has(pv)) pMap.set(pv, { protocol: pv, total: 0, valid: 0 });
    });
    const pItems = Array.from(pMap.values()).sort((a, b) => {
      const ia = protoOrder.indexOf(a.protocol);
      const ib = protoOrder.indexOf(b.protocol);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
    const protoButtons = [`<button class="chip-btn ${curProtoList.length === 0 ? "is-active" : ""}" data-chip-proto="" type="button">全部协议</button>`];
    for (const pi of pItems) {
      const active = curProtoList.includes(pi.protocol) ? "is-active" : "";
      protoButtons.push(`<button class="chip-btn ${active}" data-chip-proto="${esc(pi.protocol)}" type="button">${esc(pi.protocol.toUpperCase())} <span class="chip-count">${pi.total}</span></button>`);
    }
    $("chip-bar-protocols").innerHTML = protoButtons.join("");

    // 2.5 Render dynamic country chips (All countries + top 30 countries with Chinese name, ISO code & count)
    const cBar = $("chip-bar-countries");
    const cSel = $("filter-country");
    const cMap = new Map((chips.countries || []).map((c) => [c.cc, c]));
    curCountryList.forEach((cc) => {
      if (!cMap.has(cc)) cMap.set(cc, { cc, cn: fmtCountryLabel(cc), total: 0, valid: 0 });
    });
    const cItems = Array.from(cMap.values());
    if (cSel) {
      const cOpts = [`<option value="">全部地区</option>`].concat(
        cItems.map((c) => `<option value="${esc(c.cc)}">${esc(fmtCountryLabel(c.cc, c.cn))} (${esc(c.cc)})</option>`)
      );
      cSel.innerHTML = cOpts.join("");
      if (curCountry) cSel.value = curCountry;
    }
    if (cBar) {
      const cButtons = [`<button class="chip-btn ${curCountryList.length === 0 ? "is-active" : ""}" data-chip-country="" type="button">全部地区</button>`];
      for (const c of cItems) {
        const active = curCountryList.includes(c.cc) ? "is-active" : "";
        const label = fmtCountryLabel(c.cc, c.cn);
        cButtons.push(`<button class="chip-btn ${active}" data-chip-country="${esc(c.cc)}" type="button" title="${esc(label)} (${esc(c.cc)}) · 可用 ${c.valid ?? 0} / 总计 ${c.total ?? 0}">${esc(label)} <span class="chip-count">${esc(c.cc)}</span> <span class="chip-count">${c.total ?? 0}</span></button>`);
      }
      cBar.innerHTML = cButtons.join("");
    }
    const curSrc = curSrcList.length === 1 ? curSrcList[0] : "";
    const curProto = curProtoList.length === 1 ? curProtoList[0] : "";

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

  function updateSelectionUi() {
    const items = state.currentItems || [];
    const total = state.totalItems || 0;
    const checkedCount = state.checkedIds.size;
    const checkAll = $("check-all");
    if (checkAll) {
      const onPageChecked = items.filter((r) => state.checkedIds.has(Number(r.id))).length;
      checkAll.checked = items.length > 0 && onPageChecked === items.length;
      checkAll.indeterminate = onPageChecked > 0 && onPageChecked < items.length;
    }
    const selSum = $("dt-sel-summary");
    if (selSum) selSum.textContent = `已选 ${checkedCount} / 共 ${total} 条`;
    const clearBtn = $("btn-clear-selection");
    if (clearBtn) clearBtn.hidden = checkedCount === 0;
    updateCopySelectedBtn();
  }

  function renderPagination() {
    const total = state.totalItems || 0;
    const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
    const pageInfo = $("dt-page-info");
    if (pageInfo) pageInfo.textContent = `第 ${state.page} / ${totalPages} 页`;
    const ps = $("dt-page-size");
    if (ps && ps.value !== String(state.pageSize)) ps.value = String(state.pageSize);
    const btnFirst = $("btn-page-first");
    const btnPrev = $("btn-page-prev");
    const btnNext = $("btn-page-next");
    const btnLast = $("btn-page-last");
    if (btnFirst) btnFirst.disabled = state.page <= 1;
    if (btnPrev) btnPrev.disabled = state.page <= 1;
    if (btnNext) btnNext.disabled = state.page >= totalPages;
    if (btnLast) btnLast.disabled = state.page >= totalPages;
  }

  function renderProxies(payload) {
    const items = payload.items || [];
    const total = payload.total ?? state.totalItems ?? 0;
    const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
    if (total > 0 && state.page > totalPages) {
      state.page = totalPages;
      refreshAll(false);
      return;
    }
    state.currentItems = items;
    state.totalItems = total;
    const startIdx = total > 0 ? (state.page - 1) * state.pageSize + 1 : 0;
    const endIdx = total > 0 ? (state.page - 1) * state.pageSize + items.length : 0;
    $("table-count").textContent = total > 0
      ? `第 ${startIdx}–${endIdx} / 共 ${total} 条`
      : `显示 0 / 0 条`;

    renderSortHeaders();
    renderPagination();

    const tbody = $("proxy-tbody");
    const empty = $("table-empty");
    const spinner = $("table-spinner");

    if (items.length === 0) {
      tbody.innerHTML = "";
      empty.style.display = "flex";
      updateSelectionUi();
      if (state.isRunning) {
        spinner.hidden = false;
        $("empty-title").textContent = "正在处理…";
        $("empty-desc").textContent = "后台正在采集或验证代理，进度会实时显示在表格与日志中。";
      } else {
        spinner.hidden = true;
        $("empty-title").textContent = total === 0 ? "暂无代理数据" : "没有匹配的代理";
        $("empty-desc").textContent = total === 0
          ? "点击上方「运行自动流水线」开始从已启用来源采集并验证代理，或在「订阅管理」导入节点。"
          : "请尝试放宽筛选条件或点击「清除筛选」。";
      }
      return;
    }

    const hid = (k) => (isColVisible(k) ? "" : "col-hidden");
    const moreIcon = `<svg viewBox="0 0 20 20" width="15" height="15" fill="currentColor" aria-hidden="true"><circle cx="4.5" cy="10" r="1.5"/><circle cx="10" cy="10" r="1.5"/><circle cx="15.5" cy="10" r="1.5"/></svg>`;

    empty.style.display = "none";
    tbody.innerHTML = items.map((r) => {
      const rid = Number(r.id);
      const isChecked = state.checkedIds.has(rid);
      const checked = isChecked ? "checked" : "";
      const trCls = [
        isChecked ? "is-checked" : "",
        state.selectedId === rid ? "is-selected" : "",
      ].filter(Boolean).join(" ");
      const hostPort = `${r.host}:${r.port}`;
      const addrTitle = r.node_name ? `${r.node_name} (${hostPort})` : hostPort;
      const addrHtml = r.node_name
        ? `<div class="cell-stack"><div class="cell-primary is-node" title="${esc(addrTitle)}">${esc(r.node_name)}</div><div class="cell-sub mono" title="${esc(hostPort)}">${esc(hostPort)}</div></div>`
        : `<div class="cell-stack"><div class="cell-primary is-node mono" title="${esc(hostPort)}">${esc(hostPort)}</div></div>`;
      const locParts = [];
      if (r.country_code) locParts.push(`${fmtCountryLabel(r.country_code, r.country_name)} (${r.country_code})`);
      if (r.city) locParts.push(r.city);
      const locLine = locParts.join(" · ");
      const ispShort = r.isp || r.asn || "";
      const exitSub = [r.exit_ip, ispShort].filter(Boolean).join(" · ");
      const exitTitle = [locLine, r.exit_ip, ispShort].filter(Boolean).join(" / ") || "—";
      const exitHtml = (locLine || exitSub)
        ? `<div class="cell-stack"><div class="cell-primary" style="font-weight:500" title="${esc(exitTitle)}">${esc(locLine || r.exit_ip || "—")}</div>${locLine && exitSub ? `<div class="cell-sub mono" title="${esc(exitSub)}">${esc(exitSub)}</div>` : (ispShort ? `<div class="cell-sub" title="${esc(ispShort)}">${esc(ispShort)}</div>` : "")}</div>`
        : `<span class="muted-small">—</span>`;
      const isTesting = state.testingIds.has(rid);
      return `
        <tr data-id="${rid}" class="${trCls}">
          <td class="col-check" data-col="check"><input type="checkbox" class="row-check dt-checkbox" data-id="${rid}" ${checked} aria-label="选择 ${esc(hostPort)}" /></td>
          <td data-col="addr">${addrHtml}</td>
          <td data-col="proto" class="${hid("proto")}"><span class="badge badge-proto">${esc(r.protocol)}</span></td>
          <td data-col="status" class="${hid("status")}">${fmtStatusBadge(r.status)}</td>
          <td data-col="latency" class="${hid("latency")}">${fmtLatency(r.latency_ms)}</td>
          <td data-col="anon" class="${hid("anon")}">${esc(fmtAnon(r.anonymity))}</td>
          <td data-col="res" class="${hid("res")}">${fmtResType(r.residential_type)}</td>
          <td data-col="exit" class="${hid("exit")}">${exitHtml}</td>
          <td data-col="sent_cn" class="${hid("sent_cn")}">${fmtSentCnCell(r)}</td>
          <td data-col="source" class="muted-small ${hid("source")}" title="${esc(r.source_id)}">${esc(r.source_id)}</td>
          <td data-col="actions" class="${hid("actions")}"><div class="col-actions"><button class="row-test-btn" data-test-id="${rid}" type="button" ${isTesting ? "disabled" : ""}>${isTesting ? "测速中" : "测试"}</button><button class="row-copy-btn" data-copy-id="${rid}" type="button" title="复制连接地址">复制</button><button class="row-more-btn" data-more-id="${rid}" type="button" title="更多操作">${moreIcon}</button></div></td>
        </tr>
      `;
    }).join("");
    updateSelectionUi();
    applyColWidths(loadColWidths());
    requestAnimationFrame(updateTableStickyShadow);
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
        const epTip = ep.key === "container"
          ? "同处 proxy_internal 网络的业务容器推荐用容器名，重建容器不受 IP 变动影响"
          : (ep.key === "internal" ? "Docker 内网 bridge 地址（容器名更稳）" : "局域网设备 / macvlan 容器直连地址");
        return `
          <div class="gw-ep-row" title="${esc(epTip)}">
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
      const fallbackTagHtml = (g.mode === "pinned" && g.pinned_fallback)
        ? (g.using_fallback
            ? `<span class="gw-tag gw-tag-fallback-active">当前备援中</span>`
            : `<span class="gw-tag gw-tag-fallback">主备自动备援</span>`)
        : "";
      const authTagHtml = (payload.proxy_auth && payload.proxy_auth.enabled)
        ? `<span class="gw-tag gw-tag-fallback">需鉴权</span>`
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
        g.exclude_sent_cn ? fmtExcludeSentCn(g.exclude_sent_cn) : "",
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

          <div class="gw-tags">${tags.map((t) => `<span class="gw-tag">${esc(t)}</span>`).join("")}${fallbackTagHtml}${authTagHtml}</div>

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

  function fmtExpiryBadge(s) {
    if (s.expire_date) {
      if (s.days_left != null) {
        if (s.days_left < 0) return `<span class="sub-meta-pill is-danger">已过期 (${esc(s.expire_date)})</span>`;
        if (s.days_left <= 7) return `<span class="sub-meta-pill is-warn">到期 ${esc(s.expire_date)} · 剩 ${s.days_left} 天</span>`;
        return `<span class="sub-meta-pill is-ok">到期 ${esc(s.expire_date)} · 剩 ${s.days_left} 天</span>`;
      }
      return `<span class="sub-meta-pill is-ok">到期 ${esc(s.expire_date)}</span>`;
    }
    return "";
  }

  function fmtQuotaBlock(s) {
    const hasTotal = s.total_bytes != null && Number(s.total_bytes) > 0;
    if (hasTotal) {
      const pct = Number(s.usage_pct ?? 0);
      const cls = pct >= 90 ? "is-danger" : (pct >= 75 ? "is-warn" : "");
      return `
        <div class="sub-quota-wrap">
          <div class="sub-quota-row">
            <span>已用 <b>${fmtBytes(s.used_bytes)}</b> / ${fmtBytes(s.total_bytes)}（${pct}%）</span>
            <span>剩余 <b>${fmtBytes(s.remaining_bytes)}</b></span>
          </div>
          <div class="sub-quota-bar"><div class="sub-quota-fill ${cls}" style="width:${Math.min(100, Math.max(0, pct))}%"></div></div>
        </div>
      `;
    }
    if (s.meta && s.meta.remaining_text) {
      return `<div class="sub-meta-pills"><span class="sub-meta-pill is-ok">剩余流量：${esc(s.meta.remaining_text)}</span></div>`;
    }
    return "";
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
    box.innerHTML = list.map((s) => {
      const expPill = fmtExpiryBadge(s);
      const resetPill = s.meta && s.meta.reset_days != null ? `<span class="sub-meta-pill">重置剩 ${esc(s.meta.reset_days)} 天</span>` : "";
      const filterCnt = Number(s.active_filter_count || 0);
      const filterPill = filterCnt > 0 ? `<span class="sub-meta-pill is-indigo">已设 ${filterCnt} 项过滤</span>` : "";
      const filteredLast = s.meta && Number(s.meta.last_filtered_count || 0) > 0
        ? `<span class="sub-meta-pill">上次过滤 ${Number(s.meta.last_filtered_count)} 条</span>`
        : "";
      const pillsHtml = (expPill || resetPill || filterPill || filteredLast)
        ? `<div class="sub-meta-pills">${expPill}${resetPill}${filterPill}${filteredLast}</div>`
        : "";
      return `
      <div class="sub-item">
        <div style="min-width:0;flex:1">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <button class="sub-name-btn" data-sub-detail="${s.id}" type="button" title="点击查看订阅详情、流量到期与节点过滤规则">${esc(s.name)}</button>
            <span class="badge ${s.last_ok === 0 ? "badge-failed" : "badge-valid"}">${s.last_ok === 0 ? "失败" : "正常"}</span>
          </div>
          ${fmtQuotaBlock(s)}
          ${pillsHtml}
          <div class="sub-item-meta">${s.url ? esc(s.url) : "（粘贴导入的静态内容）"}</div>
          <div class="sub-item-meta">池内节点 <b>${s.db_total ?? 0}</b> · 可用 <b>${s.db_valid ?? 0}</b> · 上次保留 ${s.last_count ?? 0} 条 · 更新于 ${esc(s.last_updated_at || "—")}</div>
          ${s.last_error ? `<div class="source-err">${esc(s.last_error)}</div>` : ""}
        </div>
        <div class="gw-actions-left">
          <button class="btn" data-sub-detail="${s.id}" type="button">详情与过滤</button>
          ${s.url ? `<button class="btn" data-sub-refresh="${s.id}" type="button">刷新</button>` : ""}
          <button class="btn-text" style="color:var(--danger)" data-sub-del="${s.id}" type="button">删除</button>
        </div>
      </div>
    `;
    }).join("");
  }

  function closeSubDetailDrawer() {
    const dr = $("sub-detail-drawer");
    const bd = $("sub-detail-drawer-backdrop");
    if (dr) dr.hidden = true;
    if (bd) bd.hidden = true;
    state.subDrawerId = null;
  }

  function renderSubDrawerProtoChips(protos) {
    const all = Array.from(new Set([...(protos || []), ...(state.subFilterProtos || [])])).sort();
    const box = $("sub-f-proto-chips");
    if (!box) return;
    if (!all.length) {
      box.innerHTML = `<span class="muted-small">暂无协议</span>`;
      return;
    }
    const sel = new Set(state.subFilterProtos || []);
    box.innerHTML = all.map((p) => {
      const act = sel.has(p) ? "is-active" : "";
      return `<button class="chip-btn ${act}" type="button" data-sub-f-proto="${esc(p)}">${esc(p.toUpperCase())}</button>`;
    }).join("");
  }

  function renderSubDrawerNodes() {
    const detail = state.subDrawerDetail;
    const listBox = $("sub-drawer-nodes");
    const cntEl = $("sub-drawer-node-count");
    if (!detail || !listBox) return;
    const q = ($("sub-drawer-node-q")?.value || "").trim().toLowerCase();
    const all = detail.nodes || [];
    const filtered = q
      ? all.filter((n) => `${n.node_name || ""} ${n.protocol || ""} ${n.country_code || ""} ${n.host || ""} ${n.exit_ip || ""}`.toLowerCase().includes(q))
      : all;
    if (cntEl) cntEl.textContent = `显示 ${filtered.length} / ${all.length} 条`;
    if (!filtered.length) {
      listBox.innerHTML = `<div class="empty-state" style="padding:18px"><div class="empty-desc">没有匹配的节点</div></div>`;
      return;
    }
    const statusLabelMap = { valid: "可用", pending: "待测", expired: "过期", failed: "失效" };
    listBox.innerHTML = filtered.map((n) => {
      const nm = n.node_name || `${n.host}:${n.port}`;
      const st = n.status || "pending";
      const dotColor = st === "valid" ? "var(--ok)" : (st === "failed" ? "var(--danger)" : (st === "expired" ? "var(--warn)" : "var(--primary)"));
      const latTxt = n.latency_ms != null ? `${n.latency_ms}ms` : (statusLabelMap[st] || st);
      const isTesting = state.testingIds.has(Number(n.id));
      const cnBadge = n.sent_cn === "both"
        ? `<span class="region-tag is-cn" title="Google/Meta 均判定为 CN">全送中</span>`
        : (n.sent_cn === "partial"
            ? `<span class="region-tag is-cn" title="Google:${esc(n.google_region || "?")} / Meta:${esc(n.meta_region || "?")}">半送中</span>`
            : (n.sent_cn === "clean"
                ? `<span class="region-tag is-ok" title="Google:${esc(n.google_region)} / Meta:${esc(n.meta_region)}">未送中</span>`
                : ""));
      return `
        <div class="sub-node-row">
          <div class="sub-node-main">
            <span class="status-dot" style="background:${dotColor};margin-right:0"></span>
            <span class="sub-node-name" title="${esc(nm)}">${esc(nm)}</span>
            <span class="badge badge-proto">${esc(n.protocol)}</span>
            ${cnBadge}
          </div>
          <span class="sub-node-meta mono">${esc(n.country_code || "")} ${esc(latTxt)}</span>
          <div style="display:flex;gap:4px;flex-shrink:0">
            <button class="row-test-btn" data-sub-node-test="${n.id}" type="button" ${isTesting ? "disabled" : ""}>${isTesting ? "测速中" : "测速"}</button>
            <button class="row-copy-btn" style="color:var(--danger);border-color:var(--danger-border)" data-sub-node-block="${esc(nm)}" type="button" title="屏蔽此节点，移出池子且下次更新不再导入">屏蔽</button>
          </div>
        </div>
      `;
    }).join("");
  }

  function renderSubDetailDrawer(detail) {
    state.subDrawerDetail = detail;
    const s = detail.subscription || {};
    state.subDrawerId = Number(s.id || 0);
    $("sub-drawer-title").textContent = `订阅详情 · ${s.name || ""}`;
    const rfBtn = $("btn-sub-drawer-refresh");
    if (rfBtn) rfBtn.hidden = !s.url;

    const meta = s.meta || {};
    const infoNotes = Array.isArray(meta.info_notes) ? meta.info_notes : [];
    const expPill = fmtExpiryBadge(s);
    const resetPill = meta.reset_days != null ? `<span class="sub-meta-pill">重置剩 ${esc(meta.reset_days)} 天</span>` : "";
    const webLink = meta.web_page_url && /^https?:\/\//i.test(meta.web_page_url)
      ? `<a class="link-btn" href="${esc(meta.web_page_url)}" target="_blank" rel="noreferrer" style="padding:0;font-size:11.5px">打开订阅官网 ↗</a>`
      : "";
    $("sub-drawer-overview").innerHTML = `
      <div class="picker-label-row">
        <span class="sub-sec-title" style="margin:0">订阅概览与流量/到期信息</span>
        ${webLink}
      </div>
      <div class="sub-meta-pills">
        <span class="sub-meta-pill ${s.last_ok === 0 ? "is-danger" : "is-ok"}">${s.last_ok === 0 ? "最近更新失败" : "状态正常"}</span>
        <span class="sub-meta-pill">池内 ${s.db_total ?? 0} / 可用 ${s.db_valid ?? 0}</span>
        ${expPill}${resetPill}
        ${meta.last_filtered_count > 0 ? `<span class="sub-meta-pill">上次过滤 ${meta.last_filtered_count} 条</span>` : ""}
      </div>
      ${fmtQuotaBlock(s)}
      <div class="sub-item-meta" style="margin-top:6px">上传：<b>${s.upload_bytes != null ? fmtBytes(s.upload_bytes) : "—"}</b> · 下载：<b>${s.download_bytes != null ? fmtBytes(s.download_bytes) : "—"}</b> · 更新时间：${esc(s.last_updated_at || "—")}</div>
      ${s.url ? `<div class="sub-item-meta mono" style="margin-top:3px">${esc(s.url)}</div>` : ""}
      ${infoNotes.length ? `<div class="sub-item-meta" style="margin-top:6px">机场公告节点信息：${infoNotes.map((n) => `<code>${esc(n)}</code>`).join(" ")}</div>` : ""}
      ${s.last_error ? `<div class="source-err" style="margin-top:6px">${esc(s.last_error)}</div>` : ""}
    `;

    const r = s.filter_rules || {};
    $("sub-f-skip-info").checked = r.skip_info_nodes !== false;
    $("sub-f-include").value = r.include_keywords || "";
    $("sub-f-exclude").value = r.exclude_keywords || "";
    $("sub-f-regex").value = r.exclude_regex || "";
    state.subFilterProtos = Array.isArray(r.protocols) ? [...r.protocols] : [];
    renderSubDrawerProtoChips(detail.protocols || []);

    const blocked = Array.isArray(r.excluded_node_names) ? r.excluded_node_names : [];
    $("sub-f-blocked-wrap").hidden = blocked.length === 0;
    $("sub-f-blocked-chips").innerHTML = blocked.map((nm) =>
      `<button class="chip-btn sub-blocked-chip" type="button" data-sub-unblock="${esc(nm)}" title="点击恢复此节点">${esc(nm)} ×</button>`
    ).join("");

    renderSubDrawerNodes();
  }

  async function openSubDetailDrawer(subId) {
    try {
      const detail = await api(`/api/subscriptions/${subId}`);
      if (!detail || !detail.subscription) {
        toast("未找到订阅详情");
        return;
      }
      renderSubDetailDrawer(detail);
      $("sub-detail-drawer-backdrop").hidden = false;
      $("sub-detail-drawer").hidden = false;
      $("sub-drawer-node-q").value = "";
    } catch (e) {
      if (!e.authRequired) toast(`加载订阅详情失败: ${e.message}`);
    }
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
    const cnBtn = $("btn-check-sent-cn-detail");
    if (cnBtn) {
      cnBtn.disabled = state.testingSentCnIds.has(d.id);
      cnBtn.textContent = state.testingSentCnIds.has(d.id) ? "检测中…" : "测送中";
    }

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
        <div class="kv-k">送中状态</div><div class="kv-v">${(d.sent_cn === "unknown" && (d.google_region || d.meta_region || d.google_error || d.meta_error || d.sent_cn_checked_at)) ? `<span class="badge badge-sent-unknown">未知</span>` : fmtSentCnBadge(d.sent_cn || "unknown")}</div>
        <div class="kv-k">Google (GL)</div><div class="kv-v">${fmtRegionMiniTag("YT", d.google_region, d.google_error)} ${d.google_region ? esc(fmtCountryLabel(d.google_region)) : (d.google_error ? `<span style="color:var(--danger);font-size:11.5px">${esc(d.google_error)}</span>` : `<span class="muted-small">未识别 / 未检测</span>`)}</div>
        <div class="kv-k">Meta (IG)</div><div class="kv-v">${fmtRegionMiniTag("IG", d.meta_region, d.meta_error)} ${d.meta_region ? esc(fmtCountryLabel(d.meta_region)) : (d.meta_error ? `<span style="color:var(--danger);font-size:11.5px">${esc(d.meta_error)}</span>` : `<span class="muted-small">未识别 / 未检测</span>`)}</div>
        ${d.sent_cn_checked_at ? `<div class="kv-k">送中检测时间</div><div class="kv-v">${esc(d.sent_cn_checked_at)}</div>` : ""}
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
      ${Array.isArray(d.sent_cn_history) && d.sent_cn_history.length ? `
        <div class="hist-title" style="margin-top:14px">送中漂移记录（最近 ${d.sent_cn_history.length} 次）</div>
        ${d.sent_cn_history.map((ch) => `
          <div class="hist-item">
            <span>${esc((ch.ts || "").slice(5))} · ${esc(ch.detail || "")}</span>
            <span class="mono">${esc(ch.old_sent_cn)} → <b>${esc(ch.new_sent_cn)}</b></span>
          </div>
        `).join("")}
      ` : ""}
    `;
  }

  async function checkSentCnSingleProxy(id) {
    if (!id || state.testingSentCnIds.has(id)) return;
    state.testingSentCnIds.add(id);
    if (state.selectedId === id && $("btn-check-sent-cn-detail")) {
      $("btn-check-sent-cn-detail").disabled = true;
      $("btn-check-sent-cn-detail").textContent = "检测中…";
    }
    toast("正在检测 Google / Meta 归属（送中检测）…");
    try {
      const res = await api("/api/proxies/check-sent-cn", {
        method: "POST",
        body: JSON.stringify({ id }),
      });
      toast(res.message || "送中检测完成");
      state.selectedId = id;
      if (res.detail) renderDetailObj(res.detail);
      await refreshAll(true);
    } catch (err) {
      if (!err.authRequired) toast(`送中检测失败: ${err.message}`);
    } finally {
      state.testingSentCnIds.delete(id);
      if (state.selectedId === id && $("btn-check-sent-cn-detail")) {
        $("btn-check-sent-cn-detail").disabled = false;
        $("btn-check-sent-cn-detail").textContent = "测送中";
      }
    }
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
      if (includeSources) {
        const srcQs = getFilterParams(true).toString();
        tasks.push(api(srcQs ? `/api/sources?${srcQs}` : "/api/sources"));
      }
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
    if ($("gw-exclude-sent-cn")) $("gw-exclude-sent-cn").value = existing ? (existing.exclude_sent_cn || "") : "";
    updateGwSentCnHint();
    $("gw-retries").value = existing ? existing.max_retries : 3;
    $("gw-pinned").value = existing && existing.pinned_proxy_id ? existing.pinned_proxy_id : "";
    if ($("gw-pin-fallback")) $("gw-pin-fallback").checked = existing ? Boolean(existing.pinned_fallback) : true;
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

  function updateGwSentCnHint() {
    const hint = $("gw-sent-cn-hint");
    const sel = $("gw-exclude-sent-cn");
    if (!hint || !sel) return;
    const val = sel.value || "";
    const unchecked = Number(state.lastStats?.sent_cn_unchecked_valid || 0);
    if (["any", "google", "meta"].includes(val) && unchecked > 0) {
      hint.textContent = `提示：当前有 ${unchecked} 个可用节点尚未检测送中，此选项会保留未检测节点；如需严格过滤请改选「仅双正常」。`;
      hint.hidden = false;
    } else {
      hint.hidden = true;
    }
  }

  async function openSentCnHistoryModal() {
    $("sent-cn-history-modal").hidden = false;
    await loadSentCnHistory();
  }

  async function loadSentCnHistory() {
    const box = $("sent-cn-history-body");
    if (!box) return;
    try {
      const res = await api("/api/sent-cn/history?limit=200");
      const logs = res.logs || [];
      if (!logs.length) {
        box.innerHTML = `<div class="empty-state" style="padding:26px"><div class="empty-desc">暂无送中状态漂移记录（节点 Google / Meta 判定发生变化时会自动记入此处）</div></div>`;
        return;
      }
      const stLbl = { clean: "双正常", partial: "半送中", both: "全送中", unknown: "未知" };
      box.innerHTML = logs.map((lg) => {
        const isBad = lg.new_sent_cn === "partial" || lg.new_sent_cn === "both";
        return `
        <div class="hist-item" style="margin:0;border-radius:0;border-bottom:1px solid var(--border);padding:8px 10px;align-items:center">
          <div style="min-width:0;flex:1">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <span class="mono" style="color:var(--text-soft)">${esc((lg.ts || "").slice(5))}</span>
              <span class="badge badge-proto">${esc(lg.node_label || `#${lg.proxy_id}`)}</span>
              <span class="badge ${isBad ? "badge-failed" : "badge-valid"}">${esc(stLbl[lg.old_sent_cn] || lg.old_sent_cn)} → ${esc(stLbl[lg.new_sent_cn] || lg.new_sent_cn)}</span>
            </div>
            <div class="mono" style="margin-top:3px;font-size:11.5px;overflow-wrap:anywhere">
              ${esc(lg.detail || "")}${lg.exit_ip ? ` <span class="muted-small">· 出口 ${esc(lg.exit_ip)}</span>` : ""}
            </div>
          </div>
        </div>
      `;
      }).join("");
    } catch (e) {
      box.innerHTML = `<div class="source-err" style="padding:12px">加载失败: ${esc(e.message)}</div>`;
    }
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
    if ($("fp-auto-fallback")) $("fp-auto-fallback").checked = d.auto_fallback !== false;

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

  async function refreshFetchProxy() {
    try {
      const res = await api("/api/fetch-proxy");
      state.fpData = { subscriptions: res.subscriptions || [], nodes: res.nodes || [] };
      state.fpDraft = { ...(res.config || state.fpDraft) };
      $("fp-test-banner").hidden = true;
      renderFpModal();
    } catch (e) {
      if (!e.authRequired) toast(`加载前置代理设置失败: ${e.message}`);
    }
  }

  function renderSettings(res) {
    const n = res.notify || {};
    const a = res.auth || {};
    $("notify-enabled").checked = Boolean(n.enabled);
    $("notify-webhook").value = "";
    $("notify-webhook").placeholder = n.has_webhook_url ? `已配置：${n.webhook_url_masked}（留空表示保留）` : "https://open.feishu.cn/open-apis/bot/v2/hook/...";
    $("notify-webhook-hint").textContent = n.has_webhook_url ? `当前已保存：${n.webhook_url_masked}` : "未配置";
    $("btn-clear-webhook").hidden = !n.has_webhook_url;
    $("notify-tg-token").value = "";
    $("notify-tg-hint").textContent = n.has_tg_token ? "已配置 Bot Token（出于安全不回显）" : "未配置";
    $("btn-clear-tg").hidden = !n.has_tg_token;
    $("notify-tg-chat").value = n.tg_chat_id || "";
    $("notify-threshold").value = n.fail_threshold ?? 3;
    $("notify-cooldown").value = n.cooldown_minutes ?? 15;

    const pBadge = $("auth-panel-status");
    pBadge.textContent = a.panel_auth_enabled ? "已启用" : "未启用";
    pBadge.className = `badge ${a.panel_auth_enabled ? "badge-valid" : "badge-pending"}`;
    $("auth-panel-pwd").value = "";
    $("btn-clear-panel-pwd").hidden = !a.panel_auth_enabled;
    if ($("btn-logout")) $("btn-logout").hidden = !a.panel_auth_enabled;

    const xBadge = $("auth-proxy-status");
    xBadge.textContent = a.proxy_auth_enabled ? `已启用 (${a.proxy_username})` : "未启用";
    xBadge.className = `badge ${a.proxy_auth_enabled ? "badge-valid" : "badge-pending"}`;
    $("auth-proxy-user").value = a.proxy_username || "";
    $("auth-proxy-pwd").value = "";
    $("btn-clear-proxy-auth").hidden = !a.proxy_auth_enabled;
  }

  async function refreshSettings() {
    try {
      const res = await api("/api/settings");
      $("notify-test-banner").hidden = true;
      renderSettings(res);
    } catch (e) {
      if (!e.authRequired) toast(`加载设置失败: ${e.message}`);
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab, .nav-item[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    const sb = $("sidebar");
    if (sb && localStorage.getItem("rpp_sidebar_collapsed") === "1") {
      sb.classList.add("is-collapsed");
    }
    if ($("btn-toggle-sidebar") && sb) {
      $("btn-toggle-sidebar").addEventListener("click", () => {
        const collapsed = sb.classList.toggle("is-collapsed");
        localStorage.setItem("rpp_sidebar_collapsed", collapsed ? "1" : "0");
        setTimeout(updateTableStickyShadow, 220);
      });
    }
    const tsEl = $("table-scroll");
    if (tsEl) tsEl.addEventListener("scroll", updateTableStickyShadow, { passive: true });
    window.addEventListener("resize", updateTableStickyShadow, { passive: true });
    const triggerQuickSearch = () => {
      switchTab("pool");
      const qEl = $("filter-q");
      if (qEl) {
        qEl.focus();
        qEl.select();
      }
    };
    if ($("btn-quick-search")) $("btn-quick-search").addEventListener("click", triggerQuickSearch);
    if ($("btn-sidebar-logs")) $("btn-sidebar-logs").addEventListener("click", () => switchTab("logs"));
    document.querySelectorAll("[data-open-toml]").forEach((btn) => {
      btn.addEventListener("click", () => { if ($("btn-edit-toml")) $("btn-edit-toml").click(); });
    });
    if ($("btn-close-detail")) $("btn-close-detail").addEventListener("click", closeDetailDrawer);
    if ($("detail-drawer-backdrop")) $("detail-drawer-backdrop").addEventListener("click", closeDetailDrawer);
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        triggerQuickSearch();
      } else if (e.key === "Escape") {
        closeColVisMenu();
        closeColFilterMenu();
        closeRowActionMenu();
        closeDetailDrawer();
        closeSubDetailDrawer();
        for (const mid of ["export-modal", "gw-modal", "iplogs-modal", "sent-cn-history-modal", "toml-modal"]) {
          const m = $(mid);
          if (m && !m.hidden) m.hidden = true;
        }
      }
    });

    document.addEventListener("click", (e) => {
      if (!e.target.closest(".dt-col-vis-wrap")) closeColVisMenu();
      if (!e.target.closest("#col-filter-menu") && !e.target.closest("[data-filter-col]")) closeColFilterMenu();
      if (!e.target.closest("#row-action-menu") && !e.target.closest("[data-more-id]")) closeRowActionMenu();
    });

    window.addEventListener("resize", () => {
      closeRowActionMenu();
      closeColFilterMenu();
    });

    const tableScrollEl = $("table-scroll");
    if (tableScrollEl) {
      tableScrollEl.addEventListener("scroll", () => {
        closeRowActionMenu();
        closeColFilterMenu();
      });
    }

    // Column header funnel filters
    renderFilterButtons();
    document.querySelectorAll(".dt-filter-btn[data-filter-col]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        openColFilterMenu(btn, btn.dataset.filterCol);
      });
    });
    $("btn-col-filter-clear").addEventListener("click", () => {
      const col = state.activeFilterCol;
      if (!col) return;
      if (col === "addr") $("filter-q").value = "";
      else if (col === "latency") state.colFilters.maxLatency = 0;
      else state.colFilters[col] = [];
      state.page = 1;
      syncTopControlsFromColFilters();
      renderColFilterBody(col);
      refreshAll(true);
    });

    // Column visibility popover
    renderColVisMenu();
    renderSortHeaders();
    $("btn-col-vis").addEventListener("click", (e) => {
      e.stopPropagation();
      closeRowActionMenu();
      closeColFilterMenu();
      const m = $("col-vis-menu");
      if (m) m.hidden = !m.hidden;
    });
    $("col-vis-list").addEventListener("change", (e) => {
      const cb = e.target.closest("[data-col-vis]");
      if (!cb) return;
      const key = cb.dataset.colVis;
      state.colVis[key] = cb.checked;
      saveColVis(state.colVis);
      applyColWidths(loadColWidths());
    });
    $("btn-reset-cols").addEventListener("click", () => {
      TABLE_COLS.forEach((c) => { state.colVis[c.key] = true; });
      saveColVis(state.colVis);
      clearColWidths();
      renderColVisMenu();
      applyColWidths(null);
      closeColVisMenu();
      toast("已恢复默认显示列与自动列宽");
    });

    // Sortable table headers
    document.querySelectorAll(".dt-sort-btn[data-sort-col]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const col = btn.dataset.sortCol;
        if (state.sortCol !== col) {
          state.sortCol = col;
          state.sortDir = "asc";
        } else if (state.sortDir === "asc") {
          state.sortDir = "desc";
        } else {
          state.sortCol = "";
          state.sortDir = "asc";
        }
        state.page = 1;
        renderSortHeaders();
        refreshAll(false);
      });
    });

    // Pagination footer
    $("btn-clear-selection").addEventListener("click", () => {
      state.checkedIds.clear();
      document.querySelectorAll("#proxy-tbody .row-check").forEach((cb) => { cb.checked = false; });
      document.querySelectorAll("#proxy-tbody tr.is-checked").forEach((tr) => tr.classList.remove("is-checked"));
      updateSelectionUi();
    });
    $("dt-page-size").addEventListener("change", (e) => {
      const n = Number(e.target.value) || 50;
      state.pageSize = [20, 50, 100, 200].includes(n) ? n : 50;
      localStorage.setItem(PAGE_SIZE_KEY, String(state.pageSize));
      state.page = 1;
      refreshAll(false);
    });
    $("btn-page-first").addEventListener("click", () => {
      if (state.page > 1) { state.page = 1; refreshAll(false); }
    });
    $("btn-page-prev").addEventListener("click", () => {
      if (state.page > 1) { state.page -= 1; refreshAll(false); }
    });
    $("btn-page-next").addEventListener("click", () => {
      const totalPages = Math.max(1, Math.ceil((state.totalItems || 0) / state.pageSize));
      if (state.page < totalPages) { state.page += 1; refreshAll(false); }
    });
    $("btn-page-last").addEventListener("click", () => {
      const totalPages = Math.max(1, Math.ceil((state.totalItems || 0) / state.pageSize));
      if (state.page < totalPages) { state.page = totalPages; refreshAll(false); }
    });

    // Floating row action menu
    $("row-action-menu").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-row-act]");
      if (!btn) return;
      const act = btn.dataset.rowAct;
      const id = Number(state.rowMenuProxyId);
      closeRowActionMenu();
      if (!id) return;
      const row = state.currentItems.find((it) => Number(it.id) === id);
      if (act === "detail") {
        state.selectedId = id;
        document.querySelectorAll("#proxy-tbody tr.is-selected").forEach((el) => el.classList.remove("is-selected"));
        const tr = document.querySelector(`#proxy-tbody tr[data-id="${id}"]`);
        if (tr) tr.classList.add("is-selected");
        openDetailDrawer();
        loadDetail(id);
      } else if (act === "test") {
        state.selectedId = id;
        document.querySelectorAll("#proxy-tbody tr.is-selected").forEach((el) => el.classList.remove("is-selected"));
        const tr = document.querySelector(`#proxy-tbody tr[data-id="${id}"]`);
        if (tr) tr.classList.add("is-selected");
        openDetailDrawer();
        testSingleProxy(id);
      } else if (act === "sent-cn") {
        state.selectedId = id;
        document.querySelectorAll("#proxy-tbody tr.is-selected").forEach((el) => el.classList.remove("is-selected"));
        const tr = document.querySelector(`#proxy-tbody tr[data-id="${id}"]`);
        if (tr) tr.classList.add("is-selected");
        openDetailDrawer();
        loadDetail(id);
        checkSentCnSingleProxy(id);
      } else if (act === "copy") {
        if (row) copyText(formatProxyCopyLine(row), "已复制");
      } else if (act === "set-exit") {
        try {
          const detail = row || await api(`/api/proxies/${id}`);
          await createOrOpenExitForDetail(detail);
        } catch (err) {
          toast(`创建出口失败: ${err.message}`);
        }
      }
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

    $("btn-check-sent-cn").addEventListener("click", async () => {
      const ids = Array.from(state.checkedIds);
      let scope = "selected";
      if (!ids.length) {
        if (!window.confirm("未勾选具体节点，是否对池内全部可用节点批量检测送中（Google / Meta）？\n（将按出口 IP 自动去重并复用短 TTL 缓存）")) {
          return;
        }
        scope = "valid";
      }
      try {
        const res = await api("/api/actions/check-sent-cn", {
          method: "POST",
          body: JSON.stringify({ ids, scope }),
        });
        toast(res.message || "已启动送中检测");
        await refreshAll(false);
        schedulePoll();
      } catch (e) {
        if (!e.authRequired) toast(`启动失败: ${e.message}`);
      }
    });

    $("btn-retry-sent-cn-unknown").addEventListener("click", async () => {
      try {
        const res = await api("/api/actions/check-sent-cn", {
          method: "POST",
          body: JSON.stringify({ ids: [], scope: "retry_unknown", bypass_cache: true }),
        });
        toast(res.message || "已开始重测未知节点");
        await refreshAll(false);
        schedulePoll();
      } catch (e) {
        if (!e.authRequired) toast(`启动失败: ${e.message}`);
      }
    });

    $("btn-open-sent-cn-history").addEventListener("click", openSentCnHistoryModal);
    $("btn-refresh-sent-cn-history").addEventListener("click", loadSentCnHistory);
    $("btn-clear-sent-cn-history").addEventListener("click", async () => {
      await api("/api/sent-cn/history/clear", { method: "POST" });
      toast("已清空送中漂移记录");
      await loadSentCnHistory();
    });

    $("sel-sent-cn-recheck").addEventListener("change", async (e) => {
      const hrs = Number(e.target.value) || 0;
      try {
        const res = await api("/api/settings/probe", {
          method: "POST",
          body: JSON.stringify({ sent_cn_recheck_hours: hrs }),
        });
        toast(hrs > 0 ? `已开启：每 ${hrs} 小时复检可用订阅节点送中` : "已关闭定时送中复检");
        if (res.probe_options) e.target.value = String(res.probe_options.sent_cn_recheck_hours ?? 0);
      } catch (err) {
        if (!err.authRequired) toast(`保存失败: ${err.message}`);
      }
    });

    $("gw-exclude-sent-cn").addEventListener("change", updateGwSentCnHint);

    $("chk-auto-sent-cn").addEventListener("change", async (e) => {
      const enabled = Boolean(e.target.checked);
      try {
        const res = await api("/api/settings/probe", {
          method: "POST",
          body: JSON.stringify({ auto_check_sent_cn: enabled }),
        });
        toast(enabled ? "已开启：测速验证将顺带检测 Google / Meta 送中" : "已关闭：常规测速不再顺带检测送中");
        if (res.probe_options) {
          e.target.checked = Boolean(res.probe_options.auto_check_sent_cn);
        }
      } catch (err) {
        e.target.checked = !enabled;
        if (!err.authRequired) toast(`保存失败: ${err.message}`);
      }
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
      const src = (state.colFilters.source && state.colFilters.source.length === 1 ? state.colFilters.source[0] : "") || $("filter-source").value || "";
      const originFilter = $("filter-origin").value || "";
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
          body: JSON.stringify({ origin, source: src, include_expired: true, dry_run: true }),
        });
        const cnt = Number(pre.count || 0);
        const fCnt = Number(pre.failed_count || 0);
        const eCnt = Number(pre.expired_count || 0);
        if (cnt <= 0) {
          toast(`当前范围（${scopeDesc}）没有已失效或已过期节点`);
          return;
        }
        if (!window.confirm(`确定清理共 ${cnt} 条僵尸节点吗？\n明细：已失效 ${fCnt} 条 + 已过期 ${eCnt} 条\n范围：${scopeDesc}`)) {
          return;
        }
        const res = await api("/api/proxies/clear-failed", {
          method: "POST",
          body: JSON.stringify({ origin, source: src, include_expired: true }),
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
      renderFilterButtons();
      clearTimeout(qTimer);
      qTimer = setTimeout(() => { state.page = 1; refreshAll(true); }, 180);
    });
    const filterSelectMap = {
      "filter-protocol": "proto",
      "filter-status": "status",
      "filter-anonymity": "anon",
      "filter-residential": "res",
      "filter-sent-cn": "sent_cn",
      "filter-source": "source",
      "filter-country": "exit",
    };
    for (const id of ["filter-origin", "filter-protocol", "filter-status", "filter-anonymity", "filter-residential", "filter-sent-cn", "filter-source", "filter-country"]) {
      $(id).addEventListener("change", () => {
        const key = filterSelectMap[id];
        if (key) {
          const val = $(id).value;
          state.colFilters[key] = val ? [val] : [];
        }
        renderFilterButtons();
        state.page = 1;
        refreshAll(true);
      });
    }
    $("btn-reset-filters").addEventListener("click", () => {
      for (const id of ["filter-q", "filter-origin", "filter-protocol", "filter-status", "filter-anonymity", "filter-residential", "filter-sent-cn", "filter-source", "filter-country"]) {
        $(id).value = "";
      }
      state.colFilters = { proto: [], status: [], anon: [], res: [], exit: [], sent_cn: [], source: [], maxLatency: 0 };
      state.page = 1;
      state.sortCol = "";
      state.sortDir = "asc";
      closeColFilterMenu();
      renderSortHeaders();
      renderFilterButtons();
      refreshAll(true);
    });

    $("check-all").addEventListener("change", (e) => {
      const check = e.target.checked;
      state.currentItems.forEach((r) => {
        const rid = Number(r.id);
        if (check) state.checkedIds.add(rid);
        else state.checkedIds.delete(rid);
      });
      document.querySelectorAll("#proxy-tbody .row-check").forEach((cb) => { cb.checked = check; });
      document.querySelectorAll("#proxy-tbody tr[data-id]").forEach((tr) => {
        tr.classList.toggle("is-checked", check);
      });
      updateSelectionUi();
    });

    $("proxy-tbody").addEventListener("click", (e) => {
      const more = e.target.closest("[data-more-id]");
      if (more) {
        e.stopPropagation();
        closeColVisMenu();
        openRowActionMenu(more, Number(more.dataset.moreId));
        return;
      }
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
        openDetailDrawer();
        testSingleProxy(id);
        return;
      }
      const cb = e.target.closest(".row-check");
      if (cb) {
        const id = Number(cb.dataset.id);
        const tr = cb.closest("tr");
        if (cb.checked) state.checkedIds.add(id);
        else state.checkedIds.delete(id);
        if (tr) tr.classList.toggle("is-checked", cb.checked);
        updateSelectionUi();
        return;
      }
      const tr = e.target.closest("tr[data-id]");
      if (!tr) return;
      const id = Number(tr.dataset.id);
      state.selectedId = id;
      document.querySelectorAll("#proxy-tbody tr.is-selected").forEach((el) => el.classList.remove("is-selected"));
      tr.classList.add("is-selected");
      openDetailDrawer();
      loadDetail(id);
    });

    $("btn-test-detail").addEventListener("click", () => {
      if (state.selectedId) testSingleProxy(state.selectedId);
    });
    $("btn-check-sent-cn-detail").addEventListener("click", () => {
      if (state.selectedId) checkSentCnSingleProxy(state.selectedId);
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
        state.colFilters.source = sid ? [sid] : [];
        state.colFilters.proto = proto ? [proto] : [];
        syncTopControlsFromColFilters();
        state.page = 1;
        switchTab("pool");
        await refreshAll(true);
      }
    });

    // Top dynamic category chip bars
    $("chip-bar-sources").addEventListener("click", async (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      if (btn.dataset.chipToggle === "valid") {
        state.colFilters.status = state.colFilters.status.includes("valid") ? [] : ["valid"];
      } else if (btn.dataset.chipToggle === "residential") {
        state.colFilters.res = state.colFilters.res.includes("residential_any") ? [] : ["residential_any"];
      } else if (btn.dataset.chipToggle === "sent_clean") {
        state.colFilters.sent_cn = state.colFilters.sent_cn.includes("clean") ? [] : ["clean"];
      } else {
        $("filter-origin").value = btn.dataset.chipOrigin ?? "";
        const sid = btn.dataset.chipSource ?? "";
        state.colFilters.source = sid ? [sid] : [];
      }
      syncTopControlsFromColFilters();
      state.page = 1;
      await refreshAll(true);
    });

    $("chip-bar-protocols").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-chip-proto]");
      if (!btn) return;
      const pv = btn.dataset.chipProto ?? "";
      state.colFilters.proto = pv ? [pv] : [];
      syncTopControlsFromColFilters();
      state.page = 1;
      await refreshAll(true);
    });

    $("chip-bar-countries").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-chip-country]");
      if (!btn) return;
      const cv = btn.dataset.chipCountry ?? "";
      state.colFilters.exit = cv ? [cv] : [];
      syncTopControlsFromColFilters();
      state.page = 1;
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
        exclude_sent_cn: $("gw-exclude-sent-cn") ? $("gw-exclude-sent-cn").value : "",
        max_retries: Number($("gw-retries").value) || 3,
        pinned_proxy_id: $("gw-pinned").value ? Number($("gw-pinned").value) : null,
        pinned_fallback: $("gw-pin-fallback") ? $("gw-pin-fallback").checked : false,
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
      const dt = e.target.closest("[data-sub-detail]");
      if (dt) {
        return openSubDetailDrawer(Number(dt.dataset.subDetail));
      }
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
        if (Number(state.subDrawerId) === Number(dl.dataset.subDel)) closeSubDetailDrawer();
        await refreshSubscriptions();
        return refreshAll(true);
      }
    });

    // Subscription Detail & Filter Modal events
    $("btn-close-sub-drawer").addEventListener("click", closeSubDetailDrawer);
    document.querySelectorAll("[data-sub-close]").forEach((btn) => {
      btn.addEventListener("click", closeSubDetailDrawer);
    });
    $("sub-detail-drawer-backdrop").addEventListener("click", (e) => {
      if (e.target === $("sub-detail-drawer-backdrop")) closeSubDetailDrawer();
    });
    $("btn-sub-drawer-refresh").addEventListener("click", async () => {
      if (!state.subDrawerId) return;
      const btn = $("btn-sub-drawer-refresh");
      btn.disabled = true;
      btn.textContent = "刷新中…";
      try {
        const res = await api("/api/subscriptions/refresh", {
          method: "POST",
          body: JSON.stringify({ id: state.subDrawerId, auto_probe: false }),
        });
        toast(res.message || "已刷新");
        await openSubDetailDrawer(state.subDrawerId);
        await refreshSubscriptions();
        await refreshAll(true);
      } catch (e) {
        if (!e.authRequired) toast(`刷新失败: ${e.message}`);
      } finally {
        btn.disabled = false;
        btn.textContent = "刷新订阅";
      }
    });
    $("sub-f-proto-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-sub-f-proto]");
      if (!btn) return;
      const p = btn.dataset.subFProto;
      const set = new Set(state.subFilterProtos || []);
      if (set.has(p)) set.delete(p);
      else set.add(p);
      state.subFilterProtos = Array.from(set);
      renderSubDrawerProtoChips(state.subDrawerDetail?.protocols || []);
    });
    $("sub-f-exclude-presets").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-sub-exc-preset]");
      if (!btn) return;
      const addList = btn.dataset.subExcPreset.split(",").map((s) => s.trim()).filter(Boolean);
      const cur = ($("sub-f-exclude").value || "").split(/[,，;\n]+/).map((s) => s.trim()).filter(Boolean);
      const curLower = new Set(cur.map((s) => s.toLowerCase()));
      const allPresent = addList.every((k) => curLower.has(k.toLowerCase()));
      let next;
      if (allPresent) {
        const rm = new Set(addList.map((k) => k.toLowerCase()));
        next = cur.filter((k) => !rm.has(k.toLowerCase()));
      } else {
        next = [...cur];
        addList.forEach((k) => { if (!curLower.has(k.toLowerCase())) next.push(k); });
      }
      $("sub-f-exclude").value = next.join(", ");
    });
    const collectSubFilterRules = () => ({
      skip_info_nodes: $("sub-f-skip-info").checked,
      include_keywords: $("sub-f-include").value.trim(),
      exclude_keywords: $("sub-f-exclude").value.trim(),
      exclude_regex: $("sub-f-regex").value.trim(),
      protocols: state.subFilterProtos || [],
      excluded_node_names: state.subDrawerDetail?.subscription?.filter_rules?.excluded_node_names || [],
    });
    const saveSubFilters = async (reapplyRefresh) => {
      if (!state.subDrawerId) return;
      const b1 = $("btn-sub-save-filters");
      const b2 = $("btn-sub-save-refresh");
      b1.disabled = true;
      b2.disabled = true;
      try {
        const res = await api("/api/subscriptions/filters", {
          method: "POST",
          body: JSON.stringify({
            id: state.subDrawerId,
            filter_rules: collectSubFilterRules(),
            reapply_refresh: reapplyRefresh,
          }),
        });
        toast(res.message || (res.ok ? "过滤规则已保存" : "操作失败"));
        if (res.subscription) renderSubDetailDrawer(res);
        await refreshSubscriptions();
        await refreshAll(true);
      } catch (e) {
        if (!e.authRequired) toast(`保存失败: ${e.message}`);
      } finally {
        b1.disabled = false;
        b2.disabled = false;
      }
    };
    $("btn-sub-save-filters").addEventListener("click", () => saveSubFilters(false));
    $("btn-sub-save-refresh").addEventListener("click", () => saveSubFilters(true));
    $("sub-f-blocked-chips").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-sub-unblock]");
      if (!btn || !state.subDrawerId) return;
      const nm = btn.dataset.subUnblock;
      try {
        const res = await api("/api/subscriptions/node-block", {
          method: "POST",
          body: JSON.stringify({ id: state.subDrawerId, node_name: nm, blocked: false }),
        });
        toast(res.message || "已恢复节点");
        if (res.subscription) renderSubDetailDrawer(res);
        await refreshSubscriptions();
      } catch (err) {
        if (!err.authRequired) toast(`操作失败: ${err.message}`);
      }
    });
    $("sub-drawer-node-q").addEventListener("input", renderSubDrawerNodes);
    $("sub-drawer-nodes").addEventListener("click", async (e) => {
      const tb = e.target.closest("[data-sub-node-test]");
      if (tb) {
        const pid = Number(tb.dataset.subNodeTest);
        tb.disabled = true;
        tb.textContent = "测速中";
        try {
          const res = await api("/api/proxies/test", { method: "POST", body: JSON.stringify({ id: pid }) });
          toast(res.message || (res.ok ? "测试成功" : "测试失败"));
          if (state.subDrawerId) await openSubDetailDrawer(state.subDrawerId);
          await refreshSubscriptions();
        } catch (err) {
          if (!err.authRequired) toast(`测速失败: ${err.message}`);
        }
        return;
      }
      const blk = e.target.closest("[data-sub-node-block]");
      if (blk && state.subDrawerId) {
        const nm = blk.dataset.subNodeBlock;
        try {
          const res = await api("/api/subscriptions/node-block", {
            method: "POST",
            body: JSON.stringify({ id: state.subDrawerId, node_name: nm, blocked: true }),
          });
          toast(res.message || "已屏蔽节点");
          if (res.subscription) renderSubDetailDrawer(res);
          await refreshSubscriptions();
          await refreshAll(true);
        } catch (err) {
          if (!err.authRequired) toast(`屏蔽失败: ${err.message}`);
        }
      }
    });

    async function createOrOpenExitForDetail(d) {
      if (!d || !d.id) return;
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
        closeDetailDrawer();
        switchTab("gateways");
        if (state.selectedDetail && Number(state.selectedDetail.id) === Number(d.id)) {
          renderDetailObj(state.selectedDetail);
        }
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
          pinned_fallback: true,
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
      if (state.selectedDetail && Number(state.selectedDetail.id) === Number(d.id)) {
        renderDetailObj(state.selectedDetail);
      }
      closeDetailDrawer();
      switchTab("gateways");
    }

    $("btn-set-exit").addEventListener("click", async () => {
      const d = state.selectedDetail;
      if (!d || !d.id) return;
      const btn = $("btn-set-exit");
      btn.disabled = true;
      try {
        await createOrOpenExitForDetail(d);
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
      const p = getFilterParams(true);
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

    // Fetch Proxy page events
    $("btn-fetch-proxy").addEventListener("click", () => switchTab("fetchproxy"));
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
    if ($("fp-auto-fallback")) {
      $("fp-auto-fallback").addEventListener("change", () => {
        state.fpDraft.auto_fallback = $("fp-auto-fallback").checked;
      });
    }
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
        if ($("fp-auto-fallback")) state.fpDraft.auto_fallback = $("fp-auto-fallback").checked;
        const res = await api("/api/fetch-proxy", { method: "POST", body: JSON.stringify(state.fpDraft) });
        toast(res.message || (res.ok ? "已保存" : "保存失败"));
        if (res.ok) {
          await refreshAll(false);
        }
      } catch (e) {
        toast(`保存失败: ${e.message}`);
      }
    });

    // Settings (Notifications & Optional Auth)
    $("btn-save-notify").addEventListener("click", async () => {
      try {
        const res = await api("/api/settings/notify", {
          method: "POST",
          body: JSON.stringify({
            enabled: $("notify-enabled").checked,
            webhook_url: $("notify-webhook").value.trim(),
            tg_bot_token: $("notify-tg-token").value.trim(),
            tg_chat_id: $("notify-tg-chat").value.trim(),
            fail_threshold: Number($("notify-threshold").value) || 3,
            cooldown_minutes: Number($("notify-cooldown").value) || 15,
          }),
        });
        toast(res.message || (res.ok ? "已保存" : "保存失败"));
        if (res.ok) await refreshSettings();
      } catch (e) {
        toast(`保存失败: ${e.message}`);
      }
    });
    $("btn-test-notify").addEventListener("click", async () => {
      const btn = $("btn-test-notify");
      const banner = $("notify-test-banner");
      btn.disabled = true;
      btn.textContent = "发送中…";
      try {
        const res = await api("/api/settings/notify/test", {
          method: "POST",
          body: JSON.stringify({
            webhook_url: $("notify-webhook").value.trim(),
            tg_bot_token: $("notify-tg-token").value.trim(),
            tg_chat_id: $("notify-tg-chat").value.trim(),
          }),
        });
        banner.hidden = false;
        banner.className = `detail-last-banner ${res.ok ? "ok" : "fail"}`;
        banner.textContent = res.message || (res.ok ? "测试推送成功" : "测试推送失败");
      } catch (e) {
        banner.hidden = false;
        banner.className = "detail-last-banner fail";
        banner.textContent = `发送失败: ${e.message}`;
      } finally {
        btn.disabled = false;
        btn.textContent = "测试推送";
      }
    });
    $("btn-clear-webhook").addEventListener("click", async () => {
      const res = await api("/api/settings/notify", { method: "POST", body: JSON.stringify({ clear_webhook_url: true }) });
      toast(res.message || "已清除 Webhook");
      await refreshSettings();
    });
    $("btn-clear-tg").addEventListener("click", async () => {
      const res = await api("/api/settings/notify", { method: "POST", body: JSON.stringify({ clear_tg_token: true }) });
      toast(res.message || "已清除 Telegram Token");
      await refreshSettings();
    });
    $("btn-save-auth").addEventListener("click", async () => {
      try {
        const res = await api("/api/settings/auth", {
          method: "POST",
          body: JSON.stringify({
            panel_password: $("auth-panel-pwd").value,
            proxy_username: $("auth-proxy-user").value.trim(),
            proxy_password: $("auth-proxy-pwd").value,
          }),
        });
        toast(res.message || (res.ok ? "已保存" : "保存失败"));
        if (res.ok) {
          await refreshSettings();
          await refreshGateways();
        }
      } catch (e) {
        toast(`保存失败: ${e.message}`);
      }
    });
    $("btn-clear-panel-pwd").addEventListener("click", async () => {
      if (!window.confirm("确定关闭 Web 面板登录密码吗？")) return;
      const res = await api("/api/settings/auth", { method: "POST", body: JSON.stringify({ clear_panel_password: true }) });
      toast(res.ok ? "已关闭面板密码保护" : (res.message || "操作失败"));
      await refreshSettings();
    });
    $("btn-clear-proxy-auth").addEventListener("click", async () => {
      if (!window.confirm("确定关闭出口网关代理鉴权吗？")) return;
      const res = await api("/api/settings/auth", { method: "POST", body: JSON.stringify({ clear_proxy_auth: true }) });
      toast(res.ok ? "已关闭出口代理鉴权" : (res.message || "操作失败"));
      await refreshSettings();
      await refreshGateways();
    });

    // Optional login overlay
    const doLogin = async () => {
      const errBox = $("login-error");
      const pwd = $("login-password").value;
      errBox.hidden = true;
      try {
        const r = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: pwd }),
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok || !data.ok) {
          errBox.textContent = data.message || "密码错误";
          errBox.hidden = false;
          return;
        }
        $("login-overlay").hidden = true;
        $("login-password").value = "";
        if ($("btn-logout")) $("btn-logout").hidden = false;
        await refreshAll(true);
        schedulePoll();
      } catch (e) {
        errBox.textContent = e.message;
        errBox.hidden = false;
      }
    };
    $("btn-do-login").addEventListener("click", doLogin);
    $("login-password").addEventListener("keydown", (e) => {
      if (e.key === "Enter") doLogin();
    });
    $("btn-logout").addEventListener("click", async () => {
      await fetch("/api/auth/logout", { method: "POST" });
      $("login-overlay").hidden = false;
      $("btn-logout").hidden = true;
    });
  }

  applyTheme(localStorage.getItem("rpp_theme") || "light");
  initColumnResizers();
  bindEvents();
  fetch("/api/auth/status")
    .then((r) => r.json())
    .then((st) => {
      if (st.auth_required && $("btn-logout")) $("btn-logout").hidden = false;
      if (st.auth_required && !st.authenticated) {
        $("login-overlay").hidden = false;
        return;
      }
      refreshAll(true).then(schedulePoll);
    })
    .catch(() => refreshAll(true).then(schedulePoll));
})();
