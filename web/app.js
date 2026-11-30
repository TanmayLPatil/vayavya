// Vayavya console: a small, dependency-free client over the same API the CLI uses.
// No framework, no build step — the bundle a `pip install` ships is the bundle you
// run, which matters when the operator's machine is the one under test.

const view = document.getElementById("view");
const healthEl = document.getElementById("health");

const state = {
  campaigns: [],
  current: null,
  tab: "overview",
  matrixFilter: "pending",
  job: null,
};

// --------------------------------------------------------------------------
// Plumbing
// --------------------------------------------------------------------------

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "content-type": "application/json" },
    ...options,
  });
  const text = await response.text();
  let payload = null;
  try { payload = text ? JSON.parse(text) : null; } catch { payload = { detail: text }; }
  if (!response.ok) {
    const detail = payload && payload.detail ? payload.detail : response.statusText;
    throw new Error(`${response.status}: ${detail}`);
  }
  return payload;
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else if (key === "onclick") node.addEventListener("click", value);
    else if (key === "html") node.innerHTML = value;
    else if (value !== null && value !== undefined) node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

function badge(text, kind = "info") {
  return el("span", { class: `badge ${kind}` }, text);
}

function statusKind(status) {
  if (["complete", "running", "confirmed"].includes(status)) return "ok";
  if (["paused", "partial", "created", "skipped"].includes(status)) return "warn";
  if (["blocked", "error"].includes(status)) return "bad";
  return "info";
}

function pct(part, whole) {
  if (!whole) return "0%";
  return `${Math.round((part / whole) * 100)}%`;
}

function flash(message, kind = "ok") {
  const box = el("div", { class: `notice ${kind}` }, message);
  const existing = document.querySelector(".flash");
  if (existing) existing.remove();
  box.classList.add("flash");
  view.prepend(box);
  setTimeout(() => box.remove(), 6000);
}

// --------------------------------------------------------------------------
// Router
// --------------------------------------------------------------------------

function route() {
  const hash = location.hash || "#/";
  document.querySelectorAll("nav a").forEach((link) => link.classList.remove("active"));
  if (hash.startsWith("#/c/")) {
    const id = decodeURIComponent(hash.slice(4));
    document.querySelector('nav a[data-nav="campaigns"]').classList.add("active");
    return renderCampaign(id);
  }
  if (hash.startsWith("#/new")) {
    document.querySelector('nav a[data-nav="new"]').classList.add("active");
    return renderWizard();
  }
  if (hash.startsWith("#/tools")) {
    document.querySelector('nav a[data-nav="tools"]').classList.add("active");
    return renderTools();
  }
  document.querySelector('nav a[data-nav="campaigns"]').classList.add("active");
  return renderCampaigns();
}

window.addEventListener("hashchange", route);
window.addEventListener("load", async () => {
  try {
    const health = await api("/api/health");
    healthEl.textContent = `${health.campaigns} campaign(s) · backend ${health.backend} · ${health.workers} worker(s)`;
  } catch (err) {
    healthEl.textContent = "server unreachable";
  }
  route();
});

// --------------------------------------------------------------------------
// Campaigns
// --------------------------------------------------------------------------

async function renderCampaigns() {
  view.replaceChildren(el("h1", {}, "Campaigns"), el("p", { class: "lede" }, "Every campaign holds its own scope, coverage ledger and audit trail."));
  try {
    state.campaigns = await api("/api/campaigns");
  } catch (err) {
    view.append(el("div", { class: "notice bad" }, `Cannot load campaigns: ${err.message}`));
    return;
  }
  if (!state.campaigns.length) {
    view.append(
      el("div", { class: "card" },
        el("h3", {}, "No campaigns yet"),
        el("p", { class: "muted" }, "Start with a programme brief. Nothing is authorised until you attest it."),
        el("button", { onclick: () => (location.hash = "#/new") }, "New engagement"),
      ),
    );
    return;
  }
  const grid = el("div", { class: "grid" });
  for (const campaign of state.campaigns) {
    const coverage = campaign.coverage || {};
    const phases = campaign.phases || [];
    const done = phases.filter((phase) => phase.status === "complete").length;
    grid.append(
      el("div", { class: "card", onclick: () => (location.hash = `#/c/${campaign.id}`), style: "cursor:pointer" },
        el("div", { class: "row" },
          el("h3", {}, campaign.name || campaign.id),
          el("span", { class: "spacer" }),
          badge(campaign.status, statusKind(campaign.status)),
        ),
        el("div", { class: "meta mono" }, campaign.id),
        el("div", { class: "meta" }, `${done}/${phases.length} phases complete`),
        el("div", { class: "meta" },
          coverage.cells
            ? `coverage ${coverage.terminal}/${coverage.cells} (${pct(coverage.terminal, coverage.cells)})`
            : "no coverage yet",
        ),
      ),
    );
  }
  view.append(grid);
}

// --------------------------------------------------------------------------
// New engagement wizard
// --------------------------------------------------------------------------

async function renderWizard() {
  view.replaceChildren(
    el("h1", {}, "New engagement"),
    el("p", { class: "lede" }, "Paste the programme brief. The parse is a draft; nothing is authorised until you review it and attest."),
  );

  const brief = el("textarea", { placeholder: "In scope:\n- *.example.com\nOut of scope:\n- blog.example.com\nOut of scope vulnerabilities:\n- Self-XSS\nRate limits: 2 requests per second" });
  const platform = el("input", { placeholder: "yeswehack | hackerone | bugcrowd | intigriti | custom" });
  const handle = el("input", { placeholder: "programme handle, e.g. acme" });
  const operator = el("input", { placeholder: "your name / handle" });
  const authorised = el("input", { type: "checkbox" });
  const preview = el("div", {});
  const createButton = el("button", { disabled: "" }, "Attest and create campaign");
  let parsedProgram = null;

  createButton.addEventListener("click", async () => {
    if (!parsedProgram) return;
    try {
      createButton.disabled = true;
      const result = await api("/api/campaigns", {
        method: "POST",
        body: JSON.stringify({
          program: parsedProgram,
          operator: operator.value.trim(),
          authorised: authorised.checked,
          name: handle.value.trim(),
        }),
      });
      location.hash = `#/c/${result.campaign.id}`;
    } catch (err) {
      flash(`Cannot create campaign: ${err.message}`, "bad");
      createButton.disabled = false;
    }
  });

  const parseButton = el("button", { class: "secondary" }, "Parse brief");
  parseButton.addEventListener("click", async () => {
    try {
      const result = await api("/api/program/parse", {
        method: "POST",
        body: JSON.stringify({
          text: brief.value,
          platform: platform.value.trim(),
          handle: handle.value.trim(),
        }),
      });
      parsedProgram = result.program;
      const parse = result.parse;
      preview.replaceChildren();

      const rows = [];
      for (const [kind, values] of Object.entries(parse.in_scope || {})) {
        if (values.length) rows.push(el("tr", {}, el("td", {}, kind), el("td", { class: "mono" }, values.join("\n"))));
      }
      for (const [kind, values] of Object.entries(parse.out_of_scope || {})) {
        if (values.length) rows.push(el("tr", {}, el("td", {}, `excluded ${kind}`), el("td", { class: "mono" }, values.join("\n"))));
      }
      preview.append(
        el("h2", {}, "Parsed scope"),
        el("table", {}, el("tbody", {}, rows.length ? rows : el("tr", {}, el("td", {}, "nothing parsed")))),
      );
      if ((parse.out_of_scope_vuln_classes || []).length) {
        preview.append(el("p", { class: "muted" }, `Out-of-scope classes: ${parse.out_of_scope_vuln_classes.join(", ")}`));
      }
      preview.append(el("p", { class: "muted" }, `Automation: ${parse.automation} · rate limits: ${parse.rate_limits.rps_per_host ?? "unstated"} req/s, ${parse.rate_limits.concurrent ?? "unstated"} concurrent`));
      for (const warning of parse.warnings || []) {
        preview.append(el("div", { class: "notice" }, warning));
      }
      if ((parse.unknowns || []).length) {
        preview.append(
          el("div", { class: "notice bad" },
            el("strong", {}, `${parse.unknowns.length} line(s) could not be classified`),
            el("pre", {}, parse.unknowns.join("\n")),
          ),
        );
      }
      createButton.disabled = !(operator.value.trim() && authorised.checked && handle.value.trim());
    } catch (err) {
      flash(`Parse failed: ${err.message}`, "bad");
    }
  });

  [operator, authorised, handle].forEach((input) => input.addEventListener("input", () => {
    createButton.disabled = !(parsedProgram && operator.value.trim() && authorised.checked && handle.value.trim());
  }));

  view.append(
    el("label", {}, "Programme brief"),
    brief,
    el("div", { class: "grid", style: "margin-top:12px" },
      el("div", {}, el("label", {}, "Platform"), platform),
      el("div", {}, el("label", {}, "Handle"), handle),
    ),
    el("div", { class: "row", style: "margin-top:12px" }, parseButton),
    preview,
    el("h2", {}, "Attestation"),
    el("p", { class: "muted" }, "This records that you are enrolled and authorised to test this programme. No parser can determine that."),
    el("label", {}, "Your name"), operator,
    el("label", { class: "row" }, authorised, " I am authorised to test this programme"),
    el("div", { class: "row", style: "margin-top:14px" }, createButton),
  );
}

// --------------------------------------------------------------------------
// Campaign detail
// --------------------------------------------------------------------------

async function renderCampaign(id) {
  view.replaceChildren(el("p", { class: "muted" }, "Loading campaign…"));
  let detail;
  try {
    detail = await api(`/api/campaigns/${encodeURIComponent(id)}`);
  } catch (err) {
    view.replaceChildren(el("div", { class: "notice bad" }, `Cannot load campaign: ${err.message}`));
    return;
  }
  state.current = detail;

  const campaign = detail.state;
  const coverage = detail.coverage || {};
  view.replaceChildren(
    el("div", { class: "row" },
      el("div", {},
        el("h1", {}, campaign.name || campaign.id),
        el("p", { class: "lede mono" }, campaign.id),
      ),
      el("span", { class: "spacer" }),
      badge(campaign.status, statusKind(campaign.status)),
    ),
    el("div", { class: "row" },
      el("div", {}, el("span", { class: "muted" }, "Coverage "), `${coverage.terminal || 0}/${coverage.cells || 0} (${pct(coverage.terminal, coverage.cells)})`),
      el("div", {}, el("span", { class: "muted" }, "Deterministic "), `${(detail.deterministic_coverage || {}).terminal || 0}/${(detail.deterministic_coverage || {}).cells || 0}`),
      el("div", {}, el("span", { class: "muted" }, "Endpoints "), detail.endpoints),
      el("div", {}, el("span", { class: "muted" }, "Findings "), detail.findings),
    ),
  );

  const tabs = el("div", { class: "tabs" });
  for (const [key, label] of [["overview", "Overview"], ["matrix", "Coverage"], ["findings", "Findings"], ["actions", "Actions"], ["audit", "Audit"]]) {
    tabs.append(el("button", { class: key === state.tab ? "active" : "", onclick: () => { state.tab = key; renderCampaign(id); } }, label));
  }
  view.append(tabs);

  const body = el("div", {});
  view.append(body);

  if (state.tab === "overview") {
    const table = el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "phase"), el("th", {}, "status"), el("th", {}, "backend"), el("th", {}, "reason"))),
      el("tbody", {}, campaign.phases.map((phase) =>
        el("tr", {},
          el("td", { class: "mono" }, phase.id),
          el("td", {}, badge(phase.status, statusKind(phase.status))),
          el("td", { class: "mono" }, phase.backend || "-"),
          el("td", { class: "muted" }, phase.reason || phase.summary || ""),
        ),
      )),
    );
    body.append(el("h2", {}, "Phases"), table);
    const artifacts = (detail.artifacts || []).slice(0, 12);
    if (artifacts.length) {
      body.append(el("h2", {}, "Workspace"),
        el("table", {}, el("tbody", {}, artifacts.map((artifact) =>
          el("tr", {}, el("td", { class: "mono" }, artifact.path), el("td", { class: "muted" }, `${artifact.bytes} B`))))));
    }
  }

  if (state.tab === "matrix") {
    const filter = el("div", { class: "row" },
      ...["pending", "confirmed", "dead", "partial", "skipped", "blocked", "all"].map((name) =>
        el("button", { class: name === state.matrixFilter ? "" : "secondary", onclick: () => { state.matrixFilter = name; renderCampaign(id); } }, name)),
    );
    body.append(el("h2", {}, "Coverage matrix"), filter);
    try {
      const matrix = await api(`/api/campaigns/${encodeURIComponent(id)}/matrix?limit=800`);
      const rows = matrix.filter((cell) => state.matrixFilter === "all" || cell.status === state.matrixFilter);
      body.append(
        el("table", { class: "matrix" },
          el("thead", {}, el("tr", {}, el("th", {}, "endpoint"), el("th", {}, "method"), el("th", {}, "class"), el("th", {}, "status"), el("th", {}, "reason"))),
          el("tbody", {}, rows.slice(0, 400).map((cell) =>
            el("tr", {},
              el("td", { class: "mono" }, cell.path_shape),
              el("td", { class: "mono" }, cell.method),
              el("td", {}, cell.class),
              el("td", { class: `status-${cell.status}` }, cell.status),
              el("td", { class: "muted" }, cell.reason || ""),
            )),
          ),
        ),
        el("p", { class: "muted" }, `${rows.length} cell(s) shown of ${matrix.length}`),
      );
    } catch (err) {
      body.append(el("div", { class: "notice" }, err.message));
    }
  }

  if (state.tab === "findings") {
    try {
      const findings = await api(`/api/campaigns/${encodeURIComponent(id)}/findings`);
      body.append(el("h2", {}, `Findings (${findings.length})`));
      if (!findings.length) body.append(el("p", { class: "muted" }, "No findings recorded."));
      const list = el("div", { class: "list" });
      for (const finding of findings) {
        list.append(
          el("div", { class: `finding sev-${finding.severity}` },
            el("div", { class: "row" }, el("h4", {}, finding.title), el("span", { class: "spacer" }), badge(finding.severity, statusKind(finding.severity === "info" ? "skipped" : "partial")), badge(finding.confidence, "info")),
            el("p", { class: "muted" }, finding.target || ""),
            el("p", {}, finding.description || ""),
            finding.impact ? el("p", { class: "muted" }, `Impact: ${finding.impact}`) : null,
            el("div", { class: "tag" }, `evidence: ${(finding.evidence || []).map((item) => item.ref).join(", ") || "none"}`),
          ),
        );
      }
      body.append(list);
    } catch (err) {
      body.append(el("div", { class: "notice" }, err.message));
    }
  }

  if (state.tab === "actions") {
    body.append(
      el("h2", {}, "Run"),
      el("p", { class: "muted" }, "Actions run in the background; the page polls the job until it finishes."),
      el("div", { class: "row" },
        actionButton(id, "recon", "Surface recon"),
        actionButton(id, "sweep", "Deterministic sweep"),
        actionButton(id, "run", "Agent run"),
      ),
      el("div", { id: "job-status", style: "margin-top:14px" }),
      el("h2", {}, "Jobs"),
      el("div", {}, (detail.jobs || []).slice(-6).reverse().map((job) =>
        el("div", { class: "card", style: "margin-bottom:8px" },
          el("div", { class: "row" }, el("strong", {}, job.kind), badge(job.status, statusKind(job.status)), el("span", { class: "spacer" }), el("span", { class: "muted" }, `${job.elapsed_s}s`)),
          job.error ? el("p", { class: "muted" }, job.error) : null,
        ))),
    );
  }

  if (state.tab === "audit") {
    body.append(el("h2", {}, "Audit"));
    try {
      const audit = await api(`/api/campaigns/${encodeURIComponent(id)}/audit`);
      body.append(
        el("div", { class: `notice ${audit.verdict === "pass" ? "ok" : "bad"}` }, audit.summary),
        el("pre", {}, JSON.stringify(audit.violations, null, 2)),
      );
    } catch (err) {
      body.append(el("div", { class: "notice" }, err.message));
    }
  }
}

function actionButton(campaignId, action, label) {
  const button = el("button", { class: "secondary" }, label);
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const result = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/${action}`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      pollJob(result.job.id);
    } catch (err) {
      flash(`${label} failed: ${err.message}`, "bad");
      button.disabled = false;
    }
  });
  return button;
}

async function pollJob(jobId) {
  const target = document.getElementById("job-status");
  if (target) target.replaceChildren(el("p", { class: "muted" }, `job ${jobId} running…`));
  const timer = setInterval(async () => {
    try {
      const job = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
      if (target) {
        target.replaceChildren(
          el("pre", {}, `${job.kind}: ${job.status} (${job.elapsed_s}s)\n${JSON.stringify(job.result || (job.error ? { error: job.error } : {}), null, 2)}`),
        );
      }
      if (job.status !== "running") {
        clearInterval(timer);
        if (state.current) renderCampaign(state.current.state.id);
      }
    } catch {
      clearInterval(timer);
    }
  }, 2000);
}

// --------------------------------------------------------------------------
// Tools
// --------------------------------------------------------------------------

async function renderTools() {
  view.replaceChildren(el("h1", {}, "Tools and backends"), el("p", { class: "lede" }, "Every capability is scope-checked and audited, whichever runtime drives it."));
  try {
    const payload = await api("/api/tools");
    view.append(
      el("h2", {}, "Agent backends"),
      el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "backend"), el("th", {}, "tier"), el("th", {}, "available"), el("th", {}, "detail"))),
        el("tbody", {}, payload.backends.map((backend) =>
          el("tr", {}, el("td", { class: "mono" }, backend.name), el("td", {}, backend.tier),
            el("td", {}, badge(backend.available ? "yes" : "no", backend.available ? "ok" : "warn")),
            el("td", { class: "muted" }, backend.reason))))),
      el("h2", {}, "Tool bus"),
      el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "tool"), el("th", {}, "risk"), el("th", {}, "description"))),
        el("tbody", {}, payload.tools.map((tool) =>
          el("tr", {}, el("td", { class: "mono" }, tool.name), el("td", {}, tool.risk),
            el("td", { class: "muted" }, (tool.description || "").split("\n")[0]))))),
    );
  } catch (err) {
    view.append(el("div", { class: "notice bad" }, err.message));
  }
}
