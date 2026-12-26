"use strict";
// Text from the account is only ever set as text, never as markup.
const token = location.hash.slice(1) || sessionStorage.getItem("token") || "";
sessionStorage.setItem("token", token);
history.replaceState(null, "", "/");

const $ = (id) => document.getElementById(id);
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
let timer = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

async function api(path, body) {
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { "X-Token": token, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}

function fail(error) {
  $("error").textContent = error ? String(error.message || error) : "";
  $("error").hidden = !error;
  if (error) window.scrollTo(0, 0);
}

function show(tab) {
  fail(null);
  for (const button of document.querySelectorAll("nav button")) button.classList.toggle("on", button.dataset.tab === tab);
  for (const section of document.querySelectorAll("section")) section.hidden = section.id !== tab;
}

async function setup() {
  const data = await api("/api/setup");
  $("version").textContent = "v" + data.version;
  const form = $("run-form");
  for (const name of data.profiles) {
    form.profile.append(el("option", { value: name }, name));
    form.logging_profile.append(el("option", { value: name }, name));
  }
  $("trivy").textContent = data.trivy ? "Trivy found: running images will be scanned."
    : "Install Trivy to also scan the contents of running images.";
  $("password-hint").textContent = `At least ${data.min_password} characters. Without one, the files are saved unencrypted in ${data.out}.`;
}

async function poll() {
  const data = await api("/api/status");
  $("log").textContent = data.log.join("\n");
  $("log").scrollTop = $("log").scrollHeight;
  $("state").textContent = { idle: "Not started", running: "Running…", done: "Finished", failed: "Failed" }[data.state];
  if (data.state === "running") {
    timer = setTimeout(() => poll().catch(fail), 1500);
  } else if (data.state === "failed") {
    fail(data.error);
  } else if (data.state === "done") {
    await results();
    show("review");
  }
}

function field(label, node) {
  return el("label", {}, label, node);
}

function findingCard(finding) {
  const include = el("input", { type: "checkbox", "data-f": "include" });
  include.checked = true;
  const severity = el("select", { "data-f": "severity" }, ...SEVERITIES.map((s) => el("option", {}, s)));
  severity.value = finding.severity;
  const inputs = ["title", "description", "impact", "recommendation"].map((name) => {
    const box = el(name === "title" ? "input" : "textarea", { "data-f": name });
    box.value = finding[name] || "";
    box.defaultValue = box.value;
    return field(name[0].toUpperCase() + name.slice(1), box);
  });
  const resources = el("ul", {}, ...finding.resources.slice(0, 50).map((r) =>
    el("li", {}, `${r.resource} (${r.region})${r.detail ? ": " + r.detail : ""}`)));
  if (finding.resources.length > 50) resources.append(el("li", {}, `and ${finding.resources.length - 50} more`));
  const proof = finding.proof.map((p) => el("pre", {}, `$ ${p.command}\n${p.output}`));
  const card = el("details", { class: "card", "data-key": finding.key },
    el("summary", {}, el("span", { class: "badge " + finding.severity }, finding.severity), " " + finding.title,
      el("small", {}, ` ${finding.resources.length} resource(s)`)),
    el("label", { class: "inline" }, include, " Include in the report"),
    field("Reason for leaving it out", el("input", { "data-f": "reason", placeholder: "false positive, accepted risk…" })),
    field("Rating", severity), ...inputs,
    el("h4", {}, "Affected resources"), resources, el("h4", {}, "Proof of concept"), ...proof);
  card.dataset.severity = finding.severity;
  return card;
}

function controlCard(control) {
  return el("details", { class: "card", "data-control": control.id },
    el("summary", {}, el("span", { class: "badge " + control.status }, control.status), ` ${control.id} ${control.title}`),
    el("p", {}, control.detail), el("p", { class: "hint" }, control.remediation),
    field("Verified by", el("input", { "data-a": "by" })),
    field("Evidence seen", el("textarea", { "data-a": "evidence" })));
}

async function results() {
  const data = await api("/api/results");
  const count = (s) => data.findings.filter((f) => f.severity === s).length;
  $("summary").replaceChildren(el("strong", {}, `Account ${data.account}: `),
    ...SEVERITIES.map((s) => el("span", { class: "badge " + s }, `${s} ${count(s)}`)));
  $("findings").replaceChildren(...data.findings.map(findingCard));
  const open = data.controls.filter((c) => c.status === "MANUAL" ||
    (c.status === "FAIL" && /^5\.([1-9]|1[0-5])$/.test(c.id)));
  $("controls").replaceChildren(...open.map(controlCard));
  $("cis-heading").hidden = $("cis-hint").hidden = !open.length;
  $("not-checked").replaceChildren(...data.not_checked.map((n) => el("li", {}, n)));
}

function edits() {
  const out = {};
  for (const card of document.querySelectorAll("[data-key]")) {
    const change = {};
    for (const input of card.querySelectorAll("[data-f]")) {
      const name = input.dataset.f;
      if (name === "include") { if (!input.checked) change.include = false; }
      else if (name === "severity") { if (input.value !== card.dataset.severity) change.severity = input.value; }
      else if (name === "reason") { if (input.value.trim()) change.reason = input.value; }
      else if (input.value !== input.defaultValue) change[name] = input.value;
    }
    if (Object.keys(change).length) out[card.dataset.key] = change;
  }
  return out;
}

function attestations() {
  const out = {};
  for (const card of document.querySelectorAll("[data-control]")) {
    const by = card.querySelector('[data-a="by"]').value.trim();
    const evidence = card.querySelector('[data-a="evidence"]').value.trim();
    if (by || evidence) out[card.dataset.control] = { by, evidence };
  }
  return out;
}

const base64 = (file) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(reader.result.split(",")[1]);
  reader.onerror = () => reject(reader.error);
  reader.readAsDataURL(file);
});

$("run-form").addEventListener("change", () => {
  const form = $("run-form");
  const keys = form.mode.value === "keys";
  $("by-keys").hidden = !keys;
  $("by-profile").hidden = keys;
  form.authorised_by.disabled = !form.active.checked;
  form.authorised_by.required = form.active.checked;
});

$("run-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  const request = {
    auth: { mode: form.mode.value, profile: form.profile.value, key: form.key.value,
            secret: form.secret.value, token: form.token.value },
    regions: form.regions.value, level: form.level.value, benchmark: form.benchmark.checked,
    inside: form.inside.checked, active: form.active.checked, authorised_by: form.authorised_by.value,
    logging_profile: form.logging_profile.value, logging_role: form.logging_role.value,
  };
  try {
    await api("/api/run", request);
    form.secret.value = form.token.value = "";
    clearTimeout(timer);
    $("findings").replaceChildren();
    $("controls").replaceChildren();
    $("files").replaceChildren();
    show("run");
    await poll();
  } catch (error) { fail(error); }
});

$("report-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    fail(null);
    const engagement = {};
    for (const input of form.querySelectorAll("fieldset:first-of-type input")) engagement[input.name] = input.value;
    const file = form.template.files[0];
    const data = await api("/api/report", { engagement, edits: edits(), attestations: attestations(),
      password: form.password.value, template: file ? await base64(file) : "" });
    $("files").replaceChildren(el("li", {}, "Saved under " + data.folder), ...data.files.map((name) =>
      el("li", {}, el("a", { href: `/api/download?name=${encodeURIComponent(name)}&token=${encodeURIComponent(token)}` }, "⬇️ " + name))));
  } catch (error) { fail(error); }
  button.disabled = false;
});

for (const button of document.querySelectorAll("nav button")) button.addEventListener("click", () => show(button.dataset.tab));
setup().then(poll).catch(fail);
