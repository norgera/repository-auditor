import { execFile } from "child_process";
import * as path from "path";
import * as vscode from "vscode";
import { findLine } from "./locate";
import { BUILT_IN, evaluate, overall, Profile, RANK, Verdict } from "./profiles";
import { Catalog, RegistryClient, ServiceMeta, Subscription } from "./registryClient";
import { runScan, ScanFile, ScanResponse } from "./scanClient";
import { SystemView } from "./systemView";

const REFRESH_MS = 3000; // polling while no event stream is open
const SAFETY_REFRESH_MS = 15000; // occasional poll while live events flow, in case one is missed
const PROFILE_KEY = "repositoryAuditor.profile";
const PROFILES = [...Object.keys(BUILT_IN), "custom"];

function nonce(): string {
  return [...Array(32)].map(() => Math.floor(Math.random() * 16).toString(16)).join("");
}

function esc(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

function sidebarHtml(n: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${n}'; script-src 'nonce-${n}';">
<style nonce="${n}">
body{padding:8px 12px;color:var(--vscode-foreground);font-family:var(--vscode-font-family);font-size:var(--vscode-font-size)}
label{display:block;margin:10px 0 4px;color:var(--vscode-descriptionForeground)}
fieldset{margin:8px 0 0;padding:4px 8px 8px;border:1px solid var(--vscode-panel-border)}legend{color:var(--vscode-descriptionForeground)}
.hint{color:var(--vscode-descriptionForeground);font-size:.92em;margin-top:3px}
textarea{width:100%;box-sizing:border-box;padding:4px 6px;font-family:var(--vscode-editor-font-family);color:var(--vscode-input-foreground);background:var(--vscode-input-background);border:1px solid var(--vscode-input-border,var(--vscode-panel-border));resize:vertical}
textarea:focus{outline:1px solid var(--vscode-focusBorder);outline-offset:-1px}
input,select{width:100%;box-sizing:border-box;padding:4px 6px;color:var(--vscode-input-foreground);background:var(--vscode-input-background);border:1px solid var(--vscode-input-border,var(--vscode-panel-border))}
input:focus,select:focus,button:focus-visible{outline:1px solid var(--vscode-focusBorder);outline-offset:-1px}
#notice{margin-top:10px;padding:6px 8px;background:var(--vscode-inputValidation-warningBackground);border:1px solid var(--vscode-inputValidation-warningBorder)}
#notice[hidden]{display:none}
ul{list-style:none;margin:10px 0 0;padding:0}
button{display:block;width:100%;padding:6px;text-align:left;color:inherit;background:none;border:0;cursor:pointer}
button:hover{background:var(--vscode-list-hoverBackground)}
button.primary{text-align:center;color:var(--vscode-button-foreground);background:var(--vscode-button-background)}
button.primary:hover{background:var(--vscode-button-hoverBackground)}
button.secondary-wide{margin-top:6px;text-align:center;color:var(--vscode-button-secondaryForeground);background:var(--vscode-button-secondaryBackground)}
button.secondary-wide:hover{background:var(--vscode-button-secondaryHoverBackground)}
.name{font-weight:600}
.tool{display:block;color:var(--vscode-descriptionForeground)}
#empty{margin-top:12px;color:var(--vscode-descriptionForeground)}
</style></head><body>
<button id="audit" class="primary">Audit repository (all scanners)</button>
<button id="system" class="secondary-wide">System view (live services and demo controls)</button>
<label for="q">Search by name or capability</label><input id="q" type="search" placeholder="for example: secrets" autocomplete="off">
<label for="p">Release profile</label><select id="p"></select>
<div id="pdesc" class="hint"></div>
<fieldset id="custom" hidden><legend>Custom profile</legend>
<label for="fa">Block release at</label><select id="fa"><option value="critical">critical</option><option value="high">high and above</option><option value="medium">medium and above</option><option value="low">low and above</option><option value="info">any finding</option></select>
<label for="rk">Required keys <span class="hint">(one per line; drift scanner flags any change as high)</span></label>
<textarea id="rk" rows="3" placeholder="service.tls.enabled&#10;service.replicas" spellcheck="false"></textarea>
<div id="saved" class="hint" role="status"></div></fieldset>
<div id="live" class="hint"></div><div id="notice" role="status" hidden></div><ul id="list"></ul><div id="empty" hidden></div>
<script nonce="${n}">
const v=acquireVsCodeApi(),q=document.getElementById('q'),p=document.getElementById('p'),list=document.getElementById('list'),notice=document.getElementById('notice'),empty=document.getElementById('empty');
let t;q.addEventListener('input',()=>{clearTimeout(t);t=setTimeout(()=>v.postMessage({type:'search',q:q.value}),150);});
p.addEventListener('change',()=>v.postMessage({type:'profile',name:p.value}));
document.getElementById('audit').addEventListener('click',()=>v.postMessage({type:'audit'}));
document.getElementById('system').addEventListener('click',()=>v.postMessage({type:'system'}));
const fa=document.getElementById('fa'),rk=document.getElementById('rk'),saved=document.getElementById('saved'),custom=document.getElementById('custom'),pdesc=document.getElementById('pdesc');
const saveCustom=()=>{v.postMessage({type:'custom',failAt:fa.value,requiredKeys:rk.value.split(/\\n/).map(x=>x.trim()).filter(Boolean)});};
fa.addEventListener('change',saveCustom);rk.addEventListener('change',saveCustom);
window.addEventListener('message',e=>{const s=e.data;
 if(document.activeElement!==q)q.value=s.query;
 custom.hidden=s.profile!=='custom';pdesc.textContent=s.summary;
 if(document.activeElement!==fa)fa.value=s.custom.failAt;
 if(document.activeElement!==rk)rk.value=s.custom.requiredKeys.join('\\n');
 saved.textContent=s.customNote||'';
 document.getElementById('live').textContent=s.live?'● Live updates from Registry '+(s.live==='primary'?'A':'B'):'Checking for changes every 3 s';
 p.replaceChildren(...s.profiles.map(n=>{const o=document.createElement('option');o.value=n;o.textContent=n;return o;}));p.value=s.profile;
 notice.hidden=s.source==='primary';notice.textContent=s.source==='backup'?'Primary registry is down. Using the backup.':s.source==='stale'?'No registry is reachable. This list may be out of date.':'';
 list.replaceChildren(...s.services.map(x=>{const li=document.createElement('li'),b=document.createElement('button'),a=document.createElement('span'),c=document.createElement('span');
  a.className='name';a.textContent=x.name;c.className='tool';c.textContent=x.tool||'test service';b.title=x.description;b.append(a,c);b.addEventListener('click',()=>v.postMessage({type:'open',id:x.id}));li.append(b);return li;}));
 empty.hidden=s.services.length>0;empty.textContent=s.query?'No scanners match this search.':'No scanners are registered.';
});
v.postMessage({type:'ready'});
</script></body></html>`;
}

class CatalogProvider implements vscode.WebviewViewProvider {
  private catalog: Catalog = { services: [], source: "primary" };
  private view?: vscode.WebviewView;
  private sent = "";
  query = "";

  constructor(private readonly client: () => RegistryClient, private readonly profile: () => string,
    private readonly onOpen: (s: ServiceMeta) => void, private readonly onProfile: (name: string) => void,
    private readonly onAudit: () => void, private readonly custom: () => Profile, private readonly summary: () => string,
    private readonly onCustom: (p: Profile) => void) {}
  customNote = "";
  live: "primary" | "backup" | false = false;
  lastRefresh = 0;

  resolveWebviewView(view: vscode.WebviewView): void {
    this.view = view;
    view.webview.options = { enableScripts: true };
    view.webview.html = sidebarHtml(nonce());
    view.onDidDispose(() => { this.view = undefined; });
    view.webview.onDidReceiveMessage((m) => {
      if (m.type === "ready") {
        this.sent = "";
        this.post();
      } else if (m.type === "search") {
        this.setQuery(String(m.q ?? ""));
      } else if (m.type === "profile" && PROFILES.includes(m.name)) {
        this.onProfile(m.name);
      } else if (m.type === "custom") {
        const keys = Array.isArray(m.requiredKeys) ? m.requiredKeys.map(String).map((k: string) => k.trim()) : [];
        const bad = keys.filter((k: string) => !/^[\w$-]+(\.[\w$-]+)*$/.test(k));
        if (!(String(m.failAt) in RANK) || bad.length) {
          this.customNote = bad.length ? `Not saved: "${bad[0]}" is not a dotted key path like service.replicas` : "Not saved";
          this.post();
          return;
        }
        this.onCustom({ failAt: String(m.failAt), requiredKeys: keys });
      } else if (m.type === "audit") {
        this.onAudit();
      } else if (m.type === "system") {
        vscode.commands.executeCommand("repositoryAuditor.system");
      } else if (m.type === "open") {
        const service = this.catalog.services.find((s) => s.id === m.id);
        if (service) {
          this.onOpen(service);
        }
      }
    });
  }

  post(): void {
    const state = { ...this.catalog, query: this.query, profile: this.profile(), profiles: PROFILES, custom: this.custom(), summary: this.summary(), customNote: this.customNote, live: this.live };
    const text = JSON.stringify(state);
    if (this.view && text !== this.sent) {
      this.sent = text;
      this.view.webview.postMessage(state);
    }
  }

  async refresh(): Promise<void> {
    this.lastRefresh = Date.now();
    const query = this.query;
    const catalog = await this.client().search(query);
    if (query === this.query) { // a slower, older search must not overwrite a newer one
      this.catalog = catalog;
      this.post();
    }
  }

  async setQuery(query: string): Promise<void> {
    this.query = query;
    await this.refresh();
  }

  snapshot(): Catalog {
    return this.catalog;
  }
}

function matches(service: ServiceMeta, rel: string): boolean {
  const toRegex = (p: string) => new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
  return service.accepts.some((p) => toRegex(p).test(path.posix.basename(rel)) || toRegex(p).test(rel));
}

async function pick(label: string, many: boolean): Promise<vscode.Uri[] | undefined> {
  return vscode.window.showOpenDialog({ canSelectMany: many, canSelectFiles: true, canSelectFolders: false, openLabel: label, defaultUri: vscode.workspace.workspaceFolders?.[0]?.uri });
}

const EXCLUDE = "**/{node_modules,.git,dist,build,out,.venv,venv,__pycache__,.next,target,vendor}/**";
const MAX_FILES = 200; // the scanner kit's per-request file limit

type Input = { files: ScanFile[]; options: Record<string, unknown> };

function git(cwd: string, args: string[]): Promise<string | undefined> {
  return new Promise((resolve) => execFile("git", args, { cwd, maxBuffer: 64 * 1024 * 1024 }, (err, out) => resolve(err ? undefined : out)));
}

/** Files git would ship: committed or new, minus anything .gitignore excludes. Undefined outside a git repository. */
async function shippedFiles(folder: vscode.Uri): Promise<string[] | undefined> {
  const out = await git(folder.fsPath, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  return out?.split("\0").filter(Boolean);
}

/** Tracked files that .gitignore now matches: ignoring them does not stop git from shipping them. */
async function trackedButIgnored(folder: vscode.Uri): Promise<string[]> {
  const out = await git(folder.fsPath, ["ls-files", "-z", "--cached", "--ignored", "--exclude-standard"]);
  return out?.split("\0").filter(Boolean) ?? [];
}

/** Every repository file the scanner accepts, skipping ignored, dependency/build and binary files, within its limits. */
async function collectRepo(service: ServiceMeta): Promise<Input | { none: true } | { tooLarge: string }> {
  const folder = vscode.workspace.workspaceFolders![0].uri;
  const listed = await shippedFiles(folder);
  const all = listed ? listed.map((rel) => ({ uri: vscode.Uri.joinPath(folder, rel), rel }))
    : (await vscode.workspace.findFiles("**/*", EXCLUDE, 20000)).map((uri) => ({ uri, rel: vscode.workspace.asRelativePath(uri, false).split(path.sep).join("/") }));
  const candidates = all.filter((c) => matches(service, c.rel)).sort((a, b) => a.rel.localeCompare(b.rel));
  const files: ScanFile[] = [];
  let total = 0;
  for (const c of candidates) {
    let content: Uint8Array;
    try {
      content = await vscode.workspace.fs.readFile(c.uri);
    } catch {
      continue; // tracked but deleted from the working tree
    }
    if (content.subarray(0, 8000).includes(0)) {
      continue; // binary
    }
    total += content.byteLength;
    if (files.length >= MAX_FILES || total > service.maxBytes) {
      return { tooLarge: `${candidates.length} matching files exceed the scanner's limit (${MAX_FILES} files or ${service.maxBytes} bytes). Use "Select files" to scan part of the repository.` };
    }
    files.push({ path: c.rel, content });
  }
  return files.length ? { files, options: {} } : { none: true };
}

/** Reads only the files the user chose, and applies the allowlist and size limit before anything is sent. */
async function collect(service: ServiceMeta, choose: typeof pick): Promise<{ files: ScanFile[]; options: Record<string, unknown> } | undefined> {
  let uris: vscode.Uri[];
  const options: Record<string, unknown> = {};
  if (service.inputMode === "baseline-target") {
    const baseline = await choose("Select baseline", false);
    const target = baseline && (await choose("Select target", false));
    if (!baseline || !target) {
      return undefined;
    }
    uris = [baseline[0], target[0]];
  } else {
    const chosen = await choose("Scan selected files", true);
    if (!chosen) {
      return undefined;
    }
    uris = chosen;
  }
  const files: ScanFile[] = [];
  let total = 0;
  for (const uri of uris) {
    const rel = vscode.workspace.asRelativePath(uri, false).split(path.sep).join("/");
    if (!matches(service, rel)) {
      vscode.window.showWarningMessage(`${service.name} does not accept ${rel}. It was left out.`);
      continue;
    }
    total += (await vscode.workspace.fs.stat(uri)).size;
    if (total > service.maxBytes) {
      vscode.window.showErrorMessage(`The selection exceeds the ${service.maxBytes} byte limit. Nothing was sent.`);
      return undefined;
    }
    files.push({ path: rel, content: await vscode.workspace.fs.readFile(uri) });
  }
  if (files.length === 0) {
    vscode.window.showErrorMessage("No supported files were selected. Nothing was sent.");
    return undefined;
  }
  if (service.inputMode === "baseline-target") {
    if (files.length < 2) {
      vscode.window.showErrorMessage("Both a baseline and a target file are required.");
      return undefined;
    }
    options.baseline = files[0].path;
    options.target = files[1].path;
  }
  return { files, options };
}

/** File and location cells as one button that opens the exact line. */
function where(f: { file: string; location: string }): string {
  const label = /^line \d+$/.test(f.location) ? `${f.file}:${f.location.slice(5)}` : f.location === "file" ? f.file : `${f.file} → ${f.location}`;
  return `<button class="goto" data-file="${esc(f.file)}" data-loc="${esc(f.location)}" title="Open ${esc(f.file)} at the problem">${esc(label)}</button>`;
}
/** The finding's message plus its fix advice; a trailing https link becomes a Docs button. */
function detail(f: { message: string; remediation?: string | null }): string {
  const m = /^([\s\S]*?)\s*(https:\/\/\S+)?$/.exec((f.remediation ?? "").trim());
  const text = m?.[1] ?? "", url = m?.[2];
  const fix = text || url ? `<div class="fix"><strong>Fix:</strong> ${esc(text || "see the documentation")}${url ? ` <button class="doc" data-url="${esc(url)}" title="${esc(url)}">Docs ↗</button>` : ""}</div>` : "";
  return esc(f.message) + fix;
}
const GOTO_CSS = `.fix{margin-top:4px;color:var(--vscode-descriptionForeground)}.fix strong{color:var(--vscode-foreground)}.doc{background:none;border:0;padding:0;color:var(--vscode-textLink-foreground);cursor:pointer;font:inherit}.doc:hover{text-decoration:underline}`
  + `.goto{background:none;border:0;padding:0;color:var(--vscode-textLink-foreground);cursor:pointer;text-align:left;font:inherit;overflow-wrap:anywhere}.goto:hover{text-decoration:underline;color:var(--vscode-textLink-activeForeground)}`;
const GOTO_JS = `document.addEventListener('click',e=>{const b=e.target.closest('.goto');if(b)v.postMessage({type:'goto',file:b.dataset.file,location:b.dataset.loc});`
  + `const d=e.target.closest('.doc');if(d)v.postMessage({type:'link',url:d.dataset.url});});`;

const STATUS_TEXT: Record<string, string> = {
  complete: "Scan complete",
  partial: "Some data sources were unavailable",
  unsupported: "Not scanned: unsupported target",
  too_large: "Rejected: input too large",
  timeout: "Did not finish",
  error: "Scanner error",
};

const VERDICT_TEXT: Record<string, [string, string]> = {
  ready: ["✓", "Ready for release"],
  blocked: ["✕", "Release blocked"],
  incomplete: ["!", "Incomplete: do not treat as clean"],
};

function page(service: ServiceMeta, profileName: string, profile: Profile, response?: ScanResponse, canCleanup = false): string {
  const n = nonce();
  const rank = (s: string) => RANK[s] ?? RANK.unknown;
  let results = "";
  if (response) {
    const verdict = evaluate(response, profile);
    const [icon, title] = VERDICT_TEXT[verdict.verdict];
    const findings = [...response.findings].sort((a, b) => rank(b.severity) - rank(a.severity));
    const rows = findings.map((f) => `<tr><td><span class="pill ${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.rule)}</td><td>${where(f)}</td><td>${detail(f)}</td></tr>`).join("");
    results = `<section class="verdict ${esc(verdict.verdict)}" role="status"><span class="icon">${icon}</span><div><strong>${title}</strong><div>${esc(verdict.reason)}</div></div></section>
    <h2>${esc(STATUS_TEXT[response.status])}</h2>${response.message ? `<p>${esc(response.message)}</p>` : ""}
    ${response.status === "complete" && findings.length === 0 ? "<p>No findings.</p>" : ""}
    ${rows ? `<table><thead><tr><th>Severity</th><th>Rule</th><th>Where</th><th>Message</th></tr></thead><tbody>${rows}</tbody></table>` : ""}
    ${response.skipped.length ? `<p>Skipped: ${esc(response.skipped.join(", "))}</p>` : ""}
    ${canCleanup ? `<p><button id="cleanup" class="secondary">Preview adding env files to .gitignore</button></p>` : ""}`;
  }
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${n}'; script-src 'nonce-${n}';">
<style nonce="${n}">
body{font-family:var(--vscode-font-family);color:var(--vscode-foreground);padding:16px 24px;max-width:1000px}
h1{margin-bottom:4px}h2{font-size:1.1em;margin-top:20px}
.meta{color:var(--vscode-descriptionForeground)}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--vscode-panel-border);padding:6px 8px;text-align:left;vertical-align:top}
button{background:var(--vscode-button-background);color:var(--vscode-button-foreground);border:0;padding:6px 14px;cursor:pointer}
button.secondary{background:var(--vscode-button-secondaryBackground);color:var(--vscode-button-secondaryForeground);border:1px solid var(--vscode-button-border,var(--vscode-panel-border))}
.verdict{display:flex;gap:12px;align-items:center;margin-top:20px;padding:12px 16px;border:1px solid;border-radius:4px;font-size:1.1em}
.verdict .icon{font-size:1.6em;font-weight:700;width:1.2em;text-align:center}
.ready{border-color:var(--vscode-testing-iconPassed)}.ready .icon{color:var(--vscode-testing-iconPassed)}
.blocked{border-color:var(--vscode-errorForeground);background:var(--vscode-inputValidation-errorBackground)}.blocked .icon{color:var(--vscode-errorForeground)}
.incomplete{border-color:var(--vscode-editorWarning-foreground);background:var(--vscode-inputValidation-warningBackground)}.incomplete .icon{color:var(--vscode-editorWarning-foreground)}
${GOTO_CSS}
.pill{display:inline-block;min-width:4.5em;padding:1px 6px;text-align:center;border-radius:3px;border:1px solid var(--vscode-panel-border)}
.critical,.high{color:var(--vscode-errorForeground);border-color:var(--vscode-errorForeground);font-weight:700}.medium{color:var(--vscode-editorWarning-foreground);border-color:var(--vscode-editorWarning-foreground)}
</style></head><body><h1>${esc(service.name)}</h1><p>${esc(service.description)}</p>
<p class="meta">Tool: ${esc(service.tool ?? "none")} &nbsp;|&nbsp; Capabilities: ${esc(service.capabilities.join(", "))}</p>
<p class="meta">Release profile: <strong>${esc(profileName)}</strong> (blocks at ${esc(profile.failAt)} and above). Change it in the sidebar.</p>
<p>${service.inputMode === "baseline-target" ? `<button id="scan">Select baseline and target</button>`
    : `<button id="repo">Scan repository</button> <button id="scan" class="secondary">Select files…</button>`}</p>${results}
<script nonce="${n}">const v=acquireVsCodeApi();for(const id of ['scan','repo','cleanup']){const b=document.getElementById(id);if(b)b.onclick=()=>v.postMessage(id);}${GOTO_JS}</script></body></html>`;
}

interface AuditRow {
  service: ServiceMeta;
  state: "running" | "none" | "too_large" | "done";
  note?: string;
  response?: ScanResponse;
}

function auditPage(rows: AuditRow[], profileName: string, profile: Profile, root: string): string {
  const n = nonce();
  const rank = (s: string) => RANK[s] ?? RANK.unknown;
  const verdicts: Verdict[] = [];
  const all: { scanner: string; f: ScanResponse["findings"][number] }[] = [];
  const running = rows.some((r) => r.state === "running");
  const body = rows.map((r) => {
    let status = "", verdict = "";
    if (r.state === "running") {
      status = "Scanning…";
    } else if (r.state === "none") {
      status = "No matching files";
      verdict = `<span class="muted">not applicable</span>`;
    } else if (r.state === "too_large") {
      status = "Too large to scan whole";
      verdicts.push("incomplete");
      verdict = `<span class="v incomplete">! Incomplete</span>`;
    } else if (r.response) {
      const e = evaluate(r.response, profile);
      verdicts.push(e.verdict);
      const [icon, title] = VERDICT_TEXT[e.verdict];
      status = esc(STATUS_TEXT[r.response.status]) + (r.response.message ? `<div class="muted">${esc(r.response.message)}</div>` : "");
      verdict = `<span class="v ${e.verdict}">${icon} ${esc(title.split(":")[0])}</span>`;
      r.response.findings.forEach((f) => all.push({ scanner: r.service.name, f }));
    }
    const counts = r.response ? ["critical", "high", "medium", "low", "info"].map((s) => [s, r.response!.findings.filter((f) => f.severity === s).length] as const)
      .filter(([, c]) => c).map(([s, c]) => `<span class="pill ${s}">${c} ${s}</span>`).join(" ") : "";
    return `<tr><td><strong>${esc(r.service.name)}</strong><div class="muted">${esc(r.service.tool ?? "")}</div></td><td>${status}${r.note ? `<div class="muted">${esc(r.note)}</div>` : ""}</td><td>${counts}</td><td>${verdict}</td></tr>`;
  }).join("");
  const total = running ? undefined : overall(verdicts);
  const head = total ? `<section class="verdict ${total}" role="status"><span class="icon">${VERDICT_TEXT[total][0]}</span><div><strong>${VERDICT_TEXT[total][1]}</strong><div>${verdicts.filter((v) => v === "blocked").length} of ${verdicts.length} scans block release under the ${esc(profileName)} profile</div></div></section>`
    : running ? `<section class="verdict" role="status"><span class="icon">…</span><div><strong>Audit in progress</strong></div></section>` : "";
  all.sort((a, b) => rank(b.f.severity) - rank(a.f.severity));
  const findings = all.map(({ scanner, f }) => `<tr><td><span class="pill ${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(scanner)}</td><td>${esc(f.rule)}</td><td>${where(f)}</td><td>${detail(f)}</td></tr>`).join("");
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${n}'; script-src 'nonce-${n}';">
<style nonce="${n}">
body{font-family:var(--vscode-font-family);color:var(--vscode-foreground);padding:16px 24px;max-width:1100px}
h2{font-size:1.1em;margin-top:24px}.muted{color:var(--vscode-descriptionForeground);font-size:.92em}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--vscode-panel-border);padding:6px 8px;text-align:left;vertical-align:top}
button{background:var(--vscode-button-background);color:var(--vscode-button-foreground);border:0;padding:6px 14px;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
.verdict{display:flex;gap:12px;align-items:center;margin-top:16px;padding:12px 16px;border:1px solid var(--vscode-panel-border);border-radius:4px;font-size:1.1em}
.verdict .icon{font-size:1.6em;font-weight:700;width:1.2em;text-align:center}
.ready{border-color:var(--vscode-testing-iconPassed)}.ready .icon,.v.ready{color:var(--vscode-testing-iconPassed)}
.blocked{border-color:var(--vscode-errorForeground);background:var(--vscode-inputValidation-errorBackground)}.blocked .icon,.v.blocked{color:var(--vscode-errorForeground)}
.incomplete{border-color:var(--vscode-editorWarning-foreground);background:var(--vscode-inputValidation-warningBackground)}.incomplete .icon,.v.incomplete{color:var(--vscode-editorWarning-foreground)}
.v{font-weight:700;background:none}
${GOTO_CSS}
.pill{display:inline-block;padding:1px 6px;margin:1px 0;border-radius:3px;border:1px solid var(--vscode-panel-border);white-space:nowrap}
.critical,.high{color:var(--vscode-errorForeground);border-color:var(--vscode-errorForeground);font-weight:700}.medium{color:var(--vscode-editorWarning-foreground);border-color:var(--vscode-editorWarning-foreground)}
</style></head><body><h1>Repository audit</h1>
<p class="muted">${esc(root)} &nbsp;|&nbsp; Release profile: <strong>${esc(profileName)}</strong> (blocks at ${esc(profile.failAt)} and above) &nbsp;|&nbsp; <button id="rerun" ${running ? "disabled" : ""}>Run again</button></p>
${head}<h2>Scanners</h2><table><thead><tr><th>Scanner</th><th>Result</th><th>Findings</th><th>Verdict</th></tr></thead><tbody>${body}</tbody></table>
${findings ? `<h2>All findings (${all.length})</h2><table><thead><tr><th>Severity</th><th>Scanner</th><th>Rule</th><th>Where</th><th>Message</th></tr></thead><tbody>${findings}</tbody></table>` : ""}
<p class="muted">Scanners that compare two files (configuration drift) are run from their own panel. Secret values are never sent back by the scanners.</p>
<script nonce="${n}">const v=acquireVsCodeApi();document.getElementById('rerun').onclick=()=>v.postMessage('rerun');${GOTO_JS}</script></body></html>`;
}

/** Documentation links from scanners open in the browser; only https is allowed. */
function openLink(message: { url?: unknown }): void {
  const url = String(message.url ?? "");
  if (/^https:\/\/[^\s"'<>]+$/.test(url)) {
    vscode.env.openExternal(vscode.Uri.parse(url));
  }
}

/** Opens a reported file at the problem line. Only workspace-relative paths are accepted from the webview. */
async function gotoFinding(message: { file?: unknown; location?: unknown }): Promise<void> {
  const folder = vscode.workspace.workspaceFolders?.[0];
  const file = String(message.file ?? ""), location = String(message.location ?? "");
  if (!folder || !file || path.posix.isAbsolute(file) || file.split("/").includes("..")) {
    return;
  }
  const uri = vscode.Uri.joinPath(folder.uri, file);
  try {
    const doc = await vscode.workspace.openTextDocument(uri);
    const line = doc.lineAt(findLine(doc.getText(), location));
    await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.Beside, preserveFocus: false,
      selection: new vscode.Range(line.range.start.translate(0, line.firstNonWhitespaceCharacterIndex), line.range.end) });
  } catch {
    vscode.window.showWarningMessage(`${file} is not in this workspace.`);
  }
}

/** The only write path. VS Code shows the edit in its Refactor Preview and applies it after approval. */
async function previewGitignore(): Promise<void> {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) {
    return;
  }
  const uri = vscode.Uri.joinPath(folder.uri, ".gitignore");
  const meta: vscode.WorkspaceEditEntryMetadata = { label: "Ignore local environment files", needsConfirmation: true };
  const edit = new vscode.WorkspaceEdit();
  try {
    const doc = await vscode.workspace.openTextDocument(uri);
    if (doc.getText().split(/\r?\n/).includes(".env*")) {
      vscode.window.showInformationMessage(".gitignore already covers env files.");
      await warnIfTracked(folder.uri);
      return;
    }
    edit.insert(uri, doc.lineAt(doc.lineCount - 1).range.end, (doc.getText().endsWith("\n") || doc.getText() === "" ? "" : "\n") + ".env*\n", meta);
  } catch {
    edit.createFile(uri, { ignoreIfExists: true, overwrite: false, contents: new TextEncoder().encode(".env*\n") }, meta);
  }
  if (await vscode.workspace.applyEdit(edit)) {
    await warnIfTracked(folder.uri);
  }
}

async function warnIfTracked(folder: vscode.Uri): Promise<void> {
  const tracked = (await trackedButIgnored(folder)).filter((f) => path.posix.basename(f).startsWith(".env"));
  if (tracked.length) {
    vscode.window.showWarningMessage(`${tracked.join(", ")} ${tracked.length > 1 ? "are" : "is"} already committed, so .gitignore will not keep ${tracked.length > 1 ? "them" : "it"} out of the repository. `
      + `Run: git rm --cached ${tracked.join(" ")} and rotate the exposed secret.`);
  }
}

interface OpenPanel {
  panel: vscode.WebviewPanel;
  service: ServiceMeta;
  response?: ScanResponse;
  canCleanup: boolean;
}

interface ScanOutcome {
  response: ScanResponse;
  verdict: { verdict: string; reason: string };
  canCleanup: boolean;
}

export interface Api {
  catalog: () => Catalog;
  /** The panel's scan path with the file dialog replaced, used by the VS Code host test. */
  scanWith: (service: ServiceMeta, uris: vscode.Uri[]) => Promise<ScanOutcome | undefined>;
  /** Runs every whole-repository scanner and returns the rows shown in the audit panel. */
  audit: () => Promise<AuditRow[]>;
  /** What clicking a finding's location does. */
  goto: (finding: { file: string; location: string }) => Promise<void>;
  /** What editing the custom profile in the sidebar does. */
  saveCustom: (p: Profile) => Promise<void>;
  sidebarState: () => { summary: string; custom: Profile };
  system: SystemView;
}

export function activate(context: vscode.ExtensionContext): Api {
  const makeClient = () => new RegistryClient({ urls: vscode.workspace.getConfiguration("repositoryAuditor").get<string[]>("registries", []) });
  let client = makeClient();
  // The live choice is kept here; globalState only carries it to the next session (it can briefly read back an older value).
  let currentProfile = context.globalState.get<string>(PROFILE_KEY, "staging");
  const profileName = () => currentProfile;
  // Right after a settings write VS Code can briefly read back the default, so the value just saved wins until the
  // configuration reports it (or a few seconds pass, in case the file was also edited by hand).
  let pending: { value: Profile; until: number } | undefined;
  const customProfile = (): Profile => {
    if (pending && Date.now() < pending.until) {
      return pending.value;
    }
    pending = undefined;
    return { failAt: "high", requiredKeys: [], ...vscode.workspace.getConfiguration("repositoryAuditor").get<Partial<Profile>>("customProfile", {}) };
  };
  const profile = (): Profile => profileName() === "custom" ? customProfile() : BUILT_IN[profileName()] ?? BUILT_IN.staging;
  const setCustomForTest = (p: Profile) => saveCustom(p);

  const panels = new Map<string, OpenPanel>();
  const render = (p: OpenPanel) => { p.panel.webview.html = page(p.service, profileName(), profile(), p.response, p.canCleanup); };

  const performScan = async (service: ServiceMeta, choose: typeof pick | "repo"): Promise<ScanOutcome | undefined> => {
    let input: Input | undefined;
    if (choose === "repo") {
      const found = await collectRepo(service);
      if ("none" in found) {
        vscode.window.showInformationMessage(`No files in this workspace match ${service.name} (${service.accepts.join(", ")}).`);
        return undefined;
      }
      if ("tooLarge" in found) {
        vscode.window.showErrorMessage(found.tooLarge);
        return undefined;
      }
      input = found;
    } else {
      input = await collect(service, choose);
    }
    if (!input) {
      return undefined;
    }
    const response = await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: `Running ${service.name}` },
      () => runScan(service, input.files, { ...input.options, requiredKeys: profile().requiredKeys }));
    const canCleanup = service.id === "s2" && response.findings.some((f) => path.posix.basename(f.file).startsWith(".env"));
    provider.refresh();
    const open = panels.get(service.id);
    if (open) {
      open.response = response;
      open.canCleanup = canCleanup;
      render(open);
    }
    return { response, verdict: evaluate(response, profile()), canCleanup };
  };

  const open = (service: ServiceMeta) => {
    const existing = panels.get(service.id);
    if (existing) {
      existing.panel.reveal();
      return;
    }
    const panel = vscode.window.createWebviewPanel("repositoryAuditor.detail", service.name, vscode.ViewColumn.Active, { enableScripts: true });
    const entry: OpenPanel = { panel, service, canCleanup: false };
    panels.set(service.id, entry);
    panel.onDidDispose(() => panels.delete(service.id));
    render(entry);
    panel.webview.onDidReceiveMessage((message) => (message?.type === "goto" ? gotoFinding(message) : message?.type === "link" ? openLink(message) : message === "cleanup" ? previewGitignore()
      : performScan(service, message === "repo" ? "repo" : pick)),
      undefined, context.subscriptions);
  };

  let auditPanel: vscode.WebviewPanel | undefined;
  let auditRows: AuditRow[] = [];
  const root = () => vscode.workspace.workspaceFolders?.[0]?.name ?? "No folder open";
  const renderAudit = () => { if (auditPanel) { auditPanel.webview.html = auditPage(auditRows, profileName(), profile(), root()); } };

  const audit = async (): Promise<AuditRow[]> => {
    if (!vscode.workspace.workspaceFolders?.length) {
      vscode.window.showErrorMessage("Open a folder to audit it.");
      return [];
    }
    if (!auditPanel) {
      auditPanel = vscode.window.createWebviewPanel("repositoryAuditor.audit", "Repository audit", vscode.ViewColumn.Active, { enableScripts: true });
      auditPanel.onDidDispose(() => { auditPanel = undefined; });
      auditPanel.webview.onDidReceiveMessage((m) => { if (m === "rerun") { audit(); } else if (m?.type === "goto") { gotoFinding(m); } else if (m?.type === "link") { openLink(m); } }, undefined, context.subscriptions);
    } else {
      auditPanel.reveal();
    }
    await provider.refresh();
    const services = provider.snapshot().services.filter((s) => s.inputMode !== "baseline-target");
    auditRows = services.map((service) => ({ service, state: "running" }));
    renderAudit();
    await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: `Auditing with ${services.length} scanners` }, () =>
      Promise.all(auditRows.map(async (row) => {
        const found = await collectRepo(row.service);
        if ("none" in found) {
          row.state = "none";
        } else if ("tooLarge" in found) {
          row.state = "too_large";
          row.note = found.tooLarge;
        } else {
          row.response = await runScan(row.service, found.files, { requiredKeys: profile().requiredKeys });
          row.state = "done";
          row.note = `${found.files.length} file(s) scanned`;
        }
        renderAudit();
      })));
    return auditRows;
  };

  const setProfile = async (name: string) => {
    currentProfile = name;
    await context.globalState.update(PROFILE_KEY, name);
    provider.post();
    panels.forEach(render);
    renderAudit();
  };

  const summary = () => {
    const p = profile();
    const at = p.failAt === "info" ? "any finding" : p.failAt === "critical" ? "critical findings" : `${p.failAt} and above`;
    return `Blocks release at ${at}.` + (p.requiredKeys.length ? ` ${p.requiredKeys.length} required key(s) for drift.` : profileName() === "custom" ? "" : " No required keys.");
  };
  const saveCustom = async (p: Profile) => {
    const target = vscode.workspace.workspaceFolders?.length ? vscode.ConfigurationTarget.Workspace : vscode.ConfigurationTarget.Global;
    pending = { value: p, until: Date.now() + 5000 };
    provider.post();
    panels.forEach(render);
    renderAudit();
    await vscode.workspace.getConfiguration("repositoryAuditor").update("customProfile", p, target);
    provider.customNote = `Saved to ${target === vscode.ConfigurationTarget.Workspace ? "workspace" : "user"} settings.`;
    provider.post();
  };
  const provider: CatalogProvider = new CatalogProvider(() => client, profileName, open, setProfile, () => { audit(); }, customProfile, summary, saveCustom);
  // Publish/subscribe: registry change events refresh the catalog at once; polling is only the fallback.
  let subscription: Subscription | undefined;
  const subscribe = () => {
    subscription?.close();
    subscription = client.subscribe(() => { provider.refresh(); }, (live, source) => {
      provider.live = live ? source ?? "primary" : false;
      provider.post();
    });
  };
  subscribe();
  const system = new SystemView(context, () => vscode.workspace.getConfiguration("repositoryAuditor").get<string[]>("registries", []).map((u) => u.replace(/\/+$/, "")),
    () => ({ source: provider.snapshot().source, live: provider.live }));
  const timer = setInterval(() => {
    if (!provider.live || Date.now() - provider.lastRefresh >= SAFETY_REFRESH_MS) {
      provider.refresh();
    }
  }, REFRESH_MS);
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider("repositoryAuditor.catalog", provider, { webviewOptions: { retainContextWhenHidden: true } }),
    { dispose: () => { clearInterval(timer); subscription?.close(); } },
    vscode.commands.registerCommand("repositoryAuditor.open", open),
    vscode.commands.registerCommand("repositoryAuditor.audit", audit),
    vscode.commands.registerCommand("repositoryAuditor.system", () => system.show()),
    vscode.commands.registerCommand("repositoryAuditor.setAdminToken", (token?: string) => system.setToken(typeof token === "string" ? token : undefined)),
    vscode.commands.registerCommand("repositoryAuditor.search", async (given?: string) => {
      const q = typeof given === "string" ? given : await vscode.window.showInputBox({ prompt: "Search by scanner name or capability", value: provider.query });
      if (q !== undefined) {
        await provider.setQuery(q);
      }
    }),
    vscode.commands.registerCommand("repositoryAuditor.clearSearch", () => provider.setQuery("")),
    vscode.commands.registerCommand("repositoryAuditor.selectProfile", async (given?: string) => {
      const choice = typeof given === "string" ? given : await vscode.window.showQuickPick(PROFILES, { placeHolder: `Current profile: ${profileName()}` });
      if (choice && PROFILES.includes(choice)) {
        await setProfile(choice);
      }
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("repositoryAuditor.customProfile")) {
        const now = vscode.workspace.getConfiguration("repositoryAuditor").get("customProfile");
        if (pending && JSON.stringify(now) === JSON.stringify(pending.value)) {
          pending = undefined; // the saved value has landed
        }
        provider.post();
        panels.forEach(render);
        renderAudit();
      }
      if (e.affectsConfiguration("repositoryAuditor.registries")) {
        client = makeClient();
        subscribe();
        system.restart();
        provider.refresh();
      }
    }));
  provider.refresh();
  return { catalog: () => provider.snapshot(), system, audit, goto: gotoFinding, saveCustom: setCustomForTest, sidebarState: () => ({ summary: summary(), custom: customProfile() }), scanWith: (service, uris) => {
    let next = 0;
    return performScan(service, async (_label, many) => (many ? uris : [uris[next++]]));
  } };
}

export function deactivate(): void {}
