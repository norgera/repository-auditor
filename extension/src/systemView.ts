// System view: a live picture of the extension, both registries and every scanner, with demo controls
// (registry outage, scanner stop / crash / start) and a log of the events each registry publishes.
import * as vscode from "vscode";
import { RegistryClient, Subscription } from "./registryClient";

const TICK_MS = 1000;
const TOKEN_KEY = "repositoryAuditor.adminToken";
const KNOWN_KEY = "repositoryAuditor.knownServices";

interface Known { id: string; name: string; tool: string | null; url: string }
interface RegistryState { label: string; url: string; status: "up" | "down" | "unreachable"; since?: number; services: string[] }
interface ScannerState extends Known { state: "running" | "stopped" | "crashed" | "offline"; since?: number; in: Record<string, boolean | null> }
interface LogEntry { t: number; kind: "event" | "action" | "client" | "error"; text: string }

export interface ClientState { source: string; live: string | false }

async function getJson(url: string, timeoutMs = 1500): Promise<any> {
  const r = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!r.ok) {
    throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status });
  }
  return r.json();
}

export class SystemView {
  private panel?: vscode.WebviewPanel;
  private timer?: ReturnType<typeof setInterval>;
  private subs: Subscription[] = [];
  private log: LogEntry[] = [];
  private registries: RegistryState[] = [];
  private scanners: ScannerState[] = [];
  private busy = false;
  private lastClient?: string;

  constructor(private readonly context: vscode.ExtensionContext, private readonly urls: () => string[], private readonly client: () => ClientState) {}

  show(): void {
    if (this.panel) {
      this.panel.reveal();
      return;
    }
    this.panel = vscode.window.createWebviewPanel("repositoryAuditor.system", "System view", vscode.ViewColumn.Active, { enableScripts: true, retainContextWhenHidden: true });
    this.panel.webview.html = html(nonce());
    this.panel.onDidDispose(() => this.stop());
    this.panel.webview.onDidReceiveMessage((m) => this.onMessage(m), undefined, this.context.subscriptions);
    this.add("client", "System view opened. Buttons stage the presentation scenarios on the live services.");
    this.listen();
    this.timer = setInterval(() => this.tick(), TICK_MS);
    this.tick();
  }

  async setToken(token?: string): Promise<void> {
    if (token) {
      await this.context.secrets.store(TOKEN_KEY, token);
    } else {
      await this.context.secrets.delete(TOKEN_KEY);
      await this.token(true);
    }
  }

  /** What a button click sends; also used by the VS Code host test. */
  act(message: object): Promise<void> {
    return this.onMessage(message);
  }

  snapshot(): { registries: RegistryState[]; scanners: ScannerState[]; log: LogEntry[] } {
    return { registries: this.registries, scanners: this.scanners, log: this.log };
  }

  /** Registry URLs changed: follow the new pair. */
  restart(): void {
    if (this.panel) {
      this.subs.forEach((s) => s.close());
      this.listen();
    }
  }

  private stop(): void {
    this.panel = undefined;
    if (this.timer) {
      clearInterval(this.timer);
    }
    this.subs.forEach((s) => s.close());
    this.subs = [];
  }

  private label(i: number): string {
    return String.fromCharCode(65 + i);
  }

  /** One event-stream subscription per registry, so the log shows exactly what each one publishes. */
  private listen(): void {
    this.subs = this.urls().map((url, i) => {
      const name = `Registry ${this.label(i)}`;
      let connected = false;
      return new RegistryClient({ urls: [url], retryMs: 1500, primaryTimeoutMs: 2000 }).subscribe((kind, data) => {
        const id = String(data?.id ?? "").toUpperCase();
        if (kind === "snapshot") {
          this.add("event", `${name} event stream open: ${data?.services?.length ?? 0} scanner(s) in its catalog`);
        } else if (kind === "registered") {
          this.add("event", `${name} published registered: ${id} joined`);
        } else if (kind === "deregistered") {
          this.add("event", `${name} published deregistered: ${id} shut down cleanly`);
        } else if (kind === "expired") {
          this.add("event", `${name} published expired: ${id} stopped renewing, lease lapsed`);
        }
        this.tick();
      }, (live) => {
        if (live !== connected) {
          connected = live;
          if (!live) {
            this.add("error", `${name} event stream lost`);
          }
        }
      });
    });
  }

  private add(kind: LogEntry["kind"], text: string): void {
    this.log.unshift({ t: Date.now(), kind, text });
    this.log.length = Math.min(this.log.length, 200);
    this.render();
  }

  private known(): Record<string, Known> {
    return this.context.workspaceState.get<Record<string, Known>>(KNOWN_KEY, {});
  }

  private async tick(): Promise<void> {
    if (!this.panel || this.busy) {
      return;
    }
    this.busy = true;
    try {
      const urls = this.urls();
      const known = this.known();
      this.registries = await Promise.all(urls.map(async (url, i): Promise<RegistryState> => {
        const label = this.label(i);
        try {
          const state = await getJson(url + "/admin/state");
          if (state.down) {
            return { label, url, status: "down", since: state.since, services: [] };
          }
          const list = await getJson(url + "/v1/services");
          for (const s of list.services) {
            known[s.id] = { id: s.id, name: s.name, tool: s.tool, url: s.url };
          }
          return { label, url, status: "up", since: state.since, services: list.services.map((s: Known) => s.id) };
        } catch (e) {
          // a 503 means the registry answered but is down (an outage can begin between the two calls above)
          return { label, url, status: (e as { status?: number }).status === 503 ? "down" : "unreachable", services: [] };
        }
      }));
      await this.context.workspaceState.update(KNOWN_KEY, known);
      this.scanners = await Promise.all(Object.values(known).sort((a, b) => a.id.localeCompare(b.id)).map(async (k): Promise<ScannerState> => {
        const membership = Object.fromEntries(this.registries.map((r) => [r.label, r.status === "up" ? r.services.includes(k.id) : null]));
        try {
          const s = await getJson(k.url + "/admin/state");
          return { ...k, state: s.state, since: s.since, in: membership };
        } catch {
          return { ...k, state: "offline", in: membership };
        }
      }));
      const c = this.client();
      const now = c.source === "stale" ? "No registry reachable: the extension shows the last known list, marked out of date"
        : c.source === "primary" ? "Extension is using Registry A (primary)" : "Extension failed over to Registry B (backup)";
      if (this.lastClient !== undefined && now !== this.lastClient) {
        this.add("client", now);
      }
      this.lastClient = now;
      this.render();
    } finally {
      this.busy = false;
    }
  }

  private render(): void {
    if (!this.panel) {
      return;
    }
    const c = this.client();
    this.panel.webview.postMessage({ now: Date.now(), client: c, registries: this.registries, scanners: this.scanners, log: this.log.slice(0, 80) });
  }

  private async token(ask: boolean): Promise<string | undefined> {
    let token = await this.context.secrets.get(TOKEN_KEY);
    if (!token && ask) {
      token = await vscode.window.showInputBox({
        title: "Registration token for the demo controls",
        prompt: "Paste the token printed by start.sh (local), or run ./deploy/azure.sh token to copy it (Azure)",
        placeHolder: "token", password: true, ignoreFocusOut: true,
      });
      if (token) {
        await this.context.secrets.store(TOKEN_KEY, token);
      }
    }
    return token || undefined;
  }

  private async onMessage(m: any): Promise<void> {
    if (m?.type === "token") {
      await this.context.secrets.delete(TOKEN_KEY);
      await this.token(true);
      return;
    }
    if (m?.type === "forget") {
      await this.context.workspaceState.update(KNOWN_KEY, {});
      this.add("action", "Cleared the list of known scanners; running ones reappear from the registries");
      return this.tick();
    }
    if (m?.type !== "action") {
      return;
    }
    const token = await this.token(true);
    if (!token) {
      return;
    }
    let url: string, body: object, text: string;
    if (m.target === "registry") {
      const r = this.registries.find((x) => x.label === m.label);
      if (!r) {
        return;
      }
      url = r.url + "/admin/outage";
      body = { down: m.action === "down" };
      text = m.action === "down" ? `You took Registry ${r.label} down` : `You restored Registry ${r.label}`;
    } else {
      const s = this.scanners.find((x) => x.id === m.id);
      if (!s || !["stop", "crash", "start"].includes(m.action)) {
        return;
      }
      url = `${s.url}/admin/${m.action}`;
      body = {};
      text = { stop: `You stopped ${s.id.toUpperCase()} cleanly (it deregisters itself)`, crash: `You crashed ${s.id.toUpperCase()} (no deregistration; registries wait for its lease to lapse)`, start: `You started ${s.id.toUpperCase()}` }[m.action as "stop" | "crash" | "start"];
    }
    try {
      const r = await fetch(url, { method: "POST", headers: { "X-Registration-Token": token, "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(5000) });
      if (r.status === 401) {
        await this.context.secrets.delete(TOKEN_KEY);
        this.add("error", "Token rejected. Click the action again to enter the registration token.");
        return;
      }
      if (!r.ok) {
        throw new Error(`HTTP ${r.status}`);
      }
      this.add("action", text);
    } catch (e) {
      this.add("error", `Action failed: ${(e as Error).message}`);
    }
    this.tick();
  }
}

function nonce(): string {
  return [...Array(32)].map(() => Math.floor(Math.random() * 16).toString(16)).join("");
}

function html(n: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${n}'; script-src 'nonce-${n}';">
<style nonce="${n}">
:root{--ok:var(--vscode-testing-iconPassed);--bad:var(--vscode-errorForeground);--warn:var(--vscode-editorWarning-foreground);--muted:var(--vscode-descriptionForeground);--line:var(--vscode-panel-border)}
body{font-family:var(--vscode-font-family);color:var(--vscode-foreground);padding:14px 22px;max-width:1150px}
h1{margin:0 0 2px}h2{font-size:1em;margin:22px 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.muted{color:var(--muted)}
.card{border:1px solid var(--line);border-radius:6px;padding:10px 12px;background:var(--vscode-editorWidget-background)}
.card.ok{border-color:var(--ok)}.card.bad{border-color:var(--bad)}.card.warn{border-color:var(--warn)}.card.active{box-shadow:0 0 0 2px var(--vscode-focusBorder)}
.title{font-weight:700;font-size:1.05em}.row{display:flex;justify-content:space-between;align-items:center;gap:8px}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;border:1px solid currentColor;font-size:.85em;font-weight:600;white-space:nowrap}
.pill.ok{color:var(--ok)}.pill.bad{color:var(--bad)}.pill.warn{color:var(--warn)}.pill.off{color:var(--muted)}
.client{max-width:460px;margin:0 auto;text-align:center}
svg{display:block;width:100%;height:46px}line{stroke:var(--line);stroke-width:2;stroke-dasharray:5 5}line.active{stroke:var(--vscode-focusBorder);stroke-width:3;stroke-dasharray:none}
.regs{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.scanners{display:grid;grid-template-columns:repeat(auto-fill,minmax(205px,1fr));gap:10px}
.badges{margin:6px 0}.badge{display:inline-block;margin-right:4px;padding:0 6px;border-radius:3px;font-size:.85em;border:1px solid var(--line)}
.badge.on{color:var(--ok);border-color:var(--ok)}.badge.offb{color:var(--muted);text-decoration:line-through}
.buttons{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
button{background:var(--vscode-button-secondaryBackground);color:var(--vscode-button-secondaryForeground);border:1px solid var(--vscode-button-border,var(--line));padding:3px 10px;cursor:pointer;border-radius:2px}
button:hover{background:var(--vscode-button-secondaryHoverBackground)}button:disabled{opacity:.4;cursor:default}
button.danger{border-color:var(--bad);color:var(--bad)}button.go{background:var(--vscode-button-background);color:var(--vscode-button-foreground);border-color:transparent}
.note{font-size:.88em;color:var(--muted);margin-top:4px;min-height:1.2em}
.log{border:1px solid var(--line);border-radius:6px;max-height:260px;overflow:auto;font-family:var(--vscode-editor-font-family);font-size:.9em}
.log div{padding:3px 10px;border-bottom:1px solid var(--line)}.log time{color:var(--muted);margin-right:8px}
.log .event{color:var(--vscode-textLink-foreground)}.log .action{font-weight:600}.log .error{color:var(--bad)}.log .clientlog{color:var(--warn)}
.guide{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:6px 18px;font-size:.92em}.guide b{color:var(--vscode-foreground)}
.tools{float:right}.tools button{font-size:.85em}
</style></head><body>
<div class="tools"><button id="token">Set token</button> <button id="forget">Reset scanner list</button></div>
<h1>System view</h1><div class="muted">Live state of the deployed services, refreshed every second. Buttons act on the real services.</div>
<h2>Consumer</h2><div id="client" class="card client"></div>
<svg viewBox="0 0 100 46" preserveAspectRatio="none"><line id="lA" x1="50" y1="0" x2="25" y2="46" vector-effect="non-scaling-stroke"/><line id="lB" x1="50" y1="0" x2="75" y2="46" vector-effect="non-scaling-stroke"/></svg>
<div id="regs" class="regs"></div>
<h2>Scanner microservices <span class="muted" style="text-transform:none;letter-spacing:0">(each registers with both registries and renews its lease every 5 s)</span></h2><div id="scanners" class="scanners"></div>
<h2>Event log</h2><div id="log" class="log"></div>
<h2>Presentation scenarios</h2><div class="guide muted">
<div><b>Failover:</b> Take down Registry A. The extension switches to B within about 3 s; scanning keeps working.</div>
<div><b>Recovery:</b> Restore A. The extension returns to it within 30 s; scanners re-register by themselves.</div>
<div><b>Clean removal:</b> Stop a scanner. It deregisters at once: a <i>deregistered</i> event, gone from the sidebar.</div>
<div><b>Crash:</b> Crash a scanner. No goodbye: registries drop it when its 15 s lease lapses (<i>expired</i> event).</div>
<div><b>Dynamic add:</b> Start it again. It registers and appears immediately (<i>registered</i> event).</div>
<div><b>Total outage:</b> Take down both registries. The sidebar keeps the last list, marked out of date.</div>
</div>
<script nonce="${n}">
const v=acquireVsCodeApi(),$=(id)=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;};
const btn=(text,cls,msg,disabled)=>{const b=el('button',cls,text);b.disabled=!!disabled;b.onclick=()=>v.postMessage(msg);return b;};
const ago=(t,now)=>t?Math.max(0,Math.round(now/1000-t))+' s ago':'';
$('token').onclick=()=>v.postMessage({type:'token'});$('forget').onclick=()=>v.postMessage({type:'forget'});
window.addEventListener('message',({data:s})=>{
  const active=s.client.source==='stale'?null:(s.client.source==='primary'?'A':'B');
  const c=$('client');c.className='card client '+(active?'ok':'bad');c.replaceChildren(el('div','title','VS Code extension (service consumer)'),
    el('div','note',active?'Discovers scanners through Registry '+active+(s.client.live?' · live event stream':' · polling'):'No registry reachable: sidebar shows the last known list'));
  $('lA').setAttribute('class',active==='A'?'active':'');$('lB').setAttribute('class',active==='B'?'active':'');
  $('regs').replaceChildren(...s.registries.map(r=>{
    const card=el('div','card '+(r.status==='up'?'ok':'bad')+(active===r.label?' active':''));
    const pill=r.status==='up'?el('span','pill ok','Up'):r.status==='down'?el('span','pill bad','Down'):el('span','pill bad','Unreachable');
    card.append(el('div','row'),el('div','note',r.status==='up'?r.services.length+' scanner(s) registered'+(r.label==='A'?' · primary':' · backup'):r.status==='down'?'Rejecting all requests (taken down '+ago(r.since,s.now)+')':'No answer from '+r.url));
    card.firstChild.append(el('span','title','Registry '+r.label),pill);
    const b=el('div','buttons');b.append(r.status==='down'?btn('Restore','go',{type:'action',target:'registry',label:r.label,action:'up'}):btn('Take down','danger',{type:'action',target:'registry',label:r.label,action:'down'},r.status!=='up'));
    card.append(b);return card;}));
  $('scanners').replaceChildren(...(s.scanners.length?s.scanners.map(x=>{
    const cls={running:'ok',stopped:'warn',crashed:'bad',offline:'bad'}[x.state];
    const card=el('div','card '+cls),row=el('div','row');row.append(el('span','title',x.id.toUpperCase()+' · '+(x.tool||'test')),el('span','pill '+cls,x.state[0].toUpperCase()+x.state.slice(1)));
    const badges=el('div','badges');Object.entries(x.in).forEach(([k,on])=>{const b=el('span','badge '+(on===null?'':on?'on':'offb'),on===null?k+' ?':'in '+k);b.title=on===null?'Registry '+k+' is not answering':on?'Listed by Registry '+k:'Not listed by Registry '+k;badges.append(b);});
    const listed=Object.values(x.in).some(v=>v===true);
    let note=x.state==='crashed'?(listed?'Crashed '+ago(x.since,s.now)+': still listed until its lease lapses (≤15 s)':'Crashed: registries dropped it when its lease lapsed'):x.state==='stopped'?'Stopped '+ago(x.since,s.now)+': deregistered itself':x.state==='offline'?'Not reachable (deleted or restarting)':(listed?'Registered and renewing':'Starting: registering…');
    const b=el('div','buttons');
    if(x.state==='running'){b.append(btn('Stop','',{type:'action',target:'scanner',id:x.id,action:'stop'}),btn('Crash','danger',{type:'action',target:'scanner',id:x.id,action:'crash'}));}
    else if(x.state!=='offline'){b.append(btn('Start','go',{type:'action',target:'scanner',id:x.id,action:'start'}));}
    card.append(row,el('div','muted',x.name),badges,el('div','note',note),b);return card;}):[el('div','muted','No scanners seen yet.')]));
  $('log').replaceChildren(...s.log.map(e=>{const d=el('div',e.kind==='client'?'clientlog':e.kind),t=el('time','',new Date(e.t).toLocaleTimeString());d.append(t,document.createTextNode(e.text));return d;}));
});
</script></body></html>`;
}
