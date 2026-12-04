import {
	App, DataAdapter, Modal, Notice, Plugin, PluginSettingTab, Setting, TAbstractFile, TFile, TFolder,
	ViewState, WorkspaceLeaf, setIcon,
} from "obsidian";

/* ------------------------------------------------------------------ crypto */
// File on disk:  %%DS2%%<base64( [2][flags] [iv:12] [AES-256-GCM ciphertext+tag] )>
// flags bit0 = payload was deflate-compressed before encryption (keeps files small).
// Keys: random 256-bit master key (MVK) wrapped with password using PBKDF2-SHA256 -> AES-GCM.

const MAGIC = "%%DS2%%";
const EXTS = new Set(["md", "canvas", "excalidraw"]);
const SIDE_VIEWS = new Set(["backlink", "outgoing-link", "outline", "file-properties", "localgraph"]);
const ITER_PW = 600_000;
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { ignoreBOM: true });
const MAGIC_BYTES = enc.encode(MAGIC);
const hasCS = typeof CompressionStream !== "undefined" && typeof DecompressionStream !== "undefined";

const rnd = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));
const ab = (u: Uint8Array): ArrayBuffer => {
	if (u.buffer instanceof ArrayBuffer && u.byteOffset === 0 && u.byteLength === u.buffer.byteLength) {
		return u.buffer;
	}
	const copy = new Uint8Array(new ArrayBuffer(u.byteLength));
	copy.set(u);
	return copy.buffer;
};
const b64e = (u: Uint8Array): string => {
	let s = "";
	for (let i = 0; i < u.length; i += 0x4000) {
		s += String.fromCharCode(...u.subarray(i, i + 0x4000));
	}
	return btoa(s);
};
const b64d = (s: string): Uint8Array => {
	const bin = atob(s);
	const u = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
	return u;
};
const hasMagic = (u: Uint8Array): boolean => {
	if (u.length < MAGIC_BYTES.length) return false;
	for (let i = 0; i < MAGIC_BYTES.length; i++) if (u[i] !== MAGIC_BYTES[i]) return false;
	return true;
};
const ext = (p: string): string => { const i = p.lastIndexOf("."); return i < 0 ? "" : p.slice(i + 1).toLowerCase(); };

interface Wrap { s: string; i: number; v: string; c: string }
interface LeafWithId extends WorkspaceLeaf { id?: string }
interface FileWithCache extends TFile { cache?: (v: null) => void }
interface SavableView { save?: () => Promise<void> | void }
interface AppWithInternalPlugins extends App {
	internalPlugins?: { plugins?: Record<string, { enabled?: boolean }> };
}

async function kdf(secret: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
	const base = await crypto.subtle.importKey("raw", ab(enc.encode(secret.normalize("NFKC"))), "PBKDF2", false, ["deriveKey"]);
	return crypto.subtle.deriveKey(
		{ name: "PBKDF2", hash: "SHA-256", salt: ab(salt), iterations },
		base,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}
async function wrapKey(mvk: Uint8Array, secret: string, iterations: number): Promise<Wrap> {
	const salt = rnd(16), iv = rnd(12), k = await kdf(secret, salt, iterations);
	const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: ab(iv) }, k, ab(mvk)));
	return { s: b64e(salt), i: iterations, v: b64e(iv), c: b64e(ct) };
}
async function unwrapKey(w: Wrap, secret: string): Promise<Uint8Array | null> {
	try {
		const k = await kdf(secret, b64d(w.s), w.i);
		return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: ab(b64d(w.v)) }, k, ab(b64d(w.c))));
	} catch { return null; }
}
const importMvk = (mvk: Uint8Array): Promise<CryptoKey> =>
	crypto.subtle.importKey("raw", ab(mvk), "AES-GCM", false, ["encrypt", "decrypt"]);

async function pipe(u: Uint8Array, ts: ReadableWritablePair<Uint8Array, BufferSource>): Promise<Uint8Array> {
	return new Uint8Array(await new Response(new Blob([ab(u)]).stream().pipeThrough(ts)).arrayBuffer());
}
async function encryptText(text: string, key: CryptoKey): Promise<string> {
	let data: Uint8Array = enc.encode(text), flags = 0;
	if (hasCS && data.length > 64) {
		const z = await pipe(data, new CompressionStream("deflate-raw"));
		if (z.length < data.length) { data = z; flags = 1; }
	}
	const head = new Uint8Array([2, flags]), iv = rnd(12);
	const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: ab(iv), additionalData: ab(head) }, key, ab(data)));
	const out = new Uint8Array(14 + ct.length);
	out.set(head, 0); out.set(iv, 2); out.set(ct, 14);
	return MAGIC + b64e(out);
}
async function decryptBytes(raw: Uint8Array, key: CryptoKey): Promise<string> {
	const buf = b64d(dec.decode(raw.subarray(MAGIC_BYTES.length)).trim());
	if (buf[0] !== 2) throw new Error("unsupported format");
	let data: Uint8Array = new Uint8Array(await crypto.subtle.decrypt(
		{ name: "AES-GCM", iv: ab(buf.subarray(2, 14)), additionalData: ab(buf.subarray(0, 2)) },
		key,
		ab(buf.subarray(14)),
	));
	if (buf[1] & 1) data = await pipe(data, new DecompressionStream("deflate-raw"));
	return dec.decode(data);
}

class LockedError extends Error {
	constructor(path: string) { super(`Datasafe: vault is locked (${path})`); this.name = "DatasafeLocked"; }
}

/* ---------------------------------------------------------------- settings */
interface Settings {
	pw?: Wrap;
	files: string[]; folders: string[]; protectAll: boolean;
	idleMin: number; lockOnBlur: boolean; promptOnStart: boolean; indexProtected: boolean;
}
const DEFAULTS: Settings = {
	files: [], folders: [], protectAll: false,
	idleMin: 0, lockOnBlur: false, promptOnStart: true, indexProtected: true,
};

/* ------------------------------------------------------------------ plugin */
export default class DatasafeLive extends Plugin {
	settings: Settings = { ...DEFAULTS };
	key: CryptoKey | null = null;
	private active = true;
	private raw!: {
		readBinary: DataAdapter["readBinary"];
		write: DataAdapter["write"];
	};
	private encPaths = new Set<string>();
	private stash = new Map<WorkspaceLeaf, ViewState>();
	private savedLeaves = new Map<string, ViewState>();
	private undo: (() => void)[] = [];
	private btn: HTMLElement | null = null;
	private ribbon: HTMLElement | null = null;
	private status!: HTMLElement;
	private obs: MutationObserver | null = null;
	private idleTimer = 0;
	private lastAct = 0;
	private lastNotice = 0;
	private unlockP: Promise<boolean> | null = null;
	private unlockModal: FormModal | null = null;
	private setupP: Promise<boolean> | null = null;

	async onload() {
		const loaded = (await this.loadData()) as (Partial<Settings> & { rec?: unknown }) | null;
		this.settings = Object.assign({}, DEFAULTS, loaded);
		if (loaded && "rec" in loaded) {
			delete (this.settings as Settings & { rec?: unknown }).rec;
			await this.saveSettings();
		}
		if (!crypto?.subtle) { new Notice("Datasafe Live: WebCrypto is not available on this device."); return; }
		this.installPatches();
		await this.loadSavedLayout();
		this.status = this.addStatusBarItem();
		this.status.addClass("mod-clickable");
		this.status.onclick = () => { void this.toggle(); };

		this.addCommand({ id: "toggle", name: "Lock / unlock", callback: () => { void this.toggle(); } });
		this.addCommand({ id: "lock", name: "Lock now", callback: () => { void this.lock(); } });
		this.addCommand({
			id: "protect-current",
			name: "Protect current file",
			callback: () => { const f = this.app.workspace.getActiveFile(); if (f) void this.protect(f); },
		});
		this.addCommand({
			id: "unprotect-current",
			name: "Unprotect current file",
			callback: () => { const f = this.app.workspace.getActiveFile(); if (f) void this.unprotect(f); },
		});
		this.addCommand({ id: "change-password", name: "Change password", callback: () => this.promptChange() });
		this.addCommand({ id: "decrypt-all", name: "Decrypt all files and remove protection", callback: () => this.confirmDecryptAll() });
		this.addSettingTab(new DSTab(this.app, this));

		this.registerEvent(this.app.workspace.on("file-menu", (menu, file) => {
			if (file instanceof TFolder) {
				if (file.isRoot()) return;
				const on = this.settings.folders.includes(file.path);
				if (!on && this.inScope(file.path + "/_")) return;
				menu.addItem(i => i.setTitle(on ? "Datasafe: unprotect folder" : "Datasafe: protect folder")
					.setIcon(on ? "lock-open" : "lock").onClick(() => { void (on ? this.unprotect(file) : this.protect(file)); }));
			} else if (file instanceof TFile && EXTS.has(file.extension.toLowerCase())) {
				const on = this.settings.files.includes(file.path);
				if (!on && this.inScope(file.path)) return;
				menu.addItem(i => i.setTitle(on ? "Datasafe: unprotect" : "Datasafe: protect")
					.setIcon(on ? "lock-open" : "lock").onClick(() => { void (on ? this.unprotect(file) : this.protect(file)); }));
			}
		}));
		this.registerEvent(this.app.vault.on("rename", (f, old) => this.onRename(f, old)));
		this.registerEvent(this.app.vault.on("delete", f => this.onDelete(f)));
		this.registerEvent(this.app.workspace.on("layout-change", () => this.mountButton()));
		this.registerEvent(this.app.workspace.on("file-open", f => {
			if (!f || this.key || !this.settings.pw || !this.isProtected(f.path)) return;
			const leaf = this.app.workspace.getMostRecentLeaf();
			if (leaf) void this.sweep([leaf]);
			void this.promptUnlock();
		}));
		const onAct = () => this.touch();
		this.registerDomEvent(document, "mousedown", onAct, { passive: true });
		this.registerDomEvent(document, "keydown", onAct, { passive: true });
		this.registerDomEvent(document, "wheel", onAct, { passive: true });
		this.registerDomEvent(document, "touchstart", onAct, { passive: true });
		this.registerDomEvent(window, "blur", () => { if (this.settings.lockOnBlur && this.key) void this.lock(); });

		this.app.workspace.onLayoutReady(() => {
			if (!this.mountButton()) this.ribbon = this.addRibbonIcon("lock", "Datasafe: lock / unlock", () => { void this.toggle(); });
			this.refreshUI();
			if (!this.settings.pw) return;
			void (async () => {
				await this.startupSweep();
				if (this.settings.promptOnStart && this.hasProtected()) await this.promptUnlock();
			})();
		});
	}

	onunload() {
		this.active = false;
		this.undo.forEach(u => u());
		this.key = null;
		window.clearTimeout(this.idleTimer);
		this.obs?.disconnect();
		this.btn?.remove(); this.ribbon?.remove();
	}

	async saveSettings() { await this.saveData(this.settings); }

	private keyFilePath(): string {
		return `${this.app.vault.configDir}/plugins/${this.manifest.id}/data.json`;
	}

	/* ------------------------------------------------------- adapter patches */
	private hot(p: string): boolean {
		return this.active && typeof p === "string" && EXTS.has(ext(p)) && !p.startsWith(this.app.vault.configDir + "/");
	}
	private inScope(p: string): boolean {
		const s = this.settings;
		return s.protectAll || s.files.includes(p) || s.folders.some(f => p.startsWith(f + "/"));
	}
	private mustEncrypt(p: string) { return this.inScope(p) || this.encPaths.has(p); }
	isProtected(p: string) { return EXTS.has(ext(p)) && this.mustEncrypt(p); }
	private hasProtected() { return this.settings.protectAll || this.settings.files.length > 0 || this.settings.folders.length > 0 || this.encPaths.size > 0; }

	private installPatches() {
		const ad = this.app.vault.adapter;
		this.raw = { readBinary: ad.readBinary.bind(ad), write: ad.write.bind(ad) };
		const patchMethod = <K extends "read" | "readBinary" | "write" | "append" | "process">(
			name: K,
			makeWrapper: (orig: DataAdapter[K]) => DataAdapter[K],
		) => {
			const orig = ad[name];
			if (typeof orig !== "function") return;
			const own = Object.prototype.hasOwnProperty.call(ad, name);
			const wrapper = makeWrapper(orig);
			ad[name] = wrapper;
			this.undo.push(() => {
				if (ad[name] === wrapper) {
					if (own) ad[name] = orig;
					else delete (ad as Partial<DataAdapter>)[name];
				}
			});
		};
		patchMethod("read", orig => (p) =>
			this.hot(p) ? this.readPlain(p) : orig.call(ad, p),
		);
		patchMethod("readBinary", orig => async (p) => {
			if (!this.hot(p)) return orig.call(ad, p);
			const buf = await orig.call(ad, p);
			const u = new Uint8Array(buf);
			if (!hasMagic(u)) { this.encPaths.delete(p); return buf; }
			this.encPaths.add(p);
			if (!this.settings.indexProtected) throw new Error("Datasafe: indexing of protected notes is off");
			const o = enc.encode(await this.decryptRaw(u, p));
			return o.buffer.slice(o.byteOffset, o.byteOffset + o.byteLength);
		});
		patchMethod("write", orig => (p, data, opts) =>
			this.hot(p) && typeof data === "string" ? this.writeText(p, data, opts) : orig.call(ad, p, data, opts),
		);
		patchMethod("append", orig => async (p, data, opts) => {
			if (!this.hot(p) || !this.mustEncrypt(p)) return orig.call(ad, p, data, opts);
			let cur = "";
			try { cur = await this.readPlain(p); } catch (e) { if (e instanceof LockedError) throw e; }
			await this.writeText(p, cur + data, opts);
		});
		patchMethod("process", orig => async (p, fn, opts) => {
			if (!this.hot(p)) return orig.call(ad, p, fn, opts);
			const cur = await this.readPlain(p);
			const next = fn(cur);
			if (next === cur) return cur;
			await this.writeText(p, next, opts);
			return next;
		});
	}

	private warnedNoKey = false;
	private async decryptRaw(u: Uint8Array, path: string): Promise<string> {
		if (!this.key && !this.settings.pw && !this.warnedNoKey) {
			this.warnedNoKey = true;
			new Notice(`Datasafe: encrypted files found but this vault has no key data (data.json of the plugin is missing). Do NOT create a new password: restore ${this.keyFilePath()} from a backup.`, 20000);
		}
		if (!this.key) throw new LockedError(path);
		try { return await decryptBytes(u, this.key); }
		catch { throw new Error(`Datasafe: cannot decrypt ${path} (corrupted file or different key)`); }
	}
	private async readPlain(path: string): Promise<string> {
		const u = new Uint8Array(await this.raw.readBinary(path));
		if (!hasMagic(u)) { this.encPaths.delete(path); return dec.decode(u); }
		this.encPaths.add(path);
		return this.decryptRaw(u, path);
	}
	private async writeText(path: string, data: string, opts?: Parameters<DataAdapter["write"]>[2]): Promise<void> {
		if (!this.mustEncrypt(path)) return this.raw.write(path, data, opts);
		if (!this.key) {
			if (Date.now() - this.lastNotice > 5000) { this.lastNotice = Date.now(); new Notice("Datasafe: vault is locked, changes to protected files were not saved."); }
			throw new LockedError(path);
		}
		const out = await encryptText(data, this.key);
		if (await decryptBytes(enc.encode(out), this.key) !== data) throw new Error("Datasafe: self-check failed, file not saved");
		this.encPaths.add(path);
		return this.raw.write(path, out, opts);
	}

	/* ------------------------------------------------------- protect actions */
	private filesUnder(t: TAbstractFile): TFile[] {
		if (t instanceof TFile) return EXTS.has(t.extension.toLowerCase()) ? [t] : [];
		return this.app.vault.getFiles().filter(f => EXTS.has(f.extension.toLowerCase()) && f.path.startsWith(t.path + "/"));
	}
	private async keepMtime(path: string) {
		const st = await this.app.vault.adapter.stat(path);
		return st ? { mtime: st.mtime, ctime: st.ctime } : undefined;
	}
	async encryptNow(path: string): Promise<boolean> {
		const u = new Uint8Array(await this.raw.readBinary(path));
		if (hasMagic(u)) { this.encPaths.add(path); return false; }
		const o = await this.keepMtime(path);
		await this.writeText(path, dec.decode(u), o);
		return true;
	}
	private async decryptNow(path: string): Promise<boolean> {
		const u = new Uint8Array(await this.raw.readBinary(path));
		this.encPaths.delete(path);
		if (!hasMagic(u)) return false;
		const text = await this.decryptRaw(u, path);
		const o = await this.keepMtime(path);
		await this.raw.write(path, text, o);
		return true;
	}

	async protect(t: TAbstractFile) {
		if (!(await this.ensureUnlocked())) return;
		const s = this.settings;
		if (t instanceof TFolder) {
			s.folders = s.folders.filter(f => !f.startsWith(t.path + "/"));
			s.files = s.files.filter(f => !f.startsWith(t.path + "/"));
			if (!s.folders.includes(t.path)) s.folders.push(t.path);
		} else if (!s.files.includes(t.path)) s.files.push(t.path);
		await this.saveSettings();
		let n = 0;
		for (const f of this.filesUnder(t)) { try { if (await this.encryptNow(f.path)) n++; } catch (e) { console.error(e); } }
		this.dropCaches();
		new Notice(`Datasafe: ${n} file(s) encrypted`);
		this.refreshUI();
	}
	async unprotect(t: TAbstractFile) {
		if (!(await this.ensureUnlocked())) return;
		const s = this.settings;
		if (t instanceof TFolder) {
			s.folders = s.folders.filter(f => f !== t.path && !f.startsWith(t.path + "/"));
			s.files = s.files.filter(f => !f.startsWith(t.path + "/"));
		} else s.files = s.files.filter(f => f !== t.path);
		await this.saveSettings();
		let n = 0;
		for (const f of this.filesUnder(t)) { try { if (!this.inScope(f.path) && await this.decryptNow(f.path)) n++; } catch (e) { console.error(e); } }
		this.dropCaches();
		new Notice(`Datasafe: ${n} file(s) decrypted`);
		this.refreshUI();
	}
	private confirmDecryptAll() {
		new FormModal(this.app, {
			title: "Decrypt all files", fields: [], ok: "Decrypt everything",
			hint: "Every encrypted note and canvas in this vault will be written back as plain text and protection will be removed. Use this before uninstalling the plugin.",
			run: async () => {
				if (!(await this.ensureUnlocked())) return "Unlock first";
				let n = 0;
				for (const f of this.app.vault.getFiles()) {
					if (!this.hot(f.path)) continue;
					try { if (await this.decryptNow(f.path)) n++; } catch (e) { console.error(e); }
				}
				Object.assign(this.settings, { files: [], folders: [], protectAll: false });
				await this.saveSettings(); this.dropCaches(); this.refreshUI();
				new Notice(`Datasafe: ${n} file(s) decrypted, protection removed`);
			},
		}).open();
	}

	private onRename(f: TAbstractFile, old: string) {
		const s = this.settings, fix = (p: string) => p === old ? f.path : p.startsWith(old + "/") ? f.path + p.slice(old.length) : p;
		const nf = s.files.map(fix), nd = s.folders.map(fix);
		if (nf.join("\n") !== s.files.join("\n") || nd.join("\n") !== s.folders.join("\n")) { s.files = nf; s.folders = nd; void this.saveSettings(); }
		const moved = [...this.encPaths].filter(p => p === old || p.startsWith(old + "/"));
		moved.forEach(p => { this.encPaths.delete(p); this.encPaths.add(fix(p)); });
	}
	private onDelete(f: TAbstractFile) {
		const s = this.settings, gone = (p: string) => p === f.path || p.startsWith(f.path + "/");
		if (s.files.some(gone) || s.folders.some(gone)) { s.files = s.files.filter(p => !gone(p)); s.folders = s.folders.filter(p => !gone(p)); void this.saveSettings(); }
		[...this.encPaths].filter(gone).forEach(p => this.encPaths.delete(p));
	}

	/* ------------------------------------------------------------ lock state */
	private dropCaches() {
		for (const f of this.app.vault.getFiles()) {
			if (!this.isProtected(f.path)) continue;
			const fc = f as FileWithCache;
			if (typeof fc.cache === "function") fc.cache(null);
		}
	}
	private protectedLeaves(): WorkspaceLeaf[] {
		const out: WorkspaceLeaf[] = [];
		this.app.workspace.iterateAllLeaves(l => {
			const st = l.getViewState();
			const p = (st.state as Record<string, unknown> | undefined)?.file;
			if (typeof p === "string" && !SIDE_VIEWS.has(st.type) && this.isProtected(p)) out.push(l);
		});
		return out;
	}
	private async sweep(leaves: WorkspaceLeaf[]) {
		for (const l of leaves) {
			if (this.stash.has(l)) continue;
			this.stash.set(l, l.getViewState());
			await l.setViewState({ type: "empty" });
		}
	}
	/** Remember which tab showed which file in the last session (Obsidian forgets it when a tab fails to load). */
	private async loadSavedLayout() {
		try {
			const txt = await this.app.vault.adapter.read(`${this.app.vault.configDir}/workspace.json`);
			const walk = (n: unknown) => {
				if (!n || typeof n !== "object") return;
				const obj = n as Record<string, unknown>;
				if (obj.type === "leaf" && typeof obj.id === "string" && obj.state && typeof obj.state === "object") {
					this.savedLeaves.set(obj.id, obj.state as ViewState);
				}
				for (const k of Object.keys(obj)) walk(obj[k]);
			};
			walk(JSON.parse(txt) as unknown);
		} catch { /* no saved layout */ }
	}
	/** Cold start while locked: close tabs of protected files, remember them for the unlock. */
	private async startupSweep() {
		if (this.key) return;
		const todo: { l: WorkspaceLeaf; st: ViewState; p: string }[] = [];
		this.app.workspace.iterateAllLeaves(l => {
			let st = l.getViewState();
			const leafId = (l as LeafWithId).id;
			if (st.type === "empty" && leafId) st = this.savedLeaves.get(leafId) ?? st;
			const p = (st.state as Record<string, unknown> | undefined)?.file;
			if (typeof p === "string" && !SIDE_VIEWS.has(st.type) && EXTS.has(ext(p))) todo.push({ l, st, p });
		});
		for (const { l, st, p } of todo) {
			if (!this.mustEncrypt(p)) {
				try { if (hasMagic(new Uint8Array(await this.raw.readBinary(p)))) this.encPaths.add(p); } catch { /* missing file */ }
			}
			if (this.mustEncrypt(p) && !this.stash.has(l)) {
				this.stash.set(l, st);
				if (l.getViewState().type !== "empty") await l.setViewState({ type: "empty" });
			}
		}
	}
	async lock() {
		if (!this.key) return;
		const leaves = this.protectedLeaves();
		for (const l of leaves) {
			try {
				const view = l.view as unknown as SavableView;
				if (typeof view.save === "function") await view.save();
			} catch (e) { console.error(e); }
		}
		for (const l of leaves) { this.stash.set(l, l.getViewState()); await l.setViewState({ type: "empty" }); }
		this.key = null;
		window.clearTimeout(this.idleTimer);
		this.dropCaches();
		this.refreshUI();
	}
	private async setKey(mvk: Uint8Array) {
		this.key = await importMvk(mvk);
		mvk.fill(0);
		this.unlockModal?.close();
		this.dropCaches();
		for (const [l, st] of this.stash) { try { if (l.view?.getViewType() === "empty") await l.setViewState(st); } catch { /* closed */ } }
		this.stash.clear();
		const mc = this.app.metadataCache;
		for (const f of this.app.vault.getMarkdownFiles()) if (this.isProtected(f.path) && !mc.getFileCache(f)) this.app.vault.trigger("modify", f);
		this.refreshUI();
		this.touch(true);
	}
	async toggle() { if (this.key) await this.lock(); else await this.ensureUnlocked(); }
	private touch(force = false) {
		if (!this.key || this.settings.idleMin <= 0) return;
		const now = Date.now();
		if (!force && now - this.lastAct < 3000) return;
		this.lastAct = now;
		window.clearTimeout(this.idleTimer);
		this.idleTimer = window.setTimeout(() => { void this.lock(); }, this.settings.idleMin * 60000);
	}

	/* -------------------------------------------------------------------- UI */
	private mountButton(): boolean {
		const leaf = this.app.workspace.getLeavesOfType("file-explorer")[0];
		const bar = leaf?.view.containerEl.querySelector(".nav-buttons-container");
		if (!(bar instanceof HTMLElement)) return false;
		if (!this.obs) {
			this.obs = new MutationObserver(() => this.mountButton());
			this.obs.observe(leaf.view.containerEl, { childList: true, subtree: true });
		}
		if (this.btn && bar.contains(this.btn)) return true;
		this.btn?.remove();
		const b = createDiv({ cls: "clickable-icon nav-action-button" });
		b.addEventListener("click", () => { void this.toggle(); });
		bar.prepend(b);
		this.btn = b;
		if (this.ribbon) { this.ribbon.remove(); this.ribbon = null; }
		this.refreshUI();
		return true;
	}
	refreshUI() {
		if (!this.status) return;
		const icon = this.key ? "lock-open" : "lock";
		const tip = this.key ? "Datasafe: unlocked (click to lock)" : "Datasafe: locked (click to unlock)";
		for (const el of [this.btn, this.status, this.ribbon]) {
			if (!el) continue;
			el.empty(); setIcon(el, icon); el.setAttribute("aria-label", tip);
		}
	}

	/* ----------------------------------------------------------- key prompts */
	async ensureUnlocked(): Promise<boolean> {
		if (this.key) return true;
		return this.settings.pw ? this.promptUnlock() : this.promptSetup();
	}
	promptUnlock(): Promise<boolean> {
		if (this.key) return Promise.resolve(true);
		if (this.unlockP) return this.unlockP;
		this.unlockP = new Promise<boolean>(res => {
			const done = () => { this.unlockP = null; this.unlockModal = null; res(!!this.key); };
			this.unlockModal = new FormModal(this.app, {
				title: "Unlock vault", fields: ["Password"], ok: "Unlock",
				run: async ([p]) => {
					const pw = this.settings.pw;
					if (!pw) return "No password set";
					const mvk = await unwrapKey(pw, p);
					if (!mvk) return "Wrong password";
					await this.setKey(mvk);
				},
				onDone: done,
			});
			this.unlockModal.open();
		});
		return this.unlockP;
	}
	promptSetup(): Promise<boolean> {
		if (this.setupP) return this.setupP;
		const p = new Promise<boolean>(res => new FormModal(this.app, {
			title: "Set master password", fields: ["Password (min 8)", "Repeat password"], ok: "Create",
			hint: `This password protects your notes. If you forget it, your notes cannot be recovered. Your key lives in ${this.keyFilePath()}: keep a backup copy of that file.` + (this.encPaths.size ? " WARNING: encrypted files already exist in this vault; a NEW password cannot open them. Restore the old data.json instead." : ""),
			run: async ([p1, p2]) => {
				if (this.settings.pw) return "A password is already set";
				if (p1.length < 8) return "Password must be at least 8 characters";
				if (p1 !== p2) return "Passwords do not match";
				const mvk = rnd(32);
				this.settings.pw = await wrapKey(mvk, p1, ITER_PW);
				await this.saveSettings();
				await this.setKey(mvk);
				if ((this.app as AppWithInternalPlugins).internalPlugins?.plugins?.["file-recovery"]?.enabled)
					new Notice("Tip: the core 'File recovery' plugin stores plain-text snapshots of your notes. Consider disabling it.", 12000);
			},
			onDone: res,
		}).open());
		this.setupP = p;
		void p.finally(() => { this.setupP = null; });
		return p;
	}
	promptChange() {
		new FormModal(this.app, {
			title: "Change password", fields: ["Current password", "New password (min 8)", "Repeat new password"], ok: "Change",
			run: async ([cur, p1, p2]) => {
				if (!this.settings.pw) return "No password set";
				if (p1.length < 8) return "Password must be at least 8 characters";
				if (p1 !== p2) return "Passwords do not match";
				const mvk = await unwrapKey(this.settings.pw, cur);
				if (!mvk) return "Wrong current password";
				this.settings.pw = await wrapKey(mvk, p1, ITER_PW);
				await this.saveSettings();
				new Notice("Password changed");
			},
		}).open();
	}
}

/* ------------------------------------------------------------------- modals */
class FormModal extends Modal {
	private done = false;
	constructor(app: App, private o: {
		title: string; fields: string[]; ok: string; hint?: string;
		run: (v: string[]) => Promise<string | void>;
		onDone?: (ok: boolean) => void;
	}) { super(app); }
	onOpen() {
		const { contentEl } = this;
		contentEl.addClass("ds-modal");
		this.setTitle(this.o.title);
		if (this.o.hint) contentEl.createEl("p", { text: this.o.hint });
		const inputs = this.o.fields.map(f => contentEl.createEl("input", { type: "password", placeholder: f }));
		const msg = contentEl.createDiv({ cls: "ds-msg" });
		const btn = contentEl.createEl("button", { text: this.o.ok, cls: "mod-cta" });
		const go = async () => {
			btn.disabled = true; msg.setText("…");
			let r: string | void;
			try { r = await this.o.run(inputs.map(i => i.value)); }
			catch (e: unknown) { r = e instanceof Error ? e.message : String(e); }
			if (r) { msg.setText(r); btn.disabled = false; } else { this.done = true; this.close(); }
		};
		btn.onclick = () => { void go(); };
		inputs.forEach(i => i.addEventListener("keydown", e => { if (e.key === "Enter") void go(); }));
		inputs[0]?.focus();
	}
	onClose() { this.contentEl.empty(); this.o.onDone?.(this.done); }
}

class DSTab extends PluginSettingTab {
	constructor(app: App, private p: DatasafeLive) { super(app, p); }
	display() {
		const { containerEl: el } = this, s = this.p.settings;
		el.empty();
		const save = () => this.p.saveSettings();
		new Setting(el).setName("Status").setDesc(this.p.key ? "Unlocked" : s.pw ? "Locked" : "Not set up")
			.addButton(b => b.setButtonText(this.p.key ? "Lock" : "Unlock").onClick(() => {
				void (async () => { await this.p.toggle(); this.display(); })();
			}));
		new Setting(el).setName("Protect entire vault").setDesc("Encrypt every note and canvas. Otherwise use right-click → Datasafe: protect on files and folders.")
			.addToggle(t => t.setValue(s.protectAll).onChange(v => {
				void (async () => {
					if (v && !(await this.p.ensureUnlocked())) { t.setValue(false); return; }
					s.protectAll = v; await save();
					if (v) {
						let n = 0;
						for (const f of this.app.vault.getFiles()) {
							if (EXTS.has(f.extension.toLowerCase())) {
								try { if (await this.p.encryptNow(f.path)) n++; } catch (e) { console.error(e); }
							}
						}
						new Notice(`Datasafe: ${n} file(s) encrypted`);
					} else new Notice("Files stay encrypted until you unprotect them or run 'Decrypt all files'.");
				})();
			}));
		new Setting(el).setName("Protected items").setHeading();
		const items = [...s.folders.map(p => ({ p, d: true })), ...s.files.map(p => ({ p, d: false }))];
		if (!items.length) el.createEl("p", { text: "Nothing yet.", cls: "setting-item-description" });
		for (const it of items) {
			new Setting(el).setName((it.d ? "📁 " : "") + it.p).addButton(b => b.setButtonText("Unprotect").onClick(() => {
				void (async () => {
					const t = this.app.vault.getAbstractFileByPath(it.p);
					if (t) await this.p.unprotect(t);
					this.display();
				})();
			}));
		}
		new Setting(el).setName("Auto-lock").setHeading();
		new Setting(el).setName("Lock after idle minutes").setDesc("0 = never").addText(t => t.setValue(String(s.idleMin)).onChange(v => {
			s.idleMin = Math.max(0, Number(v) || 0); void save();
		}));
		new Setting(el).setName("Lock when the window loses focus").addToggle(t => t.setValue(s.lockOnBlur).onChange(v => {
			s.lockOnBlur = v; void save();
		}));
		new Setting(el).setName("Ask for the password on startup").addToggle(t => t.setValue(s.promptOnStart).onChange(v => {
			s.promptOnStart = v; void save();
		}));
		new Setting(el).setName("Index protected notes").setDesc("Lets links, tags, backlinks and headings of protected notes work. Their metadata is then kept in Obsidian's local cache (outside the vault). Reload the app after changing.")
			.addToggle(t => t.setValue(s.indexProtected).onChange(v => {
				s.indexProtected = v; void save();
			}));
		new Setting(el).setName("Password").setHeading();
		new Setting(el).setName("Change password").addButton(b => b.setButtonText("Change").onClick(() => this.p.promptChange()));
	}
}
