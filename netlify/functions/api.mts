import type { Config, Context } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import { and, eq, inArray, lt } from "drizzle-orm";
import { createHash, pbkdf2, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { db } from "../../db/index.js";
import { records, sessions } from "../../db/schema.js";

const pbkdf2Async = promisify(pbkdf2);

const TABLES = [
  "profiles", "courses", "groups", "enrollments", "lessons", "lesson_access",
  "schedule", "schedule_groups", "resources", "resource_groups", "progress",
] as const;
type Tbl = (typeof TABLES)[number];
type Row = Record<string, any> & { _k: number };

const COOKIE = "sp3d_sid";
const SESSION_DAYS = 30;
const MAX_FILE = 5.5 * 1024 * 1024; // межа тіла запиту функції — близько 6 МБ

const files = () => getStore({ name: "files", consistency: "strong" });

/* ---------- допоміжне ---------- */
const nowIso = (d = 0) => new Date(Date.now() + d * 864e5).toISOString();
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));
const ok = (d?: any) => Response.json({ data: d === undefined ? null : d, error: null });
const err = (m: string, status = 200) => Response.json({ data: null, error: { message: m } }, { status });
const strip = (r: Row) => { const { _k, ...o } = r; return o; };
const pub = (p: Record<string, any>) => { const o = { ...p }; delete o._k; delete o.ph; delete o.salt; delete o.alg; return o; };

async function hashPw(pw: string, salt: string, alg?: string) {
  if (alg !== "p2") return sha(salt + pw); // старий формат (SHA-256 із сіллю)
  return (await pbkdf2Async(pw, salt, 200000, 32, "sha256")).toString("hex");
}
async function cred(pw: string) { const salt = randomUUID(); return { salt, alg: "p2", ph: await hashPw(pw, salt, "p2") }; }
function sameHex(a: string, b: string) {
  const x = Buffer.from(a || ""), y = Buffer.from(b || "");
  return x.length === y.length && timingSafeEqual(x, y);
}

/* ---------- доступ до записів ---------- */
class Store {
  private cache = new Map<string, Row[]>();
  async tb(t: Tbl): Promise<Row[]> {
    let rows = this.cache.get(t);
    if (!rows) {
      const res = await db.select().from(records).where(eq(records.tbl, t));
      rows = res.map((r) => ({ ...(r.data as object), _k: r.pk }));
      this.cache.set(t, rows);
    }
    return rows;
  }
  async add(t: Tbl, o: Record<string, any>): Promise<Row> {
    const [r] = await db.insert(records).values({ tbl: t, data: o }).returning({ pk: records.pk });
    const row = { ...o, _k: r.pk };
    (await this.tb(t)).push(row);
    return row;
  }
  async save(r: Row) { await db.update(records).set({ data: strip(r) }).where(eq(records.pk, r._k)); }
  async remove(t: Tbl, rows: Row[]) {
    if (!rows.length) return;
    const ks = new Set(rows.map((r) => r._k));
    await db.delete(records).where(inArray(records.pk, [...ks]));
    this.cache.set(t, (await this.tb(t)).filter((r) => !ks.has(r._k)));
  }
}

const flt = (rows: Row[], f: any[]) =>
  rows.filter((r) => (f || []).every(([c, o, v]) => (o === "eq" ? r[c] == v : Array.isArray(v) && v.includes(r[c]))));

/* ---------- сесії ---------- */
function cookieToken(req: Request) {
  const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)"));
  return m ? m[1] : null;
}
async function currentUser(req: Request, S: Store): Promise<Row | null> {
  const tok = cookieToken(req);
  if (!tok) return null;
  const [s] = await db.select().from(sessions).where(eq(sessions.tokenHash, sha(tok)));
  if (!s || s.expiresAt.getTime() < Date.now()) return null;
  return (await S.tb("profiles")).find((p) => p.id == s.profileId) || null;
}
async function startSession(profileId: string) {
  const tok = randomBytes(32).toString("base64url");
  await db.delete(sessions).where(lt(sessions.expiresAt, new Date()));
  await db.insert(sessions).values({ tokenHash: sha(tok), profileId, expiresAt: new Date(Date.now() + SESSION_DAYS * 864e5) });
  return `${COOKIE}=${tok}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}
const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
const withCookie = (res: Response, c: string) => { res.headers.append("set-cookie", c); return res; };

/* ---------- що бачить користувач ---------- */
async function visible(S: Store, me: Row, t: Tbl): Promise<Row[]> {
  if (me.role === "admin") return S.tb(t);
  const id = me.id;
  const en = (await S.tb("enrollments")).filter((e) => e.student_id == id);
  const gs = en.map((e) => e.group_id), cs = en.map((e) => e.course_id);
  if (t === "profiles") return (await S.tb("profiles")).filter((p) => p.id == id);
  if (t === "enrollments") return en;
  if (me.status !== "active") return [];
  const courses = await S.tb("courses");
  const open = (cid: string) => (courses.find((c) => c.id == cid) || ({} as any)).is_open;
  switch (t) {
    case "courses": return courses.filter((c) => c.is_open && cs.includes(c.id));
    case "groups": return (await S.tb("groups")).filter((g) => gs.includes(g.id));
    case "lessons": {
      const acc = await S.tb("lesson_access");
      return (await S.tb("lessons")).filter((l) => cs.includes(l.course_id) && open(l.course_id) &&
        (l.open_all || acc.some((a) => a.lesson_id == l.id && (a.student_id == id || gs.includes(a.group_id)))));
    }
    case "schedule_groups": return (await S.tb("schedule_groups")).filter((x) => gs.includes(x.group_id));
    case "schedule": {
      const ids = (await S.tb("schedule_groups")).filter((x) => gs.includes(x.group_id)).map((x) => x.schedule_id);
      return (await S.tb("schedule")).filter((s) => ids.includes(s.id));
    }
    case "resources": {
      const rg = await S.tb("resource_groups");
      return (await S.tb("resources")).filter((r) => (!r.course_id || cs.includes(r.course_id)) &&
        (!rg.some((g) => g.resource_id == r.id) || rg.some((g) => g.resource_id == r.id && gs.includes(g.group_id))));
    }
    case "progress": return (await S.tb("progress")).filter((p) => p.student_id == id);
  }
  return [];
}

const LOGIN_RE = /^[a-z0-9._-]{3,30}$/;

/* ---------- основні дії (як раніше в браузері) ---------- */
async function action(req: Request, b: any): Promise<Response> {
  const S = new Store();
  const T = b.t as Tbl;
  if (b.t !== undefined && !TABLES.includes(T)) return err("Невідома таблиця");
  const me = await currentUser(req, S);
  const hasAdmin = async () => (await S.tb("profiles")).some((x) => x.role === "admin");

  if (b.a === "me") return ok({ user: me ? pub(me) : null, needsSetup: !(await hasAdmin()) });

  if (b.a === "logout") {
    const tok = cookieToken(req);
    if (tok) await db.delete(sessions).where(eq(sessions.tokenHash, sha(tok)));
    return withCookie(ok(), clearCookie);
  }

  if (b.a === "login") {
    const login = String(b.login || "").trim().toLowerCase();
    const p = (await S.tb("profiles")).find((x) => x.login == login);
    const h = p ? await hashPw(String(b.password || ""), p.salt, p.alg) : await hashPw(String(b.password || ""), "x", "p2");
    if (!p || !sameHex(p.ph, h)) return err("Невірний логін або пароль");
    if (p.status === "blocked") return err("Обліковий запис заблоковано.");
    if (p.alg !== "p2") { Object.assign(p, await cred(String(b.password))); await S.save(p); }
    return withCookie(ok({ ok: 1 }), await startSession(p.id));
  }

  if (b.a === "signup") return err("Самореєстрація недоступна: логін і пароль створює адміністратор");

  if (b.a === "setup") {
    if (await hasAdmin()) return err("Адміністратор уже існує");
    if (!LOGIN_RE.test(b.login || "")) return err("Логін: 3–30 символів a-z, 0-9, . _ -");
    if (String(b.password || "").length < 8) return err("Пароль адміністратора — щонайменше 8 символів");
    const p = await S.add("profiles", { id: randomUUID(), created_at: nowIso(), login: b.login, full_name: "Адміністратор", role: "admin", status: "active", ...(await cred(b.password)) });
    if (!(await S.tb("courses")).length) {
      for (let i = 1; i <= 10; i++) await S.add("courses", { id: randomUUID(), created_at: nowIso(), n: i, title: "Курс " + i, description: "", cover_path: null, is_open: false, archived: false });
    }
    return withCookie(ok({ ok: 1 }), await startSession(p.id));
  }

  if (!me) return err("Потрібен вхід", 401);
  const isA = me.role === "admin";

  if (b.a === "rpc") {
    if (b.fn === "touch") { me.last_seen = nowIso(); await S.save(me); return ok(); }
    const cs = (await S.tb("enrollments")).filter((x) => x.student_id == me.id).map((x) => x.course_id);
    const lessons = await S.tb("lessons");
    return ok([...new Set(cs)].map((c) => ({ course_id: c, total: lessons.filter((l) => l.course_id == c).length })));
  }

  if (b.a === "admin") {
    if (!isA) return err("Лише для адміністратора", 403);
    const profiles = await S.tb("profiles");
    if (b.action === "create") {
      const login = String(b.login || "").trim().toLowerCase();
      if (!LOGIN_RE.test(login)) return err("Логін: 3–30 символів a-z, 0-9, . _ -");
      if (String(b.password || "").length < 6) return err("Пароль щонайменше 6 символів");
      if (profiles.some((x) => x.login == login)) return err("Такий логін уже зайнятий");
      const p = await S.add("profiles", { id: randomUUID(), created_at: nowIso(), login, full_name: b.full_name || login, role: "student", status: "active", ...(await cred(b.password)) });
      return ok({ id: p.id });
    }
    const p = profiles.find((x) => x.id == b.id);
    if (!p) return err("Обліковий запис не знайдено");
    if (b.action === "reset") {
      if (String(b.password || "").length < 6) return err("Пароль щонайменше 6 символів");
      Object.assign(p, await cred(b.password)); await S.save(p);
      await db.delete(sessions).where(eq(sessions.profileId, p.id));
      return ok();
    }
    if (b.action === "status") {
      if (!["pending", "active", "paused", "blocked"].includes(b.status)) return err("Невідомий статус");
      p.status = b.status; await S.save(p); return ok();
    }
    if (b.action === "delete") {
      if (p.id == me.id) return err("Не можна видалити власний обліковий запис");
      await S.remove("profiles", [p]);
      await S.remove("enrollments", (await S.tb("enrollments")).filter((r) => r.student_id == p.id));
      await S.remove("progress", (await S.tb("progress")).filter((r) => r.student_id == p.id));
      await db.delete(sessions).where(eq(sessions.profileId, p.id));
      return ok();
    }
    return err("Невідома дія");
  }

  if (b.a === "select") {
    const r = flt(await visible(S, me, T), b.f);
    const x = (b.r ? r.slice(b.r[0], b.r[1] + 1) : r).map((row) => (T === "profiles" ? pub(row) : strip(row)));
    return ok(clone(x));
  }

  if (b.a === "insert") {
    if (!isA && T !== "progress") return err("Лише для адміністратора", 403);
    if (T === "profiles") return err("Учнів додають через розділ «Учні»");
    const out: any[] = [];
    for (const r of Array.isArray(b.d) ? b.d : [b.d]) {
      const o: Record<string, any> = { ...r };
      delete o._k;
      if (T === "progress") {
        o.student_id = isA ? o.student_id : me.id;
        if ((await S.tb("progress")).some((p) => p.student_id == o.student_id && p.lesson_id == o.lesson_id)) continue;
        if (!isA && !(await visible(S, me, "lessons")).some((l) => l.id == o.lesson_id)) continue;
        o.completed_at = nowIso();
      } else if (!["lesson_access", "schedule_groups", "resource_groups"].includes(T)) {
        o.id = randomUUID();
        if (T === "enrollments" || T === "resources") o.created_at = nowIso();
      }
      out.push(strip(await S.add(T, o)));
    }
    return ok(b.ret ? clone(out) : null);
  }

  if (!isA) return err("Лише для адміністратора", 403);

  if (b.a === "update") {
    if (T === "profiles") return err("Змініть дані учня в розділі «Учні»");
    const d = { ...(b.d || {}) }; delete d._k; delete d.id;
    for (const r of flt(await S.tb(T), b.f)) { Object.assign(r, d); await S.save(r); }
    return ok();
  }

  if (b.a === "delete") {
    if (T === "profiles") return err("Видаляйте учнів у розділі «Учні»");
    const g = flt(await S.tb(T), b.f), id = new Set(g.map((r) => r.id));
    const nt = async (t: Tbl, k: string) => S.remove(t, (await S.tb(t)).filter((r) => id.has(r[k])));
    await S.remove(T, g);
    if (T === "lessons") { await nt("lesson_access", "lesson_id"); await nt("progress", "lesson_id"); }
    if (T === "groups") { await nt("enrollments", "group_id"); await nt("schedule_groups", "group_id"); await nt("lesson_access", "group_id"); await nt("resource_groups", "group_id"); }
    if (T === "schedule") await nt("schedule_groups", "schedule_id");
    if (T === "resources") await nt("resource_groups", "resource_id");
    return ok();
  }

  return err("Невідома дія");
}

/* ---------- резервна копія ---------- */
async function exportAll() {
  const rows = await db.select().from(records);
  const out: Record<string, any[]> = {};
  TABLES.forEach((t) => (out[t] = []));
  rows.forEach((r) => { if (out[r.tbl]) out[r.tbl].push(r.data); });
  return out;
}

async function importAll(d: any) {
  if (!d || !Array.isArray(d.profiles) || !Array.isArray(d.courses)) throw new Error("Некоректний файл копії");
  if (!d.profiles.some((p: any) => p && p.role === "admin" && p.login && p.ph && p.salt)) throw new Error("У копії немає адміністратора");
  await db.transaction(async (tx) => {
    await tx.delete(records);
    await tx.delete(sessions);
    for (const t of TABLES) {
      const list = (Array.isArray(d[t]) ? d[t] : []).filter((x: any) => x && typeof x === "object");
      for (let i = 0; i < list.length; i += 500) {
        await tx.insert(records).values(list.slice(i, i + 500).map((o: any) => ({ tbl: t, data: o })));
      }
    }
  });
}

/* ---------- обробник запитів ---------- */
export default async (req: Request, _ctx: Context) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "");
  try {
    if (path === "/api" && req.method === "POST") {
      let b: any;
      try { b = await req.json(); } catch { return err("Некоректний запит", 400); }
      return await action(req, b || {});
    }

    if (path === "/api/file") {
      const key = url.searchParams.get("p") || "";
      if (!/^[\w.-]{1,200}$/.test(key)) return new Response("Bad request", { status: 400 });
      const S = new Store();
      const me = await currentUser(req, S);
      if (!me) return new Response("Потрібен вхід", { status: 401 });

      if (req.method === "GET") {
        const r = await files().getWithMetadata(key, { type: "arrayBuffer" });
        if (!r) return new Response("Not found", { status: 404 });
        const h = new Headers({
          "content-type": String(r.metadata?.type || "application/octet-stream"),
          "cache-control": "private, max-age=86400",
          "x-content-type-options": "nosniff",
        });
        const dl = url.searchParams.get("dl");
        if (dl) h.set("content-disposition", `attachment; filename="file"; filename*=UTF-8''${encodeURIComponent(dl)}`);
        return new Response(r.data, { headers: h });
      }
      if (req.method === "PUT") {
        if (me.role !== "admin") return new Response("Лише для адміністратора", { status: 403 });
        const buf = await req.arrayBuffer();
        if (buf.byteLength > MAX_FILE) return new Response("Файл завеликий", { status: 413 });
        await files().set(key, buf, { metadata: { type: req.headers.get("content-type") || "application/octet-stream" } });
        return Response.json({ ok: 1 });
      }
      return new Response("Method not allowed", { status: 405 });
    }

    if (path === "/api/export" && req.method === "GET") {
      const S = new Store();
      const me = await currentUser(req, S);
      if (!me || me.role !== "admin") return err("Лише для адміністратора", 403);
      return new Response(JSON.stringify(await exportAll()), {
        headers: { "content-type": "application/json", "content-disposition": 'attachment; filename="3dspace-backup.json"' },
      });
    }

    if (path === "/api/import" && req.method === "POST") {
      const S = new Store();
      const me = await currentUser(req, S);
      const hasAdmin = (await S.tb("profiles")).some((x) => x.role === "admin");
      // Дозволено адміністратору або на першому запуску, поки адміністратора ще немає.
      if (hasAdmin && (!me || me.role !== "admin")) return err("Лише для адміністратора", 403);
      let d: any;
      try { d = await req.json(); } catch { return err("Некоректний файл копії", 400); }
      try { await importAll(d); } catch (e: any) { return err(e.message || "Не вдалося відновити"); }
      return withCookie(ok({ ok: 1 }), clearCookie);
    }

    return new Response("Not found", { status: 404 });
  } catch (e) {
    console.error(e);
    return err("Помилка сервера", 500);
  }
};

export const config: Config = { path: ["/api", "/api/*"] };
