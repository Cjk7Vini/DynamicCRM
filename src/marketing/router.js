// src/marketing/router.js
// GEISOLEERDE marketing-module. Leeft volledig los van het churn-dashboard.
//  - Data: uitsluitend schema `marketing.*` in Neon.
//  - Routes: /marketing (shell) en /api/mkt/*  (nergens anders).
//  - Auth: eigen sessie-namespace req.session.mkt (botst niet met de DHC-login).
//  - Adminbeheer van workspaces/licenties: afgeschermd met de bestaande DHC-admin.
// Deze module raakt GEEN bestaande tabellen of endpoints aan.

import express from 'express';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcrypt';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import { withReadConnection, withWriteConnection } from '../db.js';

// Cloudinary-config uit environment (staat in Render, niet in de code).
function cloudinaryConfig() {
  const cloudName = process.env.CLOUDINARY_CLOUD_NAME;
  const apiKey = process.env.CLOUDINARY_API_KEY;
  const apiSecret = process.env.CLOUDINARY_API_SECRET;
  if (cloudName && apiKey && apiSecret) return { cloudName, apiKey, apiSecret };
  return null;
}
// Cloudinary-handtekening: sha1 van gesorteerde params + secret.
function cloudinarySign(params, apiSecret) {
  const toSign = Object.keys(params).sort().map((k) => `${k}=${params[k]}`).join('&');
  return crypto.createHash('sha1').update(toSign + apiSecret).digest('hex');
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const router = express.Router();

// Versleuteling voor gevoelige tokens (AES-256-GCM). Sleutel uit env MKT_SECRET_KEY.
// Zonder sleutel wordt in leesbare vorm opgeslagen (met 'raw:' prefix) als terugval.
function mktKey() {
  const s = process.env.MKT_SECRET_KEY;
  if (!s) return null;
  return crypto.createHash('sha256').update(String(s)).digest(); // 32 bytes
}
function encryptSecret(plain) {
  if (plain == null || plain === '') return null;
  const key = mktKey();
  if (!key) return 'raw:' + String(plain);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return 'enc:v1:' + iv.toString('base64') + ':' + tag.toString('base64') + ':' + ct.toString('base64');
}
function decryptSecret(stored) {
  if (stored == null) return null;
  if (stored.startsWith('raw:')) return stored.slice(4);
  if (!stored.startsWith('enc:v1:')) return null;
  const key = mktKey();
  if (!key) return null;
  try {
    const [, , ivb, tagb, ctb] = stored.split(':');
    const iv = Buffer.from(ivb, 'base64'), tag = Buffer.from(tagb, 'base64'), ct = Buffer.from(ctb, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
  } catch (_) { return null; }
}
// Toon een token nooit volledig terug: alleen of het is ingesteld + laatste 4 tekens.
function maskSecret(stored) {
  const v = decryptSecret(stored);
  if (!v) return { set: false, hint: '' };
  const tail = v.length > 4 ? v.slice(-4) : v;
  return { set: true, hint: '••••' + tail };
}

const SALT_ROUNDS = 12;
const VALID_LICENSE = ['trial', '1m', '3m', '6m', '12m', '24m', 'unlimited'];
const VALID_MODULES = ['planner', 'reporting', 'publishing', 'assets', 'tasks', 'billing', 'integrations'];

function maandenVoorLicentie(t) {
  return ({ '1m': 1, '3m': 3, '6m': 6, '12m': 12, '24m': 24 })[t] || 0;
}
function licentieEinddatum(type) {
  if (!type || type === 'unlimited' || type === 'trial') {
    // trial = 14 dagen; unlimited = geen einddatum
    if (type === 'trial') {
      const d = new Date(); d.setDate(d.getDate() + 14); return d;
    }
    return null;
  }
  const d = new Date(); d.setMonth(d.getMonth() + maandenVoorLicentie(type)); return d;
}
function slugify(s) {
  const base = String(s || '').toLowerCase()
    .normalize('NFKD').replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '').slice(0, 50);
  return base || ('ws-' + Date.now());
}

// ---- guards ------------------------------------------------------------
// Beheer vanuit create-user: alleen de superadmin, plus admins met toegang tot
// create-user (public.users.create_user_access, migratie 029). Zelfde regel als in
// server.js. Zonder migratie: alleen de superadmin. Terugval: CREATE_USER_ALL_ADMINS=1.
async function requireDhcAdmin(req, res, next) {
  if (!req.session || req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
  if (isMktSuperadmin(req) || process.env.CREATE_USER_ALL_ADMINS === '1') return next();
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT create_user_access FROM public.users WHERE id=$1 AND role='admin' AND active=TRUE AND (banned IS NULL OR banned=FALSE)",
      [req.session.userId]
    )).rows[0]);
    if (r && r.create_user_access === true) return next();
  } catch (_) { /* kolom ontbreekt of infrafout: alleen de superadmin */ }
  return res.status(403).json({ error: 'Geen toegang tot create-user' });
}
// Zichtbare werkplekken voor admins (migratie 028). De superadmin ziet altijd alles en
// is de enige die de zichtbaarheid van andere admins mag instellen.
const MKT_SUPERADMIN_EMAIL = 'admin@dynamic-health-consultancy.nl';
function isMktSuperadmin(req) {
  return !!req.session && req.session.role === 'admin' &&
    String(req.session.email || '').toLowerCase() === MKT_SUPERADMIN_EMAIL;
}
// null = alle werkplekken; anders de lijst met toegestane werkplek-id's.
async function adminScope(req) {
  if (isMktSuperadmin(req)) return null;
  return platformScope({ userId: req.session.userId, email: req.session.email });
}
// create-user: werkplek (:id) moet zichtbaar zijn voor deze admin.
async function adminWsGuard(req, res, next) {
  try {
    const scope = await adminScope(req);
    if (scope && !scope.includes(Number(req.params.id))) return res.status(403).json({ error: 'Geen toegang tot deze workspace' });
    return next();
  } catch (e) { return res.status(500).json({ error: 'Toegang kon niet worden gecontroleerd' }); }
}
// create-user: account (:id) moet in een zichtbare werkplek zitten.
async function adminAccGuard(req, res, next) {
  try {
    const scope = await adminScope(req);
    if (!scope) return next();
    const acc = await withReadConnection(async (c) => (await c.query('SELECT workspace_id FROM marketing.accounts WHERE id=$1', [req.params.id])).rows[0]);
    if (!acc || !scope.includes(Number(acc.workspace_id))) return res.status(403).json({ error: 'Geen toegang tot dit account' });
    return next();
  } catch (e) { return res.status(500).json({ error: 'Toegang kon niet worden gecontroleerd' }); }
}
// create-user: alleen admins die alle werkplekken zien (bijv. een werkplek aanmaken).
async function adminAllGuard(req, res, next) {
  try {
    const scope = await adminScope(req);
    if (scope) return res.status(403).json({ error: 'Alleen een admin met toegang tot alle workspaces' });
    return next();
  } catch (e) { return res.status(500).json({ error: 'Toegang kon niet worden gecontroleerd' }); }
}

// Ingelogd op de marketing-module (account OF platform-admin, workspace optioneel).
// Gebruikt door /me zodat een platform-admin zonder gekozen workspace de kiezer kan zien.
function requireMktSession(req, res, next) {
  const m = req.session && req.session.mkt;
  if (m && (m.accountId || m.platformAdmin)) return next();
  return res.status(401).json({ error: 'Niet ingelogd' });
}
// Mag in een workspace werken: gewoon account, of platform-admin MET gekozen workspace.
// Hercontroleert bij elke aanvraag of het account/de workspace nog actief is, zodat een
// ingetrokken trial direct wordt afgesloten (niet pas als de sessie verloopt).
// Fail-open bij een infrafout (geen onterechte uitsluiting), fail-closed bij een echte blokkade.
async function requireMkt(req, res, next) {
  const m = req.session && req.session.mkt;
  if (!m) return res.status(401).json({ error: 'Niet ingelogd' });
  if (m.platformAdmin) {
    if (!m.workspaceId) return res.status(401).json({ error: 'Niet ingelogd' });
    // Mag deze platform-admin (nog) in deze workspace? (migratie 028)
    try {
      const scope = await platformScope(m);
      if (scope && !scope.includes(Number(m.workspaceId))) {
        m.workspaceId = null;
        return req.session.save(() => res.status(403).json({ error: 'Geen toegang tot deze workspace' }));
      }
    } catch (_) { /* infrafout: doorlaten, net als bij gewone accounts */ }
    touchPlatformSeen(m);
    return next();
  }
  if (!m.accountId) return res.status(401).json({ error: 'Niet ingelogd' });
  try {
    const row = await withReadConnection(async (c) => (await c.query(
      `SELECT a.active AS a_active, a.banned AS a_banned, w.active AS w_active, w.license_end
         FROM marketing.accounts a JOIN marketing.workspaces w ON w.id = a.workspace_id
        WHERE a.id = $1`, [m.accountId]
    )).rows[0]);
    if (row) {
      const blocked = row.a_active === false || row.a_banned === true || row.w_active === false ||
        (row.license_end && new Date(row.license_end) < new Date());
      if (blocked) { delete req.session.mkt; return res.status(403).json({ error: 'Toegang ingetrokken' }); }
    }
  } catch (_) { /* infrafout: doorlaten zodat legitieme gebruikers niet worden uitgesloten */ }
  touchMktSeen(m.accountId);
  return next();
}
// Inloggedrag van marketing-accounts (migratie 027), net als bij de dashboard-gebruikers.
// "Laatst actief" hooguit 1x per minuut per account bijwerken, niet-blokkerend.
const _mktSeen = new Map();
function touchMktSeen(accountId) {
  if (!accountId) return;
  const now = Date.now();
  if (now - (_mktSeen.get(accountId) || 0) < 60 * 1000) return;
  _mktSeen.set(accountId, now);
  withWriteConnection(async (c) => c.query('UPDATE marketing.accounts SET last_seen_at=now() WHERE id=$1', [accountId])).catch(() => {});
}
// Een login vastleggen: laatst ingelogd + laatst actief, en een regel in het logboek.
// Zonder migratie 027 wordt (zoals voorheen) alleen last_login_at bijgewerkt.
async function recordMktLogin(accountId, workspaceId) {
  try {
    await withWriteConnection(async (c) => c.query('UPDATE marketing.accounts SET last_login_at=now(), last_seen_at=now() WHERE id=$1', [accountId]));
  } catch (_) {
    await withWriteConnection(async (c) => c.query('UPDATE marketing.accounts SET last_login_at=now() WHERE id=$1', [accountId]));
  }
  try {
    await withWriteConnection(async (c) => c.query('INSERT INTO marketing.login_events (account_id, workspace_id) VALUES ($1,$2)', [accountId, workspaceId]));
  } catch (_) { /* logboek nog niet aanwezig (migratie 027) */ }
  _mktSeen.set(accountId, Date.now());
}
// Platform-admins (dashboard-admins die in de workspace inloggen). Migratie 028:
// public.users.mkt_workspace_ids bepaalt welke workspaces iemand mag zien.
// NULL = alle workspaces (zoals voorheen). Lege lijst = geen enkele.
// Geeft null (alles) of een lijst met workspace-id's terug.
async function platformScope(m) {
  if (String((m && m.email) || '').toLowerCase() === MKT_SUPERADMIN_EMAIL) return null; // superadmin ziet altijd alles
  try {
    const byId = !!m.userId;
    const r = await withReadConnection(async (c) => (await c.query(
      `SELECT mkt_workspace_ids FROM public.users
        WHERE ${byId ? 'id=$1' : 'lower(email)=lower($1)'} AND role='admin'
          AND active=TRUE AND (banned IS NULL OR banned=FALSE)`, [byId ? m.userId : m.email]
    )).rows[0]);
    if (!r) return []; // geen actieve admin meer: geen workspaces
    return r.mkt_workspace_ids == null ? null : r.mkt_workspace_ids.map(Number);
  } catch (e) {
    if (e && e.code === '42703') return null; // kolom bestaat nog niet (migratie 028 niet gedraaid)
    throw e;
  }
}
// Login en activiteit van een platform-admin vastleggen op de eigen gebruiker
// (public.users), net als een dashboard-login. Niet-blokkerend.
function recordPlatformLogin(userId) {
  withWriteConnection(async (c) => {
    await c.query('UPDATE public.users SET last_login_at=NOW(), last_seen_at=NOW() WHERE id=$1', [userId]);
    await c.query('INSERT INTO login_events (user_id) VALUES ($1)', [userId]);
  }).catch(() => {});
  _mktSeen.set('u' + userId, Date.now());
}
function touchPlatformSeen(m) {
  const key = m.userId ? 'u' + m.userId : 'e' + String(m.email || '').toLowerCase();
  const now = Date.now();
  if (now - (_mktSeen.get(key) || 0) < 60 * 1000) return;
  _mktSeen.set(key, now);
  withWriteConnection(async (c) => c.query(
    m.userId ? 'UPDATE public.users SET last_seen_at=NOW() WHERE id=$1'
             : "UPDATE public.users SET last_seen_at=NOW() WHERE lower(email)=lower($1) AND role='admin'",
    [m.userId || m.email])).catch(() => {});
}
function requireMktPlatform(req, res, next) {
  if (req.session && req.session.mkt && req.session.mkt.platformAdmin) return next();
  return res.status(403).json({ error: 'Alleen platform-admin' });
}

// ---- shell (statische marketing-werkplekpagina) ------------------------
// De omgeving heet workspace.html; /marketing en /workspace zijn aliassen.
router.get(['/marketing', '/workspace', '/workspace.html'], (req, res) => {
  res.sendFile(path.join(__dirname, '..', '..', 'public', 'workspace.html'));
});

// =======================================================================
// ADMIN (DHC-admin): workspaces + licenties beheren
// =======================================================================

// Lijst van alle marketing-workspaces met licentie + aantal accounts.
router.get('/api/mkt/admin/workspaces', requireDhcAdmin, async (req, res) => {
  try {
    const scope = await adminScope(req); // null = alle (migratie 028)
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT w.*,
              (SELECT COUNT(*) FROM marketing.accounts a WHERE a.workspace_id = w.id) AS accounts,
              (SELECT email FROM marketing.accounts a WHERE a.workspace_id = w.id AND a.role='owner' ORDER BY a.id ASC LIMIT 1) AS owner_email
         FROM marketing.workspaces w
        WHERE $1::int[] IS NULL OR w.id = ANY($1::int[])
        ORDER BY w.created_at DESC`, [scope]
    )).rows);
    res.json({ success: true, workspaces: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Nieuwe workspace + eigenaar-account + licentie aanmaken.
router.post('/api/mkt/admin/workspaces', requireDhcAdmin, adminAllGuard, async (req, res) => {
  try {
    const { name, ownerEmail, ownerName, ownerPassword,
            licenseType, maxSeats, maxClients, modules } = req.body || {};
    if (!name || !ownerEmail || !ownerPassword) {
      return res.status(400).json({ error: 'Naam, eigenaar e-mail en wachtwoord zijn verplicht' });
    }
    if (ownerPassword.length < 8 || !/[A-Z]/.test(ownerPassword) || !/[a-z]/.test(ownerPassword) || !/[0-9]/.test(ownerPassword)) {
      return res.status(400).json({ error: 'Wachtwoord: min. 8 tekens, hoofd- en kleine letter en een cijfer' });
    }
    const type = VALID_LICENSE.includes(licenseType) ? licenseType : 'trial';
    const mods = Array.isArray(modules) ? modules.filter(m => VALID_MODULES.includes(m)) : ['planner', 'reporting'];
    const seats = Math.max(1, parseInt(maxSeats, 10) || 3);
    const clients = Math.max(1, parseInt(maxClients, 10) || 5);
    const storageMb = Math.max(256, parseInt(req.body && req.body.storageMb, 10) || DEFAULT_STORAGE_MB);
    const email = String(ownerEmail).toLowerCase().trim();

    const dup = await withReadConnection(async (c) =>
      (await c.query('SELECT 1 FROM marketing.accounts WHERE email=$1', [email])).rows[0]);
    if (dup) return res.status(400).json({ error: 'Dit e-mailadres bestaat al binnen marketing' });

    const licenseEnd = licentieEinddatum(type);
    const hash = await bcrypt.hash(ownerPassword, SALT_ROUNDS);

    // Unieke slug bepalen.
    let slug = slugify(name);
    const exists = await withReadConnection(async (c) =>
      (await c.query('SELECT 1 FROM marketing.workspaces WHERE slug=$1', [slug])).rows[0]);
    if (exists) slug = `${slug}-${Date.now().toString(36)}`;

    const result = await withWriteConnection(async (c) => {
      const ws = (await c.query(
        `INSERT INTO marketing.workspaces (name, slug, license_type, license_end, max_seats, max_clients, modules)
         VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [name, slug, type, licenseEnd, seats, clients, mods]
      )).rows[0];
      const acc = (await c.query(
        `INSERT INTO marketing.accounts (workspace_id, email, password_hash, full_name, role)
         VALUES ($1,$2,$3,$4,'owner') RETURNING id, email, role`,
        [ws.id, email, hash, ownerName || null]
      )).rows[0];
      await c.query(
        `INSERT INTO marketing.license_events (workspace_id, actie, details)
         VALUES ($1,'aangemaakt',$2)`,
        [ws.id, JSON.stringify({ license_type: type, max_seats: seats, max_clients: clients, modules: mods })]
      );
      return { ws, acc };
    });

    // Opslagquota apart en best-effort zetten (breekt niet als kolom nog niet bestaat).
    try {
      await withWriteConnection(async (c) => c.query('UPDATE marketing.workspaces SET storage_quota_mb=$1 WHERE id=$2', [storageMb, result.ws.id]));
      result.ws.storage_quota_mb = storageMb;
    } catch (_) { /* kolom bestaat nog niet: standaard 10 GB blijft gelden */ }

    res.json({ success: true, workspace: result.ws, owner: result.acc, temp_password: ownerPassword });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Licentie van een workspace bijwerken.
router.patch('/api/mkt/admin/workspaces/:id/license', requireDhcAdmin, adminWsGuard, async (req, res) => {
  try {
    const { id } = req.params;
    const { licenseType, maxSeats, maxClients, modules, active } = req.body || {};
    const type = VALID_LICENSE.includes(licenseType) ? licenseType : null;
    const sets = [], vals = []; let i = 1;
    if (type) { sets.push(`license_type=$${i++}`); vals.push(type); sets.push(`license_end=$${i++}`); vals.push(licentieEinddatum(type)); }
    if (maxSeats != null) { sets.push(`max_seats=$${i++}`); vals.push(Math.max(1, parseInt(maxSeats, 10) || 1)); }
    if (maxClients != null) { sets.push(`max_clients=$${i++}`); vals.push(Math.max(1, parseInt(maxClients, 10) || 1)); }
    if (Array.isArray(modules)) { sets.push(`modules=$${i++}`); vals.push(modules.filter(m => VALID_MODULES.includes(m))); }
    if (typeof active === 'boolean') { sets.push(`active=$${i++}`); vals.push(active); }
    // Opslagquota apart en best-effort (breekt niet als de kolom nog niet bestaat).
    const storageMb = (req.body && req.body.storageMb != null) ? Math.max(256, parseInt(req.body.storageMb, 10) || DEFAULT_STORAGE_MB) : null;
    if (storageMb != null) {
      try { await withWriteConnection(async (c) => c.query('UPDATE marketing.workspaces SET storage_quota_mb=$1 WHERE id=$2', [storageMb, id])); } catch (_) { /* kolom nog niet aanwezig */ }
    }
    if (!sets.length) {
      if (storageMb != null) return res.json({ success: true, storageMb });
      return res.status(400).json({ error: 'Niets om bij te werken' });
    }
    vals.push(id);
    const row = await withWriteConnection(async (c) => {
      const r = (await c.query(`UPDATE marketing.workspaces SET ${sets.join(', ')} WHERE id=$${i} RETURNING *`, vals)).rows[0];
      if (r) await c.query(`INSERT INTO marketing.license_events (workspace_id, actie, details) VALUES ($1,'bijgewerkt',$2)`,
        [id, JSON.stringify(req.body || {})]);
      return r;
    });
    if (!row) return res.status(404).json({ error: 'Workspace niet gevonden' });
    res.json({ success: true, workspace: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- BEHEERDERSCONSOLE: detail, accounts, resets --------------------------
function validPassword(p) { return typeof p === 'string' && p.length >= 8 && /[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p); }
async function activeOwnerCount(client, workspaceId, exceptId) {
  return (await client.query(
    `SELECT COUNT(*)::int AS n FROM marketing.accounts
      WHERE workspace_id=$1 AND role='owner' AND active=true AND (banned IS NULL OR banned=false)
        ${exceptId ? 'AND id <> $2' : ''}`,
    exceptId ? [workspaceId, exceptId] : [workspaceId]
  )).rows[0].n;
}

// Detail van één workspace incl. accounts + aantal klanten.
router.get('/api/mkt/admin/workspaces/:id', requireDhcAdmin, adminWsGuard, async (req, res) => {
  try {
    const data = await withReadConnection(async (c) => {
      const ws = (await c.query('SELECT * FROM marketing.workspaces WHERE id=$1', [req.params.id])).rows[0];
      if (!ws) return null;
      const accounts = (await c.query(
        `SELECT a.id, a.email, a.full_name, a.role, a.active, a.banned, a.last_login_at, a.created_at,
                a.client_id, cl.name AS client_name
           FROM marketing.accounts a
           LEFT JOIN marketing.clients cl ON cl.id = a.client_id
          WHERE a.workspace_id=$1 ORDER BY (a.role='owner') DESC, a.created_at ASC`, [req.params.id]
      )).rows;
      const clients = (await c.query('SELECT COUNT(*)::int AS n FROM marketing.clients WHERE workspace_id=$1', [req.params.id])).rows[0].n;
      return { ws, accounts, clients };
    });
    if (!data) return res.status(404).json({ error: 'Workspace niet gevonden' });
    // Inloggedrag (migratie 027), net als bij de dashboard-gebruikers: laatst actief,
    // nu online (geldige sessie) en logins deze maand. Zonder migratie: overslaan.
    try {
      const extra = await withReadConnection(async (c) => (await c.query(
        `SELECT a.id, a.last_seen_at,
                EXISTS (SELECT 1 FROM session s WHERE s.sess->'mkt'->>'accountId' = a.id::text AND s.expire > NOW()) AS online,
                (SELECT COUNT(*)::int FROM marketing.login_events e
                  WHERE e.account_id = a.id AND e.ingelogd_op >= date_trunc('month', NOW())) AS logins_deze_maand
           FROM marketing.accounts a WHERE a.workspace_id=$1`, [req.params.id]
      )).rows);
      const byId = Object.fromEntries(extra.map((x) => [String(x.id), x]));
      data.accounts.forEach((a) => {
        const x = byId[String(a.id)];
        if (x) { a.last_seen_at = x.last_seen_at; a.online = x.online; a.logins_deze_maand = x.logins_deze_maand; }
      });
    } catch (_) { /* migratie 027 nog niet gedraaid: zonder extra inloggedrag */ }
    // Is het e-mailadres ook een platform-admin? Dan ook die logins tonen: wie met het
    // admin-wachtwoord inlogt, logt in als platform-admin en niet op het account zelf.
    try {
      const emails = data.accounts.map((a) => String(a.email || '').toLowerCase());
      const pa = await withReadConnection(async (c) => (await c.query(
        `SELECT u.id, lower(u.email) AS email, u.last_login_at, u.last_seen_at,
                EXISTS (SELECT 1 FROM session s WHERE s.expire > NOW()
                          AND s.sess->'mkt'->>'platformAdmin' = 'true'
                          AND lower(s.sess->'mkt'->>'email') = lower(u.email)) AS online
           FROM public.users u WHERE u.role='admin' AND lower(u.email) = ANY($1::text[])`, [emails]
      )).rows);
      const byEmail = Object.fromEntries(pa.map((x) => [x.email, x]));
      data.accounts.forEach((a) => {
        const x = byEmail[String(a.email || '').toLowerCase()];
        if (x) a.platform_admin = { user_id: x.id, superadmin: x.email === MKT_SUPERADMIN_EMAIL, last_login_at: x.last_login_at, last_seen_at: x.last_seen_at, online: x.online };
      });
    } catch (_) { /* zonder platform-admin-gegevens */ }
    res.json({ success: true, workspace: data.ws, accounts: data.accounts, client_count: data.clients, can_manage_visibility: isMktSuperadmin(req) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Zichtbare werkplekken van een admin (platform-admin) lezen en instellen. Alleen de
// superadmin. NULL = alle werkplekken, ook nieuwe. Een lijst = alleen die werkplekken.
router.get('/api/mkt/admin/platform-admins/:userId/workspaces', requireDhcAdmin, async (req, res) => {
  try {
    if (!isMktSuperadmin(req)) return res.status(403).json({ error: 'Alleen de superadmin' });
    const data = await withReadConnection(async (c) => {
      const u = (await c.query("SELECT id, email FROM public.users WHERE id=$1 AND role='admin'", [req.params.userId])).rows[0];
      if (!u) return null;
      const workspaces = (await c.query('SELECT id, name FROM marketing.workspaces ORDER BY name ASC')).rows;
      let ids = null; let migration = true;
      try { ids = (await c.query('SELECT mkt_workspace_ids FROM public.users WHERE id=$1', [u.id])).rows[0].mkt_workspace_ids; }
      catch (e) { if (e && e.code === '42703') migration = false; else throw e; }
      return { u, workspaces, ids, migration };
    });
    if (!data) return res.status(404).json({ error: 'Admin niet gevonden' });
    res.json({
      success: true, user: { id: data.u.id, email: data.u.email },
      superadmin: String(data.u.email || '').toLowerCase() === MKT_SUPERADMIN_EMAIL,
      migration: data.migration, all: data.ids == null,
      selected: data.ids == null ? [] : data.ids.map(Number), workspaces: data.workspaces,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.put('/api/mkt/admin/platform-admins/:userId/workspaces', requireDhcAdmin, async (req, res) => {
  try {
    if (!isMktSuperadmin(req)) return res.status(403).json({ error: 'Alleen de superadmin' });
    const b = req.body || {};
    const out = await withWriteConnection(async (c) => {
      const u = (await c.query("SELECT id, email FROM public.users WHERE id=$1 AND role='admin'", [req.params.userId])).rows[0];
      if (!u) return { code: 404, error: 'Admin niet gevonden' };
      if (String(u.email || '').toLowerCase() === MKT_SUPERADMIN_EMAIL) return { code: 400, error: 'De superadmin ziet altijd alle workspaces' };
      let ids = null;
      if (!b.all) {
        if (!Array.isArray(b.workspace_ids)) return { code: 400, error: 'Geef workspace_ids mee, of all: true' };
        const want = [...new Set(b.workspace_ids.map(Number).filter((n) => Number.isInteger(n) && n > 0))];
        const known = want.length ? (await c.query('SELECT id FROM marketing.workspaces WHERE id = ANY($1::int[])', [want])).rows.map((r) => Number(r.id)) : [];
        if (known.length !== want.length) return { code: 400, error: 'Onbekende workspace in de selectie' };
        ids = known.sort((x, y) => x - y);
      }
      try { await c.query('UPDATE public.users SET mkt_workspace_ids=$1 WHERE id=$2', [ids, u.id]); }
      catch (e) { if (e && e.code === '42703') return { code: 503, error: 'Draai eerst migratie 028 in Neon' }; throw e; }
      return { ok: true, ids };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true, all: out.ids == null, selected: out.ids || [] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Klanten van een workspace incl. koppelingen/ID's en tellingen (voor beheer op afstand).
router.get('/api/mkt/admin/workspaces/:id/clients', requireDhcAdmin, adminWsGuard, async (req, res) => {
  try {
    const wsId = req.params.id;
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT cl.id, cl.name, cl.contact_name, cl.contact_email, cl.website, cl.brand_color, cl.status,
              i.meta_page_id, i.meta_ig_user_id, i.meta_pixel_id, i.meta_ad_account_id, i.meta_app_id,
              i.google_ads_customer_id, i.ga4_measurement_id, i.tiktok_pixel_id, i.notes,
              i.meta_access_token, i.meta_app_secret, i.google_ads_developer_token, i.tiktok_access_token,
              (SELECT COUNT(*)::int FROM marketing.campaign_links cll WHERE cll.client_id=cl.id) AS linked_campaigns,
              (SELECT COUNT(*)::int FROM marketing.content_posts p WHERE p.client_id=cl.id) AS posts,
              (SELECT COUNT(*)::int FROM marketing.assets a WHERE a.client_id=cl.id) AS assets,
              (SELECT COUNT(*)::int FROM marketing.accounts ac WHERE ac.client_id=cl.id) AS logins
         FROM marketing.clients cl
         LEFT JOIN marketing.client_integrations i ON i.client_id = cl.id
        WHERE cl.workspace_id=$1
        ORDER BY cl.name ASC`, [wsId]
    )).rows);
    // ID's volledig zichtbaar voor de admin; tokens gemaskeerd.
    const clients = rows.map((r) => ({
      id: r.id, name: r.name, contact_name: r.contact_name, contact_email: r.contact_email,
      website: r.website, brand_color: r.brand_color, status: r.status,
      linked_campaigns: r.linked_campaigns, posts: r.posts, assets: r.assets, logins: r.logins,
      integrations: {
        meta_page_id: r.meta_page_id || '', meta_ig_user_id: r.meta_ig_user_id || '',
        meta_pixel_id: r.meta_pixel_id || '', meta_ad_account_id: r.meta_ad_account_id || '', meta_app_id: r.meta_app_id || '',
        google_ads_customer_id: r.google_ads_customer_id || '', ga4_measurement_id: r.ga4_measurement_id || '',
        tiktok_pixel_id: r.tiktok_pixel_id || '', notes: r.notes || '',
        meta_access_token: maskSecret(r.meta_access_token), meta_app_secret: maskSecret(r.meta_app_secret),
        google_ads_developer_token: maskSecret(r.google_ads_developer_token), tiktok_access_token: maskSecret(r.tiktok_access_token),
      },
    }));
    res.json({ success: true, clients });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Account toevoegen aan een workspace.
router.post('/api/mkt/admin/workspaces/:id/accounts', requireDhcAdmin, adminWsGuard, async (req, res) => {
  try {
    const { email, full_name, role, password, client_id } = req.body || {};
    const VALID_ROLE = ['owner', 'manager', 'member', 'client'];
    if (!email || !password) return res.status(400).json({ error: 'E-mail en wachtwoord verplicht' });
    if (!validPassword(password)) return res.status(400).json({ error: 'Wachtwoord: min. 8 tekens, hoofd- en kleine letter en een cijfer' });
    const r = VALID_ROLE.includes(role) ? role : 'member';
    const em = String(email).toLowerCase().trim();
    const ws = await withReadConnection(async (c) => (await c.query('SELECT id FROM marketing.workspaces WHERE id=$1', [req.params.id])).rows[0]);
    if (!ws) return res.status(404).json({ error: 'Workspace niet gevonden' });
    // Klant-login moet aan een klant van deze workspace gekoppeld zijn.
    let cid = null;
    if (r === 'client') {
      if (!client_id) return res.status(400).json({ error: 'Kies een klant om deze klant-login aan te koppelen' });
      const okc = await withReadConnection(async (c) => (await c.query(
        'SELECT id FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [client_id, req.params.id]
      )).rows[0]);
      if (!okc) return res.status(400).json({ error: 'Gekozen klant hoort niet bij deze workspace' });
      cid = okc.id;
    }
    const dup = await withReadConnection(async (c) => (await c.query('SELECT 1 FROM marketing.accounts WHERE email=$1', [em])).rows[0]);
    if (dup) return res.status(400).json({ error: 'Dit e-mailadres bestaat al binnen marketing' });
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.accounts (workspace_id, email, password_hash, full_name, role, client_id)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, email, full_name, role, active, banned`,
      [req.params.id, em, hash, full_name || null, r, cid]
    )).rows[0]);
    res.json({ success: true, account: row, temp_password: password });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Wachtwoord van een account resetten (support).
// Wachtwoord van een account instellen (create-user). De beheerder kiest het wachtwoord zelf
// (of laat het maken) en kan de gebruiker er een mail over sturen met het nieuwe wachtwoord
// (verzoek eigenaar, december 2026). Rijen met hetzelfde e-mailadres en hetzelfde oude
// wachtwoord (één login in meerdere werkplekken) gaan mee, anders kon die persoon niet meer
// inloggen (de login vergelijkt met de eerste rij). Oude werking (alleen deze rij, geen mail):
// MKT_ADMIN_PW_OLD=1. Mail uit: MKT_ADMIN_PW_MAIL=0.
router.post('/api/mkt/admin/accounts/:id/reset-password', requireDhcAdmin, adminAccGuard, async (req, res) => {
  try {
    const { password } = req.body || {};
    if (!validPassword(password)) return res.status(400).json({ error: 'Wachtwoord: min. 8 tekens, hoofd- en kleine letter en een cijfer' });
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    if (process.env.MKT_ADMIN_PW_OLD === '1') {
      const done = await withWriteConnection(async (c) => (await c.query(
        'UPDATE marketing.accounts SET password_hash=$1 WHERE id=$2 RETURNING id', [hash, req.params.id]
      )).rows[0]);
      if (!done) return res.status(404).json({ error: 'Account niet gevonden' });
      return res.json({ success: true, temp_password: password });
    }
    const acc = await withReadConnection(async (c) => (await c.query(
      'SELECT id, email, password_hash FROM marketing.accounts WHERE id=$1', [req.params.id]
    )).rows[0]);
    if (!acc) return res.status(404).json({ error: 'Account niet gevonden' });
    const n = await withWriteConnection(async (c) => (await c.query(
      'UPDATE marketing.accounts SET password_hash=$1 WHERE email=$2 AND password_hash=$3', [hash, acc.email, acc.password_hash]
    )).rowCount);
    if (!n) return res.status(409).json({ error: 'Het wachtwoord is net op een andere plek gewijzigd. Probeer het opnieuw.' });
    let mail = 'uit';
    if (req.body && req.body.notify === true) {
      if (!adminPwMailOn()) mail = 'niet_ingesteld';
      else {
        try {
          await Promise.race([
            sendAdminPwMail(acc.email, String(password), mktWorkspaceUrl(req)),
            new Promise((_, rej) => setTimeout(() => rej(new Error('time-out')), 20000)),
          ]);
          mail = 'verstuurd';
        } catch (e) { mail = 'mislukt'; console.warn('[mkt] mail nieuw wachtwoord mislukt:', e && e.message); }
      }
    }
    res.json({ success: true, temp_password: password, email: acc.email, rows: n, mail });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Account bijwerken: rol, actief, banned. Beschermt de laatste eigenaar.
router.patch('/api/mkt/admin/accounts/:id', requireDhcAdmin, adminAccGuard, async (req, res) => {
  try {
    const { role, active, banned } = req.body || {};
    const VALID_ROLE = ['owner', 'manager', 'member', 'client'];
    const row = await withWriteConnection(async (c) => {
      const acc = (await c.query('SELECT id, workspace_id, role FROM marketing.accounts WHERE id=$1', [req.params.id])).rows[0];
      if (!acc) return { notfound: true };
      // Zou dit de laatste actieve eigenaar uitschakelen/degraderen?
      const demoting = (role && role !== 'owner') || active === false || banned === true;
      if (acc.role === 'owner' && demoting) {
        const others = await activeOwnerCount(c, acc.workspace_id, acc.id);
        if (others < 1) return { lastOwner: true };
      }
      const sets = [], vals = []; let i = 1;
      if (role && VALID_ROLE.includes(role)) { sets.push(`role=$${i++}`); vals.push(role); }
      if (typeof active === 'boolean') { sets.push(`active=$${i++}`); vals.push(active); }
      if (typeof banned === 'boolean') { sets.push(`banned=$${i++}`); vals.push(banned); }
      if (!sets.length) return { nochange: true };
      vals.push(req.params.id);
      return { row: (await c.query(`UPDATE marketing.accounts SET ${sets.join(', ')} WHERE id=$${i} RETURNING id, email, role, active, banned`, vals)).rows[0] };
    });
    if (row.notfound) return res.status(404).json({ error: 'Account niet gevonden' });
    if (row.lastOwner) return res.status(400).json({ error: 'Dit is de laatste actieve eigenaar. Wijs eerst een andere eigenaar aan.' });
    if (row.nochange) return res.status(400).json({ error: 'Niets om bij te werken' });
    res.json({ success: true, account: row.row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Account verwijderen (beschermt de laatste eigenaar).
router.delete('/api/mkt/admin/accounts/:id', requireDhcAdmin, adminAccGuard, async (req, res) => {
  try {
    const result = await withWriteConnection(async (c) => {
      const acc = (await c.query('SELECT id, workspace_id, role FROM marketing.accounts WHERE id=$1', [req.params.id])).rows[0];
      if (!acc) return { notfound: true };
      if (acc.role === 'owner') {
        const others = await activeOwnerCount(c, acc.workspace_id, acc.id);
        if (others < 1) return { lastOwner: true };
      }
      await c.query('DELETE FROM marketing.accounts WHERE id=$1', [req.params.id]);
      return { ok: true };
    });
    if (result.notfound) return res.status(404).json({ error: 'Account niet gevonden' });
    if (result.lastOwner) return res.status(400).json({ error: 'Dit is de laatste eigenaar en kan niet verwijderd worden.' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Workspace resetten: verwijdert alle klanten (troubleshoot). Accounts blijven.
router.post('/api/mkt/admin/workspaces/:id/reset', requireDhcAdmin, adminWsGuard, async (req, res) => {
  try {
    const n = await withWriteConnection(async (c) => {
      const ws = (await c.query('SELECT id FROM marketing.workspaces WHERE id=$1', [req.params.id])).rows[0];
      if (!ws) return null;
      const del = await c.query('DELETE FROM marketing.clients WHERE workspace_id=$1', [req.params.id]);
      return del.rowCount;
    });
    if (n === null) return res.status(404).json({ error: 'Workspace niet gevonden' });
    res.json({ success: true, deleted_clients: n });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Workspace volledig verwijderen (cascade: accounts, klanten, licentie-events).
router.delete('/api/mkt/admin/workspaces/:id', requireDhcAdmin, adminWsGuard, async (req, res) => {
  try {
    const done = await withWriteConnection(async (c) => (await c.query(
      'DELETE FROM marketing.workspaces WHERE id=$1 RETURNING id', [req.params.id]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Workspace niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// MARKETING AUTH (eigen accounts, eigen sessie-namespace)
// =======================================================================
// Rem op wachtwoord raden: maximaal 10 MISLUKTE pogingen per 15 minuten per IP-adres.
// Geslaagde logins tellen niet mee, zodat een kantoor met een gedeeld IP-adres er geen
// last van heeft. Zelfde grens als de dashboard-login. Uitzetten: MKT_LOGIN_LIMIT=0.
const mktLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  skip: () => process.env.MKT_LOGIN_LIMIT === '0',
  message: { error: 'Te veel mislukte pogingen. Probeer het over 15 minuten opnieuw.' },
});
router.post('/api/mkt/auth/login', mktLoginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'E-mail en wachtwoord verplicht' });
    const em = String(email).toLowerCase().trim();

    // 1) Marketing-account(s). Eén e-mailadres kan (na de multi-workspace-migratie)
    // in meerdere workspaces bestaan met hetzelfde wachtwoord. Vandaag is er precies
    // één rij per e-mail, dus dit gedraagt zich identiek aan voorheen.
    const accs = await withReadConnection(async (c) => (await c.query(
      `SELECT a.*, w.name AS workspace_name, w.slug AS workspace_slug, w.active AS ws_active,
              w.license_type, w.license_end, w.modules
         FROM marketing.accounts a
         JOIN marketing.workspaces w ON w.id = a.workspace_id
        WHERE a.email=$1 AND a.active=true AND (a.banned IS NULL OR a.banned=false)
        ORDER BY w.name ASC`, [em]
    )).rows);
    if (accs.length && await bcrypt.compare(password, accs[0].password_hash)) {
      // Toegankelijke workspaces = rijen met dezelfde credential (gedeeld wachtwoord).
      const accessible = accs.filter((a) => a.password_hash === accs[0].password_hash);
      if (accessible.length > 1) {
        // Meerdere workspaces onder één login: laat de gebruiker kiezen.
        req.session.mkt = { pending: true, email: em, allowed: accessible.map((a) => a.id) };
        return req.session.save(() => res.json({
          success: true, needsWorkspace: true,
          choices: accessible.map((a) => ({ accountId: a.id, workspaceId: a.workspace_id, name: a.workspace_name, role: a.role }))
        }));
      }
      const acc = accessible[0];
      if (!acc.ws_active) return res.status(403).json({ error: 'Deze workspace is niet actief' });
      if (acc.license_end && new Date(acc.license_end) < new Date())
        return res.status(403).json({ error: 'De licentie van deze workspace is verlopen' });
      req.session.mkt = { accountId: acc.id, workspaceId: acc.workspace_id, role: acc.role, email: acc.email, clientId: acc.client_id || null };
      await recordMktLogin(acc.id, acc.workspace_id);
      return req.session.save(() => res.json({
        success: true, platformAdmin: false,
        account: { id: acc.id, email: acc.email, role: acc.role, name: acc.full_name },
        workspace: { id: acc.workspace_id, name: acc.workspace_name, slug: acc.workspace_slug, modules: acc.modules }
      }));
    }

    // 2) DHC platform-admin: krijgt overzicht over alle workspaces.
    const admin = await withReadConnection(async (c) => (await c.query(
      `SELECT id, email, password_hash FROM public.users
        WHERE email=$1 AND role='admin' AND active=TRUE AND (banned IS NULL OR banned=FALSE)`, [em]
    )).rows[0]);
    if (admin && await bcrypt.compare(password, admin.password_hash)) {
      req.session.mkt = { platformAdmin: true, role: 'platform_admin', email: admin.email, userId: admin.id, workspaceId: null };
      recordPlatformLogin(admin.id);
      return req.session.save(() => res.json({ success: true, platformAdmin: true, email: admin.email }));
    }

    // 3) Mislukt: zeg zo precies mogelijk waarom (verzoek eigenaar, december 2026; een klant kreeg
    // "Onjuiste inloggegevens" terwijl de browser het wachtwoord van zijn dashboard-account invulde).
    // De rem (mktLoginLimiter, 10 per 15 minuten per IP) blijft gelden. Oude, algemene melding:
    // MKT_LOGIN_GENERIC=1.
    if (process.env.MKT_LOGIN_GENERIC === '1') return res.status(401).json({ error: 'Onjuiste inloggegevens' });
    const reason = await loginFailReason(em, password, accs, admin);
    return res.status(401).json(reason);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Waarom lukte inloggen niet? Alleen aangeroepen als zowel het marketing-account als de
// platform-admin is afgewezen. "Niet actief" en "dit is je dashboard-wachtwoord" alleen als het
// ingevulde wachtwoord bij dat account hoort (zonder het juiste wachtwoord verklappen we dat niet).
async function loginFailReason(em, password, accs, admin) {
  const wrongPw = { code: 'wrong_password', error: 'Het wachtwoord is onjuist. Vult je browser misschien een ander opgeslagen wachtwoord in? Typ het wachtwoord dan zelf.' };
  try {
    // Wachtwoord van het dashboard-account (public.users) ingevuld in plaats van dat van de workspace?
    const dash = await withReadConnection(async (c) => (await c.query(
      `SELECT password_hash FROM public.users WHERE email=$1 AND active=TRUE AND (banned IS NULL OR banned=FALSE) AND password_hash IS NOT NULL LIMIT 3`, [em]
    )).rows);
    const isDashPw = async () => {
      for (const u of dash) { if (await bcrypt.compare(password, u.password_hash)) return true; }
      return false;
    };
    if (accs.length) {
      if (!admin && await isDashPw()) {
        return { code: 'dashboard_password', error: 'Dit is het wachtwoord van je dashboard-account. Voor de workspace heb je een eigen wachtwoord. Vult je browser het automatisch in? Typ dan het workspace-wachtwoord zelf.' };
      }
      return wrongPw;
    }
    // Geen actief marketing-account: bestaat er wel een dat uit staat?
    const off = await withReadConnection(async (c) => (await c.query(
      `SELECT password_hash FROM marketing.accounts WHERE email=$1 AND (active=false OR banned=true) LIMIT 5`, [em]
    )).rows);
    for (const o of off) {
      if (o.password_hash && await bcrypt.compare(password, o.password_hash)) {
        return { code: 'inactive', error: 'Dit account staat uit. Neem contact op met je bureau.' };
      }
    }
    if (off.length || admin) return wrongPw;
    return { code: 'no_account', error: 'Er is geen workspace-account met dit e-mailadres. Controleer het adres, of vraag je bureau om een account.' };
  } catch (e) {
    return { error: 'Onjuiste inloggegevens' };
  }
}

// Eigen wachtwoord wijzigen (elk account met een eigen workspace-login, ook klant-logins).
// Vraagt het huidige wachtwoord. Eén e-mailadres in meerdere werkplekken deelt één wachtwoord
// (zelfde hash, zie de login); die rijen gaan dus samen mee, anders kon je niet meer inloggen.
const mktPwChangeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  skip: () => process.env.MKT_LOGIN_LIMIT === '0',
  message: { error: 'Te veel pogingen. Probeer het over 15 minuten opnieuw.' },
});
router.post('/api/mkt/auth/change-password', mktPwChangeLimiter, requireMktSession, async (req, res) => {
  try {
    const m = req.session.mkt;
    if (m.platformAdmin || !m.accountId) return res.status(400).json({ error: 'Je logt in met je dashboard-account. Dat wachtwoord wijzig je niet hier.' });
    const { current, next } = req.body || {};
    if (!current || !next) return res.status(400).json({ error: 'Vul je huidige en je nieuwe wachtwoord in.' });
    if (!validPassword(next)) return res.status(400).json({ error: 'Nieuw wachtwoord: minimaal 8 tekens, met een hoofdletter, een kleine letter en een cijfer.' });
    if (String(next) === String(current)) return res.status(400).json({ error: 'Het nieuwe wachtwoord is hetzelfde als het huidige.' });
    const acc = await withReadConnection(async (c) => (await c.query(
      `SELECT id, email, password_hash FROM marketing.accounts
        WHERE id=$1 AND active=true AND (banned IS NULL OR banned=false)`, [m.accountId]
    )).rows[0]);
    if (!acc) return res.status(401).json({ error: 'Account niet gevonden. Log opnieuw in.' });
    if (!(await bcrypt.compare(String(current), acc.password_hash))) return res.status(400).json({ error: 'Je huidige wachtwoord is onjuist.' });
    const hash = await bcrypt.hash(String(next), SALT_ROUNDS);
    const n = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.accounts SET password_hash=$1 WHERE email=$2 AND password_hash=$3`,
      [hash, acc.email, acc.password_hash]
    )).rowCount);
    if (!n) return res.status(409).json({ error: 'Je wachtwoord is net op een andere plek gewijzigd. Log opnieuw in.' });
    // Bevestiging per mail naar het e-mailadres van het account (beveiliging: wijzigt iemand
    // anders het wachtwoord, dan weet de eigenaar het meteen). Op de achtergrond: lukt de mail
    // niet, dan blijft het wijzigen gewoon gelukt. Uit: MKT_PW_MAIL=0.
    const mail = pwChangedMailOn();
    if (mail) sendPwChangedMail(acc.email).catch((e) => console.warn('[mkt] mail wachtwoord gewijzigd mislukt:', e && e.message));
    res.json({ success: true, mail });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Mailfunctie komt van server.js (sendMailResilient, dezelfde SMTP als de andere mails).
let _mktMailer = null;
export function setMktMailer(fn) { _mktMailer = typeof fn === 'function' ? fn : null; }
const MKT_SUPPORT_EMAIL_DEFAULT = 'cruz@dynamic-health-consultancy.nl';
function mktSupportEmail() {
  const e = String(process.env.MKT_SUPPORT_EMAIL || '').trim();
  return /^[^@\s<>"]+@[^@\s<>"]+\.[^@\s<>"]+$/.test(e) ? e : MKT_SUPPORT_EMAIL_DEFAULT;
}
function pwChangedMailOn() {
  return process.env.MKT_PW_MAIL !== '0' && !!_mktMailer && !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
}
function mailEsc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function adminPwMailOn() {
  return process.env.MKT_ADMIN_PW_MAIL !== '0' && !!_mktMailer && !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
}
// Adres van de workspace voor in de mail: MKT_WORKSPACE_URL, anders de host van deze server.
function mktWorkspaceUrl(req) {
  const env = String(process.env.MKT_WORKSPACE_URL || '').trim();
  if (/^https:\/\/[^\s<>"]+$/i.test(env)) return env;
  const host = String((req && req.get && req.get('host')) || '').trim();
  return /^[a-z0-9.-]+(:\d+)?$/i.test(host) ? 'https://' + host + '/workspace' : '';
}
// Mail naar de gebruiker als de beheerder het wachtwoord heeft aangepast, met het nieuwe wachtwoord
// (besluit eigenaar). Het wachtwoord komt nooit in een logboek.
async function sendAdminPwMail(email, password, url) {
  const support = mktSupportEmail();
  const fromAddr = process.env.SMTP_FROM || process.env.SMTP_USER;
  const from = fromAddr ? `"Marketing Studio" <${fromAddr}>` : undefined;
  const text = `Hallo,\n\nDe beheerder heeft het wachtwoord van je workspace-account aangepast.\n\n` +
    `E-mailadres: ${email}\nNieuw wachtwoord: ${password}\n\n` +
    (url ? `Inloggen: ${url}\n\n` : '') +
    `Tip: typ het wachtwoord zelf in. Vult je browser nog een oud wachtwoord in, haal dat dan eerst weg.\n` +
    `Wil je een eigen wachtwoord? Wijzig het na het inloggen via het menu linksboven, Instellingen.\n\n` +
    `Vragen? Neem contact op met support: ${support}\n\nMarketing Studio`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.5;color:#1f2937;max-width:520px">` +
    `<p>Hallo,</p>` +
    `<p>De beheerder heeft het wachtwoord van je workspace-account aangepast.</p>` +
    `<table style="border-collapse:collapse;margin:6px 0 14px"><tr><td style="padding:4px 12px 4px 0;color:#6b7280">E-mailadres</td><td style="padding:4px 0"><strong>${mailEsc(email)}</strong></td></tr>` +
    `<tr><td style="padding:4px 12px 4px 0;color:#6b7280">Nieuw wachtwoord</td><td style="padding:4px 0"><strong style="font-family:Consolas,Menlo,monospace;font-size:16px">${mailEsc(password)}</strong></td></tr></table>` +
    (url ? `<p><a href="${mailEsc(url)}" style="display:inline-block;background:#17b2c6;color:#fff;text-decoration:none;font-weight:bold;padding:11px 20px;border-radius:8px">Inloggen</a></p>` : '') +
    `<p style="font-size:13px;color:#4b5563">Tip: typ het wachtwoord zelf in. Vult je browser nog een oud wachtwoord in, haal dat dan eerst weg.<br>Wil je een eigen wachtwoord? Wijzig het na het inloggen via het menu linksboven, Instellingen.</p>` +
    `<p style="font-size:13px;color:#4b5563">Vragen? Neem contact op met support: <a href="mailto:${mailEsc(support)}">${mailEsc(support)}</a></p>` +
    `<p>Marketing Studio</p></div>`;
  return _mktMailer({ ...(from ? { from } : {}), to: email, subject: 'Je wachtwoord is aangepast', text, html });
}
async function sendPwChangedMail(email) {
  const when = new Date().toLocaleString('nl-NL', { timeZone: 'Europe/Amsterdam', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  const support = mktSupportEmail();
  const mailto = 'mailto:' + support +
    '?subject=' + encodeURIComponent('Wachtwoord gewijzigd, maar dat was ik niet') +
    '&body=' + encodeURIComponent('Het wachtwoord van mijn workspace-account (' + email + ') is gewijzigd op ' + when + ', maar dat heb ik niet gedaan.');
  const fromAddr = process.env.SMTP_FROM || process.env.SMTP_USER;
  const from = fromAddr ? `"Marketing Studio" <${fromAddr}>` : undefined;
  const text = `Hallo,\n\nHet wachtwoord van je workspace-account (${email}) is gewijzigd op ${when}.\n\n` +
    `Was jij dit? Dan hoef je niets te doen.\n\n` +
    `Was jij dit niet? Neem dan direct contact op met support: ${support}\n\nMarketing Studio`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.5;color:#1f2937;max-width:520px">` +
    `<p>Hallo,</p>` +
    `<p>Het wachtwoord van je workspace-account (<strong>${mailEsc(email)}</strong>) is gewijzigd op <strong>${mailEsc(when)}</strong>.</p>` +
    `<p>Was jij dit? Dan hoef je niets te doen.</p>` +
    `<p>Was jij dit niet? Neem dan direct contact op met support.</p>` +
    `<p style="margin:22px 0"><a href="${mailEsc(mailto)}" style="display:inline-block;background:#0e7490;color:#ffffff;text-decoration:none;font-weight:bold;padding:12px 20px;border-radius:8px">Neem direct contact op met support</a></p>` +
    `<p>Marketing Studio</p></div>`;
  return _mktMailer({ ...(from ? { from } : {}), to: email, subject: 'Je wachtwoord is gewijzigd', text, html });
}

// Kies een workspace na inloggen, als hetzelfde e-mailadres in meerdere
// workspaces bestaat. Alleen mogelijk vanuit de 'pending'-staat die de login
// zet, en alleen voor de accounts die daar zijn geautoriseerd.
router.post('/api/mkt/auth/choose-workspace', async (req, res) => {
  try {
    const m = req.session && req.session.mkt;
    if (!m || !m.pending || !Array.isArray(m.allowed)) return res.status(401).json({ error: 'Geen workspace-keuze in behandeling' });
    const chosen = (req.body && req.body.accountId);
    if (!m.allowed.map(String).includes(String(chosen))) return res.status(403).json({ error: 'Niet toegestaan' });
    const acc = await withReadConnection(async (c) => (await c.query(
      `SELECT a.*, w.name AS workspace_name, w.slug AS workspace_slug, w.active AS ws_active,
              w.license_type, w.license_end, w.modules
         FROM marketing.accounts a
         JOIN marketing.workspaces w ON w.id = a.workspace_id
        WHERE a.id=$1 AND a.active=true AND (a.banned IS NULL OR a.banned=false)`, [chosen]
    )).rows[0]);
    if (!acc) return res.status(404).json({ error: 'Account niet gevonden' });
    if (!acc.ws_active) return res.status(403).json({ error: 'Deze workspace is niet actief' });
    if (acc.license_end && new Date(acc.license_end) < new Date())
      return res.status(403).json({ error: 'De licentie van deze workspace is verlopen' });
    req.session.mkt = { accountId: acc.id, workspaceId: acc.workspace_id, role: acc.role, email: acc.email, clientId: acc.client_id || null };
    await recordMktLogin(acc.id, acc.workspace_id);
    return req.session.save(() => res.json({
      success: true, platformAdmin: false,
      account: { id: acc.id, email: acc.email, role: acc.role, name: acc.full_name },
      workspace: { id: acc.workspace_id, name: acc.workspace_name, slug: acc.workspace_slug, modules: acc.modules }
    }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

router.post('/api/mkt/auth/logout', (req, res) => {
  if (req.session) delete req.session.mkt;
  res.json({ success: true });
});

router.get('/api/mkt/auth/me', requireMktSession, async (req, res) => {
  try {
    const m = req.session.mkt;
    if (m.platformAdmin) {
      let workspace = null;
      // Workspace buiten het toegestane bereik (migratie 028)? Terug naar de kiezer.
      if (m.workspaceId) {
        try {
          const scope = await platformScope(m);
          if (scope && !scope.includes(Number(m.workspaceId))) { m.workspaceId = null; await new Promise((r) => req.session.save(r)); }
        } catch (_) { /* infrafout: requireMkt controleert per aanvraag opnieuw */ }
      }
      touchPlatformSeen(m);
      if (m.workspaceId) {
        workspace = await withReadConnection(async (c) => (await c.query(
          `SELECT id, name, slug, modules, license_type, license_end, max_seats, max_clients
             FROM marketing.workspaces WHERE id=$1`, [m.workspaceId]
        )).rows[0]) || null;
      }
      // Naam voor de begroeting: uit een marketing-account met hetzelfde e-mailadres (alleen de naam).
      let name = null;
      try {
        const nr = await withReadConnection(async (c) => (await c.query(
          "SELECT full_name FROM marketing.accounts WHERE lower(email)=lower($1) AND full_name IS NOT NULL AND btrim(full_name) <> '' ORDER BY id ASC LIMIT 1", [m.email || '']
        )).rows[0]);
        if (nr) name = nr.full_name;
      } catch (_) { /* naam optioneel */ }
      // superadmin: alleen dit account ziet technische details zoals de "Bron" van de cijfers.
      return res.json({ success: true, platformAdmin: true, email: m.email, name, workspace, superadmin: String(m.email || '').toLowerCase() === MKT_SUPERADMIN_EMAIL });
    }
    const data = await withReadConnection(async (c) => (await c.query(
      `SELECT a.id, a.email, a.full_name, a.role, a.client_id,
              cl.name AS client_name,
              w.id AS workspace_id, w.name AS workspace_name, w.slug, w.modules,
              w.license_type, w.license_end, w.max_seats, w.max_clients
         FROM marketing.accounts a
         JOIN marketing.workspaces w ON w.id=a.workspace_id
         LEFT JOIN marketing.clients cl ON cl.id=a.client_id
        WHERE a.id=$1`, [m.accountId]
    )).rows[0]);
    if (!data) { delete req.session.mkt; return res.status(401).json({ error: 'Sessie verlopen' }); }
    // client_full: de klant-login ziet de volledige workspace van de eigen klant (MKT_CLIENT_FULL).
    if (data.role === 'client') data.client_full = clientFullOn();
    res.json({ success: true, platformAdmin: false, account: data });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- PLATFORM-ADMIN: overzicht + workspace kiezen -------------------------
router.get('/api/mkt/platform/workspaces', requireMktPlatform, async (req, res) => {
  try {
    const scope = await platformScope(req.session.mkt); // null = alle (migratie 028)
    const withLogo = await workspaceBrandingAvailable(); // logo_url (migratie 022)
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT w.id, w.name, w.slug, w.license_type, w.license_end, w.active,${withLogo ? ' w.logo_url,' : ''}
              (SELECT COUNT(*)::int FROM marketing.accounts a WHERE a.workspace_id=w.id) AS accounts,
              (SELECT COUNT(*)::int FROM marketing.clients cl WHERE cl.workspace_id=w.id) AS clients
         FROM marketing.workspaces w
        WHERE $1::int[] IS NULL OR w.id = ANY($1::int[])
        ORDER BY w.name ASC`, [scope]
    )).rows);
    res.json({ success: true, workspaces: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/platform/enter', requireMktPlatform, async (req, res) => {
  try {
    const { workspaceId } = req.body || {};
    const ws = await withReadConnection(async (c) => (await c.query('SELECT id, name, slug FROM marketing.workspaces WHERE id=$1', [workspaceId])).rows[0]);
    if (!ws) return res.status(404).json({ error: 'Workspace niet gevonden' });
    const scope = await platformScope(req.session.mkt); // migratie 028
    if (scope && !scope.includes(Number(ws.id))) return res.status(403).json({ error: 'Geen toegang tot deze workspace' });
    req.session.mkt.workspaceId = ws.id;
    req.session.save(() => res.json({ success: true, workspace: ws }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/platform/exit', requireMktPlatform, (req, res) => {
  req.session.mkt.workspaceId = null;
  req.session.save(() => res.json({ success: true }));
});

// =======================================================================
// STAP 2 - CLIENT SPACES (klanten binnen een workspace)
// Alles strikt gescopet op req.session.mkt.workspaceId.
// =======================================================================
const CLIENT_STATUS = ['active', 'paused', 'archived'];
function mktCanManage(req) { const m = req.session?.mkt; return m && (m.platformAdmin || m.role !== 'client'); }
function mktIsOwnerOrManager(req) { const m = req.session?.mkt; return m && (m.platformAdmin || m.role === 'owner' || m.role === 'manager'); }
// Een klant-account is opgesloten in de eigen klant-brand.
function mktClientLocked(req) { const m = req.session?.mkt; return !!(m && m.role === 'client'); }
function mktLockedClientId(req) { const m = req.session?.mkt; return m ? m.clientId : null; }
// Geeft true als deze (evt. klant-)gebruiker bij deze klant mag.
function mktClientAllowed(req, clientId) {
  if (!mktClientLocked(req)) return true;
  return String(clientId) === String(mktLockedClientId(req));
}
// Superadmin in de workspace (platform-admin met het superadmin-adres).
function mktIsSuper(req) { const m = req.session && req.session.mkt; return !!(m && m.platformAdmin && String(m.email || '').toLowerCase() === MKT_SUPERADMIN_EMAIL); }
// Koppeling klant <-> praktijk in het CRM (migratie 038). Zonder migratie: geen koppeling.
let _hasClientCrm = null;
async function clientCrmAvailable() {
  if (_hasClientCrm === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='clients' AND column_name='praktijk_code'"
    )).rows);
    if (r.length > 0) _hasClientCrm = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Klant-login ziet de volledige workspace van de eigen klant (behalve Koppelingen en Ad Machine),
// campagnes alleen bekijken. Uitzetten: MKT_CLIENT_FULL=0 (dan weer de oude, beperkte weergave).
function clientFullOn() { return process.env.MKT_CLIENT_FULL !== '0'; }
// Mag deze gebruiker de (alleen-lezen) gegevens van deze klant zien? Team: ja. Klant-login: alleen
// de eigen klant, en alleen als de volledige weergave aan staat.
function mktClientMayView(req, clientId) {
  if (!mktClientLocked(req)) return true;
  return clientFullOn() && mktClientAllowed(req, clientId);
}
// AI-analyses door een klant-login: max 5 per dag per klant (in het geheugen van de server,
// telt alleen echte aanvragen aan Claude). Team-accounts hebben geen limiet.
const CLIENT_AI_DAY_MAX = 5;
const _clientAiUse = new Map(); // "ws:klant" -> { day: 'YYYY-MM-DD', n }
function clientAiDayKey() { return new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Amsterdam' }); }
// Geeft true als de klant-login nog een analyse mag doen; telt hem dan meteen mee.
function clientAiTake(req, clientId) {
  if (!mktClientLocked(req)) return true;
  const key = `${req.session.mkt.workspaceId}:${clientId}`;
  const day = clientAiDayKey();
  const cur = _clientAiUse.get(key);
  const n = (cur && cur.day === day) ? cur.n : 0;
  if (n >= CLIENT_AI_DAY_MAX) return false;
  _clientAiUse.set(key, { day, n: n + 1 });
  if (_clientAiUse.size > 5000) { for (const [k, v] of _clientAiUse) { if (v.day !== day) _clientAiUse.delete(k); } }
  return true;
}
// Mislukte analyse (fout bij Claude of in de invoer) telt niet mee.
function clientAiGiveBack(req, clientId) {
  if (!mktClientLocked(req)) return;
  const key = `${req.session.mkt.workspaceId}:${clientId}`;
  const cur = _clientAiUse.get(key);
  if (cur && cur.day === clientAiDayKey() && cur.n > 0) cur.n -= 1;
}
// Is deze Instagram-post van dit Instagram-account? Vergelijkt de gebruikersnaam van de post met
// die van het account. Bij twijfel (fout, geen account) nee.
async function mediaOfAccount(mediaId, igUserId, token) {
  if (!mediaId || !igUserId || !token) return false;
  try {
    const [acc, med] = await Promise.all([
      graphGet(`${igUserId}`, { fields: 'username', access_token: token }),
      graphGet(`${mediaId}`, { fields: 'username', access_token: token }),
    ]);
    const a = String((acc && acc.username) || '').toLowerCase();
    const b = String((med && med.username) || '').toLowerCase();
    return !!a && a === b;
  } catch (_) { return false; }
}
// Hoort deze Meta-campagne bij deze klant (gekoppeld of via de workspace gemaakt)?
async function clientOwnsCampaign(wsId, clientId, campaignId) {
  const id = String(campaignId || '').trim();
  if (!/^[0-9]{1,30}$/.test(id)) return false;
  try {
    const row = await withReadConnection(async (c) => (await c.query(
      `SELECT 1 FROM marketing.campaign_links WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id::text=$3
       UNION ALL
       SELECT 1 FROM marketing.campaigns WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id::text=$3
       LIMIT 1`, [wsId, clientId, id]
    )).rows[0]);
    return !!row;
  } catch (_) { return false; }
}
// Stap 2: een klant-login mag de organische content (posts en bestanden) van de eigen klant
// aanpassen, alleen met de volledige weergave aan. Publiceren blijft bij het team.
function mktMayEditContent(req, clientId) {
  if (!mktClientLocked(req)) return mktCanManage(req);
  return clientFullOn() && mktClientAllowed(req, clientId);
}
// Toewijzen door een klant-login: alleen teamleden (afspraak), plus wie er al op stond (die
// blijven staan, anders verdwijnen ze bij elke keer opslaan).
async function clientAssignees(wsId, input, keepIds) {
  if (!Array.isArray(input) || !input.length) return [];
  const ids = [...new Set(input.map((x) => parseInt(x, 10)).filter(Number.isInteger))];
  if (!ids.length) return [];
  const keep = new Set((keepIds || []).map((x) => parseInt(x, 10)).filter(Number.isInteger));
  const rows = await withReadConnection(async (c) => (await c.query(
    "SELECT id, role FROM marketing.accounts WHERE workspace_id=$1 AND id = ANY($2::int[])", [wsId, ids]
  )).rows);
  const ok = new Set(rows.filter((r) => r.role !== 'client' || keep.has(r.id)).map((r) => r.id));
  return ids.filter((x) => ok.has(x));
}
const CLIENT_AI_LIMIT_MSG = 'Je hebt vandaag het maximum van 5 analyses bereikt. Morgen kan het weer.';
// Voor de AI-analyses: team altijd door; klant-login alleen bij de eigen klant, met de volledige
// weergave aan en binnen de daglimiet. Een analyse die mislukt (status 400 of hoger) telt niet mee.
function clientAiGuard(req, res, clientId) {
  if (!mktClientLocked(req)) return true;
  if (!mktClientMayView(req, clientId)) { res.status(403).json({ error: 'Geen toegang' }); return false; }
  if (!clientAiTake(req, clientId)) { res.status(429).json({ error: CLIENT_AI_LIMIT_MSG }); return false; }
  res.on('finish', () => { if (res.statusCode >= 400) clientAiGiveBack(req, clientId); });
  return true;
}

// Lijst klanten van de eigen workspace (standaard zonder gearchiveerde).
router.get('/api/mkt/clients', requireMkt, async (req, res) => {
  try {
    const includeArchived = String(req.query.archived || '') === '1';
    // Klant-account ziet uitsluitend de eigen klant-brand.
    const lock = mktClientLocked(req) ? mktLockedClientId(req) : null;
    const withLogo = await clientProfileAvailable(); // logo_url (migratie 023)
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT cl.id, cl.name, cl.contact_name, cl.contact_email, cl.website, cl.brand_color, cl.status, cl.archived, cl.created_at,${withLogo ? ' cl.logo_url,' : ''}
              (SELECT COUNT(*)::int FROM marketing.content_posts p
                 WHERE p.workspace_id = cl.workspace_id AND p.client_id = cl.id AND p.approval = 'changes') AS open_actions
         FROM marketing.clients cl
        WHERE cl.workspace_id = $1 ${includeArchived ? '' : 'AND cl.archived = false'}
          ${lock ? 'AND cl.id = $2' : ''}
        ORDER BY cl.name ASC`,
      lock ? [req.session.mkt.workspaceId, lock] : [req.session.mkt.workspaceId]
    )).rows);
    res.json({ success: true, clients: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Uitgebreid klantprofiel (migratie 023): doelen en kanalen zijn vaste keuzes.
const CLIENT_GOALS = ['bereik', 'interactie', 'aanvragen', 'websitebezoekers'];
const CLIENT_CHANNELS = ['instagram', 'facebook', 'linkedin', 'tiktok'];
let _hasClientProfile = null;
async function clientProfileAvailable() {
  if (_hasClientProfile === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='clients' AND column_name='logo_url'"
    )).rows);
    if (r.length > 0) _hasClientProfile = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Haal alleen de geldige, aanwezige profielvelden uit de body (voor create en patch).
function sanitizeClientProfile(b) {
  const out = {};
  b = b || {};
  if (typeof b.logo_url === 'string') { const u = b.logo_url.trim().slice(0, 500); if (!u || /^https?:\/\//i.test(u)) out.logo_url = u || null; }
  if (typeof b.branche === 'string') out.branche = b.branche.trim().slice(0, 120) || null;
  if (typeof b.audience === 'string') out.audience = b.audience.trim().slice(0, 2000) || null;
  if (b.goals !== undefined) out.goals = Array.isArray(b.goals) ? b.goals.map((x) => String(x)).filter((x) => CLIENT_GOALS.includes(x)) : [];
  if (b.channels !== undefined) out.channels = Array.isArray(b.channels) ? b.channels.map((x) => String(x)).filter((x) => CLIENT_CHANNELS.includes(x)) : [];
  return out;
}

// Nieuwe klant aanmaken (owner/manager/member). Respecteert max_clients van de licentie.
router.post('/api/mkt/clients', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om klanten te beheren' });
    const { name, contact_name, contact_email, website, brand_color, notes } = req.body || {};
    if (!name || !String(name).trim()) return res.status(400).json({ error: 'Klantnaam is verplicht' });

    const wsId = req.session.mkt.workspaceId;
    const limit = await withReadConnection(async (c) => {
      const ws = (await c.query('SELECT max_clients FROM marketing.workspaces WHERE id=$1', [wsId])).rows[0];
      const used = (await c.query('SELECT COUNT(*)::int AS n FROM marketing.clients WHERE workspace_id=$1 AND archived=false', [wsId])).rows[0].n;
      return { max: ws ? ws.max_clients : 0, used };
    });
    if (limit.used >= limit.max) {
      return res.status(403).json({ error: `Je licentie staat maximaal ${limit.max} actieve klanten toe. Archiveer een klant of upgrade de licentie.` });
    }

    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.clients (workspace_id, name, contact_name, contact_email, website, brand_color, notes, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING id, name, contact_name, contact_email, website, brand_color, status, archived, created_at`,
      [wsId, String(name).trim(), contact_name || null, contact_email || null, website || null, brand_color || null, notes || null, req.session.mkt.accountId || null]
    )).rows[0]);
    // Uitgebreid profiel (logo, branche, doelen, doelgroep, kanalen) opslaan als de
    // kolommen bestaan (migratie 023). Niet-blokkerend.
    if (await clientProfileAvailable()) {
      const prof = sanitizeClientProfile(req.body || {});
      const keys = Object.keys(prof);
      if (keys.length) {
        try {
          const setsP = keys.map((k, idx) => `${k}=$${idx + 1}`);
          await withWriteConnection(async (c) => c.query(
            `UPDATE marketing.clients SET ${setsP.join(', ')} WHERE id=$${keys.length + 1} AND workspace_id=$${keys.length + 2}`,
            [...keys.map((k) => prof[k]), row.id, wsId]
          ));
          keys.forEach((k) => { row[k] = prof[k]; });
        } catch (_) { /* niet blokkerend */ }
      }
    }
    res.json({ success: true, client: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Eén klant ophalen (alleen binnen eigen workspace).
router.get('/api/mkt/clients/:id', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.id)) return res.status(403).json({ error: 'Geen toegang' });
    const row = await withReadConnection(async (c) => (await c.query(
      `SELECT * FROM marketing.clients WHERE id=$1 AND workspace_id=$2`,
      [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Klant niet gevonden' });
    res.json({ success: true, client: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Klant bijwerken (owner/manager/member).
router.patch('/api/mkt/clients/:id', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om klanten te beheren' });
    const b = req.body || {};
    const sets = [], vals = []; let i = 1;
    // Praktijk in het CRM koppelen (migratie 038): alleen de superadmin, de code moet bestaan
    // en mag niet al aan een andere klant hangen (in welke werkplek dan ook).
    if (b.praktijk_code !== undefined) {
      if (!mktIsSuper(req)) return res.status(403).json({ error: 'Alleen de superadmin kan een praktijk koppelen' });
      if (!(await clientCrmAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld: draai eerst migratie 038 in Neon.' });
      const code = String(b.praktijk_code || '').trim().toUpperCase();
      if (code) {
        if (!/^[A-Z0-9]{3,12}$/.test(code)) return res.status(400).json({ error: 'Ongeldige praktijkcode' });
        const exists = await withReadConnection(async (c) => (await c.query('SELECT 1 FROM public.praktijken WHERE code=$1', [code])).rows[0]);
        if (!exists) return res.status(400).json({ error: 'Deze praktijkcode bestaat niet in het CRM' });
        const taken = await withReadConnection(async (c) => (await c.query('SELECT id FROM marketing.clients WHERE praktijk_code=$1 AND id<>$2', [code, req.params.id])).rows[0]);
        if (taken) return res.status(409).json({ error: 'Deze praktijk is al aan een andere klant gekoppeld' });
      }
      sets.push(`praktijk_code=$${i++}`); vals.push(code || null);
    }
    const map = { name: 'name', contact_name: 'contact_name', contact_email: 'contact_email', website: 'website', brand_color: 'brand_color', notes: 'notes' };
    for (const k of Object.keys(map)) {
      if (b[k] !== undefined) { sets.push(`${map[k]}=$${i++}`); vals.push(b[k] === '' ? null : b[k]); }
    }
    if (b.status !== undefined && CLIENT_STATUS.includes(b.status)) { sets.push(`status=$${i++}`); vals.push(b.status); }
    if (typeof b.archived === 'boolean') { sets.push(`archived=$${i++}`); vals.push(b.archived); }
    // Uitgebreid profiel (migratie 023), alleen de meegestuurde velden.
    if (await clientProfileAvailable()) {
      const prof = sanitizeClientProfile(b);
      for (const k of Object.keys(prof)) { sets.push(`${k}=$${i++}`); vals.push(prof[k]); }
    }
    if (!sets.length) return res.status(400).json({ error: 'Niets om bij te werken' });
    vals.push(req.params.id, req.session.mkt.workspaceId);
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.clients SET ${sets.join(', ')} WHERE id=$${i++} AND workspace_id=$${i} RETURNING *`, vals
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Klant niet gevonden' });
    res.json({ success: true, client: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Klant verwijderen (alleen owner/manager).
router.delete('/api/mkt/clients/:id', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen een eigenaar of manager kan een klant verwijderen' });
    const done = await withWriteConnection(async (c) => (await c.query(
      `DELETE FROM marketing.clients WHERE id=$1 AND workspace_id=$2 RETURNING id`,
      [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Klant niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 3 - CONTENTKALENDER (posts per klant)
// Alles strikt gescopet op workspace_id EN de klant moet in die workspace zitten.
// =======================================================================
const POST_STATUS = ['idea', 'draft', 'scheduled', 'approved', 'published'];
const POST_CHANNELS = ['instagram', 'facebook', 'linkedin', 'tiktok', 'youtube', 'blog', 'other'];
// Vaste labels (gekleurde tags) op contentkaarten; alleen deze sleutels worden opgeslagen.
const CONTENT_LABEL_KEYS = ['tekst_geschreven', 'beeld_nodig', 'klaar_controle', 'wordt_overlegd', 'klaar_inplannen', 'nog_editen', 'goedgekeurd', 'gepost'];

// Detecteren of migratie 007 al gedraaid is (labels-kolom + opmerkingen-tabel).
// We cachen het resultaat zodat we niet elke request opnieuw kijken.
let _hasContentLabels = null;
let _hasContentComments = null;
async function contentLabelsAvailable() {
  if (_hasContentLabels === true) return true; // alleen een 'ja' onthouden
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='labels'"
    )).rows);
    if (r.length > 0) _hasContentLabels = true;
    return r.length > 0;
  } catch (_) { return false; }
}
async function contentCommentsAvailable() {
  if (_hasContentComments === true) return true; // alleen een 'ja' onthouden
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='content_comments'"
    )).rows);
    if (r.length > 0) _hasContentComments = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Nieuwe opmerkingen (migratie 042, marketing.content_comment_reads): per lezer onthouden wanneer
// hij de opmerkingen van een post voor het laatst zag. Nieuw = van iemand anders, daarna geplaatst.
// Nooit geopend: alleen opmerkingen vanaf COMMENT_NEW_SINCE tellen als nieuw (anders kleurt het hele
// bord bij de start rood). Uit: MKT_COMMENT_NEW=0.
const COMMENT_NEW_SINCE = /^\d{4}-\d{2}-\d{2}$/.test(String(process.env.MKT_COMMENT_NEW_SINCE || '')) ? process.env.MKT_COMMENT_NEW_SINCE : '2026-12-10';
let _hasCommentReads = false;
async function commentReadsAvailable() {
  if (process.env.MKT_COMMENT_NEW === '0') return false;
  if (_hasCommentReads) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='content_comment_reads'"
    )).rows);
    _hasCommentReads = r.length > 0;
  } catch (_) { /* tabel onbekend: zonder melding */ }
  return _hasCommentReads;
}
// Wie leest: een eigen workspace-account, of de platform-admin (dashboard-gebruiker).
function commentReader(req) {
  const m = (req.session && req.session.mkt) || {};
  if (m.accountId) return { key: 'a:' + m.accountId, accountId: Number(m.accountId), email: '' };
  if (m.platformAdmin && m.userId) return { key: 'u:' + m.userId, accountId: null, email: String(m.email || '') };
  return null;
}
async function markCommentsRead(req, wsId, postId) {
  const rd = commentReader(req);
  if (!rd || !(await commentReadsAvailable())) return false;
  await withWriteConnection(async (c) => c.query(
    `INSERT INTO marketing.content_comment_reads (reader_key, workspace_id, post_id, last_read_at) VALUES ($1,$2,$3,now())
     ON CONFLICT (reader_key, post_id) DO UPDATE SET last_read_at = now(), workspace_id = EXCLUDED.workspace_id`,
    [rd.key, wsId, postId]
  ));
  return true;
}
let _hasContentBlocks = null;
async function contentBlocksAvailable() {
  if (_hasContentBlocks === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='content_blocks'"
    )).rows);
    if (r.length > 0) _hasContentBlocks = true;
    return r.length > 0;
  } catch (_) { return false; }
}
const POST_TYPES = ['bericht', 'reel', 'story', 'carrousel', 'storyreeks'];
// Geplaatste post blijft in zijn kolom (migratie 040, board_col). Uit: MKT_POSTED_IN_PLACE=0.
let _hasBoardCol = null;
async function postBoardColAvailable() {
  if (_hasBoardCol === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='board_col'"
    )).rows);
    if (r.length > 0) _hasBoardCol = true;
    return r.length > 0;
  } catch (_) { return false; }
}
function postedInPlaceOn() { return process.env.MKT_POSTED_IN_PLACE !== '0'; }
// Stukje SET voor het plaatsen: onthoud de kolom waar de kaart stond (oude waarde van status).
async function boardColOnPublishSql() {
  return (postedInPlaceOn() && await postBoardColAvailable()) ? ", board_col = CASE WHEN status = 'published' THEN board_col ELSE status END" : '';
}
let _hasPostType = null;
async function postTypeAvailable() {
  if (_hasPostType === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='post_type'"
    )).rows);
    if (r.length > 0) _hasPostType = true;
    return r.length > 0;
  } catch (_) { return false; }
}
let _hasFollowerSnapshots = null;
async function followerSnapshotsAvailable() {
  if (_hasFollowerSnapshots === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='follower_snapshots'"
    )).rows);
    if (r.length > 0) _hasFollowerSnapshots = true;
    return r.length > 0;
  } catch (_) { return false; }
}
let _hasClientItems = null;
async function clientItemsAvailable() {
  if (_hasClientItems === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='client_items'"
    )).rows);
    if (r.length > 0) _hasClientItems = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Zijn de extra to-do-kolommen (toegewezen persoon + deadline) al aanwezig?
// (migratie 014). Zo niet, dan werkt de to-do als voorheen (zonder taggen/deadline).
let _hasClientItemsExtra = null;
async function clientItemsEnhancedAvailable() {
  if (_hasClientItemsExtra === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='client_items' AND column_name='due_date'"
    )).rows);
    if (r.length > 0) _hasClientItemsExtra = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Alleen een account uit deze workspace dat geen klant-login is kan een taak krijgen.
// Ongeldige waarde valt terug op null (niet toegewezen).
// Toewijzen mag aan teamleden en (sinds november 2026) ook aan klant-logins van DEZELFDE
// werkplek. Nooit aan accounts van een andere werkplek. Terugval: MKT_ASSIGN_CLIENTS=0.
function assignClientsOn() { return process.env.MKT_ASSIGN_CLIENTS !== '0'; }
// Een klant-login mag alleen bij een taak of post van zijn eigen klant (december 2026: in het
// postvenster van Soestdijk stonden de klant-logins van alle klanten van de werkplek). Wie er al op
// stond (keepId) blijft staan, zodat bestaande toewijzingen niet stil verdwijnen.
// Oude werking (alle klant-logins van de werkplek): MKT_ASSIGN_SAME_CLIENT=0.
function assignSameClientOn() { return process.env.MKT_ASSIGN_SAME_CLIENT !== '0'; }
async function validateAssignee(wsId, val, allowClients = true, clientId, keepId) {
  if (val === undefined || val === null || val === '') return null;
  const id = parseInt(val, 10);
  if (!Number.isInteger(id)) return null;
  if (keepId != null && String(keepId) === String(id)) return id;
  const row = await withReadConnection(async (c) => (await c.query(
    'SELECT role, client_id FROM marketing.accounts WHERE id=$1 AND workspace_id=$2', [id, wsId]
  )).rows[0]);
  if (!row) return null;
  if (row.role !== 'client') return id;
  if (!(assignClientsOn() && allowClients)) return null;
  if (!assignSameClientOn()) return id;
  return (clientId != null && row.client_id != null && String(row.client_id) === String(clientId)) ? id : null;
}
function validateDueDate(val) {
  if (val === undefined || val === null || val === '') return null;
  const s = String(val).trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const d = new Date(s + 'T00:00:00Z');
  if (isNaN(d.getTime())) return null;
  return s;
}
let _hasContentLabelDefs = null;
async function contentLabelDefsAvailable() {
  if (_hasContentLabelDefs === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='content_labels'"
    )).rows);
    if (r.length > 0) _hasContentLabelDefs = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Zijn de eigen Planning-kolommen beschikbaar (migratie 015)?
let _hasContentColumns = null;
async function contentColumnsAvailable() {
  if (_hasContentColumns === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='content_columns'"
    )).rows);
    if (r.length > 0) _hasContentColumns = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Kleur per kolom (migratie 020). Degradeert netjes: tot de migratie gedraaid is
// werkt het hernoemen gewoon, alleen de kleur wordt dan nog niet bewaard.
let _hasColumnColor = null;
async function contentColumnsColorAvailable() {
  if (_hasColumnColor === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_columns' AND column_name='color'"
    )).rows);
    if (r.length > 0) _hasColumnColor = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Kolommen en labels per klant (migratie 037): client_id leeg = gedeeld (alle klanten van de
// werkplek, zoals alle bestaande), gevuld = alleen op het bord van die klant.
let _hasBoardScope = null;
async function boardScopeAvailable() {
  if (_hasBoardScope === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      `SELECT table_name FROM information_schema.columns
        WHERE table_schema='marketing' AND table_name IN ('content_columns','content_labels') AND column_name='client_id'`
    )).rows);
    const ok = r.length === 2;
    if (ok) _hasBoardScope = true;
    return ok;
  } catch (_) { return false; }
}
// Nieuwe kolommen en labels alleen voor de klant waar ze gemaakt worden. Uitzetten:
// MKT_BOARD_PER_CLIENT=0 (dan worden nieuwe weer gedeeld). Lezen blijft altijd per klant
// gefilterd zodra de migratie er is, zodat namen van de ene klant nooit bij een andere komen.
function boardPerClientOn() { return process.env.MKT_BOARD_PER_CLIENT !== '0'; }
// Voor welk klantbord is deze aanvraag? Klant-login: altijd de eigen klant. Team: de klant uit
// de aanvraag (moet bij de werkplek horen), of null (alleen de gedeelde).
// Geeft { client } of { error, code }.
async function boardClient(req, raw) {
  const wsId = req.session.mkt.workspaceId;
  if (mktClientLocked(req)) {
    const own = await clientInWorkspace(mktLockedClientId(req), wsId);
    return own ? { client: own } : { error: 'Klant niet gevonden', code: 404 };
  }
  if (raw === undefined || raw === null || raw === '') return { client: null };
  const ok = await clientInWorkspace(raw, wsId);
  return ok ? { client: ok } : { error: 'Klant niet gevonden', code: 404 };
}
// WHERE-deel voor kolommen of labels van een bord: gedeeld plus die van de klant.
// Zonder migratie: alles van de werkplek (oude werking). params[0] is de werkplek.
function boardScopeWhere(scope, clientId, params, alias) {
  const a = alias ? alias + '.' : '';
  if (!scope) return '';
  if (clientId == null) return ` AND ${a}client_id IS NULL`;
  params.push(clientId);
  return ` AND (${a}client_id IS NULL OR ${a}client_id=$${params.length})`;
}
function validColHexColor(v) {
  const s = String(v == null ? '' : v).trim();
  if (!s) return null; // leeg = geen kleur
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s.toLowerCase() : undefined; // undefined = ongeldig
}
// De vier standaardkolommen van het Planning-bord. Worden de eerste keer in de
// database gezet (per werkplek) zodat ze daarna te hernoemen/verplaatsen/verwijderen zijn.
const DEFAULT_CONTENT_COLS = [
  { col_key: 'idea', label: 'Ideeen' },
  { col_key: 'draft', label: 'Concept' },
  { col_key: 'scheduled', label: 'Ingepland' },
  { col_key: 'approved', label: 'Goedgekeurd' },
];
// Een post-status is geldig als het een standaardstatus is (POST_STATUS) of een
// eigen kolom-sleutel van deze werkplek. Zo kun je posts naar eigen kolommen slepen.
async function isValidPostStatus(wsId, status, clientId) {
  if (status == null) return false;
  if (POST_STATUS.includes(status)) return true;
  if (!(await contentColumnsAvailable())) return false;
  // Per klant (migratie 037): alleen een gedeelde kolom of een kolom van de klant van de post.
  const params = [wsId, String(status)];
  const extra = (clientId != null && await boardScopeAvailable()) ? boardScopeWhere(true, clientId, params) : '';
  const ok = await withReadConnection(async (c) => (await c.query(
    `SELECT 1 FROM marketing.content_columns WHERE workspace_id=$1 AND col_key=$2${extra}`, params
  )).rows[0]);
  return !!ok;
}
// Zijn de kaart-extra's (toegewezen personen + checklist) beschikbaar (migratie 016)?
let _hasPostExtras = null;
async function postExtrasAvailable() {
  if (_hasPostExtras === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='checklist'"
    )).rows);
    if (r.length > 0) _hasPostExtras = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Is de handmatige kolom-volgorde (board_position) beschikbaar (migratie 017)?
let _hasBoardPos = null;
async function postBoardPosAvailable() {
  if (_hasBoardPos === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='board_position'"
    )).rows);
    if (r.length > 0) _hasBoardPos = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Zijn carousel-posts beschikbaar (migratie 018)?
let _hasCarousel = null;
async function postCarouselAvailable() {
  if (_hasCarousel === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='carousel_asset_ids'"
    )).rows);
    if (r.length > 0) _hasCarousel = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Is de week-indeling (board_week, los van de status) beschikbaar (migratie 019)?
let _hasBoardWeek = null;
async function postBoardWeekAvailable() {
  if (_hasBoardWeek === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='board_week'"
    )).rows);
    if (r.length > 0) _hasBoardWeek = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Is de omslagkleur van een kaart beschikbaar (migratie 021)?
let _hasCoverColor = null;
async function postCoverAvailable() {
  if (_hasCoverColor === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='cover_color'"
    )).rows);
    if (r.length > 0) _hasCoverColor = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Eigen omslag bij een Reel (migratie 033)?
let _hasReelCover = null;
async function postReelCoverAvailable() {
  if (_hasReelCover === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='reel_cover_asset_id'"
    )).rows);
    if (r.length > 0) _hasReelCover = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Publieke URL van de Reel-omslag van een post (alleen een afbeelding van dezelfde klant), of null.
async function reelCoverUrlOf(postId, wsId, clientId) {
  if (!postId || !(await postReelCoverAvailable())) return null;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      `SELECT a.url FROM marketing.content_posts p
         JOIN marketing.assets a ON a.id = p.reel_cover_asset_id AND a.workspace_id = p.workspace_id AND a.client_id = p.client_id
        WHERE p.id=$1 AND p.workspace_id=$2 AND p.client_id=$3 AND a.provider='cloudinary' AND a.resource_type='image'`,
      [postId, wsId, clientId]
    )).rows[0]);
    return r ? r.url : null;
  } catch (_) { return null; }
}
// Controleert dat een lijst asset-ids bij deze klant hoort en publiek (Cloudinary) is;
// geeft ze terug in dezelfde volgorde als gevraagd, met url + type.
async function resolveCarouselAssets(wsId, clientId, ids) {
  const clean = (Array.isArray(ids) ? ids : []).map((x) => parseInt(x, 10)).filter(Number.isInteger).slice(0, 10);
  if (!clean.length) return [];
  const rows = await withReadConnection(async (c) => (await c.query(
    "SELECT id, url, resource_type, provider FROM marketing.assets WHERE id = ANY($1::int[]) AND client_id=$2 AND workspace_id=$3",
    [clean, clientId, wsId]
  )).rows);
  const byId = {}; rows.forEach((a) => { byId[a.id] = a; });
  return clean.map((id) => byId[id]).filter((a) => a && a.provider === 'cloudinary' && a.url)
    .map((a) => ({ id: a.id, url: a.url, mediaType: a.resource_type === 'video' ? 'video' : 'image' }));
}
// Is het activiteiten-log beschikbaar (migratie 016)?
let _hasPostActivity = null;
async function postActivityAvailable() {
  if (_hasPostActivity === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='content_post_activity'"
    )).rows);
    if (r.length > 0) _hasPostActivity = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Publiceren naar Instagram EN Facebook (migratie 032): per kanaal vastleggen wanneer
// de post daar geplaatst is, zodat een nieuwe poging nooit dubbel plaatst.
// Kill switch: MKT_PUBLISH_BOTH=0 zet alles terug naar de oude werking (geen keuze
// "beide", geen per-kanaal registratie, en de planner laat posts met 'both' liggen).
let _hasPublishBoth = null;
async function publishBothAvailable() {
  if (process.env.MKT_PUBLISH_BOTH === '0') return false;
  if (_hasPublishBoth === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name IN ('ig_published_at','fb_published_at')"
    )).rows);
    if (r.length === 2) _hasPublishBoth = true;
    return r.length === 2;
  } catch (_) { return false; }
}
// Kanaal-keuze voor automatisch publiceren: 'both' alleen als het beschikbaar is.
async function normalizePublishChannel(v) {
  if (v === 'facebook') return 'facebook';
  if (v === 'both' && await publishBothAvailable()) return 'both';
  return 'instagram';
}
// Na een geslaagde plaatsing: per kanaal vastleggen (best-effort, alleen met migratie 032).
async function markChannelPublished(postId, wsId, clientId, channel) {
  if (!postId || !(await publishBothAvailable())) return false;
  const col = channel === 'facebook' ? 'fb_published_at' : 'ig_published_at';
  try {
    await withWriteConnection(async (c) => c.query(
      `UPDATE marketing.content_posts SET ${col}=now(), updated_at=now() WHERE id=$1 AND workspace_id=$2 AND client_id=$3`, [postId, wsId, clientId]
    ));
    return true;
  } catch (_) { return false; /* registratie niet blokkerend */ }
}
// Beveiliging tegen dubbel plaatsen door de planner (migratie 034, kolom publish_state).
// Uitzetten (oude werking): MKT_PUBLISH_GUARD=0.
let _hasPublishGuard = null;
async function publishGuardAvailable() {
  if (process.env.MKT_PUBLISH_GUARD === '0') return false;
  if (_hasPublishGuard === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name='publish_state'"
    )).rows);
    if (r.length > 0) _hasPublishGuard = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Zolang een post korter dan dit "bezig" staat, blijft de planner eraf (een andere server
// kan ermee bezig zijn, of de server is net herstart). Daarna zoekt hij uit wat er gebeurd is.
const PUBLISH_LEASE_MS = 10 * 60 * 1000;
// Instagram: is deze container al gepubliceerd? Gebruikt na een fout of herstart rond het
// plaatsen, zodat een post die er al staat niet nog eens wordt geplaatst.
async function igContainerPublished(R, containerId) {
  if (!containerId || !/^[0-9]+$/.test(String(containerId))) return false;
  const st = await R.get(String(containerId), { fields: 'status_code', access_token: R.token });
  return !!(st && st.status_code === 'PUBLISHED');
}
// Instagram meldt "nog niet klaar" (code 9007, subcode 2207027) als een container nog
// verwerkt wordt. Dat gebeurde bij foto's: die werden direct na het klaarzetten geplaatst.
// Uitzetten (oude werking: niet wachten, niet opnieuw proberen): MKT_IG_WAIT_READY=0.
function igWaitOn() { return process.env.MKT_IG_WAIT_READY !== '0'; }
function igNotReadyError(msg) { return /2207027|code\s*9007(?!\d)|\(#?9007\)/i.test(String(msg || '')); }
// Wachten tot een container klaar is (standaard max ~30 s). Is de status niet op te vragen,
// dan niet blokkeren: het plaatsen zelf vangt "nog niet klaar" nog op.
async function igWaitContainer(R, containerId, maxTries = 15) {
  if (!igWaitOn()) return;
  for (let k = 0; k < maxTries; k++) {
    let sc = null;
    try { const st = await R.get(String(containerId), { fields: 'status_code', access_token: R.token }); sc = st && st.status_code; }
    catch (_) { return; }
    if (!sc || sc === 'FINISHED' || sc === 'PUBLISHED') return;
    if (sc === 'ERROR' || sc === 'EXPIRED') throw new Error('Instagram kon het beeld niet verwerken (status ' + sc + '). Probeer een ander bestand.');
    await new Promise((r) => setTimeout(r, 2000));
  }
}
// Plaatsen van een container. Na een fout eerst kijken of hij er toch staat (dan gelukt).
// Meldt Instagram "nog niet klaar", dan 5 seconden wachten en opnieuw (max 4 pogingen).
// Nooit dubbel: vóór elke nieuwe poging is gecontroleerd dat de container niet geplaatst is,
// en een container kan maar één keer geplaatst worden.
async function igMediaPublish(R, containerId) {
  for (let attempt = 1; ; attempt++) {
    try { return await R.post(`${R.igId}/media_publish`, { creation_id: containerId, access_token: R.token }); }
    catch (e) {
      let live = false;
      try { live = await igContainerPublished({ get: R.get, token: R.token }, containerId); } catch (_) { live = false; }
      if (live) return { id: null };
      if (igWaitOn() && attempt < 4 && igNotReadyError(e && e.message)) { await new Promise((r) => setTimeout(r, 5000)); continue; }
      throw e;
    }
  }
}

// ---- Story-reeks: meerdere stories na elkaar vanuit één post (migratie 036) ----
// De bestanden staan in carousel_asset_ids (in volgorde), de voortgang in story_done.
// Alleen Instagram. Uitzetten (de keuze verdwijnt, de planner laat reeksen liggen):
// MKT_STORY_SERIES=0.
const STORY_SERIES_MAX = 10;
let _hasStorySeries = null;
async function storySeriesAvailable() {
  if (process.env.MKT_STORY_SERIES === '0' || !schedTypesOn()) return false;
  // Zonder de beveiliging tegen dubbel plaatsen (migratie 034) geen reeksen: een reeks
  // bestaat uit meerdere plaatsingen en moet na een fout veilig verder kunnen.
  if (!(await publishGuardAvailable())) return false;
  if (_hasStorySeries === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema='marketing' AND table_name='content_posts' AND column_name IN ('story_done','post_type','carousel_asset_ids','ig_published_at')"
    )).rows);
    if (r.length === 4) _hasStorySeries = true;
    return r.length === 4;
  } catch (_) { return false; }
}
// Hoeveel plaatsingen via apps dit Instagram-account de afgelopen 24 uur heeft gebruikt,
// en het maximum. null als Meta het niet kan vertellen (dan wordt niet geblokkeerd).
async function igPublishingQuota(R) {
  try {
    const r = await R.get(`${R.igId}/content_publishing_limit`, { fields: 'quota_usage,config', access_token: R.token });
    const d = (r && Array.isArray(r.data) && r.data[0]) || {};
    const usage = Number(d.quota_usage); const total = Number(d.config && d.config.quota_total);
    if (!Number.isFinite(usage) || !Number.isFinite(total) || total <= 0) return null;
    return { usage, total };
  } catch (_) { return null; }
}
// Plaatst de stories vanaf nummer `done` (0 = vanaf het begin), strikt na elkaar.
// hooks.beforeCommit({container, index}) vlak voor het echte plaatsen van een story,
// hooks.afterItem(n) direct nadat story n (1-based) op Instagram staat. Mislukt
// afterItem, dan stopt de reeks (anders kan een volgende poging een story dubbel plaatsen).
async function publishStorySeries(R, items, done, hooks) {
  const tk = R.token; const ids = [];
  for (let i = done; i < items.length; i++) {
    const it = items[i];
    const params = it.mediaType === 'video'
      ? { media_type: 'STORIES', video_url: it.url, access_token: tk }
      : { media_type: 'STORIES', image_url: it.url, access_token: tk };
    let created;
    try { created = await R.post(`${R.igId}/media`, params); }
    catch (e) { const err = new Error('Story ' + (i + 1) + ' van ' + items.length + ': ' + e.message); err.storyIndex = i; throw err; }
    if (it.mediaType === 'video') {
      let ready = false;
      for (let k = 0; k < 40 && !ready; k++) {
        await new Promise((r) => setTimeout(r, 3000));
        const st = await R.get(`${created.id}`, { fields: 'status_code', access_token: tk });
        if (st.status_code === 'FINISHED') ready = true;
        else if (st.status_code === 'ERROR') { const err = new Error('Story ' + (i + 1) + ' van ' + items.length + ': de video kon niet door Instagram verwerkt worden'); err.storyIndex = i; throw err; }
      }
      if (!ready) { const err = new Error('Story ' + (i + 1) + ' van ' + items.length + ': de video-verwerking bij Instagram duurt te lang'); err.storyIndex = i; throw err; }
    } else {
      try { await igWaitContainer({ get: R.get, token: tk }, created.id); }
      catch (e) { const err = new Error('Story ' + (i + 1) + ' van ' + items.length + ': ' + e.message); err.storyIndex = i; throw err; }
    }
    if (hooks && hooks.beforeCommit) await hooks.beforeCommit({ container: created.id, index: i });
    try {
      const pub = await igMediaPublish({ igId: R.igId, token: tk, get: R.get, post: R.post }, created.id);
      ids.push(pub && pub.id);
    } catch (e) {
      const err = new Error('Story ' + (i + 1) + ' van ' + items.length + ': ' + e.message); err.storyIndex = i; throw err;
    }
    if (hooks && hooks.afterItem) {
      try { await hooks.afterItem(i + 1); }
      catch (e) { const err = new Error('Story ' + (i + 1) + ' staat op Instagram, maar de voortgang kon niet worden opgeslagen. De reeks is gestopt om dubbel plaatsen te voorkomen.'); err.persistFailed = true; err.storyIndex = i; throw err; }
    }
    if (i < items.length - 1) await new Promise((r) => setTimeout(r, 2000));
  }
  return { count: items.length - done, ids };
}
// Voortgang van een reeks vastleggen (alleen omhoog, nooit terug).
async function saveStoryDone(postId, n) {
  await withWriteConnection(async (c) => c.query(
    'UPDATE marketing.content_posts SET story_done = GREATEST(COALESCE(story_done,0), $2) WHERE id=$1', [postId, n]
  ));
}
// Een activiteit vastleggen (best-effort; nooit de hoofdactie laten mislukken).
async function logPostActivity(wsId, postId, actorId, actorName, action, detail) {
  try {
    if (!(await postActivityAvailable())) return;
    await withWriteConnection(async (c) => c.query(
      'INSERT INTO marketing.content_post_activity (workspace_id, post_id, actor_account_id, actor_name, action, detail) VALUES ($1,$2,$3,$4,$5,$6)',
      [wsId, postId, actorId || null, actorName || null, String(action).slice(0, 40), detail != null ? String(detail).slice(0, 300) : null]
    ));
  } catch (_) { /* log is bijzaak */ }
}
// Opschonen van een checklist uit de client: [{text, done}], max 50 items.
function sanitizeChecklist(input) {
  if (!Array.isArray(input)) return null;
  return input.slice(0, 50).map((x) => ({
    text: String((x && x.text) || '').slice(0, 300),
    done: !!(x && x.done),
  })).filter((x) => x.text);
}
// Alleen accounts van deze workspace (team, en klant-logins tenzij MKT_ASSIGN_CLIENTS=0) als toegewezen personen.
async function sanitizeAssignees(wsId, input, clientId, keepIds) {
  if (!Array.isArray(input) || !input.length) return [];
  const ids = [...new Set(input.map((x) => parseInt(x, 10)).filter(Number.isInteger))];
  if (!ids.length) return [];
  const keep = new Set((keepIds || []).map((x) => parseInt(x, 10)).filter(Number.isInteger));
  const rows = await withReadConnection(async (c) => (await c.query(
    'SELECT id, role, client_id FROM marketing.accounts WHERE workspace_id=$1 AND id = ANY($2::int[])', [wsId, ids]
  )).rows);
  // Team altijd; klant-login alleen van de klant van de post (of als hij er al op stond).
  const okSet = new Set(rows.filter((r) => {
    if (r.role !== 'client') return true;
    if (!assignClientsOn()) return false;
    if (!assignSameClientOn() || keep.has(r.id)) return true;
    return clientId != null && r.client_id != null && String(r.client_id) === String(clientId);
  }).map((r) => r.id));
  // Volgorde van de invoer aanhouden.
  return ids.filter((x) => okSet.has(x));
}
// Blokken opschonen: max 30 blokken, tekst max 4000 tekens, type text|media.
function sanitizeBlocks(input) {
  if (!Array.isArray(input)) return null;
  const out = [];
  for (const b of input) {
    if (!b || typeof b !== 'object') continue;
    if (b.type === 'media') { out.push({ type: 'media' }); }
    else if (b.type === 'text') { out.push({ type: 'text', text: String(b.text || '').slice(0, 4000) }); }
    if (out.length >= 30) break;
  }
  return out;
}

// Controleert dat de klant bestaat EN bij de actieve workspace hoort.
// Geeft het klant-id terug, of null als het niet mag.
async function clientInWorkspace(clientId, wsId) {
  return await withReadConnection(async (c) => {
    const row = (await c.query(
      'SELECT id FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [clientId, wsId]
    )).rows[0];
    return row ? row.id : null;
  });
}

// Lijst posts van een klant (optioneel filteren op status), nieuwste/geplande eerst.
router.get('/api/mkt/clients/:clientId/posts', requireMkt, async (req, res) => {
  try {
    const wsId = req.session.mkt.workspaceId;
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const status = String(req.query.status || '');
    const filterStatus = POST_STATUS.includes(status) ? status : null;
    // Klant-account ziet sinds december 2026 alle posts van het eigen bord (besluit eigenaar: het bord
    // was leeg zolang niets ter goedkeuring stond, en een klant zag zijn eigen nieuwe post niet terug).
    // Oude werking (alleen ter goedkeuring, goedgekeurd, wijzigingen of geplaatst): MKT_CLIENT_ALL_POSTS=0.
    const clientOnly = mktClientLocked(req);
    const hasLabels = await contentLabelsAvailable();
    const hasComments = await contentCommentsAvailable();
    const hasBlocks = await contentBlocksAvailable();
    const hasType = await postTypeAvailable();
    const hasExtras = await postExtrasAvailable();
    const hasBoardCol = postedInPlaceOn() && await postBoardColAvailable();
    const hasBoardPos = await postBoardPosAvailable();
    const hasCarousel = await postCarouselAvailable();
    const hasBoardWeek = await postBoardWeekAvailable();
    const hasCover = await postCoverAvailable();
    const hasBoth = await publishBothAvailable();
    const hasReelCover = await postReelCoverAvailable();
    const hasSeries = await storySeriesAvailable();
    const params = filterStatus ? [wsId, okClient, filterStatus] : [wsId, okClient];
    // Aantal nieuwe opmerkingen voor deze lezer (migratie 042): van iemand anders, na de laatste
    // keer dat hij de opmerkingen van de post opende (nooit geopend: vanaf COMMENT_NEW_SINCE).
    let newSql = '';
    const rd = hasComments ? commentReader(req) : null;
    if (rd && await commentReadsAvailable()) {
      params.push(rd.key, rd.accountId, rd.email, COMMENT_NEW_SINCE);
      const k = params.length - 3;
      newSql = `(SELECT COUNT(*)::int FROM marketing.content_comments cn
                  WHERE cn.post_id=p.id AND cn.workspace_id=p.workspace_id
                    AND cn.created_at > COALESCE((SELECT r.last_read_at FROM marketing.content_comment_reads r
                                                   WHERE r.reader_key=$${k} AND r.post_id=p.id), $${k + 3}::date::timestamptz)
                    AND NOT COALESCE(
                      CASE WHEN $${k + 1}::int IS NOT NULL THEN cn.author_account_id = $${k + 1}::int
                           ELSE (cn.author_account_id IS NULL AND lower(COALESCE(cn.author_name,'')) = lower($${k + 2}::text)) END, false)
                ) AS comment_new,`;
    }
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT p.id, p.client_id, p.title, p.body, p.channel, p.status, p.scheduled_at,
              ${hasReelCover ? 'p.reel_cover_asset_id,' : ''}
              ${hasSeries ? 'p.story_done,' : ''}
              p.approval, p.approval_note, p.approval_at, p.client_note, p.created_at, p.updated_at,
              p.auto_publish, p.publish_channel, p.published_at, p.publish_error,
              ${hasBoth ? 'p.ig_published_at, p.fb_published_at,' : ''}
              ${hasLabels ? 'p.labels,' : ''}
              ${hasBlocks ? 'p.content_blocks,' : ''}
              ${hasType ? 'p.post_type,' : ''}
              ${hasExtras ? 'p.assignees, p.checklist,' : ''}
              ${hasBoardPos ? 'p.board_position,' : ''}
              ${hasCarousel ? 'p.carousel_asset_ids,' : ''}
              ${hasCarousel ? "(SELECT ca.url FROM marketing.assets ca WHERE ca.id = p.carousel_asset_ids[1] AND ca.workspace_id = p.workspace_id) AS carousel_url, (SELECT ca.resource_type FROM marketing.assets ca WHERE ca.id = p.carousel_asset_ids[1] AND ca.workspace_id = p.workspace_id) AS carousel_type," : ''}
              ${hasBoardWeek ? 'p.board_week,' : ''}
              ${hasBoardCol ? 'p.board_col,' : ''}
              ${hasCover ? 'p.cover_color,' : ''}
              ${hasComments ? '(SELECT COUNT(*)::int FROM marketing.content_comments cc WHERE cc.post_id=p.id) AS comment_count,' : ''}
              ${newSql}
              p.asset_id, a.url AS asset_url, a.resource_type AS asset_type, a.filename AS asset_name
         FROM marketing.content_posts p
         LEFT JOIN marketing.assets a ON a.id = p.asset_id
        WHERE p.workspace_id=$1 AND p.client_id=$2
          ${filterStatus ? 'AND p.status=$3' : ''}
          ${(clientOnly && process.env.MKT_CLIENT_ALL_POSTS === '0') ? "AND (p.approval <> 'none' OR p.status='published')" : ''}
        ORDER BY p.scheduled_at ASC NULLS LAST, p.created_at DESC`,
      params
    )).rows);
    res.json({ success: true, posts: rows, extras: hasExtras, activity: await postActivityAvailable(), publish_both: hasBoth, fb_carousel: fbCarouselOn(), reel_cover: hasReelCover, story_series: hasSeries, story_series_max: STORY_SERIES_MAX, posted_in_place: hasBoardCol });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- Controle vooraf: staat een geplande post klaar om automatisch geplaatst te worden? ----
// ALLEEN LEZEN. Controleert wat de planner (runScheduler) op het geplande moment nodig
// heeft: koppeling, publiceerrecht, account of pagina, beeld en geldigheid van het token.
// Verandert niets aan posts, koppelingen of de planner.
// Rechten van een token worden 5 minuten onthouden (een aanvraag bij Meta per token).
const _permCache = new Map();
async function tokenPermissions(token) {
  const key = crypto.createHash('sha256').update(String(token)).digest('hex').slice(0, 24);
  const hit = _permCache.get(key);
  if (hit && Date.now() - hit.at < 5 * 60 * 1000) return hit;
  let out;
  try {
    const p = await graphGet('me/permissions', { access_token: token });
    out = { at: Date.now(), granted: new Set((p.data || []).filter((x) => x.status === 'granted').map((x) => x.permission)), err: null };
  } catch (e) { out = { at: Date.now(), granted: null, err: (e && e.message) ? e.message : 'onbekende fout' }; }
  _permCache.set(key, out);
  if (_permCache.size > 500) _permCache.clear();
  return out;
}
// Controle vooraf per geplande automatische post (gedeeld door het bord en de assistent).
async function postReadiness(wsId, okClient) {
    const hasCarousel = await postCarouselAvailable();
    const hasType = await postTypeAvailable();
    const hasBoth = await publishBothAvailable();
    const hasSeries = hasType && hasCarousel && await storySeriesAvailable();
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT p.id, p.publish_channel, p.scheduled_at, p.publish_attempts, p.publish_error,
              ${hasSeries ? 'p.story_done,' : ''}
              ${hasType ? 'p.post_type,' : ''}
              ${hasCarousel ? 'p.carousel_asset_ids,' : ''}
              ${hasBoth ? 'p.ig_published_at, p.fb_published_at,' : ''}
              a.url AS asset_url, a.provider AS asset_provider, a.resource_type AS asset_type
         FROM marketing.content_posts p
         LEFT JOIN marketing.assets a ON a.id = p.asset_id
        WHERE p.workspace_id=$1 AND p.client_id=$2 AND p.auto_publish = true AND p.published_at IS NULL`,
      [wsId, okClient]
    )).rows);
    const out = {};
    if (!rows.length) return out;

    const creds = await resolveClientMeta(wsId, okClient);
    // Vervaldatum van het token dat echt gebruikt wordt (klant-token gaat voor werkplek-token).
    let tokenExpires = null; let igLoginExpires = null;
    try {
      const ci = await withReadConnection(async (c) => (await c.query(
        'SELECT (meta_access_token IS NOT NULL) AS has_tok, meta_token_expires_at, ig_login_expires_at FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
      )).rows[0]) || {};
      igLoginExpires = ci.ig_login_expires_at || null;
      if (ci.has_tok) tokenExpires = ci.meta_token_expires_at || null;
      else {
        const wi = await withReadConnection(async (c) => (await c.query(
          'SELECT meta_token_expires_at FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
        )).rows[0]) || {};
        tokenExpires = wi.meta_token_expires_at || null;
      }
    } catch (_) { /* vervaldatum optioneel */ }
    const now = Date.now();
    const fbExpired = !!(creds.token && tokenExpires && new Date(tokenExpires).getTime() < now);
    const perms = creds.token ? await tokenPermissions(creds.token) : null;
    let igR = null; let igErr = null;
    try { igR = await igPublishRoute(creds); } catch (e) { igErr = (e && e.message) ? e.message : 'Instagram-koppeling ontbreekt'; }
    const fmt = (d) => { try { return new Date(d).toLocaleDateString('nl-NL', { timeZone: 'Europe/Amsterdam', day: 'numeric', month: 'short', year: 'numeric' }); } catch (_) { return String(d); } };

    for (const p of rows) {
      const issues = []; const unknown = [];
      const isCarousel = hasType && p.post_type === 'carrousel';
      const isSeries = hasType && p.post_type === 'storyreeks';
      let channels;
      // Een story-reeks gaat altijd alleen naar Instagram (zoals de planner).
      if (isSeries && hasSeries && p.publish_channel === 'both' && hasBoth) channels = ['instagram'];
      else if (p.publish_channel === 'both') channels = hasBoth ? ['instagram', 'facebook'] : null;
      else channels = [p.publish_channel === 'facebook' ? 'facebook' : 'instagram'];
      if (isSeries && !hasSeries) {
        issues.push('De story-reeks staat uit (migratie 036 ontbreekt of de reeks is uitgezet). De planner laat deze post liggen.');
        channels = [];
      } else if (channels === null) {
        issues.push('"Instagram en Facebook" staat uit, de planner laat deze post liggen. Kies een kanaal in de post.');
        channels = [];
      }
      for (const ch of channels) {
        if (ch === 'instagram' && p.ig_published_at) continue;
        if (ch === 'facebook' && p.fb_published_at) continue;
        if (ch === 'instagram') {
          if (igErr) issues.push('Instagram: ' + igErr);
          else if (igR && igR.isIgLogin) {
            if (igLoginExpires && new Date(igLoginExpires).getTime() < now) issues.push('Instagram: de Instagram-login is verlopen op ' + fmt(igLoginExpires) + '. Koppel opnieuw via Instagram.');
          } else if (perms && perms.err) unknown.push('Instagram: rechten konden niet gecontroleerd worden (' + perms.err + ').');
          else if (perms && !perms.granted.has('instagram_content_publish')) issues.push('Instagram: de koppeling mist het recht om te publiceren (instagram_content_publish). Klik op Werkplek-koppeling, Koppel met Facebook.');
          if (isCarousel && !schedTypesOn()) issues.push('Instagram: een carrousel wordt nog niet automatisch geplaatst. Gebruik Nu publiceren.');
          else if (isSeries) {
            const all = await resolveCarouselAssets(wsId, okClient, p.carousel_asset_ids);
            const items = all.slice(0, STORY_SERIES_MAX);
            if (items.length < 2) issues.push('Instagram: een story-reeks heeft minimaal 2 bestanden nodig. Kies ze onderaan in de post.');
            else {
              const left = items.length - Math.min(Number(p.story_done) || 0, items.length);
              if (igR && left > 0) {
                const q = await igPublishingQuota(igR);
                if (q && q.usage + left > q.total) issues.push('Instagram: de reeks past nu niet binnen de dagelijkse grens (' + q.usage + ' van ' + q.total + ' plaatsingen via apps gebruikt in de afgelopen 24 uur, de reeks heeft er nog ' + left + ' nodig).');
              }
            }
          } else if (isCarousel) {
            const items = hasCarousel ? await resolveCarouselAssets(wsId, okClient, p.carousel_asset_ids) : [];
            if (items.length < 2) issues.push('Instagram: een carrousel heeft minimaal 2 bestanden nodig. Kies ze onderaan in de post.');
          } else if (!(p.asset_url && p.asset_provider === 'cloudinary')) issues.push('Instagram: er is geen beeld gekozen (Instagram vereist een afbeelding of video).');
          else if (hasType && p.post_type === 'reel' && p.asset_type !== 'video') issues.push('Instagram: een Reel vereist een video. Met dit beeld wordt het een gewone post.');
        } else {
          if (!creds.token) issues.push('Facebook: er is geen Facebook-koppeling (Koppel met Facebook).');
          else if (!creds.pageId) issues.push('Facebook: er is geen Facebook-pagina gekoppeld bij deze klant.');
          else if (perms && perms.err) unknown.push('Facebook: rechten konden niet gecontroleerd worden (' + perms.err + ').');
          else if (perms && !perms.granted.has('pages_manage_posts')) issues.push('Facebook: de koppeling mist het recht om op de pagina te posten (pages_manage_posts). Klik op Werkplek-koppeling, Koppel met Facebook.');
          if (isCarousel && !fbCarouselOn()) issues.push('Facebook: een carrousel kan niet naar Facebook. Kies het kanaal Instagram.');
          else if (isCarousel) {
            const fItems = hasCarousel ? await resolveCarouselAssets(wsId, okClient, p.carousel_asset_ids) : [];
            if (carouselHasVideo(fItems)) issues.push('Facebook: ' + FB_CAROUSEL_VIDEO_MSG.charAt(0).toLowerCase() + FB_CAROUSEL_VIDEO_MSG.slice(1) + (channels.includes('instagram') ? ' Zo wordt de post ook niet op Instagram geplaatst.' : ''));
          }
          if (hasType && (p.post_type === 'story' || p.post_type === 'storyreeks') && schedTypesOn()) issues.push('Facebook: een story kan alleen naar Instagram. Kies het kanaal Instagram.');
        }
      }
      const needsFbToken = channels.includes('facebook') || (channels.includes('instagram') && !(igR && igR.isIgLogin));
      if (needsFbToken && fbExpired) issues.push('De Meta-koppeling is verlopen op ' + fmt(tokenExpires) + '. Klik op Werkplek-koppeling, Koppel met Facebook.');
      if ((p.publish_attempts || 0) >= 5) issues.push('De planner is gestopt na 5 mislukte pogingen' + (p.publish_error ? (' (' + String(p.publish_error).slice(0, 160) + ')') : '') + '. Open de post en sla op om opnieuw te proberen.');
      out[p.id] = { status: issues.length ? 'niet_klaar' : (unknown.length ? 'onbekend' : 'klaar'), issues, unknown, scheduled_at: p.scheduled_at };
    }
    return out;
}
router.get('/api/mkt/clients/:clientId/posts/readiness', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    res.json({ success: true, posts: await postReadiness(wsId, okClient) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Nieuwe post aanmaken voor een klant.
router.post('/api/mkt/clients/:clientId/posts', requireMkt, async (req, res) => {
  try {
    if (!mktMayEditContent(req, req.params.clientId)) return res.status(403).json({ error: 'Geen rechten om content te beheren' });
    const isClient = mktClientLocked(req); // klant-login: geen automatisch publiceren of kanaalkeuze
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const { title, body, channel, status, scheduled_at, asset_id, auto_publish, publish_channel } = req.body || {};
    if (!title || !String(title).trim()) return res.status(400).json({ error: 'Titel is verplicht' });
    const ch = POST_CHANNELS.includes(channel) ? channel : 'other';
    const st = (await isValidPostStatus(wsId, status, okClient)) ? status : 'idea';
    let when = null;
    if (scheduled_at) {
      const d = new Date(scheduled_at);
      if (isNaN(d.getTime())) return res.status(400).json({ error: 'Ongeldige planningsdatum' });
      when = d;
    }
    // Optionele koppeling aan een asset: moet bij dezelfde klant horen.
    let assetId = null;
    if (asset_id) {
      const ok = await withReadConnection(async (c) => (await c.query(
        'SELECT id FROM marketing.assets WHERE id=$1 AND client_id=$2 AND workspace_id=$3', [asset_id, okClient, wsId]
      )).rows[0]);
      if (ok) assetId = ok.id;
    }
    const autoPub = !isClient && auto_publish === true && !!when;
    const pubCh = await normalizePublishChannel(isClient ? undefined : publish_channel);
    const extras = await postExtrasAvailable();
    const assignees = extras
      ? (isClient ? await clientAssignees(wsId, req.body && req.body.assignees, []) : await sanitizeAssignees(wsId, req.body && req.body.assignees, okClient, []))
      : [];
    const checklist = extras ? (sanitizeChecklist(req.body && req.body.checklist) || []) : [];
    const row = await withWriteConnection(async (c) => (await c.query(
      extras
        ? `INSERT INTO marketing.content_posts (workspace_id, client_id, title, body, channel, status, scheduled_at, asset_id, auto_publish, publish_channel, created_by, assignees, checklist)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
             RETURNING id, client_id, title, body, channel, status, scheduled_at, asset_id, auto_publish, publish_channel, approval, approval_note, approval_at, created_at, updated_at, assignees, checklist`
        : `INSERT INTO marketing.content_posts (workspace_id, client_id, title, body, channel, status, scheduled_at, asset_id, auto_publish, publish_channel, created_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
             RETURNING id, client_id, title, body, channel, status, scheduled_at, asset_id, auto_publish, publish_channel, approval, approval_note, approval_at, created_at, updated_at`,
      extras
        ? [wsId, okClient, String(title).trim(), body || null, ch, st, when, assetId, autoPub, pubCh, req.session.mkt.accountId || null, assignees, JSON.stringify(checklist)]
        : [wsId, okClient, String(title).trim(), body || null, ch, st, when, assetId, autoPub, pubCh, req.session.mkt.accountId || null]
    )).rows[0]);
    // Type (bericht/reel/story/carrousel) direct serverzijdig opslaan, los van de
    // vervolg-PATCH vanuit de browser. Anders kan een carrousel terugkomen als gewoon
    // bericht als die tweede call niet aankomt, en blijft de carrousel verborgen.
    if (req.body && req.body.post_type !== undefined && POST_TYPES.includes(req.body.post_type) && await postTypeAvailable()
        && (req.body.post_type !== 'storyreeks' || await storySeriesAvailable())) {
      try { await withWriteConnection(async (c) => c.query('UPDATE marketing.content_posts SET post_type=$1 WHERE id=$2 AND workspace_id=$3', [req.body.post_type, row.id, wsId])); row.post_type = req.body.post_type; } catch (_) { /* niet blokkerend */ }
    }
    // Carousel-bestanden opslaan (als meegegeven en de kolom beschikbaar is).
    let carouselWarn = null;
    if (Array.isArray(req.body && req.body.carousel_asset_ids) && req.body.carousel_asset_ids.length) {
      if (await postCarouselAvailable()) {
        const requested = req.body.carousel_asset_ids.length;
        const items = await resolveCarouselAssets(wsId, okClient, req.body.carousel_asset_ids);
        const cids = items.map((x) => x.id);
        try {
          await withWriteConnection(async (c) => c.query('UPDATE marketing.content_posts SET carousel_asset_ids=$1 WHERE id=$2 AND workspace_id=$3', [cids, row.id, wsId]));
          row.carousel_asset_ids = cids;
          if (cids.length < requested) carouselWarn = 'Niet alle carrousel-bestanden konden worden gekoppeld (' + cids.length + ' van ' + requested + ' bewaard). Controleer of de bestanden bij deze klant horen en opnieuw geupload zijn.';
        } catch (e) { carouselWarn = 'De carrousel-bestanden konden niet worden opgeslagen: ' + (e.message || 'onbekende fout'); }
      } else {
        carouselWarn = 'Carrousel kan nog niet worden opgeslagen: de database-kolom carousel_asset_ids ontbreekt (migratie 018).';
      }
    }
    // Week (los van de status) opslaan.
    if (req.body && req.body.board_week !== undefined && await postBoardWeekAvailable()) {
      let wk = null; const n = parseInt(req.body.board_week, 10); if (Number.isInteger(n) && n >= 1 && n <= 5) wk = n;
      try { await withWriteConnection(async (c) => c.query('UPDATE marketing.content_posts SET board_week=$1 WHERE id=$2 AND workspace_id=$3', [wk, row.id, wsId])); row.board_week = wk; } catch (_) { /* niet blokkerend */ }
    }
    await logPostActivity(wsId, row.id, req.session.mkt.accountId, req.session.mkt.email, 'created', null);
    res.json({ success: true, post: row, warning: carouselWarn || undefined });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Post bijwerken (titel, tekst, kanaal, status, planning).
router.patch('/api/mkt/posts/:id', requireMkt, async (req, res) => {
  try {
    const isClient = mktClientLocked(req);
    if (isClient ? !clientFullOn() : !mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om content te beheren' });
    const wsId = req.session.mkt.workspaceId;
    const b = { ...(req.body || {}) };
    const extras = await postExtrasAvailable();
    // Klant-login: alleen posts van de eigen klant. Publiceren (automatisch, kanaal) en
    // "ter goedkeuring" blijven bij het team; die velden worden genegeerd.
    let clientPost = null;
    if (isClient) {
      clientPost = await withReadConnection(async (c) => (await c.query(
        `SELECT id, auto_publish, published_at, scheduled_at${extras ? ', assignees' : ''}
           FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 AND client_id=$3`,
        [req.params.id, wsId, mktLockedClientId(req)]
      )).rows[0]);
      if (!clientPost) return res.status(404).json({ error: 'Post niet gevonden' });
      delete b.auto_publish; delete b.publish_channel; delete b.approval;
      // De tijd van een post die automatisch geplaatst gaat worden, verzet alleen het team
      // (anders plaatst de planner hem op een ander moment, of meteen bij een tijd in het verleden).
      if (b.scheduled_at !== undefined && clientPost.auto_publish && !clientPost.published_at) {
        const nw = (b.scheduled_at === '' || b.scheduled_at === null) ? null : new Date(b.scheduled_at);
        // Op hele minuten vergelijken (het datumveld in de workspace kent geen seconden).
        const oldT = clientPost.scheduled_at ? Math.floor(new Date(clientPost.scheduled_at).getTime() / 60000) : null;
        const newT = (nw && !isNaN(nw.getTime())) ? Math.floor(nw.getTime() / 60000) : null;
        if (newT !== oldT) return res.status(403).json({ error: 'Deze post wordt automatisch geplaatst. Vraag je marketingteam om de datum of tijd te wijzigen.' });
        delete b.scheduled_at;
      }
    }
    // Oude status onthouden om een verplaatsing in het activiteiten-log te zetten.
    let oldStatus = null; let postClient = null;
    if (b.status !== undefined || b.labels !== undefined) {
      const pr = await withReadConnection(async (c) => (await c.query('SELECT status, client_id FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2', [req.params.id, wsId])).rows[0]);
      if (b.status !== undefined) oldStatus = pr ? pr.status : null;
      postClient = pr ? pr.client_id : null;
    }
    const sets = [], vals = []; let i = 1;
    if (b.title !== undefined) {
      if (!String(b.title).trim()) return res.status(400).json({ error: 'Titel mag niet leeg zijn' });
      sets.push(`title=$${i++}`); vals.push(String(b.title).trim());
    }
    if (b.body !== undefined) { sets.push(`body=$${i++}`); vals.push(b.body === '' ? null : b.body); }
    if (b.channel !== undefined && POST_CHANNELS.includes(b.channel)) { sets.push(`channel=$${i++}`); vals.push(b.channel); }
    let movedPostedTo;
    if (b.status !== undefined && await isValidPostStatus(wsId, b.status, postClient)) {
      if (oldStatus === 'published' && postedInPlaceOn() && await postBoardColAvailable()) {
        // Een geplaatste post blijft geplaatst (status 'published', de planner pakt hem nooit opnieuw);
        // verslepen verplaatst alleen de kaart (board_col). Status 'published' meesturen (bijv. opslaan
        // in het postvenster) verandert niets aan de plek van de kaart.
        if (b.status !== 'published') {
          movedPostedTo = b.status;
          sets.push(`board_col=$${i++}`); vals.push(movedPostedTo);
        }
      } else { sets.push(`status=$${i++}`); vals.push(b.status); }
    }
    if (b.post_type !== undefined && POST_TYPES.includes(b.post_type) && await postTypeAvailable()
        && (b.post_type !== 'storyreeks' || await storySeriesAvailable())) { sets.push(`post_type=$${i++}`); vals.push(b.post_type); }
    let carouselWarn = null;
    if (b.carousel_asset_ids !== undefined) {
      if (await postCarouselAvailable()) {
        const prow = await withReadConnection(async (c) => (await c.query('SELECT client_id FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2', [req.params.id, wsId])).rows[0]);
        if (prow) {
          const requested = Array.isArray(b.carousel_asset_ids) ? b.carousel_asset_ids.length : 0;
          const items = await resolveCarouselAssets(wsId, prow.client_id, b.carousel_asset_ids);
          sets.push(`carousel_asset_ids=$${i++}`); vals.push(items.map((x) => x.id));
          if (requested && items.length < requested) carouselWarn = 'Niet alle carrousel-bestanden konden worden gekoppeld (' + items.length + ' van ' + requested + ' bewaard). Controleer of de bestanden bij deze klant horen en opnieuw geupload zijn.';
        }
      } else if (Array.isArray(b.carousel_asset_ids) && b.carousel_asset_ids.length) {
        carouselWarn = 'Carrousel kan nog niet worden opgeslagen: de database-kolom carousel_asset_ids ontbreekt (migratie 018).';
      }
    }
    if (b.board_week !== undefined && await postBoardWeekAvailable()) {
      let wk = null; const n = parseInt(b.board_week, 10); if (Number.isInteger(n) && n >= 1 && n <= 5) wk = n;
      sets.push(`board_week=$${i++}`); vals.push(wk);
    }
    if (b.reel_cover_asset_id !== undefined && await postReelCoverAvailable()) {
      if (!b.reel_cover_asset_id) { sets.push(`reel_cover_asset_id=$${i++}`); vals.push(null); }
      else {
        const okCover = await withReadConnection(async (c) => (await c.query(
          `SELECT a.id FROM marketing.assets a
             JOIN marketing.content_posts p ON p.client_id = a.client_id AND p.workspace_id = a.workspace_id
            WHERE a.id=$1 AND p.id=$2 AND a.workspace_id=$3 AND a.resource_type='image' AND a.provider='cloudinary'`,
          [parseInt(b.reel_cover_asset_id, 10) || 0, req.params.id, wsId]
        )).rows[0]);
        if (!okCover) return res.status(400).json({ error: 'De omslag moet een afbeelding uit Content van deze klant zijn.' });
        sets.push(`reel_cover_asset_id=$${i++}`); vals.push(okCover.id);
      }
    }
    if (b.cover_color !== undefined && await postCoverAvailable()) {
      const cc = validColHexColor(b.cover_color); if (cc === undefined) return res.status(400).json({ error: 'Ongeldige omslagkleur (gebruik #RRGGBB)' });
      sets.push(`cover_color=$${i++}`); vals.push(cc);
    }
    if (b.labels !== undefined && await contentLabelsAvailable()) {
      let clean = Array.isArray(b.labels) ? b.labels.map((x) => String(x)).filter((x) => CONTENT_LABEL_KEYS.includes(x) || /^c\d+$/.test(x)) : [];
      // Eigen labels (c<id>) alleen als ze gedeeld zijn of van de klant van de post (migratie 037).
      const own = clean.filter((x) => /^c\d+$/.test(x)).map((x) => parseInt(x.slice(1), 10));
      if (own.length && postClient != null && await contentLabelDefsAvailable() && await boardScopeAvailable()) {
        const params = [wsId, own];
        const extra = boardScopeWhere(true, postClient, params);
        const okIds = new Set((await withReadConnection(async (c) => (await c.query(
          `SELECT id FROM marketing.content_labels WHERE workspace_id=$1 AND id = ANY($2::int[])${extra}`, params
        )).rows)).map((r) => 'c' + r.id));
        clean = clean.filter((x) => !/^c\d+$/.test(x) || okIds.has(x));
      }
      sets.push(`labels=$${i++}`); vals.push(clean);
    }
    if (b.blocks !== undefined && await contentBlocksAvailable()) {
      const clean = sanitizeBlocks(b.blocks);
      if (clean) {
        sets.push(`content_blocks=$${i++}::jsonb`); vals.push(JSON.stringify(clean));
        // body synchroon houden met de tekstblokken (voor caption/publiceren) als de client geen aparte body meestuurt.
        if (b.body === undefined) {
          const joined = clean.filter((x) => x.type === 'text' && x.text).map((x) => x.text).join('\n\n');
          sets.push(`body=$${i++}`); vals.push(joined || null);
        }
      }
    }
    if (extras && b.assignees !== undefined) {
      let a;
      if (isClient) a = await clientAssignees(wsId, b.assignees, clientPost.assignees);
      else {
        const ap = await withReadConnection(async (c) => (await c.query(
          'SELECT client_id, assignees FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2', [req.params.id, wsId]
        )).rows[0]);
        a = await sanitizeAssignees(wsId, b.assignees, ap ? ap.client_id : null, ap ? ap.assignees : []);
      }
      sets.push(`assignees=$${i++}`); vals.push(a);
    }
    if (extras && b.checklist !== undefined) { const cl = sanitizeChecklist(b.checklist) || []; sets.push(`checklist=$${i++}::jsonb`); vals.push(JSON.stringify(cl)); }
    // Marketeer mag alleen 'ter goedkeuring' zetten of intrekken; goedkeuren doet de klant via de portal.
    if (b.approval !== undefined && (b.approval === 'pending' || b.approval === 'none')) {
      sets.push(`approval=$${i++}`); vals.push(b.approval);
      sets.push(`approval_note=NULL`); sets.push(`approval_at=NULL`);
    }
    if (b.scheduled_at !== undefined) {
      if (b.scheduled_at === '' || b.scheduled_at === null) { sets.push(`scheduled_at=$${i++}`); vals.push(null); }
      else {
        const d = new Date(b.scheduled_at);
        if (isNaN(d.getTime())) return res.status(400).json({ error: 'Ongeldige planningsdatum' });
        sets.push(`scheduled_at=$${i++}`); vals.push(d);
      }
    }
    // Asset koppelen of loskoppelen. Alleen een asset van dezelfde klant is toegestaan.
    if (b.asset_id !== undefined) {
      if (!b.asset_id) { sets.push(`asset_id=$${i++}`); vals.push(null); }
      else {
        const ok = await withReadConnection(async (c) => (await c.query(
          `SELECT a.id FROM marketing.assets a
             JOIN marketing.content_posts p ON p.client_id = a.client_id
            WHERE a.id=$1 AND p.id=$2 AND a.workspace_id=$3`, [b.asset_id, req.params.id, wsId]
        )).rows[0]);
        if (ok) { sets.push(`asset_id=$${i++}`); vals.push(ok.id); }
      }
    }
    if (b.publish_channel !== undefined && (b.publish_channel === 'instagram' || b.publish_channel === 'facebook' || (b.publish_channel === 'both' && await publishBothAvailable()))) {
      sets.push(`publish_channel=$${i++}`); vals.push(b.publish_channel);
    }
    // Automatisch publiceren aan/uit.
    // Het formulier stuurt bij ELKE keer opslaan auto_publish=true mee. Vroeger zette dat
    // published_at altijd terug, waardoor de planner een al geplaatste post met een tijd in
    // het verleden binnen een minuut opnieuw plaatste. Nu:
    // - nog niet geplaatst: teller en fout resetten (opnieuw proberen), zoals voorheen;
    // - al geplaatst: alleen opnieuw plannen als er bewust een NIEUWE tijd in de toekomst
    //   is gekozen; anders blijft de post geplaatst en gebeurt er niets.
    // Terugval naar de oude werking: MKT_AUTOPUB_OLD_RESET=1.
    if (b.auto_publish !== undefined) {
      const on = b.auto_publish === true;
      sets.push(`auto_publish=$${i++}`); vals.push(on);
      if (on && process.env.MKT_AUTOPUB_OLD_RESET === '1') {
        sets.push(`publish_attempts=0`); sets.push(`published_at=NULL`); sets.push(`publish_error=NULL`);
      } else if (on) {
        const old = await withReadConnection(async (c) => (await c.query(
          'SELECT published_at, scheduled_at FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2', [req.params.id, wsId]
        )).rows[0]);
        if (old && !old.published_at) {
          sets.push(`publish_attempts=0`); sets.push(`publish_error=NULL`);
        } else if (old && old.published_at) {
          const nw = (b.scheduled_at !== undefined && b.scheduled_at !== '' && b.scheduled_at !== null) ? new Date(b.scheduled_at) : null;
          const oldT = old.scheduled_at ? new Date(old.scheduled_at).getTime() : null;
          const replanned = nw && !isNaN(nw.getTime()) && nw.getTime() > Date.now() && nw.getTime() !== oldT;
          if (replanned) {
            sets.push(`publish_attempts=0`); sets.push(`published_at=NULL`); sets.push(`publish_error=NULL`);
            if (await publishBothAvailable()) { sets.push(`ig_published_at=NULL`); sets.push(`fb_published_at=NULL`); }
            // Story-reeks opnieuw ingepland: weer vanaf de eerste story.
            if (await storySeriesAvailable()) sets.push(`story_done=0`);
          }
        }
      }
    }
    // Geplaatste post met alleen status 'published' (opslaan of naar "Gepost" slepen): niets te doen.
    if (!sets.length && oldStatus === 'published' && b.status === 'published') return res.json({ success: true, unchanged: true });
    if (!sets.length) return res.status(400).json({ error: 'Niets om bij te werken' });
    sets.push(`updated_at=now()`);
    vals.push(req.params.id, wsId);
    let clientCond = '';
    // Parameters: id=$i, werkplek=$i+1, klant=$i+2.
    if (isClient) { vals.push(mktLockedClientId(req)); clientCond = ` AND client_id=$${i + 2}`; }
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.content_posts SET ${sets.join(', ')}
        WHERE id=$${i++} AND workspace_id=$${i}${clientCond}
       RETURNING id, client_id, title, body, channel, status, scheduled_at, asset_id, auto_publish, publish_channel, published_at, publish_error, approval, approval_note, approval_at, created_at, updated_at${extras ? ', assignees, checklist' : ''}`, vals
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Post niet gevonden' });
    if (movedPostedTo) {
      await logPostActivity(wsId, row.id, req.session.mkt.accountId, req.session.mkt.email, 'moved', movedPostedTo);
    } else if (b.status !== undefined && oldStatus !== null && row.status !== oldStatus) {
      await logPostActivity(wsId, row.id, req.session.mkt.accountId, req.session.mkt.email, 'moved', row.status);
    }
    res.json({ success: true, post: row, warning: carouselWarn || undefined });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Post verwijderen.
router.delete('/api/mkt/posts/:id', requireMkt, async (req, res) => {
  try {
    const isClient = mktClientLocked(req);
    if (isClient ? !clientFullOn() : !mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om content te beheren' });
    // Klant-login: alleen posts van de eigen klant.
    const done = await withWriteConnection(async (c) => (await c.query(
      isClient
        ? `DELETE FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 AND client_id=$3 RETURNING id`
        : `DELETE FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 RETURNING id`,
      isClient ? [req.params.id, req.session.mkt.workspaceId, mktLockedClientId(req)] : [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Post niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Activiteiten-log van een kaart (aangemaakt, verplaatst, ...).
router.get('/api/mkt/clients/:clientId/posts/:postId/activity', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await postActivityAvailable())) return res.json({ success: true, activity: [] });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!(await postInClient(req.params.postId, okClient, wsId))) return res.status(404).json({ error: 'Kaart niet gevonden' });
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, actor_account_id, actor_name, action, detail, created_at
         FROM marketing.content_post_activity
        WHERE workspace_id=$1 AND post_id=$2
        ORDER BY created_at DESC LIMIT 50`, [wsId, req.params.postId]
    )).rows);
    res.json({ success: true, activity: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Handmatige volgorde van kaarten binnen een kolom opslaan (verticaal slepen).
// Ontvangt de volledige volgorde van post-ids van een kolom en zet board_position.
router.post('/api/mkt/clients/:clientId/posts/reorder', requireMkt, async (req, res) => {
  try {
    if (!mktMayEditContent(req, req.params.clientId)) return res.status(403).json({ error: 'Geen rechten om content te beheren' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!(await postBoardPosAvailable())) return res.json({ success: true, saved: false });
    const ids = Array.isArray(req.body && req.body.ids)
      ? req.body.ids.map((x) => parseInt(x, 10)).filter(Number.isInteger) : [];
    if (!ids.length) return res.json({ success: true, saved: true });
    await withWriteConnection(async (c) => {
      for (let i = 0; i < ids.length; i++) {
        await c.query(
          'UPDATE marketing.content_posts SET board_position=$1 WHERE id=$2 AND workspace_id=$3 AND client_id=$4',
          [i, ids[i], wsId, okClient]
        );
      }
    });
    res.json({ success: true, saved: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ---- Opmerkingen op een contentkaart (agency <-> klant) ----
// Controleert dat de post bij deze klant + workspace hoort.
async function postInClient(postId, clientId, wsId) {
  return await withReadConnection(async (c) => (await c.query(
    'SELECT id FROM marketing.content_posts WHERE id=$1 AND client_id=$2 AND workspace_id=$3', [postId, clientId, wsId]
  )).rows[0]);
}
router.get('/api/mkt/clients/:clientId/posts/:postId/comments', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentCommentsAvailable())) return res.json({ success: true, comments: [] });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, author_account_id, author_role, author_name, body, created_at, updated_at
         FROM marketing.content_comments WHERE workspace_id=$1 AND client_id=$2 AND post_id=$3 ORDER BY created_at ASC`,
      [wsId, okClient, req.params.postId]
    )).rows);
    res.json({ success: true, comments: rows, me: req.session.mkt.accountId || null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Opmerkingen van een post zijn bekeken: vanaf nu niet meer "nieuw" voor deze lezer (migratie 042).
router.post('/api/mkt/clients/:clientId/posts/:postId/comments/read', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!/^\d+$/.test(String(req.params.postId))) return res.status(400).json({ error: 'Ongeldige post' });
    if (!(await commentReadsAvailable())) return res.json({ success: true, stored: false });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!(await postInClient(req.params.postId, okClient, wsId))) return res.status(404).json({ error: 'Post niet gevonden' });
    const stored = await markCommentsRead(req, wsId, Number(req.params.postId));
    res.json({ success: true, stored });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/clients/:clientId/posts/:postId/comments', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentCommentsAvailable())) return res.status(503).json({ error: 'Opmerkingen zijn nog niet ingeschakeld (migratie 007 nog niet gedraaid).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!(await postInClient(req.params.postId, okClient, wsId))) return res.status(404).json({ error: 'Post niet gevonden' });
    const body = String((req.body && req.body.body) || '').trim();
    if (!body) return res.status(400).json({ error: 'Bericht is leeg' });
    if (body.length > 4000) return res.status(400).json({ error: 'Bericht te lang (max 4000 tekens)' });
    const m = req.session.mkt;
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.content_comments (workspace_id, client_id, post_id, author_account_id, author_role, author_name, body)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, author_account_id, author_role, author_name, body, created_at, updated_at`,
      [wsId, okClient, req.params.postId, m.accountId || null, m.role || null, m.email || null, body]
    )).rows[0]);
    // Wie reageert, heeft de eerdere opmerkingen gezien (best-effort).
    try { await markCommentsRead(req, wsId, Number(req.params.postId)); } catch (_) { /* niet erg */ }
    res.json({ success: true, comment: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.patch('/api/mkt/clients/:clientId/posts/:postId/comments/:commentId', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentCommentsAvailable())) return res.status(503).json({ error: 'Opmerkingen zijn nog niet ingeschakeld.' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const body = String((req.body && req.body.body) || '').trim();
    if (!body) return res.status(400).json({ error: 'Bericht is leeg' });
    if (body.length > 4000) return res.status(400).json({ error: 'Bericht te lang (max 4000 tekens)' });
    const m = req.session.mkt;
    const out = await withWriteConnection(async (c) => {
      const row = (await c.query('SELECT id, author_account_id FROM marketing.content_comments WHERE id=$1 AND workspace_id=$2 AND client_id=$3 AND post_id=$4', [req.params.commentId, wsId, okClient, req.params.postId])).rows[0];
      if (!row) return { code: 404, error: 'Opmerking niet gevonden' };
      if (!mktMayEditFeedback(m, row)) return { code: 403, error: 'Geen rechten om deze opmerking te bewerken' };
      const upd = (await c.query('UPDATE marketing.content_comments SET body=$1, updated_at=now() WHERE id=$2 RETURNING id, author_account_id, author_role, author_name, body, created_at, updated_at', [body, req.params.commentId])).rows[0];
      return { comment: upd };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true, comment: out.comment });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.delete('/api/mkt/clients/:clientId/posts/:postId/comments/:commentId', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentCommentsAvailable())) return res.status(503).json({ error: 'Opmerkingen zijn nog niet ingeschakeld.' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const m = req.session.mkt;
    const out = await withWriteConnection(async (c) => {
      const row = (await c.query('SELECT id, author_account_id FROM marketing.content_comments WHERE id=$1 AND workspace_id=$2 AND client_id=$3 AND post_id=$4', [req.params.commentId, wsId, okClient, req.params.postId])).rows[0];
      if (!row) return { code: 404, error: 'Opmerking niet gevonden' };
      if (!mktMayEditFeedback(m, row)) return { code: 403, error: 'Geen rechten om deze opmerking te verwijderen' };
      await c.query('DELETE FROM marketing.content_comments WHERE id=$1', [req.params.commentId]);
      return { ok: true };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- Client-items: To do en Documenten per klant ----
router.get('/api/mkt/clients/:clientId/items', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await clientItemsAvailable())) return res.json({ success: true, items: [], enhanced: false });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const kind = (req.query.kind === 'document') ? 'document' : 'todo';
    const enhanced = await clientItemsEnhancedAvailable();
    const rows = await withReadConnection(async (c) => (await c.query(
      enhanced
        ? `SELECT ci.id, ci.kind, ci.title, ci.url, ci.done, ci.created_at,
                  ci.assignee_account_id, to_char(ci.due_date,'YYYY-MM-DD') AS due_date,
                  COALESCE(ac.full_name, ac.email) AS assignee_name
             FROM marketing.client_items ci
             LEFT JOIN marketing.accounts ac ON ac.id = ci.assignee_account_id
            WHERE ci.workspace_id=$1 AND ci.client_id=$2 AND ci.kind=$3
            ORDER BY ci.done ASC, ci.due_date ASC NULLS LAST, ci.created_at DESC`
        : 'SELECT id, kind, title, url, done, created_at FROM marketing.client_items WHERE workspace_id=$1 AND client_id=$2 AND kind=$3 ORDER BY done ASC, created_at DESC',
      [wsId, okClient, kind]
    )).rows);
    res.json({ success: true, items: rows, enhanced });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/clients/:clientId/items', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await clientItemsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld (migratie 010 nog niet gedraaid).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const kind = (req.body && req.body.kind === 'document') ? 'document' : 'todo';
    const title = String((req.body && req.body.title) || '').trim();
    if (!title) return res.status(400).json({ error: 'Titel is verplicht' });
    let url = String((req.body && req.body.url) || '').trim().slice(0, 2000) || null;
    if (url && !/^https?:\/\//i.test(url)) url = 'https://' + url;
    const enhanced = await clientItemsEnhancedAvailable();
    const assignee = enhanced ? await validateAssignee(wsId, req.body && req.body.assignee_account_id, mktCanManage(req), okClient) : null;
    const due = enhanced ? validateDueDate(req.body && req.body.due_date) : null;
    const row = await withWriteConnection(async (c) => (await c.query(
      enhanced
        ? `INSERT INTO marketing.client_items (workspace_id, client_id, kind, title, url, created_by, assignee_account_id, due_date)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             RETURNING id, kind, title, url, done, created_at, assignee_account_id, to_char(due_date,'YYYY-MM-DD') AS due_date`
        : `INSERT INTO marketing.client_items (workspace_id, client_id, kind, title, url, created_by)
             VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, kind, title, url, done, created_at`,
      enhanced
        ? [wsId, okClient, kind, title.slice(0, 500), url, req.session.mkt.accountId || null, assignee, due]
        : [wsId, okClient, kind, title.slice(0, 500), url, req.session.mkt.accountId || null]
    )).rows[0]);
    res.json({ success: true, item: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.patch('/api/mkt/clients/:clientId/items/:id', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await clientItemsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld.' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const enhanced = await clientItemsEnhancedAvailable();
    const b = req.body || {}; const sets = []; const vals = []; let i = 1;
    if (b.title !== undefined) { if (!String(b.title).trim()) return res.status(400).json({ error: 'Titel mag niet leeg zijn' }); sets.push(`title=$${i++}`); vals.push(String(b.title).trim().slice(0, 500)); }
    if (b.url !== undefined) { let u = String(b.url || '').trim().slice(0, 2000); if (u && !/^https?:\/\//i.test(u)) u = 'https://' + u; sets.push(`url=$${i++}`); vals.push(u || null); }
    if (b.done !== undefined) { sets.push(`done=$${i++}`); vals.push(b.done === true); }
    if (enhanced && b.assignee_account_id !== undefined) {
      const curA = await withReadConnection(async (c) => (await c.query('SELECT assignee_account_id FROM marketing.client_items WHERE id=$1 AND workspace_id=$2 AND client_id=$3', [req.params.id, wsId, okClient])).rows[0]);
      const a = await validateAssignee(wsId, b.assignee_account_id, mktCanManage(req), okClient, curA ? curA.assignee_account_id : null); sets.push(`assignee_account_id=$${i++}`); vals.push(a); }
    if (enhanced && b.due_date !== undefined) { const dd = validateDueDate(b.due_date); sets.push(`due_date=$${i++}`); vals.push(dd); }
    if (!sets.length) return res.status(400).json({ error: 'Niets om bij te werken' });
    vals.push(req.params.id, wsId, okClient);
    const ret = enhanced
      ? `id, kind, title, url, done, created_at, assignee_account_id, to_char(due_date,'YYYY-MM-DD') AS due_date`
      : `id, kind, title, url, done, created_at`;
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.client_items SET ${sets.join(', ')} WHERE id=$${i++} AND workspace_id=$${i++} AND client_id=$${i} RETURNING ${ret}`, vals
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Item niet gevonden' });
    res.json({ success: true, item: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.delete('/api/mkt/clients/:clientId/items/:id', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await clientItemsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld.' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const done = await withWriteConnection(async (c) => (await c.query(
      'DELETE FROM marketing.client_items WHERE id=$1 AND workspace_id=$2 AND client_id=$3 RETURNING id', [req.params.id, wsId, okClient]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Item niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Teamleden van deze workspace, plus (alleen voor het team) de klant-logins van deze
// workspace met de naam van hun klant. Voor het toewijzen van taken en posts.
router.get('/api/mkt/members', requireMkt, async (req, res) => {
  try {
    const wsId = req.session.mkt.workspaceId;
    const rows = await withReadConnection(async (c) => (await c.query(
      "SELECT id, COALESCE(full_name, email) AS name, email FROM marketing.accounts WHERE workspace_id=$1 AND role <> 'client' AND active=true ORDER BY COALESCE(full_name, email) ASC",
      [wsId]
    )).rows);
    let clientMembers = [];
    if (assignClientsOn() && mktCanManage(req)) {
      clientMembers = await withReadConnection(async (c) => (await c.query(
        `SELECT a.id, COALESCE(a.full_name, a.email) AS name, a.email, a.client_id, cl.name AS client_name
           FROM marketing.accounts a
           LEFT JOIN marketing.clients cl ON cl.id = a.client_id AND cl.workspace_id = a.workspace_id
          WHERE a.workspace_id=$1 AND a.role = 'client' AND a.active=true
          ORDER BY cl.name ASC NULLS LAST, COALESCE(a.full_name, a.email) ASC`,
        [wsId]
      )).rows);
    }
    res.json({ success: true, members: rows, client_members: clientMembers });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Beheer: de client-logins (rol 'client') gegroepeerd per klant. Alleen eigenaar/manager.
router.get('/api/mkt/client-users', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const data = await withReadConnection(async (c) => {
      const clients = (await c.query(
        'SELECT id, name FROM marketing.clients WHERE workspace_id=$1 ORDER BY name ASC', [wsId]
      )).rows;
      const users = (await c.query(
        "SELECT id, client_id, COALESCE(full_name, email) AS name, email, active, to_char(last_login_at,'YYYY-MM-DD') AS last_login FROM marketing.accounts WHERE workspace_id=$1 AND role='client' AND client_id IS NOT NULL ORDER BY COALESCE(full_name, email) ASC",
        [wsId]
      )).rows;
      return { clients, users };
    });
    const byClient = {};
    data.users.forEach((u) => { (byClient[u.client_id] = byClient[u.client_id] || []).push({ id: u.id, name: u.name, email: u.email, active: u.active, last_login: u.last_login }); });
    const clients = data.clients.map((cl) => ({ id: cl.id, name: cl.name, users: byClient[cl.id] || [] }));
    res.json({ success: true, clients });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Beheer: een client-login toevoegen voor een klant (eigenaar/manager).
router.post('/api/mkt/client-users', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const { client_id, email, full_name, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'E-mail en wachtwoord zijn verplicht' });
    if (!validPassword(password)) return res.status(400).json({ error: 'Wachtwoord: minimaal 8 tekens, met een hoofdletter, een kleine letter en een cijfer' });
    if (!client_id) return res.status(400).json({ error: 'Kies een klant om deze client-login aan te koppelen' });
    const em = String(email).toLowerCase().trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) return res.status(400).json({ error: 'Vul een geldig e-mailadres in' });
    const okc = await withReadConnection(async (c) => (await c.query(
      'SELECT id, name FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [client_id, wsId]
    )).rows[0]);
    if (!okc) return res.status(400).json({ error: 'Gekozen klant hoort niet bij deze workspace' });
    const dup = await withReadConnection(async (c) => (await c.query('SELECT 1 FROM marketing.accounts WHERE email=$1', [em])).rows[0]);
    if (dup) return res.status(400).json({ error: 'Dit e-mailadres bestaat al' });
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.accounts (workspace_id, email, password_hash, full_name, role, client_id)
       VALUES ($1,$2,$3,$4,'client',$5) RETURNING id, email, full_name, client_id`,
      [wsId, em, hash, full_name ? String(full_name).slice(0, 120) : null, okc.id]
    )).rows[0]);
    res.json({ success: true, account: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Mijn openstaande to-do's (aan mij toegewezen, nog niet afgevinkt) over alle
// klanten in deze workspace. Voedt het meldingen-badge en de overzichtspagina.
router.get('/api/mkt/my-tasks', requireMkt, async (req, res) => {
  try {
    if (!(await clientItemsAvailable()) || !(await clientItemsEnhancedAvailable())) {
      return res.json({ success: true, tasks: [], total: 0, overdue: 0 });
    }
    const wsId = req.session.mkt.workspaceId;
    const me = req.session.mkt.accountId;
    if (!me) return res.json({ success: true, tasks: [], total: 0, overdue: 0 });
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT ci.id, ci.client_id, ci.title, ci.url, to_char(ci.due_date,'YYYY-MM-DD') AS due_date,
              cl.name AS client_name
         FROM marketing.client_items ci
         JOIN marketing.clients cl ON cl.id = ci.client_id
        WHERE ci.workspace_id=$1 AND ci.kind='todo' AND ci.done=false AND ci.assignee_account_id=$2
          ${mktClientLocked(req) ? 'AND ci.client_id = $3' : ''}
        ORDER BY ci.due_date ASC NULLS LAST, ci.created_at DESC`,
      mktClientLocked(req) ? [wsId, me, mktLockedClientId(req)] : [wsId, me]
    )).rows);
    const today = new Date().toISOString().slice(0, 10);
    const overdue = rows.filter((r) => r.due_date && r.due_date < today).length;
    res.json({ success: true, tasks: rows, total: rows.length, overdue });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// AGENDA (To do als dag-, week- en lijstweergave) - migratie 030
// Eén takenlijst (marketing.client_items, kind 'todo'), meerdere weergaven:
// de agenda over alle klanten, de To do-tab per klant en de prio's op het overzicht.
// Alleen voor het team (geen klant-logins). Alles strikt binnen de eigen werkplek.
// =======================================================================
let _hasAgenda = null;
async function agendaAvailable() {
  if (_hasAgenda === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='client_items' AND column_name='planned_date'"
    )).rows);
    if (r.length > 0) _hasAgenda = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Categorieën met een eigen kleur (migratie 031). Zonder migratie: geen categorieën.
let _hasAgCats = null;
async function agCatsAvailable() {
  if (_hasAgCats === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='client_items' AND column_name='category_id'"
    )).rows);
    const t = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='agenda_categories'"
    )).rows);
    const ok = r.length > 0 && t.length > 0;
    if (ok) _hasAgCats = true;
    return ok;
  } catch (_) { return false; }
}
const AG_PRIO = ['laag', 'normaal', 'hoog'];
const AG_TYPES = ['taak', 'afspraak'];
const AG_RECUR = ['daily', 'weekdays', 'weekly', 'biweekly', 'monthly'];
const AG_TZ = process.env.MKT_REPORT_TZ || 'Europe/Amsterdam';
function agToday() { return new Intl.DateTimeFormat('en-CA', { timeZone: AG_TZ }).format(new Date()); }
function agAddDays(ymd, n) { const d = new Date(ymd + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); }
function agTime(v) {
  if (v === undefined || v === null || v === '') return null;
  const m = /^(\d{1,2}):(\d{2})/.exec(String(v).trim());
  if (!m) return null;
  const h = Number(m[1]); const mi = Number(m[2]);
  if (h > 23 || mi > 59) return null;
  return String(h).padStart(2, '0') + ':' + String(mi).padStart(2, '0');
}
function agDuration(v) {
  if (v === undefined || v === null || v === '') return null;
  const n = parseInt(v, 10);
  return (Number.isInteger(n) && n > 0 && n <= 24 * 60) ? n : null;
}
// Alle data van een reeks binnen [from, to].
function agOccurrences(start, recur, until, from, to) {
  const out = [];
  if (!start || !AG_RECUR.includes(recur)) return out;
  const end = (until && until < to) ? until : to;
  if (recur === 'monthly') {
    const s = new Date(start + 'T00:00:00Z'); const day = s.getUTCDate();
    for (let k = 0; k < 400; k++) {
      const y = s.getUTCFullYear(); const mo = s.getUTCMonth() + k;
      const last = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate();
      const d = new Date(Date.UTC(y, mo, Math.min(day, last))).toISOString().slice(0, 10);
      if (d > end) break;
      if (d >= from) out.push(d);
    }
    return out;
  }
  const step = recur === 'daily' || recur === 'weekdays' ? 1 : recur === 'weekly' ? 7 : 14;
  let d = start;
  // Snel vooruit naar het venster.
  if (d < from && step > 1) {
    const diff = Math.floor((Date.parse(from + 'T00:00:00Z') - Date.parse(d + 'T00:00:00Z')) / 86400000);
    d = agAddDays(d, Math.floor(diff / step) * step);
  } else if (d < from) { d = from; }
  for (let k = 0; k < 800 && d <= end; k++) {
    const wd = new Date(d + 'T00:00:00Z').getUTCDay();
    if (d >= from && !(recur === 'weekdays' && (wd === 0 || wd === 6))) out.push(d);
    d = agAddDays(d, step);
  }
  return out;
}
const AG_COLS = `ci.id, ci.kind, ci.client_id, ci.title, ci.url, ci.done, ci.created_at,
  ci.assignee_account_id, COALESCE(ac.full_name, ac.email) AS assignee_name,
  to_char(ci.due_date,'YYYY-MM-DD') AS due_date, to_char(ci.planned_date,'YYYY-MM-DD') AS planned_date,
  to_char(ci.planned_time,'HH24:MI') AS planned_time, ci.duration_min, ci.priority, ci.item_type,
  ci.recur, to_char(ci.recur_until,'YYYY-MM-DD') AS recur_until, ci.series_id, to_char(ci.occ_date,'YYYY-MM-DD') AS occ_date,
  cl.name AS client_name, cl.brand_color AS client_color`;
const AG_FROM_BASE = `FROM marketing.client_items ci
  LEFT JOIN marketing.accounts ac ON ac.id = ci.assignee_account_id
  LEFT JOIN marketing.clients cl ON cl.id = ci.client_id`;
// Kolommen en joins, met of zonder categorieën (migratie 031) en de analyse van de assistent (migratie 041).
function agSql(cats, det) {
  const dc = det ? ', ci.details' : '';
  return cats
    ? { cols: AG_COLS + `, ci.category_id, cat.name AS category_name, cat.color AS category_color` + dc,
        from: AG_FROM_BASE + `
  LEFT JOIN marketing.agenda_categories cat ON cat.id = ci.category_id AND cat.workspace_id = ci.workspace_id` }
    : { cols: AG_COLS + dc, from: AG_FROM_BASE };
}
// Analyse bij een taak van de Campagne-assistent (migratie 041, client_items.details). Alleen voor
// het team; een klant-login krijgt de analyse niet mee. Uit: MKT_TASK_DETAILS=0.
let _itemDetailsOk = false;
async function itemDetailsAvailable() {
  if (process.env.MKT_TASK_DETAILS === '0') return false;
  if (_itemDetailsOk) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='client_items' AND column_name='details'"
    )).rows);
    _itemDetailsOk = r.length > 0;
  } catch (_) { /* kolom onbekend: zonder analyse */ }
  return _itemDetailsOk;
}
// Filter: klant ('all' | 'intern' | id) en "alleen mijn taken".
async function agFilter(req, q) {
  const wsId = req.session.mkt.workspaceId;
  const f = { wsId, client: 'all', mine: null };
  // Klant-login: altijd vast op de eigen klant (nooit 'all' of 'intern').
  if (mktClientLocked(req)) {
    const own = await clientInWorkspace(mktLockedClientId(req), wsId);
    if (!own) return { error: 'Klant niet gevonden' };
    f.client = own; f.locked = true;
    if (String(q.mine || '') === '1' && req.session.mkt.accountId) f.mine = req.session.mkt.accountId;
    return f;
  }
  const cq = String(q.client || 'all');
  if (cq === 'intern') f.client = 'intern';
  else if (cq !== 'all' && cq !== '') {
    const ok = await clientInWorkspace(cq, wsId);
    if (!ok) return { error: 'Klant niet gevonden' };
    f.client = ok;
  }
  if (String(q.mine || '') === '1' && req.session.mkt.accountId) f.mine = req.session.mkt.accountId;
  if (String(q.mine || '') === 'me_or_open' && req.session.mkt.accountId) f.meOrOpen = req.session.mkt.accountId;
  return f;
}
function agWhere(f, params) {
  const w = ['ci.workspace_id=$1'];
  if (f.client === 'intern') w.push('ci.client_id IS NULL');
  else if (f.client !== 'all') { params.push(f.client); w.push(`ci.client_id=$${params.length}`); }
  if (f.mine) { params.push(f.mine); w.push(`ci.assignee_account_id=$${params.length}`); }
  if (f.meOrOpen) { params.push(f.meOrOpen); w.push(`(ci.assignee_account_id=$${params.length} OR ci.assignee_account_id IS NULL)`); }
  return w.join(' AND ');
}
function agVirtual(s, d) {
  return {
    id: 'v:' + s.id + ':' + d, virtual: true, kind: 'todo', series_id: s.id, occ_date: d,
    client_id: s.client_id, client_name: s.client_name, client_color: s.client_color,
    title: s.title, url: s.url, done: false, assignee_account_id: s.assignee_account_id, assignee_name: s.assignee_name,
    due_date: null, planned_date: d, planned_time: s.planned_time, duration_min: s.duration_min,
    priority: s.priority, item_type: s.item_type, recur: s.recur,
    category_id: s.category_id ?? null, category_name: s.category_name ?? null, category_color: s.category_color ?? null,
  };
}
// Taken + herhalingen in [from, to], plus achterstallig en ongepland.
async function agBuild(f, from, to, opts = {}) {
  const today = agToday();
  const det = !f.locked && !opts.noDetails && await itemDetailsAvailable();
  const { cols: AG_C, from: AG_F } = agSql(await agCatsAvailable(), det);
  return withReadConnection(async (c) => {
    const p1 = [f.wsId];
    const w1 = agWhere(f, p1);
    p1.push(from, to);
    const items = (await c.query(
      `SELECT ${AG_C} ${AG_F}
        WHERE ${w1} AND ci.kind='todo'
          AND COALESCE(ci.planned_date, ci.due_date) BETWEEN $${p1.length - 1} AND $${p1.length}
        ORDER BY COALESCE(ci.planned_date, ci.due_date), ci.planned_time NULLS LAST, ci.created_at`, p1
    )).rows;
    // Reeksen die het venster raken (inclusief de 7 dagen voor vandaag voor achterstallig).
    const vFrom = (opts.withOverdue && agAddDays(today, -7) < from) ? agAddDays(today, -7) : from;
    const p2 = [f.wsId];
    const w2 = agWhere(f, p2);
    p2.push(to, vFrom);
    const series = (await c.query(
      `SELECT ${AG_C} ${AG_F}
        WHERE ${w2} AND ci.kind='todo_series' AND ci.planned_date <= $${p2.length - 1}
          AND (ci.recur_until IS NULL OR ci.recur_until >= $${p2.length})`, p2
    )).rows;
    const exc = new Set();
    if (series.length) {
      const ex = (await c.query(
        `SELECT series_id, to_char(occ_date,'YYYY-MM-DD') AS occ FROM marketing.client_items
          WHERE workspace_id=$1 AND series_id = ANY($2::int[]) AND occ_date BETWEEN $3 AND $4`,
        [f.wsId, series.map((s) => s.id), vFrom, to]
      )).rows;
      ex.forEach((e) => exc.add(e.series_id + ':' + e.occ));
    }
    const virt = []; const virtOverdue = [];
    for (const s of series) {
      for (const d of agOccurrences(s.planned_date, s.recur, s.recur_until, vFrom, to)) {
        if (exc.has(s.id + ':' + d)) continue;
        if (d >= from) virt.push(agVirtual(s, d));
        // Gemiste herhalingen van de laatste 7 dagen tellen als achterstallig.
        if (opts.withOverdue && d < today && d >= agAddDays(today, -7)) virtOverdue.push(agVirtual(s, d));
      }
    }
    const out = { items: items.concat(virt), today };
    if (opts.withOverdue) {
      const p3 = [f.wsId];
      const w3 = agWhere(f, p3);
      p3.push(today);
      const od = (await c.query(
        `SELECT ${AG_C} ${AG_F}
          WHERE ${w3} AND ci.kind='todo' AND ci.done=false
            AND COALESCE(ci.planned_date, ci.due_date) < $${p3.length}
          ORDER BY COALESCE(ci.planned_date, ci.due_date) ASC LIMIT 100`, p3
      )).rows;
      out.overdue = od.concat(virtOverdue).slice(0, 120);
    }
    if (opts.withUnplanned) {
      const p4 = [f.wsId];
      const w4 = agWhere(f, p4);
      out.unplanned = (await c.query(
        `SELECT ${AG_C} ${AG_F}
          WHERE ${w4} AND ci.kind='todo' AND ci.done=false AND ci.planned_date IS NULL AND ci.due_date IS NULL
          ORDER BY ci.created_at DESC LIMIT 100`, p4
      )).rows;
    }
    return out;
  });
}
function agGuard(req, res) {
  // Klant-login: alleen met de volledige weergave (MKT_CLIENT_FULL), en dan vast op de eigen klant
  // (agFilter, agFields en de controles per taak hieronder).
  if (mktClientLocked(req) && !clientFullOn()) { res.status(403).json({ error: 'De agenda is alleen voor het team' }); return false; }
  return true;
}
// Klant-login: hoort deze taak (rij in client_items) bij de eigen klant? Team: altijd ja.
function agOwnRow(req, row) {
  if (!mktClientLocked(req)) return true;
  return !!row && row.client_id != null && String(row.client_id) === String(mktLockedClientId(req));
}
router.get('/api/mkt/agenda', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.json({ success: true, available: false });
    const today = agToday();
    const okd = (v) => /^\d{4}-\d{2}-\d{2}$/.test(String(v || ''));
    const from = okd(req.query.from) ? req.query.from : today;
    let to = okd(req.query.to) ? req.query.to : agAddDays(from, 6);
    if (to < from) to = from;
    if (Date.parse(to) - Date.parse(from) > 62 * 86400000) to = agAddDays(from, 62);
    const f = await agFilter(req, req.query);
    if (f.error) return res.status(404).json({ error: f.error });
    const data = await agBuild(f, from, to, { withOverdue: true, withUnplanned: true });
    const wsId = req.session.mkt.workspaceId;
    const lockC = mktClientLocked(req) ? f.client : null; // klant-login: alleen de eigen klant
    const clients = await withReadConnection(async (c) => (await c.query(
      `SELECT id, name, brand_color FROM marketing.clients WHERE workspace_id=$1 AND archived=false${lockC ? ' AND id=$2' : ''} ORDER BY name ASC`,
      lockC ? [wsId, lockC] : [wsId]
    )).rows);
    const categories = (await agCatsAvailable()) ? await withReadConnection(async (c) => (await c.query(
      'SELECT id, name, color FROM marketing.agenda_categories WHERE workspace_id=$1 ORDER BY position ASC, id ASC', [wsId]
    )).rows) : null;
    res.json({ success: true, available: true, from, to, ...data, clients, categories, me: req.session.mkt.accountId || null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Prio's voor het overzicht: taken van vandaag + achterstallig. Is er bij Gegevens een
// klant vastgezet (overview_client_id), dan alleen die klant; anders alle klanten.
router.get('/api/mkt/agenda/today', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.json({ success: true, available: false });
    const wsId = req.session.mkt.workspaceId;
    let pinned = null;
    try {
      pinned = (await withReadConnection(async (c) => (await c.query(
        'SELECT overview_client_id FROM marketing.workspaces WHERE id=$1', [wsId]
      )).rows[0]))?.overview_client_id ?? null;
      if (pinned != null && !(await clientInWorkspace(pinned, wsId))) pinned = null;
    } catch (_) { pinned = null; }
    const f = { wsId, client: pinned != null ? pinned : 'all', mine: null };
    // Klant-login: alleen de eigen klant, nooit de vastgezette klant van het team.
    if (mktClientLocked(req)) {
      const own = await clientInWorkspace(mktLockedClientId(req), wsId);
      if (!own) return res.status(404).json({ error: 'Klant niet gevonden' });
      f.client = own; pinned = null;
    }
    // Een teamlid ziet de eigen taken en de taken die nog van niemand zijn; de platform-admin alles.
    if (req.session.mkt.accountId) f.meOrOpen = req.session.mkt.accountId;
    const today = agToday();
    const data = await agBuild(f, today, today, { withOverdue: true, noDetails: true });
    res.json({ success: true, available: true, today, pinned_client_id: pinned, items: data.items, overdue: data.overdue || [] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Velden van een taak uit het verzoek halen en controleren.
async function agFields(req, b, partial, keepAssignee, curClientId) {
  const wsId = req.session.mkt.workspaceId;
  const v = {};
  const isClient = mktClientLocked(req);
  if (!partial || b.title !== undefined) {
    const t = String(b.title || '').trim();
    if (!t) return { error: 'Wat moet er gebeuren? Vul een taaknaam in.' };
    v.title = t.slice(0, 500);
  }
  if (b.client_id !== undefined) {
    if (b.client_id === null || b.client_id === '' || b.client_id === 'intern') {
      if (isClient) return { error: 'Een taak hoort altijd bij je eigen klant.' };
      v.client_id = null;
    } else {
      const ok = await clientInWorkspace(b.client_id, wsId); if (!ok) return { error: 'Klant niet gevonden' };
      if (isClient && String(ok) !== String(mktLockedClientId(req))) return { error: 'Klant niet gevonden' };
      v.client_id = ok;
    }
  }
  if (b.planned_date !== undefined) { if (b.planned_date && !validateDueDate(b.planned_date)) return { error: 'Ongeldige datum' }; v.planned_date = validateDueDate(b.planned_date); }
  if (b.due_date !== undefined) { if (b.due_date && !validateDueDate(b.due_date)) return { error: 'Ongeldige deadline' }; v.due_date = validateDueDate(b.due_date); }
  if (b.planned_time !== undefined) { if (b.planned_time && !agTime(b.planned_time)) return { error: 'Ongeldige tijd' }; v.planned_time = agTime(b.planned_time); }
  if (b.duration_min !== undefined) v.duration_min = agDuration(b.duration_min);
  if (b.priority !== undefined) { if (!AG_PRIO.includes(b.priority)) return { error: 'Ongeldige prioriteit' }; v.priority = b.priority; }
  if (b.item_type !== undefined) { if (!AG_TYPES.includes(b.item_type)) return { error: 'Ongeldig type' }; v.item_type = b.item_type; }
  if (b.assignee_account_id !== undefined) {
    // Klant-login kiest alleen het team; wie er al op stond blijft staan.
    // Team: een klant-login alleen bij een taak van zijn eigen klant. Wie er al op stond blijft staan,
    // zolang de taak bij dezelfde klant blijft.
    const taskClient = v.client_id !== undefined ? v.client_id : (curClientId == null ? null : curClientId);
    const sameClient = v.client_id === undefined || String(v.client_id) === String(curClientId);
    if (isClient && keepAssignee != null && String(b.assignee_account_id) === String(keepAssignee)) v.assignee_account_id = keepAssignee;
    else v.assignee_account_id = await validateAssignee(wsId, b.assignee_account_id, !isClient, taskClient, sameClient ? keepAssignee : null);
  }
  if (b.url !== undefined) { let u = String(b.url || '').trim().slice(0, 2000); if (u && !/^https?:\/\//i.test(u)) u = 'https://' + u; v.url = u || null; }
  if (b.done !== undefined) v.done = b.done === true;
  if (b.recur !== undefined) { if (b.recur && !AG_RECUR.includes(b.recur)) return { error: 'Ongeldige herhaling' }; v.recur = b.recur || null; }
  if (b.recur_until !== undefined) { if (b.recur_until && !validateDueDate(b.recur_until)) return { error: 'Ongeldige einddatum' }; v.recur_until = validateDueDate(b.recur_until); }
  if (b.category_id !== undefined && await agCatsAvailable()) {
    if (b.category_id === null || b.category_id === '') v.category_id = null;
    else {
      const ok = await withReadConnection(async (c) => (await c.query(
        'SELECT id FROM marketing.agenda_categories WHERE id=$1 AND workspace_id=$2', [b.category_id, wsId]
      )).rows[0]);
      if (!ok) return { error: 'Categorie niet gevonden' };
      v.category_id = ok.id;
    }
  }
  return { v };
}
const AG_RET = `RETURNING id`;
async function agendaCreateHandler(req, res) {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.status(503).json({ error: 'De agenda is nog niet ingeschakeld (migratie 030).' });
    const b = req.body || {};
    const r = await agFields(req, b, false);
    if (r.error) return res.status(400).json({ error: r.error });
    const v = r.v;
    // Klant-login: de taak hoort altijd bij de eigen klant.
    if (mktClientLocked(req)) {
      const own = await clientInWorkspace(mktLockedClientId(req), req.session.mkt.workspaceId);
      if (!own) return res.status(404).json({ error: 'Klant niet gevonden' });
      v.client_id = own;
    }
    if (v.recur && !v.planned_date) return res.status(400).json({ error: 'Een terugkerende taak heeft een startdatum nodig' });
    const wsId = req.session.mkt.workspaceId;
    const row = await withWriteConnection(async (c) => {
      const r2 = (await c.query(
      `INSERT INTO marketing.client_items
         (workspace_id, client_id, kind, title, url, created_by, assignee_account_id, due_date,
          planned_date, planned_time, duration_min, priority, item_type, recur, recur_until)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ${AG_RET}`,
      [wsId, v.client_id ?? null, v.recur ? 'todo_series' : 'todo', v.title, v.url ?? null, req.session.mkt.accountId || null,
       v.assignee_account_id ?? null, v.due_date ?? null, v.planned_date ?? null, v.planned_time ?? null,
       v.duration_min ?? null, v.priority || 'normaal', v.item_type || 'taak', v.recur || null, v.recur ? (v.recur_until ?? null) : null]
      )).rows[0];
      if (v.category_id) await c.query('UPDATE marketing.client_items SET category_id=$1 WHERE id=$2 AND workspace_id=$3', [v.category_id, r2.id, wsId]);
      return r2;
    });
    res.json({ success: true, id: row.id });
  } catch (e) { res.status(500).json({ error: e.message }); }
}
router.post('/api/mkt/agenda/items', requireMkt, agendaCreateHandler);
// Een taak of een hele reeks bijwerken.
router.patch('/api/mkt/agenda/items/:id', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.status(503).json({ error: 'De agenda is nog niet ingeschakeld (migratie 030).' });
    const wsId = req.session.mkt.workspaceId;
    const cur = await withReadConnection(async (c) => (await c.query(
      "SELECT id, kind, client_id, assignee_account_id FROM marketing.client_items WHERE id=$1 AND workspace_id=$2 AND kind IN ('todo','todo_series')", [req.params.id, wsId]
    )).rows[0]);
    if (!cur || !agOwnRow(req, cur)) return res.status(404).json({ error: 'Taak niet gevonden' });
    const r = await agFields(req, req.body || {}, true, cur.assignee_account_id, cur.client_id);
    if (r.error) return res.status(400).json({ error: r.error });
    const v = r.v;
    if (cur.kind === 'todo') { delete v.recur; delete v.recur_until; }
    if (cur.kind === 'todo_series') { delete v.done; if (v.recur === null) delete v.recur; if ('planned_date' in v && !v.planned_date) delete v.planned_date; }
    const sets = []; const vals = [];
    for (const [k, val] of Object.entries(v)) { vals.push(val); sets.push(`${k}=$${vals.length}`); }
    if ('done' in v) sets.push(v.done ? 'done_at=now()' : 'done_at=NULL');
    if (!sets.length) return res.status(400).json({ error: 'Niets om bij te werken' });
    vals.push(cur.id, wsId);
    await withWriteConnection(async (c) => c.query(
      `UPDATE marketing.client_items SET ${sets.join(', ')} WHERE id=$${vals.length - 1} AND workspace_id=$${vals.length}`, vals
    ));
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Een punt uit "Controleer" bij de analyse van de assistent afvinken (alleen team; migratie 041).
router.post('/api/mkt/agenda/items/:id/check', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (mktClientLocked(req)) return res.status(404).json({ error: 'Taak niet gevonden' });
    if (!(await itemDetailsAvailable())) return res.status(503).json({ error: 'Nog niet beschikbaar (migratie 041).' });
    const b = req.body || {};
    const idx = Number(b.index);
    if (!/^\d+$/.test(String(req.params.id)) || !Number.isInteger(idx) || idx < 0 || idx > 20) return res.status(400).json({ error: 'Ongeldig punt' });
    const wsId = req.session.mkt.workspaceId;
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.client_items
          SET details = jsonb_set(details, ARRAY['controle', $3::text, 'ok'], to_jsonb($4::boolean))
        WHERE id=$1 AND workspace_id=$2 AND kind='todo'
          AND jsonb_typeof(details->'controle') = 'array' AND jsonb_array_length(details->'controle') > $5::int
        RETURNING id`, [req.params.id, wsId, String(idx), b.ok === true, idx]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Taak niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Eén keer uit een reeks aanpassen, afvinken of overslaan. Maakt (of werkt bij) een
// losse rij met series_id + occ_date; de reeks zelf blijft ongewijzigd.
router.post('/api/mkt/agenda/series/:id/occurrence', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.status(503).json({ error: 'De agenda is nog niet ingeschakeld (migratie 030).' });
    const wsId = req.session.mkt.workspaceId;
    const b = req.body || {};
    const occ = validateDueDate(b.occ_date);
    if (!occ) return res.status(400).json({ error: 'Ongeldige datum' });
    const s = await withReadConnection(async (c) => (await c.query(
      `SELECT id, client_id, title, url, assignee_account_id, to_char(planned_time,'HH24:MI') AS planned_time, duration_min, priority, item_type,
              to_char(planned_date,'YYYY-MM-DD') AS planned_date, recur, to_char(recur_until,'YYYY-MM-DD') AS recur_until
         FROM marketing.client_items WHERE id=$1 AND workspace_id=$2 AND kind='todo_series'`, [req.params.id, wsId]
    )).rows[0]);
    if (!s || !agOwnRow(req, s)) return res.status(404).json({ error: 'Reeks niet gevonden' });
    if (!agOccurrences(s.planned_date, s.recur, s.recur_until, occ, occ).includes(occ)) return res.status(400).json({ error: 'Deze datum hoort niet bij de reeks' });
    const action = b.action === 'skip' ? 'skip' : 'update';
    let v = {};
    if (action === 'update') {
      const r = await agFields(req, b.changes || {}, true, s.assignee_account_id, s.client_id);
      if (r.error) return res.status(400).json({ error: r.error });
      v = r.v; delete v.recur; delete v.recur_until;
    }
    const id = await withWriteConnection(async (c) => {
      const ex = (await c.query('SELECT id FROM marketing.client_items WHERE workspace_id=$1 AND series_id=$2 AND occ_date=$3', [wsId, s.id, occ])).rows[0];
      if (ex) return { exists: ex.id };
      const row = (await c.query(
        `INSERT INTO marketing.client_items
           (workspace_id, client_id, kind, title, url, created_by, assignee_account_id, planned_date, planned_time,
            duration_min, priority, item_type, series_id, occ_date, done, done_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING id`,
        [wsId, ('client_id' in v) ? v.client_id : s.client_id, action === 'skip' ? 'todo_skip' : 'todo',
         v.title || s.title, ('url' in v) ? v.url : s.url, req.session.mkt.accountId || null,
         ('assignee_account_id' in v) ? v.assignee_account_id : s.assignee_account_id,
         ('planned_date' in v && v.planned_date) ? v.planned_date : occ,
         ('planned_time' in v) ? v.planned_time : s.planned_time,
         ('duration_min' in v) ? v.duration_min : s.duration_min,
         v.priority || s.priority, v.item_type || s.item_type, s.id, occ, v.done === true, v.done === true ? new Date() : null]
      )).rows[0];
      if (await agCatsAvailable()) {
        const cat = ('category_id' in v) ? v.category_id
          : (await c.query('SELECT category_id FROM marketing.client_items WHERE id=$1', [s.id])).rows[0]?.category_id ?? null;
        if (cat) await c.query('UPDATE marketing.client_items SET category_id=$1 WHERE id=$2', [cat, row.id]);
      }
      return { created: row.id };
    });
    if (id.exists) return res.status(409).json({ error: 'Deze keer is al aangepast. Ververs de agenda.' });
    res.json({ success: true, id: id.created });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Categorieën beheren (Instellingen). Lezen: het team. Wijzigen: eigenaar of manager.
function agCatInput(b) {
  const name = String((b && b.name) || '').trim().slice(0, 40);
  const color = String((b && b.color) || '').trim();
  if (!name) return { error: 'Geef de categorie een naam' };
  if (!/^#[0-9a-fA-F]{6}$/.test(color)) return { error: 'Kies een geldige kleur' };
  return { name, color: color.toLowerCase() };
}
router.get('/api/mkt/agenda/categories', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agCatsAvailable())) return res.json({ success: true, available: false, categories: [] });
    const rows = await withReadConnection(async (c) => (await c.query(
      'SELECT id, name, color, position FROM marketing.agenda_categories WHERE workspace_id=$1 ORDER BY position ASC, id ASC', [req.session.mkt.workspaceId]
    )).rows);
    res.json({ success: true, available: true, categories: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/agenda/categories', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    if (!(await agCatsAvailable())) return res.status(503).json({ error: 'Categorieën zijn nog niet ingeschakeld (migratie 031).' });
    const v = agCatInput(req.body); if (v.error) return res.status(400).json({ error: v.error });
    const wsId = req.session.mkt.workspaceId;
    const row = await withWriteConnection(async (c) => {
      const n = (await c.query('SELECT COUNT(*)::int AS n, COALESCE(MAX(position),0) AS p FROM marketing.agenda_categories WHERE workspace_id=$1', [wsId])).rows[0];
      if (n.n >= 30) return { error: 'Maximaal 30 categorieën' };
      return (await c.query('INSERT INTO marketing.agenda_categories (workspace_id, name, color, position) VALUES ($1,$2,$3,$4) RETURNING id, name, color, position', [wsId, v.name, v.color, n.p + 1])).rows[0];
    });
    if (row.error) return res.status(400).json({ error: row.error });
    res.json({ success: true, category: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.patch('/api/mkt/agenda/categories/:id', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    if (!(await agCatsAvailable())) return res.status(503).json({ error: 'Categorieën zijn nog niet ingeschakeld (migratie 031).' });
    const v = agCatInput(req.body); if (v.error) return res.status(400).json({ error: v.error });
    const row = await withWriteConnection(async (c) => (await c.query(
      'UPDATE marketing.agenda_categories SET name=$1, color=$2 WHERE id=$3 AND workspace_id=$4 RETURNING id, name, color, position',
      [v.name, v.color, req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Categorie niet gevonden' });
    res.json({ success: true, category: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.delete('/api/mkt/agenda/categories/:id', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    if (!(await agCatsAvailable())) return res.status(503).json({ error: 'Categorieën zijn nog niet ingeschakeld (migratie 031).' });
    const wsId = req.session.mkt.workspaceId;
    const n = await withWriteConnection(async (c) => {
      const d = (await c.query('DELETE FROM marketing.agenda_categories WHERE id=$1 AND workspace_id=$2 RETURNING id', [req.params.id, wsId])).rows[0];
      if (!d) return 0;
      // Taken met deze categorie houden hun klantkleur; de categorie verdwijnt alleen.
      await c.query('UPDATE marketing.client_items SET category_id=NULL WHERE workspace_id=$1 AND category_id=$2', [wsId, d.id]);
      return 1;
    });
    if (!n) return res.status(404).json({ error: 'Categorie niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Herhaalinstelling van een reeks (voor het venster "hele reeks bewerken").
router.get('/api/mkt/agenda/series/:id', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.status(503).json({ error: 'De agenda is nog niet ingeschakeld (migratie 030).' });
    const row = await withReadConnection(async (c) => (await c.query(
      `SELECT id, client_id, recur, to_char(recur_until,'YYYY-MM-DD') AS recur_until, to_char(planned_date,'YYYY-MM-DD') AS planned_date
         FROM marketing.client_items WHERE id=$1 AND workspace_id=$2 AND kind='todo_series'`, [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!row || !agOwnRow(req, row)) return res.status(404).json({ error: 'Reeks niet gevonden' });
    delete row.client_id;
    res.json({ success: true, series: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Taak verwijderen. Een reeks: de reeks plus alle aangepaste keren.
router.delete('/api/mkt/agenda/items/:id', requireMkt, async (req, res) => {
  try {
    if (!agGuard(req, res)) return;
    if (!(await agendaAvailable())) return res.status(503).json({ error: 'De agenda is nog niet ingeschakeld (migratie 030).' });
    const wsId = req.session.mkt.workspaceId;
    const n = await withWriteConnection(async (c) => {
      const cur = (await c.query("SELECT id, kind, client_id FROM marketing.client_items WHERE id=$1 AND workspace_id=$2 AND kind IN ('todo','todo_series')", [req.params.id, wsId])).rows[0];
      if (!cur || !agOwnRow(req, cur)) return 0;
      if (cur.kind === 'todo_series') await c.query('DELETE FROM marketing.client_items WHERE workspace_id=$1 AND series_id=$2', [wsId, cur.id]);
      await c.query('DELETE FROM marketing.client_items WHERE id=$1 AND workspace_id=$2', [cur.id, wsId]);
      return 1;
    });
    if (!n) return res.status(404).json({ error: 'Taak niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Eerstvolgende geplande posts over alle klanten, voor de overzichtspagina.
router.get('/api/mkt/upcoming-posts', requireMkt, async (req, res) => {
  try {
    const wsId = req.session.mkt.workspaceId;
    const lock = mktClientLocked(req) ? mktLockedClientId(req) : null;
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT p.id, p.client_id, p.title, p.channel, p.status, p.scheduled_at, cl.name AS client_name
         FROM marketing.content_posts p
         JOIN marketing.clients cl ON cl.id = p.client_id
        WHERE p.workspace_id=$1 AND p.scheduled_at IS NOT NULL AND p.scheduled_at >= now()
          AND p.status <> 'published'
          ${lock ? 'AND p.client_id = $2' : ''}
        ORDER BY p.scheduled_at ASC
        LIMIT 8`,
      lock ? [wsId, lock] : [wsId]
    )).rows);
    res.json({ success: true, posts: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- Eigen (custom) labels per werkplek ----
router.get('/api/mkt/label-defs', requireMkt, async (req, res) => {
  try {
    if (!(await contentLabelDefsAvailable())) return res.json({ success: true, labels: [] });
    const bc = await boardClient(req, req.query.client);
    if (bc.error) return res.status(bc.code).json({ error: bc.error });
    const scope = await boardScopeAvailable();
    const params = [req.session.mkt.workspaceId];
    const extra = boardScopeWhere(scope, bc.client, params);
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, label, color${scope ? ', client_id' : ''} FROM marketing.content_labels WHERE workspace_id=$1${extra} ORDER BY created_at ASC`, params
    )).rows);
    res.json({ success: true, labels: rows, per_client: scope, own_new: scope && boardPerClientOn() });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/label-defs', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentLabelDefsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld (migratie 011 nog niet gedraaid).' });
    const label = String((req.body && req.body.label) || '').trim().slice(0, 40);
    if (!label) return res.status(400).json({ error: 'Labelnaam is verplicht' });
    let color = String((req.body && req.body.color) || '').trim();
    if (!/^#[0-9a-fA-F]{6}$/.test(color)) color = '#6366f1';
    // Per klant (migratie 037): het label hoort bij de klant waar het gemaakt wordt.
    const bc = await boardClient(req, req.body && req.body.client_id);
    if (bc.error) return res.status(bc.code).json({ error: bc.error });
    const own = (bc.client != null && boardPerClientOn() && await boardScopeAvailable()) ? bc.client : null;
    const row = await withWriteConnection(async (c) => (await c.query(
      own != null
        ? 'INSERT INTO marketing.content_labels (workspace_id, label, color, client_id) VALUES ($1,$2,$3,$4) RETURNING id, label, color, client_id'
        : 'INSERT INTO marketing.content_labels (workspace_id, label, color) VALUES ($1,$2,$3) RETURNING id, label, color',
      own != null ? [req.session.mkt.workspaceId, label, color, own] : [req.session.mkt.workspaceId, label, color]
    )).rows[0]);
    res.json({ success: true, label: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.delete('/api/mkt/label-defs/:id', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentLabelDefsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld.' });
    const done = await withWriteConnection(async (c) => (await c.query(
      'DELETE FROM marketing.content_labels WHERE id=$1 AND workspace_id=$2 RETURNING id', [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Label niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- Eigen kolommen voor de Planning (contentplanning-bord) ----
// Zet de standaardkolommen eenmalig neer als de werkplek er nog geen heeft.
async function ensureContentColumns(wsId) {
  const cnt = await withReadConnection(async (c) => (await c.query(
    'SELECT COUNT(*)::int AS n FROM marketing.content_columns WHERE workspace_id=$1', [wsId]
  )).rows[0].n);
  if (cnt === 0) {
    await withWriteConnection(async (c) => {
      for (let i = 0; i < DEFAULT_CONTENT_COLS.length; i++) {
        const d = DEFAULT_CONTENT_COLS[i];
        await c.query(
          'INSERT INTO marketing.content_columns (workspace_id, col_key, label, position) VALUES ($1,$2,$3,$4) ON CONFLICT (workspace_id, col_key) DO NOTHING',
          [wsId, d.col_key, d.label, i]
        );
      }
    });
  }
}
// =======================================================================
// TRELLO-IMPORT - een geexporteerd Trello-bord (JSON) inlezen bij een klant.
// De workspace leest het bestand en stuurt de kaarten in kleine porties hierheen.
// Lijsten worden kolommen (zoeken op naam, anders aanmaken), labels worden labels
// (idem), kaarten worden posts. Alleen eigenaar of manager. Elke portie in een
// transactie: lukt er iets niet, dan wordt die portie in zijn geheel teruggedraaid.
// =======================================================================
const TRELLO_COLORS = {
  green: '#4bce97', yellow: '#f5cd47', orange: '#fea362', red: '#f87168', purple: '#9f8fef', blue: '#579dff', sky: '#6cc3e0', lime: '#94c748', pink: '#e774bb', black: '#8590a2',
  green_dark: '#1f845a', yellow_dark: '#946f00', orange_dark: '#c25100', red_dark: '#c9372c', purple_dark: '#6e5dc6', blue_dark: '#0c66e4', sky_dark: '#227d9b', lime_dark: '#5b7f24', pink_dark: '#ae4787', black_dark: '#626f86',
  green_light: '#baf3db', yellow_light: '#f8e6a0', orange_light: '#fedec8', red_light: '#ffd5d2', purple_light: '#dfd8fd', blue_light: '#cce0ff', sky_light: '#c6edfb', lime_light: '#d3f1a7', pink_light: '#fdd0ec', black_light: '#dcdfe4',
};
const TRELLO_COLOR_NL = { green: 'Groen', yellow: 'Geel', orange: 'Oranje', red: 'Rood', purple: 'Paars', blue: 'Blauw', sky: 'Lichtblauw', lime: 'Limoen', pink: 'Roze', black: 'Grijs' };
router.post('/api/mkt/import/trello', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const b = req.body || {};
    const okClient = await clientInWorkspace(b.client_id, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const channel = POST_CHANNELS.includes(b.channel) ? b.channel : 'instagram';
    // Starttijd van de import volgens de SERVER-klok: de eerste portie krijgt hem terug en
    // stuurt hem bij de volgende porties mee (zo telt de klok van de computer niet mee).
    const startedAt = b.import_started_at ? new Date(b.import_started_at) : new Date();
    if (isNaN(startedAt.getTime())) return res.status(400).json({ error: 'Ongeldige starttijd' });
    const str = (v, max) => String(v == null ? '' : v).trim().slice(0, max);
    const cards = (Array.isArray(b.cards) ? b.cards : []).slice(0, 200).map((c) => ({
      title: str(c && c.title, 200),
      desc: str(c && c.desc, 4000),
      list: str(c && c.list, 40),
      due: (c && c.due && !isNaN(new Date(c.due).getTime())) ? new Date(c.due) : null,
      labels: (Array.isArray(c && c.labels) ? c.labels : []).slice(0, 10).map((l) => {
        const color = str(l && l.color, 20).toLowerCase();
        const base = color.replace(/_(dark|light)$/, '');
        return { name: str(l && l.name, 40) || TRELLO_COLOR_NL[base] || 'Label', color: TRELLO_COLORS[color] || '#6366f1' };
      }),
      checklist: (Array.isArray(c && c.checklist) ? c.checklist : []).slice(0, 50).map((x) => ({ text: str(x && x.text, 200), done: !!(x && x.done) })).filter((x) => x.text),
      attachments: (Array.isArray(c && c.attachments) ? c.attachments : []).slice(0, 20)
        .map((a) => ({ name: str(a && a.name, 120), url: str(a && a.url, 500) })).filter((a) => /^https?:\/\//i.test(a.url)),
    })).filter((c) => c.title);
    if (!cards.length) return res.json({ success: true, created: 0, skipped: 0, columns_created: 0, labels_created: 0, import_started_at: startedAt.toISOString() });

    const hasCols = await contentColumnsAvailable();
    const hasLabelDefs = await contentLabelDefsAvailable();
    const hasLabels = await contentLabelsAvailable();
    const extras = await postExtrasAvailable();
    if (hasCols) await ensureContentColumns(wsId);
    // Per klant (migratie 037): zoeken in de gedeelde kolommen/labels plus die van deze klant,
    // nieuwe alleen voor deze klant. Zo komen lijsten en labels van het bord van de ene klant
    // nooit op het bord van een andere.
    const scope = await boardScopeAvailable();
    const ownNew = scope && boardPerClientOn();

    const result = await withWriteConnection(async (c) => {
      await c.query('BEGIN');
      try {
        let columnsCreated = 0; let labelsCreated = 0; let created = 0; let skipped = 0;
        // Kolommen: zoeken op naam (hoofdletters maken niet uit), anders achteraan aanmaken.
        const colByName = {};
        if (hasCols) {
          const cp = [wsId]; const cw = boardScopeWhere(scope, okClient, cp);
          // Eigen kolom van de klant gaat voor een gedeelde met dezelfde naam (ORDER: gedeeld eerst, eigen overschrijft).
          (await c.query(`SELECT col_key, label FROM marketing.content_columns WHERE workspace_id=$1${cw} ORDER BY ${scope ? '(client_id IS NOT NULL) ASC, ' : ''}position ASC, id ASC`, cp)).rows
            .forEach((r) => { colByName[String(r.label).trim().toLowerCase()] = r.col_key; });
          for (const name of [...new Set(cards.map((x) => x.list).filter(Boolean))]) {
            const k = name.toLowerCase();
            if (colByName[k]) continue;
            const pos = (await c.query('SELECT COALESCE(MAX(position),-1)+1 AS p FROM marketing.content_columns WHERE workspace_id=$1', [wsId])).rows[0].p;
            const colKey = 'col_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
            await c.query(
              ownNew
                ? 'INSERT INTO marketing.content_columns (workspace_id, col_key, label, position, client_id) VALUES ($1,$2,$3,$4,$5)'
                : 'INSERT INTO marketing.content_columns (workspace_id, col_key, label, position) VALUES ($1,$2,$3,$4)',
              ownNew ? [wsId, colKey, name, pos, okClient] : [wsId, colKey, name, pos]
            );
            colByName[k] = colKey; columnsCreated++;
          }
        }
        // Labels: zoeken op naam, anders aanmaken met de Trello-kleur.
        const labelByName = {};
        if (hasLabelDefs && hasLabels) {
          const lp = [wsId]; const lw = boardScopeWhere(scope, okClient, lp);
          (await c.query(`SELECT id, label FROM marketing.content_labels WHERE workspace_id=$1${lw} ORDER BY ${scope ? '(client_id IS NOT NULL) ASC, ' : ''}id ASC`, lp)).rows
            .forEach((r) => { labelByName[String(r.label).trim().toLowerCase()] = r.id; });
          for (const card of cards) {
            for (const l of card.labels) {
              const k = l.name.toLowerCase();
              if (labelByName[k]) continue;
              const row = (await c.query(
                ownNew
                  ? 'INSERT INTO marketing.content_labels (workspace_id, label, color, client_id) VALUES ($1,$2,$3,$4) RETURNING id'
                  : 'INSERT INTO marketing.content_labels (workspace_id, label, color) VALUES ($1,$2,$3) RETURNING id',
                ownNew ? [wsId, l.name, l.color, okClient] : [wsId, l.name, l.color]
              )).rows[0];
              labelByName[k] = row.id; labelsCreated++;
            }
          }
        }
        // Kaarten die al bestonden vóór de import (zelfde titel bij deze klant) overslaan.
        const existing = new Set();
        if (b.skip_existing !== false) {
          (await c.query('SELECT lower(title) AS t FROM marketing.content_posts WHERE workspace_id=$1 AND client_id=$2 AND created_at < $3', [wsId, okClient, startedAt])).rows
            .forEach((r) => existing.add(r.t));
        }
        for (const card of cards) {
          if (existing.has(card.title.toLowerCase())) { skipped++; continue; }
          const status = (hasCols && card.list && colByName[card.list.toLowerCase()]) || 'idea';
          let body = card.desc;
          if (card.attachments.length) body = (body ? body + '\n\n' : '') + 'Bijlagen uit Trello:\n' + card.attachments.map((a) => '- ' + (a.name || 'bijlage') + ': ' + a.url).join('\n');
          const labelIds = (hasLabelDefs && hasLabels) ? [...new Set(card.labels.map((l) => labelByName[l.name.toLowerCase()]).filter(Boolean))].map((id) => 'c' + id) : [];
          const cols = ['workspace_id', 'client_id', 'title', 'body', 'channel', 'status', 'scheduled_at', 'auto_publish', 'publish_channel', 'created_by'];
          const vals = [wsId, okClient, card.title, body || null, channel, status, card.due, false, 'instagram', req.session.mkt.accountId || null];
          if (hasLabels) { cols.push('labels'); vals.push(labelIds); }
          if (extras) { cols.push('checklist'); vals.push(JSON.stringify(card.checklist)); }
          const ph = vals.map((_, i) => '$' + (i + 1) + ((extras && cols[i] === 'checklist') ? '::jsonb' : ''));
          await c.query(`INSERT INTO marketing.content_posts (${cols.join(', ')}) VALUES (${ph.join(', ')})`, vals);
          created++;
        }
        await c.query('COMMIT');
        return { created, skipped, columns_created: columnsCreated, labels_created: labelsCreated };
      } catch (err) {
        try { await c.query('ROLLBACK'); } catch (_) { /* verbinding al stuk */ }
        throw err;
      }
    });
    res.json({ success: true, ...result, import_started_at: startedAt.toISOString() });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.get('/api/mkt/columns', requireMkt, async (req, res) => {
  try {
    if (!(await contentColumnsAvailable())) {
      return res.json({ success: true, columns: DEFAULT_CONTENT_COLS.map((d, i) => ({ id: null, col_key: d.col_key, label: d.label, position: i })), custom: false });
    }
    const wsId = req.session.mkt.workspaceId;
    const bc = await boardClient(req, req.query.client);
    if (bc.error) return res.status(bc.code).json({ error: bc.error });
    await ensureContentColumns(wsId);
    const hasColor = await contentColumnsColorAvailable();
    const scope = await boardScopeAvailable();
    const params = [wsId];
    const extra = boardScopeWhere(scope, bc.client, params);
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, col_key, label, position${hasColor ? ', color' : ''}${scope ? ', client_id' : ''} FROM marketing.content_columns WHERE workspace_id=$1${extra} ORDER BY position ASC, id ASC`, params
    )).rows);
    // per_client: kolommen per klant mogelijk (migratie 037); own_new: nieuwe kolommen komen alleen bij de klant.
    res.json({ success: true, columns: rows, custom: true, per_client: scope, own_new: scope && boardPerClientOn() });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/columns', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentColumnsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld (migratie 015 nog niet gedraaid).' });
    const wsId = req.session.mkt.workspaceId;
    await ensureContentColumns(wsId);
    const label = String((req.body && req.body.label) || '').trim().slice(0, 40);
    if (!label) return res.status(400).json({ error: 'Kolomnaam is verplicht' });
    const hasColor = await contentColumnsColorAvailable();
    let color = null;
    if (hasColor) { const cc = validColHexColor(req.body && req.body.color); if (cc === undefined) return res.status(400).json({ error: 'Ongeldige kleur (gebruik #RRGGBB)' }); color = cc; }
    const colKey = 'col_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    // Per klant (migratie 037): de kolom hoort bij de klant waar hij gemaakt wordt.
    const bc = await boardClient(req, req.body && req.body.client_id);
    if (bc.error) return res.status(bc.code).json({ error: bc.error });
    const own = (bc.client != null && boardPerClientOn() && await boardScopeAvailable()) ? bc.client : null;
    const row = await withWriteConnection(async (c) => {
      const pos = (await c.query('SELECT COALESCE(MAX(position),-1)+1 AS p FROM marketing.content_columns WHERE workspace_id=$1', [wsId])).rows[0].p;
      const cols = ['workspace_id', 'col_key', 'label', 'position']; const vals = [wsId, colKey, label, pos];
      if (hasColor) { cols.push('color'); vals.push(color); }
      if (own != null) { cols.push('client_id'); vals.push(own); }
      return (await c.query(
        `INSERT INTO marketing.content_columns (${cols.join(', ')}) VALUES (${vals.map((_, k) => '$' + (k + 1)).join(', ')})
         RETURNING id, col_key, label, position${hasColor ? ', color' : ''}${own != null ? ', client_id' : ''}`, vals
      )).rows[0];
    });
    res.json({ success: true, column: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.patch('/api/mkt/columns/:id', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentColumnsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld.' });
    const wsId = req.session.mkt.workspaceId;
    const hasColor = await contentColumnsColorAvailable();
    const b = req.body || {}; const sets = []; const vals = []; let i = 1;
    if (b.label !== undefined) { const l = String(b.label).trim().slice(0, 40); if (!l) return res.status(400).json({ error: 'Kolomnaam mag niet leeg zijn' }); sets.push(`label=$${i++}`); vals.push(l); }
    if (b.position !== undefined) { const p = parseInt(b.position, 10); if (Number.isInteger(p)) { sets.push(`position=$${i++}`); vals.push(p); } }
    if (hasColor && b.color !== undefined) { const cc = validColHexColor(b.color); if (cc === undefined) return res.status(400).json({ error: 'Ongeldige kleur (gebruik #RRGGBB)' }); sets.push(`color=$${i++}`); vals.push(cc); }
    if (!sets.length) return res.status(400).json({ error: 'Niets om bij te werken' });
    vals.push(req.params.id, wsId);
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.content_columns SET ${sets.join(', ')} WHERE id=$${i++} AND workspace_id=$${i} RETURNING id, col_key, label, position${hasColor ? ', color' : ''}`, vals
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Kolom niet gevonden' });
    res.json({ success: true, column: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.delete('/api/mkt/columns/:id', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!(await contentColumnsAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld.' });
    const wsId = req.session.mkt.workspaceId;
    if (await boardScopeAvailable()) {
      // Per klant (migratie 037): een gedeelde kolom staat op elk klantbord, dus daarvan moet er
      // altijd minstens één blijven. Een eigen kolom mag weg (de gedeelde blijven staan).
      const col = await withReadConnection(async (c) => (await c.query('SELECT client_id FROM marketing.content_columns WHERE id=$1 AND workspace_id=$2', [req.params.id, wsId])).rows[0]);
      if (!col) return res.status(404).json({ error: 'Kolom niet gevonden' });
      if (col.client_id == null) {
        const shared = await withReadConnection(async (c) => (await c.query('SELECT COUNT(*)::int AS n FROM marketing.content_columns WHERE workspace_id=$1 AND client_id IS NULL', [wsId])).rows[0].n);
        if (shared <= 1) return res.status(400).json({ error: 'Er moet minstens een kolom overblijven die op het bord van alle klanten staat' });
      }
    } else {
      const cnt = await withReadConnection(async (c) => (await c.query('SELECT COUNT(*)::int AS n FROM marketing.content_columns WHERE workspace_id=$1', [wsId])).rows[0].n);
      if (cnt <= 1) return res.status(400).json({ error: 'Er moet minstens een kolom overblijven' });
    }
    const done = await withWriteConnection(async (c) => (await c.query(
      'DELETE FROM marketing.content_columns WHERE id=$1 AND workspace_id=$2 RETURNING id', [req.params.id, wsId]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Kolom niet gevonden' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// =======================================================================
const ASSET_MAX_BYTES = 8 * 1024 * 1024; // 8 MB per bestand
const ASSET_MIME_OK = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
const assetUploadParser = express.json({ limit: '12mb' });

// Lijst assets van een klant (alleen metadata, niet de bytes).
router.get('/api/mkt/clients/:clientId/assets', requireMkt, async (req, res) => {
  try {
    const wsId = req.session.mkt.workspaceId;
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, filename, mime, size_bytes, created_at,
              provider, url, public_id, resource_type, format
         FROM marketing.assets
        WHERE workspace_id=$1 AND client_id=$2
        ORDER BY created_at DESC`,
      [wsId, okClient]
    )).rows);
    res.json({ success: true, assets: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Vraag een upload-handtekening voor Cloudinary (browser uploadt rechtstreeks).
router.post('/api/mkt/clients/:clientId/assets/sign', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const cfg = cloudinaryConfig();
    if (!cfg) return res.status(500).json({ error: 'Cloudinary is niet geconfigureerd op de server' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const timestamp = Math.floor(Date.now() / 1000);
    const folder = `mkt/ws${wsId}/client${okClient}`;
    const signature = cloudinarySign({ folder, timestamp }, cfg.apiSecret);
    res.json({ success: true, cloudName: cfg.cloudName, apiKey: cfg.apiKey, timestamp, folder, signature });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Opslaginfo van een werkplek. Deploy-veilig: als de kolom storage_quota_mb nog
// niet bestaat (migratie nog niet gedraaid), vallen we terug op 10 GB standaard.
const DEFAULT_STORAGE_MB = 10240; // 10 GB
async function workspaceStorageInfo(wsId) {
  let quotaMb = DEFAULT_STORAGE_MB;
  try {
    const q = await withReadConnection(async (c) => c.query('SELECT storage_quota_mb FROM marketing.workspaces WHERE id=$1', [wsId]));
    const v = q.rows[0] && q.rows[0].storage_quota_mb;
    if (v != null && Number.isFinite(Number(v)) && Number(v) > 0) quotaMb = Number(v);
  } catch (_) { /* kolom bestaat nog niet: standaard 10 GB */ }
  let usedBytes = 0;
  try {
    const u = await withReadConnection(async (c) => c.query('SELECT COALESCE(SUM(size_bytes),0)::bigint AS b FROM marketing.assets WHERE workspace_id=$1', [wsId]));
    usedBytes = Number((u.rows[0] && u.rows[0].b) || 0);
  } catch (_) { usedBytes = 0; }
  return { quotaMb, quotaBytes: quotaMb * 1024 * 1024, usedBytes };
}
function storageFullError(info) {
  return 'Opslag van de werkplek is vol (limiet ' + Math.round(info.quotaBytes / 1048576) + ' MB). Verwijder oude bestanden of vraag meer opslag aan.';
}

// Huidig opslaggebruik van de werkplek.
router.get('/api/mkt/workspace/storage', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const info = await workspaceStorageInfo(req.session.mkt.workspaceId);
    res.json({ success: true, quotaMb: info.quotaMb, quotaBytes: info.quotaBytes, usedBytes: info.usedBytes });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Registreer een geuploade Cloudinary-asset in de database.
// Body: { public_id, url, resource_type, format, bytes, filename, mime }.
router.post('/api/mkt/clients/:clientId/assets/register', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const b = req.body || {};
    if (!b.public_id || !b.url) return res.status(400).json({ error: 'Onvolledige upload-gegevens' });
    const rtype = (b.resource_type === 'video' || b.resource_type === 'image') ? b.resource_type : 'image';
    const name = (b.filename && String(b.filename).trim().slice(0, 200)) || 'bestand';
    const size = Number.isFinite(Number(b.bytes)) ? Math.max(0, Math.floor(Number(b.bytes))) : 0;
    const stor = await workspaceStorageInfo(wsId);
    if (size > 0 && stor.usedBytes + size > stor.quotaBytes) {
      return res.status(413).json({ error: storageFullError(stor) });
    }
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.assets (workspace_id, client_id, filename, mime, size_bytes, provider, public_id, url, resource_type, format, created_by)
       VALUES ($1,$2,$3,$4,$5,'cloudinary',$6,$7,$8,$9,$10)
       RETURNING id, filename, mime, size_bytes, created_at, provider, url, public_id, resource_type, format`,
      [wsId, okClient, name, b.mime || null, size, String(b.public_id), String(b.url), rtype, b.format || null, req.session.mkt.accountId || null]
    )).rows[0]);
    res.json({ success: true, asset: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Upload een asset (base64). Body: { filename, mime, data_base64 }.
router.post('/api/mkt/clients/:clientId/assets', assetUploadParser, requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const { filename, mime, data_base64 } = req.body || {};
    if (!mime || !ASSET_MIME_OK.includes(mime)) {
      return res.status(400).json({ error: 'Alleen afbeeldingen (PNG, JPG, WEBP, GIF) zijn toegestaan' });
    }
    if (!data_base64 || typeof data_base64 !== 'string') {
      return res.status(400).json({ error: 'Geen bestand ontvangen' });
    }
    let buf;
    try { buf = Buffer.from(data_base64, 'base64'); } catch (_) { buf = null; }
    if (!buf || !buf.length) return res.status(400).json({ error: 'Bestand kon niet worden gelezen' });
    if (buf.length > ASSET_MAX_BYTES) {
      return res.status(413).json({ error: 'Bestand is te groot (max 8 MB)' });
    }
    const storU = await workspaceStorageInfo(wsId);
    if (storU.usedBytes + buf.length > storU.quotaBytes) {
      return res.status(413).json({ error: storageFullError(storU) });
    }
    const name = (filename && String(filename).trim().slice(0, 200)) || 'afbeelding';
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.assets (workspace_id, client_id, filename, mime, size_bytes, data, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, filename, mime, size_bytes, created_at`,
      [wsId, okClient, name, mime, buf.length, buf, req.session.mkt.accountId || null]
    )).rows[0]);
    res.json({ success: true, asset: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Serveer de bytes van een asset (voor <img> en download). Gescopet op workspace.
router.get('/api/mkt/assets/:id', requireMkt, async (req, res) => {
  try {
    // Klant-account mag alleen de eigen assets ophalen.
    const lockCid = mktClientLocked(req) ? mktLockedClientId(req) : null;
    const row = await withReadConnection(async (c) => (await c.query(
      `SELECT filename, mime, data FROM marketing.assets
        WHERE id=$1 AND workspace_id=$2 ${lockCid ? 'AND client_id=$3' : ''}`,
      lockCid ? [req.params.id, req.session.mkt.workspaceId, lockCid] : [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Asset niet gevonden' });
    res.setHeader('Content-Type', row.mime || 'application/octet-stream');
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.send(row.data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Verwijder een bestand bij Cloudinary (best-effort, blokkeert de DB-delete niet).
async function cloudinaryDestroy(publicId, resourceType) {
  const cfg = cloudinaryConfig();
  if (!cfg || !publicId) return;
  const rtype = resourceType === 'video' ? 'video' : 'image';
  const timestamp = Math.floor(Date.now() / 1000);
  const signature = cloudinarySign({ public_id: publicId, timestamp }, cfg.apiSecret);
  const body = new URLSearchParams({ public_id: publicId, timestamp: String(timestamp), api_key: cfg.apiKey, signature });
  await fetch(`https://api.cloudinary.com/v1_1/${cfg.cloudName}/${rtype}/destroy`, { method: 'POST', body });
}

// Asset verwijderen (uit DB, en bij Cloudinary als het daar staat).
router.delete('/api/mkt/assets/:id', requireMkt, async (req, res) => {
  try {
    const isClient = mktClientLocked(req);
    if (isClient ? !clientFullOn() : !mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om assets te beheren' });
    // Klant-login: alleen bestanden van de eigen klant. Eerst controleren, vóór de waarschuwing
    // hieronder (die toont titels van posts).
    if (isClient) {
      const own = await withReadConnection(async (c) => (await c.query(
        'SELECT id FROM marketing.assets WHERE id=$1 AND workspace_id=$2 AND client_id=$3',
        [parseInt(req.params.id, 10) || 0, req.session.mkt.workspaceId, mktLockedClientId(req)]
      )).rows[0]);
      if (!own) return res.status(404).json({ error: 'Asset niet gevonden' });
    }
    // Zit het bestand in een post die nog geplaatst moet worden (los beeld, carrousel of
    // Reel-omslag)? Dan eerst waarschuwen; met ?force=1 wordt het toch verwijderd.
    if (String(req.query.force || '') !== '1') {
      const aid = parseInt(req.params.id, 10);
      if (Number.isInteger(aid)) {
        const conds = ['p.asset_id = $2'];
        if (await postCarouselAvailable()) conds.push('$2 = ANY(p.carousel_asset_ids)');
        if (await postReelCoverAvailable()) conds.push('p.reel_cover_asset_id = $2');
        let inUse = [];
        try {
          inUse = await withReadConnection(async (c) => (await c.query(
            `SELECT p.id, p.title, p.scheduled_at FROM marketing.content_posts p
              WHERE p.workspace_id=$1 AND p.published_at IS NULL AND COALESCE(p.status,'') <> 'published'
                AND (${conds.join(' OR ')})
              ORDER BY p.scheduled_at ASC NULLS LAST LIMIT 20`,
            [req.session.mkt.workspaceId, aid]
          )).rows);
        } catch (_) { inUse = []; /* controle is extra; bij een fout verwijderen zoals voorheen */ }
        if (inUse.length) {
          return res.status(409).json({
            error: 'Dit bestand zit in ' + inUse.length + (inUse.length === 1 ? ' post die nog geplaatst moet worden.' : ' posts die nog geplaatst moeten worden.'),
            in_use: inUse.map((r) => ({ id: r.id, title: r.title, scheduled_at: r.scheduled_at })),
          });
        }
      }
    }
    const done = await withWriteConnection(async (c) => (await c.query(
      `DELETE FROM marketing.assets WHERE id=$1 AND workspace_id=$2${isClient ? ' AND client_id=$3' : ''}
       RETURNING id, provider, public_id, resource_type`,
      isClient ? [req.params.id, req.session.mkt.workspaceId, mktLockedClientId(req)] : [req.params.id, req.session.mkt.workspaceId]
    )).rows[0]);
    if (!done) return res.status(404).json({ error: 'Asset niet gevonden' });
    if (done.provider === 'cloudinary' && done.public_id) {
      try { await cloudinaryDestroy(done.public_id, done.resource_type); } catch (_) { /* best-effort */ }
    }
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 4 - KOPPELINGEN per klant (API-sleutels, pixels, tokens)
// Eén rij per klant. Gevoelige tokens worden versleuteld opgeslagen en
// nooit volledig teruggegeven (alleen gemaskeerd).
// =======================================================================
const INT_PLAIN = ['meta_page_id', 'meta_ig_user_id', 'meta_pixel_id', 'meta_ad_account_id', 'meta_app_id', 'google_ads_customer_id', 'ga4_measurement_id', 'tiktok_pixel_id', 'notes'];
const INT_SECRET = ['meta_access_token', 'meta_app_secret', 'google_ads_developer_token', 'tiktok_access_token'];
// ID's die in de workspace gemaskeerd worden (wel volledig in create-user voor de admin).
const INT_MASKED_IDS = ['meta_page_id', 'meta_ig_user_id', 'meta_pixel_id', 'meta_ad_account_id', 'meta_app_id', 'google_ads_customer_id', 'ga4_measurement_id', 'tiktok_pixel_id'];

// Maskeer een gewone (niet-versleutelde) waarde: alleen of hij is gezet + laatste 4 tekens.
function maskPlain(v) {
  if (!v) return { set: false, hint: '' };
  const s = String(v);
  const tail = s.length > 4 ? s.slice(-4) : s;
  return { set: true, hint: '••••' + tail };
}

function integrationsView(row) {
  const out = {};
  for (const f of INT_MASKED_IDS) out[f] = maskPlain(row ? row[f] : null);
  out.notes = row ? (row.notes || '') : '';
  for (const f of INT_SECRET) out[f] = maskSecret(row ? row[f] : null);
  out.encrypted = !!mktKey();
  // Status van "Koppel via Instagram" (geen token, alleen of het er is en voor welk account).
  out.ig_login = {
    connected: !!(row && row.ig_login_token),
    username: (row && row.ig_login_username) || null,
    expires_at: (row && row.ig_login_expires_at) || null,
  };
  return out;
}

// Koppelingen ophalen (gemaskeerd).
router.get('/api/mkt/clients/:clientId/integrations', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager kan koppelingen bekijken' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT * FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]);
    res.json({ success: true, integrations: integrationsView(row) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Beschikbare pagina's + Instagram-accounts + advertentieaccounts ophalen met een
// token, zodat de gebruiker het juiste kan kiezen. Herbruikbaar: zowel de handmatige
// "snel koppelen" (geplakt token) als de automatische werkplek-login gebruiken dit.
async function discoverMetaAssets(token) {
    const pageMap = {};
    const igMap = {}; // alle gevonden Instagram-accounts: id -> { id, username }
    // Een Instagram-account kan op twee manieren aan een pagina hangen: als
    // instagram_business_account (gekoppeld via Meta Business, nodig om te
    // publiceren) of als connected_instagram_account (via de pagina-instellingen).
    // We nemen het eerste dat er is, zodat we de koppeling in beide gevallen zien.
    const igFrom = (p) => {
      const b = p && p.instagram_business_account;
      const c = p && p.connected_instagram_account;
      const src = (b && b.id) ? b : ((c && c.id) ? c : null);
      return { id: src ? src.id : null, username: src ? (src.username || null) : null };
    };
    const addPage = (p) => {
      if (!p || !p.id || pageMap[p.id]) return;
      const ig = igFrom(p);
      // _token = pagina-token: Meta geeft het Instagram-account vaak alleen terug
      // als je de pagina met HAAR eigen token bevraagt, niet met het gebruikerstoken.
      pageMap[p.id] = { id: p.id, name: p.name || '(zonder naam)', ig_id: ig.id, ig_username: ig.username, _token: p.access_token || null };
    };
    // access_token per pagina meevragen zodat we hieronder met het pagina-token kunnen terugvallen.
    const PF = 'name,id,access_token,instagram_business_account{id,username},connected_instagram_account{id,username}';
    // 1. Pagina's met een directe rol.
    try {
      const r = await graphGet('me/accounts', { fields: PF, limit: '200', access_token: token });
      (r.data || []).forEach(addPage);
    } catch (e) { throw new Error('Kon accounts niet ophalen: ' + e.message); }
    const addIg = (x) => { if (x && x.id && !igMap[x.id]) igMap[x.id] = { id: x.id, username: x.username || null }; };
    // 2. Pagina's die via haar account/business zijn toegewezen (owned + client pages),
    //    EN de Instagram-accounts die direct onder de Business vallen. Zo vinden we
    //    een Instagram ook als Meta die niet via de pagina teruggeeft (bv. bij een
    //    client-pagina waar we geen pagina-token voor krijgen).
    try {
      const b = await graphGet('me/businesses', { fields: 'id,name', limit: '100', access_token: token });
      // Alle business-edges parallel ophalen (scheelt veel wachttijd bij meerdere
      // businesses/pagina's) in plaats van een voor een.
      const tasks = [];
      for (const biz of (b.data || [])) {
        for (const edge of ['owned_pages', 'client_pages']) {
          tasks.push(graphGet(`${biz.id}/${edge}`, { fields: PF, limit: '200', access_token: token })
            .then((pr) => (pr.data || []).forEach(addPage)).catch(() => {}));
        }
        for (const edge of ['owned_instagram_accounts', 'client_instagram_accounts']) {
          tasks.push(graphGet(`${biz.id}/${edge}`, { fields: 'id,username', limit: '200', access_token: token })
            .then((ir) => (ir.data || []).forEach(addIg)).catch(() => {}));
        }
      }
      await Promise.all(tasks);
    } catch (_) { /* geen business-toegang: alleen directe pagina's */ }
    // Terugval: voor pagina's zonder gevonden Instagram de pagina direct bevragen,
    // bij voorkeur met het pagina-token. Ook dit parallel.
    await Promise.all(Object.values(pageMap).filter((pg) => !pg.ig_id).map((pg) => {
      const pgToken = pg._token || token;
      return graphGet(`${pg.id}`, { fields: 'instagram_business_account{id,username},connected_instagram_account{id,username}', access_token: pgToken })
        .then((d) => { const ig = igFrom(d); if (ig.id) { pg.ig_id = ig.id; pg.ig_username = ig.username; } })
        .catch(() => {});
    }));
    // Instagram-accounts die via een pagina gevonden zijn ook in de lijst opnemen.
    Object.values(pageMap).forEach((p) => { if (p.ig_id) addIg({ id: p.ig_id, username: p.ig_username }); });
    // Diagnose alleen als er helemaal geen Instagram-account gevonden is: ligt het
    // aan een ontbrekende permissie (instagram_basic) of aan een ontbrekende koppeling?
    let ig_hint = null;
    if (Object.keys(igMap).length === 0) {
      try {
        const perms = await graphGet('me/permissions', { access_token: token });
        const granted = (perms.data || []).filter((x) => x.status === 'granted').map((x) => x.permission);
        if (!granted.includes('instagram_basic')) {
          ig_hint = 'Je access token mist de permissie instagram_basic. Genereer het token opnieuw met instagram_basic (en pages_show_list) erbij; dan vindt Meta het Instagram-account.';
        } else {
          ig_hint = 'Geen Instagram-account gevonden onder dit token. Zorg dat het Instagram-account een professioneel account is (Bedrijf of Creator) en in Meta Business is toegevoegd of aan een Facebook-pagina gekoppeld, en probeer opnieuw.';
        }
      } catch (_) { /* diagnose optioneel */ }
    }
    // Pagina-tokens NOOIT naar de frontend sturen.
    const pages = Object.values(pageMap).map((p) => ({ id: p.id, name: p.name, ig_id: p.ig_id, ig_username: p.ig_username }));
    const igaccounts = Object.values(igMap);
    let adaccounts = [];
    try {
      const a = await graphGet('me/adaccounts', { fields: 'name,account_id', limit: '200', access_token: token });
      adaccounts = (a.data || []).map((x) => ({ id: 'act_' + (x.account_id || ''), name: x.name || ('act_' + x.account_id) }));
    } catch (_) { /* ad accounts optioneel */ }
    return { pages, igaccounts, adaccounts, ig_hint };
}

// Snel koppelen (handmatig): met een geplakt token de accounts ophalen.
router.post('/api/mkt/clients/:clientId/meta-discover', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const token = String((req.body && req.body.token) || '').trim();
    if (token.length < 20) return res.status(400).json({ error: 'Plak eerst een geldig access token.' });
    const out = await discoverMetaAssets(token);
    res.json({ success: true, ...out });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Automatisch: de accounts van de werkplek-koppeling (de Facebook-login) ophalen,
// zodat je per klant uit een lijst kunt kiezen zonder een token te plakken.
// Het resultaat wordt kort gecachet per werkplek, zodat je niet elke keer hoeft te
// wachten. Met ?refresh=1 forceer je een verse ophaal.
const _wsAssetsCache = new Map(); // wsId -> { ts, data }
const WS_ASSETS_TTL = 15 * 60 * 1000; // 15 minuten
router.get('/api/mkt/meta/assets', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const force = req.query.refresh === '1';
    if (!force) {
      const c = _wsAssetsCache.get(wsId);
      if (c && (Date.now() - c.ts) < WS_ASSETS_TTL) return res.json({ success: true, cached: true, ...c.data });
    }
    const wi = await withReadConnection(async (c) => (await c.query(
      'SELECT meta_access_token FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
    )).rows[0]) || {};
    // Uitsluitend het token van DEZE werkplek gebruiken. Geen env-terugval, anders
    // zou een werkplek zonder koppeling de accounts van het centrale token zien.
    const token = decryptSecret(wi.meta_access_token) || null;
    if (!token) return res.status(400).json({ error: 'Nog geen Meta-koppeling op de werkplek. Log eerst in met Facebook (werkplek-koppeling).' });
    const out = await discoverMetaAssets(token);
    // Alleen cachen als er echt iets gevonden is; een lege/mislukte ophaal (bijv.
    // door een tijdelijk tokenprobleem) mag niet 15 minuten blijven hangen.
    if ((out.pages && out.pages.length) || (out.igaccounts && out.igaccounts.length)) {
      _wsAssetsCache.set(wsId, { ts: Date.now(), data: out });
    } else {
      _wsAssetsCache.delete(wsId);
    }
    res.json({ success: true, ...out });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Diagnose: staat er een werkplek-token, en welke permissies heeft het echt?
// Geeft in een oogopslag waarom de accounts wel/niet gevonden worden.
router.get('/api/mkt/meta/assets-debug', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const wi = await withReadConnection(async (c) => (await c.query(
      'SELECT meta_access_token, meta_token_expires_at FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
    )).rows[0]) || {};
    const token = decryptSecret(wi.meta_access_token) || null;
    const out = { success: true, hasWorkspaceToken: !!token, expiresAt: wi.meta_token_expires_at || null, granted: [], declined: [], me: null, error: null };
    if (!token) { out.error = 'Geen werkplek-token opgeslagen. Log in met Facebook op de werkplek-koppeling.'; return res.json(out); }
    try { const m = await graphGet('me', { fields: 'id,name', access_token: token }); out.me = m && m.name ? m.name : (m && m.id ? m.id : null); } catch (e) { out.error = 'me: ' + e.message; }
    try {
      const p = await graphGet('me/permissions', { access_token: token });
      out.granted = (p.data || []).filter((x) => x.status === 'granted').map((x) => x.permission);
      out.declined = (p.data || []).filter((x) => x.status !== 'granted').map((x) => x.permission);
    } catch (e) { out.error = (out.error ? out.error + ' | ' : '') + 'permissions: ' + e.message; }
    res.json(out);
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Koppelingen opslaan. Lege tokenvelden laten het bestaande token ongemoeid.
router.put('/api/mkt/clients/:clientId/integrations', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager kan koppelingen wijzigen' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const b = req.body || {};

    const existing = await withReadConnection(async (c) => (await c.query(
      'SELECT * FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]) || {};

    const vals = {};
    for (const f of INT_PLAIN) {
      vals[f] = (b[f] !== undefined) ? (String(b[f]).trim() || null) : (existing[f] || null);
    }
    for (const f of INT_SECRET) {
      if (b[f] !== undefined && String(b[f]).trim() !== '') vals[f] = encryptSecret(String(b[f]).trim());
      else vals[f] = existing[f] || null;
    }

    const cols = [...INT_PLAIN, ...INT_SECRET];
    const insertCols = ['client_id', 'workspace_id', ...cols, 'updated_at'];
    const params = [okClient, wsId, ...cols.map((f) => vals[f])];
    const placeholders = params.map((_, i) => `$${i + 1}`).join(',') + ',now()';
    const updates = cols.map((f) => `${f}=EXCLUDED.${f}`).join(', ') + ', updated_at=now()';
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.client_integrations (${insertCols.join(',')})
       VALUES (${placeholders})
       ON CONFLICT (client_id) DO UPDATE SET ${updates}
       RETURNING *`, params
    )).rows[0]);
    res.json({ success: true, integrations: integrationsView(row) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Wis de volledige Meta-koppeling van een klant, zodat hij terugvalt op het
// hoofdaccount van de werkplek. Handig als er per ongeluk een verkeerd of
// verlopen token is ingevoerd en dat niet via het formulier te legen is.
router.delete('/api/mkt/clients/:clientId/integrations', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager kan koppelingen wijzigen' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    await withWriteConnection(async (c) => c.query(
      'DELETE FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
    ));
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Client-veilige Meta-ID's (GEEN token/secret): de klant mag zelf zijn eigen
// ad account, Facebook Page, Instagram en pixel invullen. Alleen deze vier.
const CLIENT_META_ID_FIELDS = ['meta_ad_account_id', 'meta_page_id', 'meta_ig_user_id', 'meta_pixel_id'];
router.get('/api/mkt/clients/:clientId/meta-ids', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT meta_ad_account_id, meta_page_id, meta_ig_user_id, meta_pixel_id FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]) || {};
    res.json({ success: true, ids: {
      meta_ad_account_id: row.meta_ad_account_id || '', meta_page_id: row.meta_page_id || '',
      meta_ig_user_id: row.meta_ig_user_id || '', meta_pixel_id: row.meta_pixel_id || '',
    } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.put('/api/mkt/clients/:clientId/meta-ids', requireMkt, async (req, res) => {
  try {
    // Alleen het team. Een klant-login kon hier het Instagram- of advertentie-ID van een andere
    // klant invullen; met het werkplek-token zag hij dan die cijfers (en de planner zou daarheen
    // plaatsen). De workspace gebruikt dit formulier niet meer.
    if (mktClientLocked(req)) return res.status(403).json({ error: 'De koppeling wordt door het team ingesteld' });
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const b = req.body || {};
    const clean = (v) => (v === undefined) ? undefined : (String(v == null ? '' : v).trim() || null);
    const existing = await withReadConnection(async (c) => (await c.query(
      'SELECT * FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]) || {};
    const cols = CLIENT_META_ID_FIELDS;
    const vals = {};
    for (const f of cols) { const cv = clean(b[f]); vals[f] = (cv !== undefined) ? cv : (existing[f] || null); }
    const insertCols = ['client_id', 'workspace_id', ...cols, 'updated_at'];
    const params = [okClient, wsId, ...cols.map((f) => vals[f])];
    const placeholders = params.map((_, i) => `$${i + 1}`).join(',') + ',now()';
    const updates = cols.map((f) => `${f}=EXCLUDED.${f}`).join(', ') + ', updated_at=now()';
    await withWriteConnection(async (c) => c.query(
      `INSERT INTO marketing.client_integrations (${insertCols.join(',')})
       VALUES (${placeholders})
       ON CONFLICT (client_id) DO UPDATE SET ${updates}`, params
    ));
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Wis alleen de koppeling van één platform (Meta/Google/TikTok) voor een klant.
// De kolomnamen komen uit een vaste whitelist; het platform wordt gevalideerd.
router.post('/api/mkt/clients/:clientId/integrations/clear-platform', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager kan koppelingen wijzigen' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const platform = String((req.body && req.body.platform) || '').toLowerCase();
    const COLS = {
      meta: ['meta_page_id', 'meta_ig_user_id', 'meta_pixel_id', 'meta_ad_account_id', 'meta_app_id', 'meta_access_token', 'meta_app_secret'],
      google: ['google_ads_customer_id', 'google_ads_developer_token', 'ga4_measurement_id'],
      tiktok: ['tiktok_pixel_id', 'tiktok_access_token'],
    };
    const cols = COLS[platform];
    if (!cols) return res.status(400).json({ error: 'Onbekend platform' });
    const sets = cols.map((c) => `${c}=NULL`).join(', ');
    await withWriteConnection(async (c) => c.query(
      `UPDATE marketing.client_integrations SET ${sets}, updated_at=now() WHERE client_id=$1 AND workspace_id=$2`,
      [okClient, wsId]
    ));
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 16 - WORKSPACE-KOPPELING (gedeelde Meta-basis voor alle klanten)
// De eigenaar vult token + App ID/Secret + Ad Account eenmalig in op
// workspace-niveau. Klanten vallen hierop terug (client-waarde wint als die
// is ingevuld). Page ID / Instagram ID blijven per klant.
// =======================================================================
const WS_INT_SECRET = ['meta_access_token', 'meta_app_secret'];
const WS_INT_IDS = ['meta_ad_account_id', 'meta_app_id', 'meta_page_id', 'meta_ig_user_id', 'meta_pixel_id'];

function workspaceIntegrationsView(row) {
  return {
    meta_ad_account_id: maskPlain(row ? row.meta_ad_account_id : null),
    meta_app_id: maskPlain(row ? row.meta_app_id : null),
    meta_page_id: maskPlain(row ? row.meta_page_id : null),
    meta_ig_user_id: maskPlain(row ? row.meta_ig_user_id : null),
    meta_pixel_id: maskPlain(row ? row.meta_pixel_id : null),
    meta_access_token: maskSecret(row ? row.meta_access_token : null),
    meta_app_secret: maskSecret(row ? row.meta_app_secret : null),
    encrypted: !!mktKey(),
  };
}

// ---- Huisstijl / white-label van de werkplek ----
let _hasWsBranding = null;
async function workspaceBrandingAvailable() {
  if (_hasWsBranding === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='workspaces' AND column_name='brand_name'"
    )).rows);
    if (r.length > 0) _hasWsBranding = true;
    return r.length > 0;
  } catch (_) { return false; }
}
function validBrandHex(v) { return typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v.trim()); }

// Elke ingelogde gebruiker (ook een klant) mag de branding OPHALEN om hem toe te
// passen; alleen eigenaar/manager mag hem WIJZIGEN.
router.get('/api/mkt/workspace/branding', requireMkt, async (req, res) => {
  try {
    if (!(await workspaceBrandingAvailable())) return res.json({ success: true, branding: {} });
    const wsId = req.session.mkt.workspaceId;
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT brand_name, logo_url, accent_color, accent_color_2 FROM marketing.workspaces WHERE id=$1', [wsId]
    )).rows[0]) || {};
    res.json({ success: true, branding: {
      brand_name: row.brand_name || null,
      logo_url: row.logo_url || null,
      accent_color: row.accent_color || null,
      accent_color_2: row.accent_color_2 || null,
    } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.put('/api/mkt/workspace/branding', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    if (!(await workspaceBrandingAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld (migratie 022 nog niet gedraaid).' });
    const b = req.body || {};
    const brandName = (typeof b.brand_name === 'string') ? b.brand_name.trim().slice(0, 60) : null;
    const logoUrl = (typeof b.logo_url === 'string') ? b.logo_url.trim().slice(0, 500) : null;
    if (logoUrl && !/^https?:\/\//i.test(logoUrl)) return res.status(400).json({ error: 'Logo-URL moet met https:// beginnen' });
    const ac = (b.accent_color && validBrandHex(b.accent_color)) ? b.accent_color.trim() : null;
    const ac2 = (b.accent_color_2 && validBrandHex(b.accent_color_2)) ? b.accent_color_2.trim() : null;
    if (b.accent_color && !ac) return res.status(400).json({ error: 'Ongeldige hoofdkleur (gebruik #rrggbb)' });
    if (b.accent_color_2 && !ac2) return res.status(400).json({ error: 'Ongeldige accentkleur (gebruik #rrggbb)' });
    const wsId = req.session.mkt.workspaceId;
    await withWriteConnection(async (c) => c.query(
      'UPDATE marketing.workspaces SET brand_name=$1, logo_url=$2, accent_color=$3, accent_color_2=$4 WHERE id=$5',
      [brandName || null, logoUrl || null, ac, ac2, wsId]
    ));
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
// ---- Organische KPI-normen per werkplek (migratie 026) ----
// Bepalen welke organische KPI's de AI-analyse meeneemt en wanneer een waarde goed,
// gemiddeld of zwak is. Geldt voor alle klanten van de werkplek. Zonder eigen
// instelling (of zonder migratie) gelden de standaardwaarden hieronder.
// Engagement rate: norm van Fleur (>= 5% goed, 2-5% gemiddeld); marktgemiddelde per
// bereik ligt rond 3,5%. Aandeel niet-volgers: Retensis (> 40% goed, < 20% laag);
// marktgemiddelde rond 49% (Dash Social). Overige KPI's: t.o.v. de vorige periode.
const DEFAULT_ORGANIC_KPIS = {
  engagement_rate: { enabled: true, goed: 5, zwak: 2 },
  niet_volgers: { enabled: true, goed: 40, zwak: 20 },
  trend: { goed: 10, zwak: -10 },
  trend_kpis: { weergaven: true, likes: true, opmerkingen: true, opgeslagen: true, gedeeld: true },
};
const ORGANIC_TREND_KEYS = ['weergaven', 'likes', 'opmerkingen', 'opgeslagen', 'gedeeld'];
let _hasOrganicKpis = null;
async function organicKpisAvailable() {
  if (_hasOrganicKpis === true) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='workspaces' AND column_name='organic_kpis'"
    )).rows);
    if (r.length > 0) _hasOrganicKpis = true;
    return r.length > 0;
  } catch (_) { return false; }
}
// Vult ontbrekende of ongeldige waarden aan met de standaard.
function normalizeOrganicKpis(src) {
  const s = (src && typeof src === 'object') ? src : {};
  const D = DEFAULT_ORGANIC_KPIS;
  const num = (v, d) => (v !== null && v !== '' && Number.isFinite(Number(v)) ? Number(v) : d);
  const band = (o, d) => {
    const x = (o && typeof o === 'object') ? o : {};
    const out = { goed: num(x.goed, d.goed), zwak: num(x.zwak, d.zwak) };
    if (d.enabled !== undefined) out.enabled = (x.enabled === undefined) ? d.enabled : !!x.enabled;
    if (!(out.goed > out.zwak)) { out.goed = d.goed; out.zwak = d.zwak; }
    return out;
  };
  const tk = (s.trend_kpis && typeof s.trend_kpis === 'object') ? s.trend_kpis : {};
  const trend_kpis = {};
  ORGANIC_TREND_KEYS.forEach((k) => { trend_kpis[k] = (tk[k] === undefined) ? D.trend_kpis[k] : !!tk[k]; });
  return {
    engagement_rate: band(s.engagement_rate, D.engagement_rate),
    niet_volgers: band(s.niet_volgers, D.niet_volgers),
    trend: band(s.trend, D.trend),
    trend_kpis,
  };
}
async function loadOrganicKpis(wsId) {
  if (!(await organicKpisAvailable())) return { kpis: normalizeOrganicKpis(null), custom: false };
  const row = await withReadConnection(async (c) => (await c.query(
    'SELECT organic_kpis FROM marketing.workspaces WHERE id=$1', [wsId]
  )).rows[0]) || {};
  return { kpis: normalizeOrganicKpis(row.organic_kpis), custom: !!row.organic_kpis };
}
router.get('/api/mkt/workspace/organic-kpis', requireMkt, async (req, res) => {
  try {
    const r = await loadOrganicKpis(req.session.mkt.workspaceId);
    res.json({ success: true, kpis: r.kpis, custom: r.custom, defaults: DEFAULT_ORGANIC_KPIS, available: await organicKpisAvailable() });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.put('/api/mkt/workspace/organic-kpis', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    if (!(await organicKpisAvailable())) return res.status(503).json({ error: 'Nog niet ingeschakeld: draai eerst migratie 026 in Neon. Tot die tijd gelden de standaardwaarden.' });
    const wsId = req.session.mkt.workspaceId;
    const b = req.body || {};
    if (b.reset) {
      await withWriteConnection(async (c) => c.query('UPDATE marketing.workspaces SET organic_kpis=NULL WHERE id=$1', [wsId]));
      return res.json({ success: true, kpis: normalizeOrganicKpis(null), custom: false });
    }
    const k = b.kpis || {};
    // Strenge controle zodat er geen onzinnormen worden opgeslagen.
    const chk = (o, label, min, max) => {
      if (!o || typeof o !== 'object') return null;
      const g = Number(o.goed); const z = Number(o.zwak);
      if (!Number.isFinite(g) || !Number.isFinite(z)) return label + ': vul beide grenzen in.';
      if (g < min || g > max || z < min || z > max) return label + ': waarden moeten tussen ' + min + ' en ' + max + ' liggen.';
      if (!(g > z)) return label + ': de grens voor goed moet hoger zijn dan de grens voor zwak.';
      return null;
    };
    const err = chk(k.engagement_rate, 'Engagement rate', 0, 100)
      || chk(k.niet_volgers, 'Aandeel niet-volgers', 0, 100)
      || chk(k.trend, 'Groei t.o.v. vorige periode', -100, 1000);
    if (err) return res.status(400).json({ error: err });
    const clean = normalizeOrganicKpis(k);
    await withWriteConnection(async (c) => c.query('UPDATE marketing.workspaces SET organic_kpis=$1 WHERE id=$2', [JSON.stringify(clean), wsId]));
    res.json({ success: true, kpis: clean, custom: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Upload-handtekening voor het werkplek-logo (white-label). Alleen eigenaar/manager.
// De browser uploadt rechtstreeks naar Cloudinary en bewaart daarna de URL via de
// branding-PUT hierboven.
router.post('/api/mkt/workspace/logo/sign', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const cfg = cloudinaryConfig();
    if (!cfg) return res.status(500).json({ error: 'Cloudinary is niet geconfigureerd op de server' });
    const wsId = req.session.mkt.workspaceId;
    const timestamp = Math.floor(Date.now() / 1000);
    const folder = `mkt/ws${wsId}/brand`;
    const signature = cloudinarySign({ folder, timestamp }, cfg.apiSecret);
    res.json({ success: true, cloudName: cfg.cloudName, apiKey: cfg.apiKey, timestamp, folder, signature });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Upload-handtekening voor een klant-logo bij het aanmaken (er is dan nog geen
// klant-id). Alleen gebruikers die klanten mogen beheren.
router.post('/api/mkt/clients/logo/sign', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om klanten te beheren' });
    const cfg = cloudinaryConfig();
    if (!cfg) return res.status(500).json({ error: 'Cloudinary is niet geconfigureerd op de server' });
    const wsId = req.session.mkt.workspaceId;
    const timestamp = Math.floor(Date.now() / 1000);
    const folder = `mkt/ws${wsId}/clientlogos`;
    const signature = cloudinarySign({ folder, timestamp }, cfg.apiSecret);
    res.json({ success: true, cloudName: cfg.cloudName, apiKey: cfg.apiKey, timestamp, folder, signature });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

router.get('/api/mkt/workspace/integrations', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT * FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
    )).rows[0]);
    res.json({ success: true, integrations: workspaceIntegrationsView(row) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

router.put('/api/mkt/workspace/integrations', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const b = req.body || {};
    // Werkplek-brede page/ig/pixel zijn later toegevoegd; zorg dat de kolommen bestaan.
    await withWriteConnection(async (c) => {
      await c.query('ALTER TABLE marketing.workspace_integrations ADD COLUMN IF NOT EXISTS meta_page_id TEXT').catch(() => {});
      await c.query('ALTER TABLE marketing.workspace_integrations ADD COLUMN IF NOT EXISTS meta_ig_user_id TEXT').catch(() => {});
      await c.query('ALTER TABLE marketing.workspace_integrations ADD COLUMN IF NOT EXISTS meta_pixel_id TEXT').catch(() => {});
    });
    const existing = await withReadConnection(async (c) => (await c.query(
      'SELECT * FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
    )).rows[0]) || {};
    const vals = {};
    for (const f of WS_INT_IDS) vals[f] = (b[f] !== undefined && String(b[f]).trim() !== '') ? String(b[f]).trim() : (existing[f] || null);
    for (const f of WS_INT_SECRET) vals[f] = (b[f] !== undefined && String(b[f]).trim() !== '') ? encryptSecret(String(b[f]).trim()) : (existing[f] || null);
    const cols = [...WS_INT_IDS, ...WS_INT_SECRET];
    const params = [wsId, ...cols.map((f) => vals[f])];
    const placeholders = params.map((_, i) => `$${i + 1}`).join(',') + ',now()';
    const updates = cols.map((f) => `${f}=EXCLUDED.${f}`).join(', ') + ', updated_at=now()';
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.workspace_integrations (workspace_id, ${cols.join(',')}, updated_at)
       VALUES (${placeholders})
       ON CONFLICT (workspace_id) DO UPDATE SET ${updates}
       RETURNING *`, params
    )).rows[0]);
    res.json({ success: true, integrations: workspaceIntegrationsView(row) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Verleng het workspace-token naar ~60 dagen.
router.post('/api/mkt/workspace/meta/extend-token', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const wi = await withReadConnection(async (c) => (await c.query(
      'SELECT meta_app_id, meta_app_secret, meta_access_token FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
    )).rows[0]);
    if (!wi) return res.status(400).json({ error: 'Geen workspace-koppeling ingesteld' });
    const shortTok = decryptSecret(wi.meta_access_token);
    const wsCands = [{ appId: wi.meta_app_id, appSecret: decryptSecret(wi.meta_app_secret) }, ...envMetaApps()];
    if (!metaAppCandidates(wsCands).length) return res.status(400).json({ error: 'Vul App ID en App Secret in (of centraal via env)' });
    if (!shortTok) return res.status(400).json({ error: 'Er is nog geen access token ingevuld om te verlengen' });
    const r = await metaExchangeToken(shortTok, wsCands);
    const expSecsWs = r.expSecs;
    await withWriteConnection(async (c) => {
      await c.query('ALTER TABLE marketing.workspace_integrations ADD COLUMN IF NOT EXISTS meta_token_expires_at TIMESTAMPTZ').catch(() => {});
      try {
        await c.query(
          "UPDATE marketing.workspace_integrations SET meta_access_token=$1, meta_token_expires_at=now() + ($2 || ' seconds')::interval, updated_at=now() WHERE workspace_id=$3",
          [encryptSecret(r.access_token), String(expSecsWs), wsId]
        );
      } catch (_) {
        await c.query('UPDATE marketing.workspace_integrations SET meta_access_token=$1, updated_at=now() WHERE workspace_id=$2', [encryptSecret(r.access_token), wsId]);
      }
    });
    res.json({ success: true, days: Math.round(expSecsWs / 86400) });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ===== Login met Facebook (OAuth) =====
// Start- en callback-endpoint voor de "Login met Facebook"-koppeling. Additief:
// de handmatige token-weg blijft gewoon bestaan. De app-gegevens komen uit de
// serveromgeving (META_APP_ID/META_APP_SECRET) = de platform-app.
// Standaard de klassieke Facebook-login (zoals Metricool): de gebruiker logt in,
// kiest "Alles selecteren" voor pagina's/Instagram, en krijgt een gebruikerstoken
// dat toegang geeft tot alles waar hij bij kan. Via META_LOGIN_SCOPES aan te passen
// zonder code te wijzigen, mocht een scope nog niet op de app staan.
const META_OAUTH_SCOPES = (process.env.META_LOGIN_SCOPES || [
  'public_profile',
  'pages_show_list',
  'pages_read_engagement',
  'business_management',
  'instagram_basic',
  'instagram_manage_insights',
  'ads_read',
  'ads_management',
].join(',')).replace(/\s+/g, '');
function metaRedirectUri(req) { return 'https://' + req.get('host') + '/api/mkt/meta/callback'; }

router.get('/api/mkt/meta/oauth/start', requireMkt, (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).send('Alleen eigenaar of manager mag koppelen.');
    // De login-app: bij voorkeur de nieuwe, zakelijke app (META_LOGIN_APP_ID).
    // Terugval op de bestaande META_APP_ID zolang die niet is ingesteld.
    const appId = process.env.META_LOGIN_APP_ID || process.env.META_APP_ID || null;
    const configId = process.env.META_LOGIN_CONFIG_ID || null;
    if (!appId) return res.status(400).send('Meta App ID is niet ingesteld in de serveromgeving (META_LOGIN_APP_ID of META_APP_ID).');
    const state = crypto.randomBytes(16).toString('hex');
    req.session.metaOAuthState = state;
    let url = 'https://www.facebook.com/v21.0/dialog/oauth'
      + '?client_id=' + encodeURIComponent(appId)
      + '&redirect_uri=' + encodeURIComponent(metaRedirectUri(req))
      + '&state=' + encodeURIComponent(state)
      + '&response_type=code';
    // Standaard de klassieke login met scopes (de schone flow die je wilt). De
    // callback controleert daarna of de permissies (o.a. instagram_basic) echt
    // verleend zijn en of het token langlevend is, en meldt het als dat niet zo is.
    // Alleen met META_LOGIN_MODE=business gebruiken we de zakelijke config_id-login.
    const useClassic = process.env.META_LOGIN_MODE !== 'business';
    if (!useClassic && configId) url += '&config_id=' + encodeURIComponent(configId);
    // auth_type=rerequest: Facebook vraagt ook rechten opnieuw die eerder zijn
    // overgeslagen of geweigerd (anders worden nieuwe rechten stil niet verleend).
    else url += '&scope=' + encodeURIComponent(META_OAUTH_SCOPES) + '&auth_type=rerequest';
    res.redirect(url);
  } catch (e) { res.status(500).send('Fout bij starten koppeling: ' + e.message); }
});

// Laat de frontend weten of de "Login met Facebook"-flow is ingesteld. Zodra de
// login-app (eigen app-id) is ingesteld, tonen we de knop.
router.get('/api/mkt/meta/login-config', requireMkt, (req, res) => {
  const configured = !!(process.env.META_LOGIN_APP_ID || process.env.META_LOGIN_CONFIG_ID);
  res.json({ success: true, configured });
});

router.get('/api/mkt/meta/callback', requireMkt, async (req, res) => {
  const page = (ok, msg) => {
    const color = ok ? '#15976b' : '#dc2626';
    res.set('Content-Type', 'text/html; charset=utf-8').send(
      '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      + '<body style="font-family:-apple-system,system-ui,sans-serif;background:#09222a;color:#eef6f7;padding:48px 20px;text-align:center">'
      + '<div style="max-width:440px;margin:0 auto;background:#0f323b;border:1px solid #245863;border-radius:16px;padding:28px 24px">'
      + '<h2 style="color:' + color + ';margin:0 0 10px">' + (ok ? 'Gekoppeld' : 'Koppelen mislukt') + '</h2>'
      + '<p style="color:#c6dadd;font-size:14px;line-height:1.6">' + msg + '</p>'
      + '<p style="margin-top:18px"><a href="/workspace.html" style="color:#5bd3de">Terug naar de workspace</a></p>'
      + '</div>'
      + '<script>try{setTimeout(function(){location.href="/workspace.html";},3000);}catch(e){}</script></body>'
    );
  };
  try {
    if (!mktIsOwnerOrManager(req)) return page(false, 'Alleen eigenaar of manager mag koppelen.');
    if (req.query.error) return page(false, 'De toegang is geweigerd of geannuleerd.');
    const code = String(req.query.code || '');
    const state = String(req.query.state || '');
    if (!code) return page(false, 'Geen code ontvangen van Facebook.');
    if (!state || state !== req.session.metaOAuthState) return page(false, 'Beveiligingscontrole mislukt (state). Probeer de koppeling opnieuw te starten.');
    req.session.metaOAuthState = null;
    const appId = process.env.META_LOGIN_APP_ID || process.env.META_APP_ID || null;
    const appSecret = process.env.META_LOGIN_APP_SECRET || process.env.META_APP_SECRET || null;
    if (!appId || !appSecret) return page(false, 'Meta App ID/Secret niet ingesteld in de serveromgeving.');
    const redirectUri = metaRedirectUri(req);
    // 1. code -> kortlevend token
    const short = await graphGet('oauth/access_token', { client_id: appId, redirect_uri: redirectUri, client_secret: appSecret, code });
    if (!short || !short.access_token) return page(false, 'Geen token ontvangen van Facebook.');
    // 2. kortlevend -> langlevend (60 dagen)
    let longTok = short.access_token;
    let expSecs = short.expires_in ? Number(short.expires_in) : 3600;
    let exchanged = false;
    try {
      const long = await graphGet('oauth/access_token', { grant_type: 'fb_exchange_token', client_id: appId, client_secret: appSecret, fb_exchange_token: short.access_token });
      if (long && long.access_token) { longTok = long.access_token; expSecs = long.expires_in ? Number(long.expires_in) : 60 * 24 * 3600; exchanged = true; }
    } catch (_) { /* dan houden we het kortlevende token */ }
    // 2b. Verifieer het token met debug_token: welke permissies zijn verleend en
    //     wat is de echte vervaldatum? Zo weten we meteen of Instagram erbij zit en
    //     slaan we geen kortlevend/half token stilletjes op.
    let grantedScopes = [];
    try {
      const dbg = await graphGet('debug_token', { input_token: longTok, access_token: appId + '|' + appSecret });
      const dd = dbg && dbg.data;
      if (dd) {
        if (Array.isArray(dd.scopes)) grantedScopes = dd.scopes;
        if (dd.expires_at && Number(dd.expires_at) > 0) {
          const secs = Number(dd.expires_at) - Math.floor(Date.now() / 1000);
          if (secs > 0) expSecs = secs;
        }
      }
    } catch (_) { /* debug optioneel */ }
    // 3. opslaan op de werkplek-koppeling
    const wsId = req.session.mkt.workspaceId;
    await withWriteConnection(async (c) => {
      const exists = (await c.query('SELECT 1 FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId])).rows[0];
      if (!exists) await c.query('INSERT INTO marketing.workspace_integrations (workspace_id) VALUES ($1)', [wsId]).catch(() => {});
      // Sla ook de app-gegevens van de login-app op, zodat de automatische
      // token-verversing deze tokens met de juiste app kan verlengen.
      try { await c.query("UPDATE marketing.workspace_integrations SET meta_access_token=$1, meta_app_id=$2, meta_app_secret=$3, meta_token_expires_at=now()+($4||' seconds')::interval, updated_at=now() WHERE workspace_id=$5", [encryptSecret(longTok), appId, encryptSecret(appSecret), String(expSecs), wsId]); }
      catch (_) { await c.query('UPDATE marketing.workspace_integrations SET meta_access_token=$1, meta_app_id=$2, meta_app_secret=$3 WHERE workspace_id=$4', [encryptSecret(longTok), appId, encryptSecret(appSecret), wsId]); }
    });
    // Reset de accounts-cache zodat de nieuwe login meteen verse accounts geeft.
    try { _wsAssetsCache.delete(wsId); } catch (_) {}
    // Bouw een duidelijke statusmelding met de verleende permissies.
    // Alle rechten die de knop vraagt (META_LOGIN_SCOPES of de standaard), behalve public_profile.
    const need = META_OAUTH_SCOPES.split(',').map((x) => x.trim()).filter((x) => x && x !== 'public_profile');
    let msg = 'Je Facebook- en Instagram-koppeling is opgeslagen.';
    if (grantedScopes.length) {
      const lines = need.map((p) => (grantedScopes.includes(p) ? '&#9989; ' : '&#10060; ') + p).join('<br>');
      const days = Math.round(expSecs / 86400);
      msg += '<br><br><strong>Verleende permissies:</strong><br>' + lines + '<br><br>Token geldig: ~' + days + ' dagen' + (exchanged ? '' : ' (kortlevend: omwisseling naar langlevend mislukte)');
      const missing = need.filter((x) => !grantedScopes.includes(x));
      if (missing.length) {
        msg += '<br><br><strong style="color:#f59e0b">Niet verleend:</strong> ' + missing.join(', ') + '. Klik opnieuw op Koppel met Facebook, kies in het Facebook-scherm "Instellingen bewerken" en zet alles aan. Zolang een recht ontbreekt werkt dat onderdeel niet (bijv. publiceren zonder instagram_content_publish).';
      }
      if (!grantedScopes.includes('instagram_basic')) {
        msg += '<br><br><strong style="color:#f59e0b">Let op:</strong> instagram_basic is niet verleend, dus Instagram-accounts verschijnen niet. Log opnieuw in en vink bij het inloggen Instagram aan (Alle Instagram, Alles selecteren).';
      }
    }
    msg += '<br><br>Open de Koppelingen-tab om per klant je account te kiezen.';
    return page(true, msg);
  } catch (e) { return page(false, 'Er ging iets mis: ' + (e && e.message ? e.message : 'onbekende fout')); }
});

// ===== Instagram-login (Instagram API with Instagram Login) =====
// Voor klanten met wel Instagram maar geen Facebook-pagina. Aparte app-gegevens
// (Instagram App ID/Secret) en een eigen token-endpoint (graph.instagram.com).
// Volledig additief en uit-standaard: werkt alleen als META_IG_LOGIN_APP_ID staat.
const IG_GRAPH = 'https://graph.instagram.com';
const META_IG_LOGIN_SCOPES = (process.env.META_IG_LOGIN_SCOPES || [
  'instagram_business_basic',
  'instagram_business_manage_insights',
  'instagram_business_content_publish',
].join(',')).replace(/\s+/g, '');
// Callback-URL op basis van de host waarmee de workspace is geopend. Zowel de
// www- als de kale variant staan als aparte redirect-URI's bij Instagram geregistreerd.
function igRedirectUri(req) {
  return 'https://' + req.get('host') + '/api/mkt/meta/ig/callback';
}
async function igGraphGet(pathAndId, params) {
  const qs = new URLSearchParams(params).toString();
  const r = await fetch(`${IG_GRAPH}/${pathAndId}?${qs}`);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(metaErrorMessage(j));
  return j;
}
async function igGraphPost(pathAndId, params) {
  const body = new URLSearchParams(params);
  const r = await fetch(`${IG_GRAPH}/${pathAndId}`, { method: 'POST', body });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(metaErrorMessage(j));
  return j;
}
// Laat de frontend weten of de Instagram-login is ingesteld.
router.get('/api/mkt/meta/ig-login-config', requireMkt, (req, res) => {
  res.json({ success: true, configured: !!process.env.META_IG_LOGIN_APP_ID });
});
// Start de Instagram-login voor een specifieke klant.
router.get('/api/mkt/meta/ig-oauth/start', requireMkt, (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).send('Alleen eigenaar of manager mag koppelen.');
    const appId = process.env.META_IG_LOGIN_APP_ID || null;
    if (!appId) return res.status(400).send('Instagram App ID is niet ingesteld (META_IG_LOGIN_APP_ID).');
    const clientId = String(req.query.clientId || '').trim();
    if (!clientId) return res.status(400).send('Geen klant opgegeven.');
    const state = crypto.randomBytes(16).toString('hex');
    req.session.igOAuthState = state;
    req.session.igOAuthClient = clientId;
    const url = 'https://www.instagram.com/oauth/authorize'
      + '?client_id=' + encodeURIComponent(appId)
      + '&redirect_uri=' + encodeURIComponent(igRedirectUri(req))
      + '&response_type=code'
      + '&force_reauth=true'
      + '&state=' + encodeURIComponent(state)
      + '&scope=' + encodeURIComponent(META_IG_LOGIN_SCOPES);
    res.redirect(url);
  } catch (e) { res.status(500).send('Fout bij starten Instagram-koppeling: ' + e.message); }
});
router.get('/api/mkt/meta/ig/callback', requireMkt, async (req, res) => {
  const page = (ok, msg) => {
    const color = ok ? '#15976b' : '#dc2626';
    res.set('Content-Type', 'text/html; charset=utf-8').send(
      '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      + '<body style="font-family:-apple-system,system-ui,sans-serif;background:#09222a;color:#eef6f7;padding:48px 20px;text-align:center">'
      + '<div style="max-width:440px;margin:0 auto;background:#0f323b;border:1px solid #245863;border-radius:16px;padding:28px 24px">'
      + '<h2 style="color:' + color + ';margin:0 0 10px">' + (ok ? 'Instagram gekoppeld' : 'Koppelen mislukt') + '</h2>'
      + '<p style="color:#c6dadd;font-size:14px;line-height:1.6">' + msg + '</p>'
      + '<p style="margin-top:18px"><a href="/workspace.html" style="color:#5bd3de">Terug naar de workspace</a></p>'
      + '</div>'
      + '<script>try{setTimeout(function(){location.href="/workspace.html";},3500);}catch(e){}</script></body>'
    );
  };
  try {
    if (!mktIsOwnerOrManager(req)) return page(false, 'Alleen eigenaar of manager mag koppelen.');
    if (req.query.error) return page(false, 'De toegang is geweigerd of geannuleerd.');
    const code = String(req.query.code || '').replace(/#_$/, '');
    const state = String(req.query.state || '');
    const clientId = req.session.igOAuthClient || null;
    if (!code) return page(false, 'Geen code ontvangen van Instagram.');
    if (!state || state !== req.session.igOAuthState) return page(false, 'Beveiligingscontrole mislukt (state). Start de koppeling opnieuw.');
    req.session.igOAuthState = null; req.session.igOAuthClient = null;
    const appId = process.env.META_IG_LOGIN_APP_ID || null;
    const appSecret = process.env.META_IG_LOGIN_APP_SECRET || null;
    if (!appId || !appSecret) return page(false, 'Instagram App ID/Secret niet ingesteld in de serveromgeving.');
    const wsId = req.session.mkt.workspaceId;
    const okClient = clientId ? await clientInWorkspace(clientId, wsId) : null;
    if (!okClient) return page(false, 'Klant niet gevonden.');
    const redirectUri = igRedirectUri(req);
    // 1. code -> kortlevend token (api.instagram.com, form-encoded POST)
    const form = new URLSearchParams({ client_id: appId, client_secret: appSecret, grant_type: 'authorization_code', redirect_uri: redirectUri, code });
    const sr = await fetch('https://api.instagram.com/oauth/access_token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString() });
    const sj = await sr.json().catch(() => ({}));
    if (!sr.ok || !sj.access_token) return page(false, 'Geen token van Instagram ontvangen' + (sj.error_message ? (': ' + sj.error_message) : '') + '.');
    const shortTok = sj.access_token;
    let uId = sj.user_id ? String(sj.user_id) : '';
    // 2. kortlevend -> langlevend (graph.instagram.com, ig_exchange_token, ~60 dagen)
    let longTok = shortTok; let expSecs = 3600;
    try {
      const lj = await igGraphGet('access_token', { grant_type: 'ig_exchange_token', client_secret: appSecret, access_token: shortTok });
      if (lj && lj.access_token) { longTok = lj.access_token; expSecs = lj.expires_in ? Number(lj.expires_in) : 60 * 24 * 3600; }
    } catch (_) { /* dan houden we het kortlevende token */ }
    // 3. profiel ophalen (user_id + username)
    let uName = null;
    try { const me = await igGraphGet('me', { fields: 'user_id,username', access_token: longTok }); if (me) { uId = String(me.user_id || me.id || uId); uName = me.username || null; } } catch (_) { /* optioneel */ }
    // 4. opslaan op de klant
    await withWriteConnection(async (c) => {
      const exists = (await c.query('SELECT 1 FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId])).rows[0];
      if (!exists) await c.query('INSERT INTO marketing.client_integrations (workspace_id, client_id) VALUES ($1,$2)', [wsId, okClient]).catch(() => {});
      try { await c.query("UPDATE marketing.client_integrations SET ig_login_token=$1, ig_login_user_id=$2, ig_login_username=$3, ig_login_expires_at=now()+($4||' seconds')::interval, updated_at=now() WHERE client_id=$5 AND workspace_id=$6", [encryptSecret(longTok), uId || null, uName, String(expSecs), okClient, wsId]); }
      catch (_) { await c.query('UPDATE marketing.client_integrations SET ig_login_token=$1, ig_login_user_id=$2, ig_login_username=$3 WHERE client_id=$4 AND workspace_id=$5', [encryptSecret(longTok), uId || null, uName, okClient, wsId]); }
    });
    return page(true, 'Je Instagram-account' + (uName ? ' @' + uName : '') + ' is gekoppeld aan deze klant. Open de Rapportage-tab om de cijfers te zien.');
  } catch (e) { return page(false, 'Er ging iets mis: ' + (e && e.message ? e.message : 'onbekende fout')); }
});

// ---- Meta-tokens verlengen met de juiste app (december 2026) ----
// Een token kan alleen worden verlengd door de Meta-app die het gemaakt heeft. "Koppel met Facebook"
// maakt tokens met META_LOGIN_APP_ID, de cron verlengde met de app van klant of werkplek of
// META_APP_ID. Daardoor faalde elke verlenging ("does not belong to application", code 1) en
// verliepen koppelingen na 60 dagen. Nu: alle bekende apps proberen tot de juiste, en daarna de
// echte vervaldatum bij Meta opvragen (debug_token) in plaats van 60 dagen aan te nemen.
// Oude werking (alleen de eerste app, 60 dagen aannemen): MKT_TOKEN_REFRESH_OLD=1.
function metaTokenRefreshOldOn() { return process.env.MKT_TOKEN_REFRESH_OLD === '1'; }
function envMetaApps() {
  return [
    { appId: process.env.META_LOGIN_APP_ID, appSecret: process.env.META_LOGIN_APP_SECRET },
    { appId: process.env.META_APP_ID, appSecret: process.env.META_APP_SECRET },
  ];
}
function metaAppCandidates(list) {
  const seen = new Set(); const out = [];
  for (const c of list || []) {
    if (!c || !c.appId || !c.appSecret) continue;
    const k = String(c.appId).trim();
    if (!k || seen.has(k)) continue;
    seen.add(k); out.push({ appId: k, appSecret: c.appSecret });
  }
  return out;
}
// Echte resterende geldigheid in seconden volgens Meta. Verloopt het token niet (expires_at 0),
// dan 10 jaar. Lukt de vraag niet, dan wat Meta bij het omruilen gaf, anders 60 dagen (oude werking).
async function metaTokenExpirySecs(tok, app, expiresIn) {
  if (!metaTokenRefreshOldOn()) {
    try {
      const d = await graphGet('debug_token', { input_token: tok, access_token: app.appId + '|' + app.appSecret });
      const data = (d && d.data) || {};
      if (data.is_valid) {
        // Twee grenzen: de vervaldatum van het token (0 = verloopt niet) en het einde van de
        // gegevenstoegang (data_access_expires_at, meestal 90 dagen na de laatste login). De vroegste
        // telt: daarna geeft het token geen cijfers meer. Zonder beide: verloopt niet (10 jaar,
        // in de workspace getoond als "verloopt niet").
        const nowS = Date.now() / 1000;
        const limits = [Number(data.expires_at), Number(data.data_access_expires_at)].filter((x) => Number.isFinite(x) && x > 0);
        if (limits.length) { const secs = Math.round(Math.min(...limits) - nowS); if (secs > 0) return secs; }
        else if (Number(data.expires_at) === 0) return 3650 * 24 * 3600;
      }
    } catch (_) { /* geen antwoord: terugval hieronder */ }
  }
  return expiresIn ? Number(expiresIn) : 60 * 24 * 3600;
}
async function metaExchangeToken(token, candidates) {
  let apps = metaAppCandidates(candidates);
  if (!apps.length) throw new Error('App ID of App Secret ontbreekt');
  if (metaTokenRefreshOldOn()) apps = apps.slice(0, 1);
  let lastErr = null;
  for (const app of apps) {
    try {
      const r = await graphGet('oauth/access_token', { grant_type: 'fb_exchange_token', client_id: app.appId, client_secret: app.appSecret, fb_exchange_token: token });
      if (!r || !r.access_token) throw new Error('geen nieuw token ontvangen');
      const expSecs = await metaTokenExpirySecs(r.access_token, app, r.expires_in);
      return { access_token: r.access_token, expSecs, appId: app.appId };
    } catch (e) {
      lastErr = e;
      // Alleen bij "hoort bij een andere app" de volgende app proberen; elke andere fout is echt.
      if (!/does not belong to application/i.test(String((e && e.message) || ''))) throw e;
    }
  }
  // Geen enkele bekende app past: zoek op bij welke app het token hoort (alleen lezen), zodat
  // de foutmelding zegt waar het token vandaan komt (bijv. de Graph API Explorer).
  const owner = await metaTokenOwnerApp(token);
  if (lastErr && owner) lastErr = new Error(lastErr.message + ' [token hoort bij app ' + owner + ']');
  throw lastErr || new Error('Geen passende Meta-app gevonden voor dit token');
}
async function metaTokenOwnerApp(token) {
  try {
    const d = await graphGet('debug_token', { input_token: token, access_token: token });
    const data = (d && d.data) || {};
    if (!data.app_id) return null;
    return String(data.app_id) + (data.application ? ' "' + String(data.application).slice(0, 60) + '"' : '');
  } catch (_) { return null; }
}
// De cron draait vaak (elke 6 uur), de mail hoogstens één keer per dag (Amsterdamse dag), tenzij er
// iets nieuws is: een klant die er nog niet in stond, of een klant die automatisch is overgezet.
// Onthouden in het geheugen van de server; na een herstart kan er die dag één extra mail komen.
// Elke run mailen (oude werking): MKT_TOKEN_MAIL_DAILY=0.
let _tokenMailDay = null; let _tokenMailKeys = new Set();
function amsterdamDay() { return new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Amsterdam' }); }
function tokenMailKey(kind, line) { return kind + ':' + String(line || '').split(': ')[0]; }
function tokenMailDue(keys) {
  if (process.env.MKT_TOKEN_MAIL_DAILY === '0') return true;
  if (_tokenMailDay !== amsterdamDay()) return true;
  return keys.some((k) => k.startsWith('switched:') || !_tokenMailKeys.has(k));
}
function tokenMailSent(keys) { _tokenMailDay = amsterdamDay(); _tokenMailKeys = new Set(keys); }
// Mail naar support na de cron als verlengen mislukte of een koppeling binnen 14 dagen verloopt.
function tokenMailOn() { return process.env.MKT_TOKEN_MAIL !== '0' && !!_mktMailer && !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS); }
async function sendTokenAlertMail(failures, expiring, switched) {
  const fmt = (d) => d ? new Date(d).toLocaleDateString('nl-NL', { timeZone: 'Europe/Amsterdam', day: 'numeric', month: 'long', year: 'numeric' }) : '';
  const lines = [];
  if (switched && switched.length) {
    lines.push('Automatisch opgelost:');
    switched.forEach((f) => lines.push('- ' + f));
    lines.push('');
  }
  if (failures.length) {
    lines.push('Verlengen mislukt:');
    failures.forEach((f) => lines.push('- ' + f));
    lines.push('');
  }
  if (expiring.length) {
    lines.push('Verloopt binnen 14 dagen of is al verlopen:');
    expiring.forEach((x) => lines.push('- ' + x.label + ': ' + (new Date(x.exp) < new Date() ? 'verlopen op ' : 'verloopt op ') + fmt(x.exp)));
    lines.push('');
  }
  lines.push('Oplossing bij een verlopen of ongeldig token: open de workspace, Koppelingen, en klik bij die klant op Koppelen.');
  const text = 'Hallo,\n\n' + (failures.length || expiring.length ? 'Bij het automatisch verlengen van de Meta-koppelingen is actie nodig.' : 'Bij het automatisch verlengen van de Meta-koppelingen is iets automatisch opgelost.') + '\n\n' + lines.join('\n') + '\n\nMarketing Studio';
  const html = '<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;color:#1f2937;max-width:640px">' +
    text.split('\n').map((l) => l ? '<div>' + mailEsc(l) + '</div>' : '<div style="height:10px"></div>').join('') + '</div>';
  const fromAddr = process.env.SMTP_FROM || process.env.SMTP_USER;
  return _mktMailer({ ...(fromAddr ? { from: `"Marketing Studio" <${fromAddr}>` } : {}), to: mktSupportEmail(), subject: (failures.length || expiring.length) ? 'Meta-koppelingen: actie nodig' : 'Meta-koppelingen: automatisch opgelost', text, html });
}

// ---- Dood klant-token automatisch vervangen door de werkplek-login (december 2026) ----
// Een klant met een eigen token gebruikt dat altijd, ook als het verlopen of ongeldig is. Opnieuw
// inloggen ("Koppel met Facebook") ververst alleen het werkplek-token, dus de klant bleef stuk (Fleur:
// FemPower en Fleurs Marketing Agency). De cron haalt een eigen token alleen weg als (1) Meta het
// token afwijst als verlopen of ongeldig (code 190), (2) het werkplek-token werkt, en (3) het
// werkplek-token toegang heeft tot elke pagina, Instagram-account en advertentieaccount die bij de
// klant is ingevuld. Anders blijft alles staan en komt het in de mail. Uit: MKT_TOKEN_AUTO_SWITCH=0.
function tokenAutoSwitchOn() { return process.env.MKT_TOKEN_AUTO_SWITCH !== '0'; }
function metaTokenDeadError(msg) { return /\(code 190\b/.test(String(msg || '')); }
async function switchDeadClientToWorkspace(row, opts = {}) {
  const ws = await withReadConnection(async (c) => (await c.query(
    'SELECT meta_access_token FROM marketing.workspace_integrations WHERE workspace_id=$1', [row.workspace_id]
  )).rows[0]);
  const wsTok = ws ? decryptSecret(ws.meta_access_token) : null;
  if (!wsTok) return { ok: false, reason: 'de werkplek heeft geen Facebook-login' };
  try { await graphGet('me', { fields: 'id', access_token: wsTok }); }
  catch (e) { return { ok: false, reason: 'de werkplek-login werkt ook niet (' + ((e && e.message) || 'fout') + ')' }; }
  const checks = [];
  // Pagina en Instagram: ze moeten in de lijst staan van pagina's die deze login echt beheert
  // (me/accounts). Alleen het ID opvragen zegt niets: een pagina is openbaar en dat lukt met elk token.
  if (row.meta_page_id || row.meta_ig_user_id) {
    let pages;
    try { pages = (await graphGetAll('me/accounts', { fields: 'id,instagram_business_account{id},connected_instagram_account{id}', access_token: wsTok })).data || []; }
    catch (e) { return { ok: false, reason: 'de pagina\'s van de werkplek-login zijn niet op te vragen (' + ((e && e.message) || 'fout') + ')' }; }
    const pageIds = new Set(pages.map((p) => String(p.id)));
    const igIds = new Set();
    pages.forEach((p) => {
      if (p.instagram_business_account && p.instagram_business_account.id) igIds.add(String(p.instagram_business_account.id));
      if (p.connected_instagram_account && p.connected_instagram_account.id) igIds.add(String(p.connected_instagram_account.id));
    });
    if (row.meta_page_id) {
      if (!pageIds.has(String(row.meta_page_id))) return { ok: false, reason: 'de werkplek-login beheert pagina ' + row.meta_page_id + ' niet' };
      checks.push('pagina ' + row.meta_page_id);
    }
    if (row.meta_ig_user_id) {
      if (!igIds.has(String(row.meta_ig_user_id))) return { ok: false, reason: 'de werkplek-login heeft geen toegang tot Instagram ' + row.meta_ig_user_id };
      checks.push('Instagram ' + row.meta_ig_user_id);
    }
  }
  // Advertentieaccount: opvragen lukt alleen met echte toegang.
  const act = row.meta_ad_account_id ? normalizeAdAccount(row.meta_ad_account_id) : '';
  if (act) {
    try { await graphGet(act, { fields: 'id,account_status', access_token: wsTok }); }
    catch (e) { return { ok: false, reason: 'de werkplek-login heeft geen toegang tot advertentieaccount ' + act + ' (' + ((e && e.message) || 'fout') + ')' }; }
    checks.push('advertentieaccount ' + act);
  }
  // Alleen kijken (knop "Werkplek-koppeling gebruiken", eerste stap): niets aanpassen.
  if (opts.dryRun) return { ok: true, checked: checks, dryRun: true };
  // Alleen wegnemen als het token intussen niet veranderd is (bijv. net opnieuw gekoppeld).
  const n = await withWriteConnection(async (c) => {
    try {
      return (await c.query('UPDATE marketing.client_integrations SET meta_access_token=NULL, meta_token_expires_at=NULL WHERE client_id=$1 AND workspace_id=$2 AND meta_access_token=$3', [row.client_id, row.workspace_id, row.meta_access_token])).rowCount;
    } catch (_) {
      return (await c.query('UPDATE marketing.client_integrations SET meta_access_token=NULL WHERE client_id=$1 AND workspace_id=$2 AND meta_access_token=$3', [row.client_id, row.workspace_id, row.meta_access_token])).rowCount;
    }
  });
  return n ? { ok: true, checked: checks } : { ok: false, reason: 'het token is intussen gewijzigd; niets aangepast' };
}

// Knop "Werkplek-koppeling gebruiken" (tab Koppelingen van een klant, december 2026). Een eigen
// klant-token gaat vóór de werkplek-login; mist dat token publiceerrechten (bij Soestdijk:
// pages_manage_posts), dan lukt posten niet, ook al heeft de werkplek-login die rechten wel.
// Stap 1 (apply false): alleen kijken. Stap 2 (apply true): het eigen klant-token weghalen, met
// precies dezelfde controles als de cron (switchDeadClientToWorkspace: de werkplek-login beheert de
// pagina en het Instagram-account echt en heeft toegang tot het advertentieaccount; alleen als het
// token intussen niet veranderd is). Alleen eigenaar, manager of platform-admin.
const PUBLISH_PERMS = ['pages_manage_posts', 'instagram_content_publish'];
// Eén klant nakijken (en met apply overzetten naar de werkplek-login). Gebruikt door de knop per klant
// en door de controle voor alle klanten. Geeft { code, body }; verandert alleen iets met apply.
async function workspaceSwitchForClient(wsId, clientId, apply, wsInfo, opts = {}) {
  const row = await withReadConnection(async (c) => (await c.query(
    'SELECT client_id, workspace_id, meta_access_token, meta_page_id, meta_ig_user_id, meta_ad_account_id FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2',
    [clientId, wsId]
  )).rows[0]);
  if (!row || !row.meta_access_token) return { code: 200, body: { success: true, already: true } };
  const wi = wsInfo || await workspacePublishInfo(wsId);
  if (!wi.token) return { code: 400, body: { error: 'De werkplek heeft nog geen Facebook-login. Koppel eerst bij Werkplek-koppeling. Er is niets aangepast.' } };
  if (wi.err) return { code: 400, body: { error: 'De werkplek-login werkt niet (' + wi.err + '). Er is niets aangepast.' } };
  if (wi.missing.length) return { code: 400, body: { error: 'De werkplek-login mist zelf ook ' + wi.missing.join(' en ') + '. Koppel eerst opnieuw bij Werkplek-koppeling. Er is niets aangepast.' } };
  const cPerm = await tokenPermissions(decryptSecret(row.meta_access_token));
  const clientMissing = cPerm.err ? null : PUBLISH_PERMS.filter((x) => !cPerm.granted.has(x));
  // Alle klanten tegelijk: een eigen token dat werkt en alle posterechten heeft, blijft altijd staan.
  if (opts.onlyIfNeeded && !cPerm.err && clientMissing.length === 0) return { code: 200, body: { success: true, not_needed: true } };
  const r = await switchDeadClientToWorkspace(row, { dryRun: !apply });
  if (!r.ok) return { code: 400, body: { error: 'Overstappen kan niet: ' + r.reason + '. Er is niets aangepast.', client_missing: clientMissing, client_token_error: cPerm.err || null } };
  if (apply) console.log('[meta-use-workspace]', JSON.stringify({ workspace: wsId, client: clientId, checked: r.checked }));
  return { code: 200, body: { success: true, applied: !!apply, checked: r.checked, client_missing: clientMissing, client_token_error: cPerm.err || null } };
}
async function workspacePublishInfo(wsId) {
  const ws = await withReadConnection(async (c) => (await c.query(
    'SELECT meta_access_token FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
  )).rows[0]);
  const token = ws ? decryptSecret(ws.meta_access_token) : null;
  if (!token) return { token: null, err: null, missing: PUBLISH_PERMS.slice() };
  const p = await tokenPermissions(token);
  if (p.err) return { token, err: p.err, missing: PUBLISH_PERMS.slice() };
  return { token, err: null, missing: PUBLISH_PERMS.filter((x) => !p.granted.has(x)) };
}
router.post('/api/mkt/clients/:clientId/meta/use-workspace', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const r = await workspaceSwitchForClient(wsId, okClient, !!(req.body && req.body.apply === true));
    res.status(r.code).json(r.body);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Controle voor alle klanten van de werkplek: kan elke klant op Facebook en Instagram posten?
// Alleen lezen. Per klant: welk token (eigen of werkplek), wat ontbreekt, en of overzetten kan.
router.get('/api/mkt/meta/publish-check', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const wi = await workspacePublishInfo(wsId);
    const clients = await withReadConnection(async (c) => (await c.query(
      `SELECT c.id, c.name, ci.meta_access_token, ci.meta_page_id, ci.meta_ig_user_id
         FROM marketing.clients c
         LEFT JOIN marketing.client_integrations ci ON ci.client_id = c.id AND ci.workspace_id = c.workspace_id
        WHERE c.workspace_id=$1 AND COALESCE(c.archived, false) = false
        ORDER BY c.name ASC`, [wsId]
    )).rows);
    const out = [];
    for (const cl of clients) {
      const item = { id: cl.id, name: cl.name, own_token: !!cl.meta_access_token, page: !!cl.meta_page_id, instagram: !!cl.meta_ig_user_id };
      if (!cl.meta_access_token) {
        if (!wi.token) { item.status = 'niet_mogelijk'; item.reason = 'De werkplek heeft nog geen Facebook-login. Koppel eerst bij Werkplek-koppeling.'; }
        else if (wi.err) { item.status = 'niet_mogelijk'; item.reason = 'De werkplek-login werkt nu niet (' + wi.err + '). Probeer het later opnieuw.'; }
        else if (wi.missing.length) { item.status = 'werkplek_mist'; item.missing = wi.missing; }
        else item.status = 'ok';
      } else {
        const p = await tokenPermissions(decryptSecret(cl.meta_access_token));
        item.missing = p.err ? null : PUBLISH_PERMS.filter((x) => !p.granted.has(x));
        if (!p.err && !item.missing.length) item.status = 'ok';
        else {
          item.token_error = p.err || null;
          const r = await workspaceSwitchForClient(wsId, cl.id, false, wi);
          if (r.code === 200 && r.body.success && !r.body.already) { item.status = 'overzetten'; item.checked = r.body.checked; }
          else { item.status = 'niet_mogelijk'; item.reason = r.body.error || null; }
        }
      }
      out.push(item);
    }
    res.json({ success: true, workspace: { has_login: !!wi.token, error: wi.err, missing: wi.missing }, clients: out });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Alle gekozen klanten overzetten (zelfde controles per klant; een klant waarbij het niet kan blijft ongewijzigd).
router.post('/api/mkt/meta/publish-fix', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const ids = Array.isArray(req.body && req.body.client_ids) ? req.body.client_ids.slice(0, 200) : [];
    const wi = await workspacePublishInfo(wsId);
    const results = [];
    for (const raw of ids) {
      const okClient = await clientInWorkspace(raw, wsId);
      if (!okClient) { results.push({ id: raw, ok: false, error: 'Klant niet gevonden' }); continue; }
      const r = await workspaceSwitchForClient(wsId, okClient, true, wi, { onlyIfNeeded: true });
      results.push({ id: okClient, ok: r.code === 200 && !!r.body.success, applied: !!r.body.applied, already: !!r.body.already, not_needed: !!r.body.not_needed, error: r.body.error || null });
    }
    res.json({ success: true, results });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Automatische token-verversing (EasyCron). Roep periodiek aan, bijv. wekelijks:
//   https://<domein>/api/mkt/cron/refresh-meta-tokens?cron_secret=XXX
// Ververst de langlevende Meta-tokens (werkplek + klant) ruim vóór de 60-dagen-
// grens, zodat niemand handmatig hoeft te verlengen. Hergebruikt dezelfde
// fb_exchange_token-omwisseling als de handmatige knop. Volledig defensief: een
// mislukte verversing van 1 koppeling raakt de rest niet.
router.get('/api/mkt/cron/refresh-meta-tokens', async (req, res) => {
  try {
    const secret = process.env.CRON_SECRET;
    const provided = req.headers['x-cron-secret'] || req.query.cron_secret;
    if (!secret || !provided || provided !== secret) return res.status(401).json({ error: 'Ongeautoriseerde cron aanroep' });

    const envAppId = process.env.META_APP_ID || null;
    const envSecret = process.env.META_APP_SECRET || null;

    const wsRows = await withReadConnection(async (c) => (await c.query(
      "SELECT wi.workspace_id, wi.meta_app_id, wi.meta_app_secret, wi.meta_access_token, w.name AS ws_name FROM marketing.workspace_integrations wi LEFT JOIN marketing.workspaces w ON w.id = wi.workspace_id WHERE wi.meta_access_token IS NOT NULL AND wi.meta_access_token <> ''"
    )).rows).catch(() => []);
    const clRows = await withReadConnection(async (c) => (await c.query(
      "SELECT ci.*, c.name AS client_name FROM marketing.client_integrations ci LEFT JOIN marketing.clients c ON c.id = ci.client_id AND c.workspace_id = ci.workspace_id WHERE ci.meta_access_token IS NOT NULL AND ci.meta_access_token <> ''"
    )).rows).catch(() => []);

    // App ID/Secret per werkplek, zodat een klant zonder eigen app-gegevens
    // terugvalt op die van de werkplek (net als resolveClientMeta), voordat env.
    const wsCreds = {};
    try {
      (await withReadConnection(async (c) => (await c.query(
        'SELECT workspace_id, meta_app_id, meta_app_secret FROM marketing.workspace_integrations'
      )).rows)).forEach((w) => { wsCreds[w.workspace_id] = { appId: w.meta_app_id || null, appSecret: decryptSecret(w.meta_app_secret) || null }; });
    } catch (_) { /* geen werkplek-app-gegevens: valt terug op env */ }

    const out = { success: true, checked: 0, refreshed: 0, skipped: 0, failed: 0, switched: 0, errors: [], switched_to_workspace: [] };

    const refreshOne = async (kind, row) => {
      out.checked += 1;
      const wc = wsCreds[row.workspace_id] || {};
      const appId = row.meta_app_id || (kind === 'client' ? wc.appId : null) || envAppId;
      const appSecret = decryptSecret(row.meta_app_secret) || (kind === 'client' ? wc.appSecret : null) || envSecret;
      const token = decryptSecret(row.meta_access_token);
      const label = kind === 'ws' ? ('werkplek ' + row.workspace_id + (row.ws_name ? ' (' + row.ws_name + ')' : '')) : ('klant ' + row.client_id + (row.client_name ? ' (' + row.client_name + ')' : ''));
      // Geen bruikbaar eigen token: deze koppeling gebruikt de werkplek-token
      // (die apart wordt ververst). Overslaan, geen fout.
      if (!token) { out.skipped += 1; return; }
      const cands = [{ appId, appSecret }];
      if (kind === 'client') cands.push({ appId: wc.appId, appSecret: wc.appSecret });
      envMetaApps().forEach((x) => cands.push(x));
      if (!metaAppCandidates(cands).length) { out.failed += 1; out.errors.push(label + ': App ID of App Secret ontbreekt'); return; }
      try {
        const r = await metaExchangeToken(token, cands);
        const expSecs = r.expSecs;
        await withWriteConnection(async (c) => {
          if (kind === 'ws') {
            try { await c.query("UPDATE marketing.workspace_integrations SET meta_access_token=$1, meta_token_expires_at=now()+($2||' seconds')::interval, updated_at=now() WHERE workspace_id=$3", [encryptSecret(r.access_token), String(expSecs), row.workspace_id]); }
            catch (_) { await c.query('UPDATE marketing.workspace_integrations SET meta_access_token=$1 WHERE workspace_id=$2', [encryptSecret(r.access_token), row.workspace_id]); }
          } else {
            try { await c.query("UPDATE marketing.client_integrations SET meta_access_token=$1, meta_token_expires_at=now()+($2||' seconds')::interval WHERE client_id=$3 AND workspace_id=$4", [encryptSecret(r.access_token), String(expSecs), row.client_id, row.workspace_id]); }
            catch (_) { await c.query('UPDATE marketing.client_integrations SET meta_access_token=$1 WHERE client_id=$2 AND workspace_id=$3', [encryptSecret(r.access_token), row.client_id, row.workspace_id]); }
          }
        });
        out.refreshed += 1;
      } catch (e) {
        const msg = (e && e.message) ? e.message : 'fout';
        if (kind === 'client' && tokenAutoSwitchOn() && metaTokenDeadError(msg)) {
          try {
            const sw = await switchDeadClientToWorkspace(row);
            if (sw.ok) {
              out.switched += 1;
              out.switched_to_workspace.push(label + ': eigen token was ongeldig, gebruikt nu de werkplek-login' + (sw.checked.length ? ' (gecontroleerd: ' + sw.checked.join(', ') + ')' : ''));
              return;
            }
            out.failed += 1; out.errors.push(label + ': ' + msg + ' [niet overgezet naar de werkplek-login: ' + sw.reason + ']');
            return;
          } catch (e2) {
            out.failed += 1; out.errors.push(label + ': ' + msg + ' [overzetten mislukt: ' + ((e2 && e2.message) || 'fout') + ']');
            return;
          }
        }
        out.failed += 1; out.errors.push(label + ': ' + msg);
      }
    };

    for (const row of wsRows) await refreshOne('ws', row);
    for (const row of clRows) await refreshOne('client', row);
    // Instagram-login-tokens verlengen (graph.instagram.com, ig_refresh_token).
    // Defensief: ontbreekt de kolom (migratie 024 nog niet gedraaid), dan overslaan.
    try {
      const igRows = await withReadConnection(async (c) => (await c.query(
        "SELECT client_id, workspace_id, ig_login_token FROM marketing.client_integrations WHERE ig_login_token IS NOT NULL AND ig_login_token <> ''"
      )).rows);
      for (const row of igRows) {
        out.checked += 1;
        const tok = decryptSecret(row.ig_login_token);
        if (!tok) { out.skipped += 1; continue; }
        try {
          const r = await igGraphGet('refresh_access_token', { grant_type: 'ig_refresh_token', access_token: tok });
          if (!r || !r.access_token) { out.failed += 1; out.errors.push('ig klant ' + row.client_id + ': geen nieuw token'); continue; }
          const expSecs = r.expires_in ? Number(r.expires_in) : 60 * 24 * 3600;
          await withWriteConnection(async (c) => c.query(
            "UPDATE marketing.client_integrations SET ig_login_token=$1, ig_login_expires_at=now()+($2||' seconds')::interval WHERE client_id=$3 AND workspace_id=$4",
            [encryptSecret(r.access_token), String(expSecs), row.client_id, row.workspace_id]
          ));
          out.refreshed += 1;
        } catch (e) { out.failed += 1; out.errors.push('ig klant ' + row.client_id + ': ' + (e && e.message ? e.message : 'fout')); }
      }
    } catch (_) { /* kolom ontbreekt of geen IG-koppelingen: overslaan */ }
    const allErrors = out.errors.slice();
    out.errors = out.errors.slice(0, 20);
    console.log('[meta-token-refresh]', JSON.stringify({ checked: out.checked, refreshed: out.refreshed, failed: out.failed }));
    // Mail naar support bij mislukte verlengingen of koppelingen die (bijna) verlopen zijn.
    if (tokenMailOn()) {
      try {
        let expiring = [];
        try {
          expiring = await withReadConnection(async (c) => {
            const a = (await c.query(
              `SELECT 'werkplek ' || wi.workspace_id || COALESCE(' (' || w.name || ')', '') AS label, wi.meta_token_expires_at AS exp
                 FROM marketing.workspace_integrations wi LEFT JOIN marketing.workspaces w ON w.id = wi.workspace_id
                WHERE wi.meta_access_token IS NOT NULL AND wi.meta_access_token <> '' AND wi.meta_token_expires_at < now() + interval '14 days'`
            )).rows;
            const b = (await c.query(
              `SELECT 'klant ' || ci.client_id || COALESCE(' (' || cl.name || ')', '') AS label, ci.meta_token_expires_at AS exp
                 FROM marketing.client_integrations ci LEFT JOIN marketing.clients cl ON cl.id = ci.client_id AND cl.workspace_id = ci.workspace_id
                WHERE ci.meta_access_token IS NOT NULL AND ci.meta_access_token <> '' AND ci.meta_token_expires_at < now() + interval '14 days'`
            )).rows;
            return a.concat(b);
          });
        } catch (_) { expiring = []; /* kolom meta_token_expires_at ontbreekt: alleen de fouten mailen */ }
        if (allErrors.length || expiring.length || out.switched_to_workspace.length) {
          const keys = [
            ...allErrors.map((l) => tokenMailKey('error', l)),
            ...expiring.map((x) => tokenMailKey('expiring', x.label)),
            ...out.switched_to_workspace.map((l) => tokenMailKey('switched', l)),
          ];
          if (tokenMailDue(keys)) {
            tokenMailSent(keys);
            sendTokenAlertMail(allErrors, expiring, out.switched_to_workspace).catch((e) => console.warn('[meta-token-refresh] mail mislukt:', e && e.message));
            out.mail = true;
          } else {
            out.mail = false; out.mail_note = 'vandaag al gemaild, niets nieuws';
          }
        }
      } catch (e) { console.warn('[meta-token-refresh] mailcontrole mislukt:', e && e.message); }
    }
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Meta-gegevens voor een klant: client-waarde wint, anders terugval op de workspace-koppeling.
async function resolveClientMeta(wsId, clientId) {
  const ci = await withReadConnection(async (c) => (await c.query(
    'SELECT * FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [clientId, wsId]
  )).rows[0]) || {};
  const wi = await withReadConnection(async (c) => (await c.query(
    'SELECT * FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
  )).rows[0]) || {};
  return {
    token: decryptSecret(ci.meta_access_token) || decryptSecret(wi.meta_access_token) || null,
    appId: ci.meta_app_id || wi.meta_app_id || process.env.META_APP_ID || null,
    appSecret: decryptSecret(ci.meta_app_secret) || decryptSecret(wi.meta_app_secret) || process.env.META_APP_SECRET || null,
    adAccount: normalizeAdAccount(ci.meta_ad_account_id || wi.meta_ad_account_id),
    pageId: ci.meta_page_id || wi.meta_page_id || null,
    igUserId: ci.meta_ig_user_id || wi.meta_ig_user_id || null,
    // Klant-EIGEN Facebook-Instagram (zonder werkplek-terugval). Bepaalt of een klant
    // echt via Facebook is gekoppeld, los van een eventueel werkplek-Instagram.
    clientIgUserId: ci.meta_ig_user_id || null,
    pixelId: ci.meta_pixel_id || wi.meta_pixel_id || null,
    // Instagram-login (graph.instagram.com) is per klant; apart van het Facebook-token.
    igLoginToken: decryptSecret(ci.ig_login_token) || null,
    igLoginUserId: ci.ig_login_user_id || null,
    igLoginUsername: ci.ig_login_username || null,
  };
}

// Route voor de Instagram-cijfers (rapportage, AI-analyses, debug-pagina's).
// Regel: de Facebook-route (Facebook-token + Instagram-account) gaat voor; de
// Instagram-login is een terugval voor klanten zonder Facebook-route.
// Uitzondering (bijv. Serac): de klant is wel via Facebook gekoppeld (nodig voor
// advertenties en pagina), maar het Instagram-account is niet met dat token gedeeld.
// Dan faalt de Facebook-route al op het account zelf. Alleen als de Instagram-login
// van HETZELFDE Instagram-account is, vallen we dan terug op die Instagram-login.
// Werkt de Facebook-route, dan verandert er niets (bijv. Fleur).
async function pickIgRoute(creds) {
  const fb = { isIgLogin: false, get: graphGet, tok: creds.token, uid: creds.igUserId };
  const ig = { isIgLogin: true, get: igGraphGet, tok: creds.igLoginToken, uid: creds.igLoginUserId || 'me' };
  if (!creds.igLoginToken) return fb;
  if (!(creds.token && creds.igUserId)) return ig;
  if (!creds.igLoginUserId || String(creds.igLoginUserId) !== String(creds.igUserId)) return fb;
  try {
    await graphGet(`${creds.igUserId}`, { fields: 'id,username', access_token: creds.token });
    return fb;
  } catch (e) {
    return { ...ig, fbFallback: (e && e.message) ? e.message : 'Facebook-route faalde' };
  }
}

// =======================================================================
// STAP 7 - PUBLICEREN naar Meta (Instagram / Facebook) via Graph API
// Werkt met een access token dat per klant is opgeslagen (Koppelingen-tab).
// In dev-modus van de Meta-app kun je op je eigen accounts posten.
// =======================================================================
const GRAPH = 'https://graph.facebook.com/v21.0';

// Bouwt een leesbare foutmelding uit een Meta-foutobject. Meta stopt de nuttige
// uitleg vaak in error_user_title/error_user_msg in plaats van in message.
function metaErrorMessage(j) {
  const e = j && j.error;
  if (!e) return 'Meta API-fout';
  const parts = [];
  if (e.error_user_title || e.error_user_msg) {
    parts.push([e.error_user_title, e.error_user_msg].filter(Boolean).join(': '));
  }
  if (!parts.length && e.message) parts.push(e.message);
  let msg = parts.join(' ') || 'Meta API-fout';
  const codes = [];
  if (e.code) codes.push('code ' + e.code);
  if (e.error_subcode) codes.push('subcode ' + e.error_subcode);
  if (codes.length) msg += ' (' + codes.join(', ') + ')';
  return msg;
}
// Meta legt op sommige (nieuwe) ad accounts een strenge limiet op: 1 verzoek
// per 30 seconden (code 613, subcode 4841018). Deze helper herkent die fout.
function isRateLimit613(j) {
  const e = j && j.error;
  return !!e && (Number(e.code) === 613 || Number(e.error_subcode) === 4841018);
}
const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
// Telt leads uit een Meta actions-array zonder dubbel te tellen: Meta rapporteert
// een lead vaak onder meerdere action_types tegelijk. We nemen daarom EEN canoniek
// type met prioriteit, niet de som van alles met 'lead' erin.
function pickLeadCount(actions) {
  if (!Array.isArray(actions)) return null;
  const byType = {}; let any = false;
  for (const a of actions) {
    if (a && typeof a.action_type === 'string' && /lead/i.test(a.action_type)) { byType[a.action_type] = Number(a.value) || 0; any = true; }
  }
  if (!any) return null;
  const pri = ['offsite_conversion.fb_pixel_lead', 'lead', 'onsite_conversion.lead_grouped', 'onsite_conversion.lead', 'leadgen.other'];
  for (const t of pri) { if (byType[t] != null) return byType[t]; }
  return Math.max.apply(null, Object.values(byType));
}
// Datumperiode uit de query (since/until als YYYY-MM-DD). Zonder geldige periode:
// de laatste 30 dagen. Geeft een object dat in Meta ads-insights past.
// Meta-presets die we toestaan (matchen 1-op-1 met Meta's date_preset in de UI).
const ADS_DATE_PRESETS = ['last_7d', 'last_14d', 'last_30d', 'this_week_mon_today', 'last_week_mon_sun', 'this_month', 'last_month', 'maximum'];
function adsDateSel(req) {
  const s = String((req && req.query && req.query.since) || '').trim();
  const u = String((req && req.query && req.query.until) || '').trim();
  const ok = /^\d{4}-\d{2}-\d{2}$/.test(s) && /^\d{4}-\d{2}-\d{2}$/.test(u) && s <= u;
  if (ok) return { time_range: JSON.stringify({ since: s, until: u }) };
  const preset = String((req && req.query && req.query.preset) || '').trim();
  if (ADS_DATE_PRESETS.includes(preset)) return { date_preset: preset };
  return { date_preset: 'last_30d' };
}
async function graphPost(pathAndId, params) {
  const body = new URLSearchParams(params);
  const r = await fetch(`${GRAPH}/${pathAndId}`, { method: 'POST', body });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(metaErrorMessage(j));
  return j;
}
async function graphGet(pathAndId, params) {
  const qs = new URLSearchParams(params).toString();
  const r = await fetch(`${GRAPH}/${pathAndId}?${qs}`);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(metaErrorMessage(j));
  return j;
}
// Lijst of insights met ALLE pagina's. Meta geeft standaard maar 25 regels per pagina;
// zonder dit vielen campagnes, ad sets en advertenties stil weg. Volgt alleen
// 'paging.next' van Meta zelf (graph.facebook.com), met een veilige bovengrens.
async function graphGetAll(pathAndId, params, maxPages = 40) {
  const first = await graphGet(pathAndId, { limit: '500', ...params });
  const data = (first.data || []).slice();
  let next = first.paging && first.paging.next;
  let pages = 1;
  while (next && pages < maxPages && /^https:\/\/graph\.facebook\.com\//.test(next)) {
    const r = await fetch(next);
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) throw new Error(metaErrorMessage(j));
    (j.data || []).forEach((x) => data.push(x));
    next = j.paging && j.paging.next;
    pages += 1;
  }
  return { data };
}

// Thumbnail-URL voor een Cloudinary-video: Cloudinary levert een stilstaand
// voorbeeldframe als je dezelfde URL met een afbeeldings-extensie opvraagt.
function cloudinaryVideoThumb(url) {
  let t = String(url || '').replace(/\.(mp4|mov|webm|m4v|avi|mkv)(\?.*)?$/i, '.jpg');
  if (t === String(url || '')) t = String(url || '').replace(/\.[a-z0-9]+(\?.*)?$/i, '.jpg');
  return t;
}

// Upload een video (via publieke URL) naar Meta en wacht tot Meta klaar is met
// verwerken. Een video-advertentie kan pas gemaakt worden als de video 'ready' is.
async function uploadMetaVideoAndWait(adAccount, token, videoUrl) {
  const up = await graphPost(`${adAccount}/advideos`, { file_url: videoUrl, access_token: token });
  const videoId = up && up.id;
  if (!videoId) throw new Error('Video-upload naar Meta is mislukt');
  const deadline = Date.now() + 80 * 1000; // max ~80 seconden wachten (onder de proxy-timeout)
  while (Date.now() < deadline) {
    let st = null;
    try {
      const info = await graphGet(`${videoId}`, { fields: 'status', access_token: token });
      st = info && info.status && info.status.video_status;
    } catch (_) { st = null; }
    if (st === 'ready') return videoId;
    if (st === 'error') throw new Error('Meta kon de video niet verwerken. Probeer een ander videobestand.');
    await new Promise((resolve) => setTimeout(resolve, 3000));
  }
  throw new Error('De video wordt nog door Meta verwerkt. Wacht een halve minuut en maak de advertentie opnieuw aan.');
}

// We zetten op elke advertentie ALTIJD een titel (Kop). Laten we die leeg, dan
// pakt Meta de (vaak gecachete) titel van de bestemmingspagina erbij, en dan
// verschijnt bijvoorbeeld "Aanmelden - Dynamic Health Consultancy". Daarom valt
// een lege Kop terug op deze neutrale standaardkop. De creative zelf wordt
// opgebouwd in buildCreative hieronder.
const DEFAULT_AD_HEADLINE = 'Meld je hier aan';

// Alle Advantage+ creatieve verbeteringen (AI) die we willen uitzetten. De oude
// verzamelsleutel 'standard_enhancements' is door Meta afgeschaft (fout 3858504),
// dus zetten we elke verbetering los op OPT_OUT.
const AI_ENHANCEMENT_KEYS = [
  'add_text_overlay', 'creative_stickers', 'description_automation', 'image_animation', 'image_background_gen',
  'image_templates', 'image_touchups', 'image_uncrop', 'inline_comment', 'media_type_automation',
  'music_generation', 'pac_relaxation', 'product_extensions', 'profile_card', 'reveal_details_over_time',
  'show_destination_blurbs', 'show_summary', 'site_extensions', 'text_optimizations', 'text_translation',
  'translate_voiceover', 'video_auto_crop', 'video_highlights',
];
function aiOptOutSpec() {
  const cfs = {};
  for (const k of AI_ENHANCEMENT_KEYS) cfs[k] = { enroll_status: 'OPT_OUT' };
  return JSON.stringify({ creative_features_spec: cfs });
}
// contextual_multi_ads OPT_OUT = 'Advertenties van meerdere adverteerders' staat uit.
// Dit is een veld bovenin de creative (niet in creative_features_spec).
const MULTI_ADS_OFF = JSON.stringify({ enroll_status: 'OPT_OUT' });

// Maakt een adcreative aan en zet Meta's Advantage+ creatieve verbeteringen (AI) en
// 'advertenties van meerdere adverteerders' uit. Dit gebeurt in laagjes, zodat het
// aanmaken nooit breekt: lukt de volledige opt-out niet, dan proberen we minstens
// 'meerdere adverteerders' uit te zetten, en anders een kale creative.
// 'built' is of een object_story_spec (string), of een object { primary, fallback? }
// waarbij primary/fallback elk de losse creative-velden zijn ({ object_story_spec,
// asset_feed_spec? }). Weigert Meta de flexibele creative (meerdere teksten), dan
// valt hij terug op de enkele-tekst-variant, zodat het aanmaken nooit stuk gaat.
async function createAdCreativeNoAI(adAccount, token, name, built) {
  // Normaliseer naar { tries: [velden...], fallback? }. 'tries' zijn de meerdere-
  // teksten-varianten die op volgorde geprobeerd worden; 'fallback' is 1 tekst.
  let norm;
  if (typeof built === 'string') norm = { tries: [{ object_story_spec: built }] };
  else if (built && Array.isArray(built.tries)) norm = { tries: built.tries, fallback: built.fallback };
  else if (built && built.primary) norm = { tries: [built.primary].concat(built.altFlex ? [built.altFlex] : []), fallback: built.fallback };
  else norm = { tries: [built] };
  const attempt = async (fields) => {
    const base = { name, ...fields, access_token: token };
    // 1) AI-verbeteringen uit EN meerdere-adverteerders uit.
    try {
      return await graphPost(`${adAccount}/adcreatives`, {
        ...base,
        degrees_of_freedom_spec: aiOptOutSpec(),
        contextual_multi_ads: MULTI_ADS_OFF,
      });
    } catch (_) { /* door naar stap 2 */ }
    // 2) Minstens meerdere-adverteerders uit (AI-opt-out desnoods overslaan).
    try {
      return await graphPost(`${adAccount}/adcreatives`, { ...base, contextual_multi_ads: MULTI_ADS_OFF });
    } catch (_) { /* door naar stap 3 */ }
    // 3) Kale creative, zodat het aanmaken nooit breekt.
    return await graphPost(`${adAccount}/adcreatives`, base);
  };
  // Probeer elke meerdere-teksten-variant; de eerste die Meta accepteert wint.
  let lastErr = '';
  for (const fields of (norm.tries || [])) {
    try { return await attempt(fields); }
    catch (e) { lastErr = (e && e.message) || lastErr; }
  }
  // Alle flexibele varianten geweigerd: terugval op 1 tekst (indien beschikbaar).
  if (norm.fallback) {
    try { console.warn('[MKT] flexibele creative geweigerd, terugval op 1 tekst:', lastErr); } catch (_) { /* noop */ }
    const r = await attempt(norm.fallback);
    if (r && typeof r === 'object') { r._usedFallback = true; r._flexError = lastErr; }
    return r;
  }
  throw new Error(lastErr || 'Creatief aanmaken mislukt');
}

// Upload een afbeelding (via publieke URL) naar de advertentierekening en geef de
// image-hash terug. Nodig voor een flexibele creative (asset_feed_spec) met een afbeelding.
async function uploadMetaImageHash(adAccount, token, imageUrl) {
  const r = await fetch(imageUrl);
  if (!r.ok) throw new Error('Kon de afbeelding niet ophalen voor Meta');
  const buf = Buffer.from(await r.arrayBuffer());
  const form = new FormData();
  form.append('access_token', token);
  form.append('filename', new Blob([buf]), 'ad-image.jpg');
  const up = await fetch(`${GRAPH}/${adAccount}/adimages`, { method: 'POST', body: form });
  const j = await up.json().catch(() => ({}));
  if (!up.ok || j.error) throw new Error(metaErrorMessage(j));
  const first = Object.values(j.images || {})[0];
  if (!first || !first.hash) throw new Error('Meta gaf geen image-hash terug');
  return first.hash;
}

// Bouwt de creative-velden voor een advertentie. Bij 1 tekst een gewone creative;
// bij 2 tot 5 teksten een flexibele creative (asset_feed_spec) zodat Meta tussen
// de teksten afwisselt. Geeft { primary, fallback? } terug voor createAdCreativeNoAI.
// Video wordt eenmalig geupload en hergebruikt in beide varianten.
async function buildCreative(adAccount, token, pageId, asset, captions, link, cta, headline) {
  const head = (String(headline || '').trim().slice(0, 255)) || DEFAULT_AD_HEADLINE;
  const texts = (Array.isArray(captions) ? captions : [captions])
    .map((t) => String(t || '').trim()).filter(Boolean).slice(0, 5);
  const isVideo = asset.resource_type === 'video';

  let videoId = null;
  if (isVideo) videoId = await uploadMetaVideoAndWait(adAccount, token, asset.url);

  // Enkele-tekst creative (ook de terugval als Meta het flexibele formaat weigert).
  const singleSpec = () => {
    if (isVideo) {
      return JSON.stringify({ page_id: pageId, video_data: {
        video_id: videoId, message: texts[0] || '', image_url: cloudinaryVideoThumb(asset.url),
        call_to_action: { type: cta, value: { link } }, title: head,
      } });
    }
    return JSON.stringify({ page_id: pageId, link_data: {
      message: texts[0] || '', link, picture: asset.url,
      call_to_action: { type: cta, value: { link } }, name: head,
    } });
  };

  if (texts.length <= 1) {
    return { primary: { object_story_spec: singleSpec() } };
  }

  // optimization_type DEGREES_OF_FREEDOM = een FLEXIBELE advertentie (meerdere
  // tekstopties die Meta afwisselt). Dit maakt de ad set NIET dynamisch, dus je
  // kunt gewoon meerdere advertenties in dezelfde ad set houden. Zonder dit veld
  // behandelt Meta het als dynamisch materiaal (max 1 advertentie per ad set).
  const mediaHash = isVideo ? null : await uploadMetaImageHash(adAccount, token, asset.url);
  const afs = {
    optimization_type: 'DEGREES_OF_FREEDOM',
    ad_formats: [isVideo ? 'SINGLE_VIDEO' : 'AUTOMATIC_FORMAT'],
    bodies: texts.map((t) => ({ text: t })),
    titles: [{ text: head }],
    link_urls: [{ website_url: link }],
    call_to_action_types: [cta],
  };
  if (isVideo) {
    afs.videos = [{ video_id: videoId, thumbnail_url: cloudinaryVideoThumb(asset.url) }];
  } else {
    afs.images = [{ hash: mediaHash }];
  }
  const cta2 = { type: cta, value: { link } };
  // 2e poging: beeld ZONDER kop in object_story_spec, en de kop (titels) + teksten in
  // asset_feed_spec. Zo wordt ook het 'Kop'-veld in de Meta-editor gevuld.
  const altStoryNoHead = isVideo
    ? { page_id: pageId, video_data: { video_id: videoId, image_url: cloudinaryVideoThumb(asset.url), call_to_action: cta2 } }
    : { page_id: pageId, link_data: { link, image_hash: mediaHash, call_to_action: cta2 } };
  const altFeedTitles = { bodies: texts.map((t) => ({ text: t })), titles: [{ text: head }], optimization_type: 'DEGREES_OF_FREEDOM' };
  // 3e poging (huidige werkende variant): beeld + kop in object_story_spec, alleen de
  // teksten in asset_feed_spec. Hierop valt hij terug als de 2e poging wordt geweigerd,
  // zodat de meerdere teksten altijd behouden blijven.
  const altStoryHead = isVideo
    ? { page_id: pageId, video_data: { video_id: videoId, image_url: cloudinaryVideoThumb(asset.url), call_to_action: cta2, title: head } }
    : { page_id: pageId, link_data: { link, image_hash: mediaHash, call_to_action: cta2, name: head } };
  const altFeedBodies = { bodies: texts.map((t) => ({ text: t })), optimization_type: 'DEGREES_OF_FREEDOM' };
  return {
    // Op volgorde geprobeerd; de eerste die Meta accepteert wint. Pas als alle
    // meerdere-teksten-varianten falen, valt hij terug op 1 tekst (fallback).
    // 1) standaard flexibel (beeld in asset_feed_spec) 2) kop+teksten in de feed,
    // beeld in object_story_spec 3) kop+beeld in object_story_spec, teksten in de feed.
    tries: [
      { object_story_spec: JSON.stringify({ page_id: pageId }), asset_feed_spec: JSON.stringify(afs) },
      { object_story_spec: JSON.stringify(altStoryNoHead), asset_feed_spec: JSON.stringify(altFeedTitles) },
      { object_story_spec: JSON.stringify(altStoryHead), asset_feed_spec: JSON.stringify(altFeedBodies) },
    ],
    fallback: { object_story_spec: singleSpec() },
  };
}

// Attributie zoals wij campagnes beoordelen: 7 dagen klik, 1 dag betrokkenheid
// (video), 1 dag weergave. Als Meta dit voor dit ad-set-type afwijst, maken we de
// ad set zonder attributie-instelling aan (Meta gebruikt dan zijn standaard).
const ATTRIBUTION_SPEC = [
  { event_type: 'CLICK_THROUGH', window_days: 7 },
  { event_type: 'ENGAGED_VIDEO_VIEW', window_days: 1 },
  { event_type: 'VIEW_THROUGH', window_days: 1 },
];
async function createAdSetWithAttribution(adAccount, token, params) {
  try {
    return await graphPost(`${adAccount}/adsets`, { ...params, attribution_spec: JSON.stringify(ATTRIBUTION_SPEC) });
  } catch (_) {
    return await graphPost(`${adAccount}/adsets`, params);
  }
}

// Publiceert naar Meta. Gebruikt door de handmatige knop en de planner.
// Gooit een fout met een leesbare melding als er iets misgaat.
// Vertaalt ruwe Meta-fouten naar een duidelijke, bruikbare melding. Vooral
// code 10 (ontbrekende permissie) laten we uitleggen wat er moet gebeuren.
function friendlyPublishError(msg, channel) {
  const m = String(msg || '');
  // Alleen code 10 zelf (niet 100, 102, 190 ...): andere codes hebben een andere oorzaak.
  if (/\(#?10\)|code\s*10(?!\d)|does not have permission|permission for this action/i.test(m)) {
    if (channel === 'instagram') {
      return 'Instagram weigert het publiceren (rechtenfout, code 10). De koppeling mist het recht om te publiceren (instagram_content_publish bij Koppel met Facebook, instagram_business_content_publish bij Koppel via Instagram). Koppel opnieuw en geef dat recht. Voor echte klantaccounts is daarnaast Meta App Review nodig.';
    }
    // De letterlijke melding van Meta blijft erbij: die noemt de echte oorzaak (pagina, rol, recht).
    return 'Facebook weigert het publiceren (rechtenfout). Controleer bij Koppel met Facebook dat de pagina van de klant is aangevinkt, dat pages_manage_posts is verleend en dat het account content mag maken op de pagina. Melding van Meta: ' + m;
  }
  return m;
}

// Route voor publiceren naar Instagram: dezelfde keuze als de rapportage (pickIgRoute).
// Facebook-route zoals altijd; klanten met alleen "Koppel via Instagram" publiceren via
// graph.instagram.com met hun Instagram-login (instagram_business_content_publish).
async function igPublishRoute(creds) {
  const r = await pickIgRoute(creds);
  if (r.isIgLogin) {
    if (!r.tok) throw new Error('Geen Instagram-koppeling voor deze klant');
    if (!creds.igLoginUserId) throw new Error('Het Instagram-account van de Instagram-login is onbekend. Koppel opnieuw via Instagram.');
    return { igId: String(creds.igLoginUserId), token: r.tok, get: igGraphGet, post: igGraphPost, isIgLogin: true };
  }
  if (!r.tok) throw new Error('Geen Meta access token (niet bij de klant en niet op de workspace)');
  if (!r.uid) throw new Error('Instagram user ID ontbreekt in de koppelingen');
  return { igId: String(r.uid), token: r.tok, get: graphGet, post: graphPost, isIgLogin: false };
}

// Type post (bericht/reel/story/carrousel) telt mee bij het plaatsen, tenzij MKT_SCHED_TYPES=0
// (dan de oude werking: alles als bericht of Reel, en de planner slaat carrousels niet over).
function schedTypesOn() { return process.env.MKT_SCHED_TYPES !== '0'; }
// Omslag van een Reel altijd als JPEG van maximaal 1080 pixels breed aanleveren (via een
// transformatie in de link van de beeldopslag). Zo klopt het formaat en de grootte, ook
// als er een PNG, WebP of groot bestand is gekozen. Andere links blijven ongewijzigd.
function coverJpegUrl(url) {
  const u = String(url || '');
  const m = u.match(/^(https:\/\/res\.cloudinary\.com\/[^/]+\/image\/upload\/)(.+)$/);
  if (!m) return u;
  const rest = m[2].replace(/\.[a-z0-9]+(\?.*)?$/i, '') + '.jpg';
  return m[1] + 'c_limit,w_1080,q_auto,f_jpg/' + rest;
}
async function publishToMeta(intg, token, channel, mediaUrl, mediaType, caption, igRoute, opts) {
  const cap = (caption != null) ? String(caption) : '';
  const isStory = !!(opts && opts.postType === 'story' && schedTypesOn());
  if (isStory && channel !== 'instagram') throw new Error('Een story kan alleen naar Instagram, niet naar Facebook.');
  if (channel === 'instagram') {
    // igRoute (uit igPublishRoute) bepaalt account, token en API; zonder: Facebook-route.
    const R = igRoute || { igId: intg.meta_ig_user_id, token, get: graphGet, post: graphPost };
    if (!R.igId) throw new Error('Instagram user ID ontbreekt in de koppelingen');
    if (!mediaUrl) throw new Error('Instagram vereist een afbeelding of video');
    const igId = R.igId; const tk = R.token;
    // Story: media_type STORIES (een story heeft geen tekst). Anders: video = Reel, beeld = bericht.
    const createParams = isStory
      ? (mediaType === 'video'
        ? { media_type: 'STORIES', video_url: mediaUrl, access_token: tk }
        : { media_type: 'STORIES', image_url: mediaUrl, access_token: tk })
      : (mediaType === 'video'
        ? { media_type: 'REELS', video_url: mediaUrl, caption: cap, access_token: tk }
        : { image_url: mediaUrl, caption: cap, access_token: tk });
    // Container maken en (bij video) wachten tot Instagram klaar is met verwerken.
    const createAndWait = async (params) => {
      const created = await R.post(`${igId}/media`, params);
      if (mediaType === 'video') {
        let ready = false;
        for (let i = 0; i < 20 && !ready; i++) {
          await new Promise((r) => setTimeout(r, 3000));
          const st = await R.get(`${created.id}`, { fields: 'status_code', access_token: tk });
          if (st.status_code === 'FINISHED') ready = true;
          else if (st.status_code === 'ERROR') throw new Error('Video-verwerking bij Instagram is mislukt');
        }
        if (!ready) throw new Error('Video-verwerking duurt te lang');
      } else {
        // Foto: ook wachten tot Instagram klaar is (anders "nog niet klaar", code 9007).
        await igWaitContainer({ get: R.get, token: tk }, created.id);
      }
      return created.id;
    };
    // Reel met eigen omslag: eerst met de omslag (als JPEG). Weigert Instagram dat, dan
    // meteen opnieuw zonder omslag, zodat de Reel er altijd op komt; de reden komt mee terug.
    const withCover = !isStory && mediaType === 'video' && opts && opts.coverUrl;
    let containerId; let coverWarning = null;
    if (withCover) {
      try { containerId = await createAndWait({ ...createParams, cover_url: coverJpegUrl(opts.coverUrl) }); }
      catch (e) {
        coverWarning = (e && e.message) ? e.message : 'onbekende reden';
        containerId = await createAndWait(createParams);
      }
    } else {
      containerId = await createAndWait(createParams);
    }
    if (opts && opts.beforeCommit) await opts.beforeCommit({ container: containerId });
    // Plaatsen; staat hij er na een fout toch op, dan is het gelukt; "nog niet klaar": opnieuw.
    const pub = await igMediaPublish({ igId, token: tk, get: R.get, post: R.post }, containerId);
    return { id: pub.id, channel: 'instagram', via: R.isIgLogin ? 'instagram-login' : 'facebook', story: isStory || undefined, cover_warning: coverWarning || undefined };
  }
  if (!intg.meta_page_id) throw new Error('Facebook Page ID ontbreekt in de koppelingen');
  const pageId = intg.meta_page_id;
  // Pagina-token ophalen. Lukt dat niet, dan proberen we het meegegeven token (dat kan
  // zelf al een pagina-token zijn, bij een met de hand geplakt token). Mislukt het posten
  // daarna, dan geven we de reden van het pagina-token mee, zodat de echte oorzaak
  // (pagina niet aangevinkt, geen rol op de pagina) zichtbaar is.
  let pageToken = token; let pageTokErr = null;
  try {
    const pg = await graphGet(`${pageId}`, { fields: 'access_token', access_token: token });
    if (pg.access_token) pageToken = pg.access_token; else pageTokErr = 'Meta gaf geen pagina-token terug voor pagina ' + pageId;
  } catch (e) { pageTokErr = (e && e.message) ? e.message : 'pagina-token ophalen mislukt'; }
  const withPageHint = (e) => {
    const m = (e && e.message) ? e.message : String(e);
    return new Error(pageTokErr ? (m + ' [pagina-token: ' + pageTokErr + ']') : m);
  };
  try {
    if (opts && opts.beforeCommit) await opts.beforeCommit({ container: null });
    if (mediaUrl && mediaType === 'image') {
      const pub = await graphPost(`${pageId}/photos`, { url: mediaUrl, caption: cap, access_token: pageToken });
      return { id: pub.post_id || pub.id, channel: 'facebook' };
    }
    if (mediaUrl && mediaType === 'video') {
      // Video naar de pagina (vroeger ging alleen de tekst mee, zonder video).
      const pub = await graphVideoPost(`${pageId}/videos`, { file_url: mediaUrl, description: cap, access_token: pageToken });
      return { id: pub.post_id || pub.id, channel: 'facebook', video: true };
    }
    const pub = await graphPost(`${pageId}/feed`, { message: cap, access_token: pageToken });
    return { id: pub.id, channel: 'facebook' };
  } catch (e) { throw withPageHint(e); }
}
// Video-uploads naar een Facebook-pagina. Meta heeft de aparte video-host graph-video.facebook.com
// afgeschaft (Video API-overzicht: uploads via graph.facebook.com). Via de oude host gaf elke video
// "(#100) No permission to publish the video" (december 2026), terwijl foto's via graph.facebook.com
// wel lukten. Oude host terug: MKT_FB_VIDEO_OLD_HOST=1.
function graphVideoBase() {
  return process.env.MKT_FB_VIDEO_OLD_HOST === '1' ? 'https://graph-video.facebook.com/v21.0' : GRAPH;
}
async function graphVideoPost(pathAndId, params) {
  const body = new URLSearchParams(params);
  const r = await fetch(`${graphVideoBase()}/${pathAndId}`, { method: 'POST', body });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(metaErrorMessage(j));
  return j;
}

// Carrousel naar een Facebook-pagina (december 2026, Fleur: in Business Suite kan het wel). Facebook kent
// geen carrousel zoals Instagram, maar wel een bericht met meerdere foto's: eerst elke foto zonder te
// plaatsen uploaden (`/photos` met published=false), dan één bericht op `/feed` met `attached_media`.
// Alleen foto's: met een video erin wordt niets geplaatst. Uit: MKT_FB_CAROUSEL=0 (oude werking: weigeren).
function fbCarouselOn() { return process.env.MKT_FB_CAROUSEL !== '0'; }
function carouselHasVideo(items) { return (items || []).some((it) => it && it.mediaType === 'video'); }
const FB_CAROUSEL_VIDEO_MSG = 'Een carrousel met een video kan niet naar Facebook: Facebook plaatst alleen meerdere foto\'s in één bericht. Kies het kanaal Instagram, of haal de video uit de carrousel.';
async function publishCarouselToFacebook(pageId, token, items, caption, opts) {
  if (!pageId) throw new Error('Facebook Page ID ontbreekt in de koppelingen');
  const list = (Array.isArray(items) ? items : []).slice(0, 10);
  if (list.length < 2) throw new Error('Een carrousel heeft minimaal 2 bestanden nodig (maximaal 10)');
  if (carouselHasVideo(list)) throw new Error(FB_CAROUSEL_VIDEO_MSG + ' Er is niets geplaatst op Facebook.');
  let pageToken = token; let pageTokErr = null;
  try {
    const pg = await graphGet(`${pageId}`, { fields: 'access_token', access_token: token });
    if (pg.access_token) pageToken = pg.access_token; else pageTokErr = 'Meta gaf geen pagina-token terug voor pagina ' + pageId;
  } catch (e) { pageTokErr = (e && e.message) ? e.message : 'pagina-token ophalen mislukt'; }
  try {
    // 1) De foto's klaarzetten zonder ze te plaatsen (niet zichtbaar op de pagina).
    const ids = [];
    for (const it of list) {
      const ph = await graphPost(`${pageId}/photos`, { url: it.url, published: 'false', access_token: pageToken });
      if (!ph || !ph.id) throw new Error('Facebook gaf geen ID terug voor een foto van de carrousel');
      ids.push(String(ph.id));
    }
    // 2) Eén bericht met alle foto's, in dezelfde volgorde.
    if (opts && opts.beforeCommit) await opts.beforeCommit({ container: null });
    const params = { message: String(caption || ''), access_token: pageToken };
    ids.forEach((id, i) => { params['attached_media[' + i + ']'] = JSON.stringify({ media_fbid: id }); });
    const pub = await graphPost(`${pageId}/feed`, params);
    return { id: pub.id, channel: 'facebook', carousel: true, count: ids.length };
  } catch (e) {
    const m = (e && e.message) ? e.message : String(e);
    throw new Error(pageTokErr ? (m + ' [pagina-token: ' + pageTokErr + ']') : m);
  }
}

// Publiceert een carousel (meerdere foto's/video's) als organische Instagram-post.
// Elk item wordt eerst een container; video's worden verwerkt; daarna een carousel-
// container en dan publiceren. items = [{ url, mediaType }]. Alleen Instagram.
async function publishCarouselToInstagram(igId, token, items, caption, api, opts) {
  const gGet = (api && api.get) || graphGet; const gPost = (api && api.post) || graphPost;
  if (!igId) throw new Error('Instagram user ID ontbreekt in de koppelingen');
  const list = (Array.isArray(items) ? items : []).slice(0, 10);
  if (list.length < 2) throw new Error('Een carousel heeft minimaal 2 bestanden nodig (maximaal 10)');
  // 1) Item-containers aanmaken (parallel).
  const containers = await Promise.all(list.map(async (it) => {
    const params = (it.mediaType === 'video')
      ? { media_type: 'VIDEO', video_url: it.url, is_carousel_item: 'true', access_token: token }
      : { image_url: it.url, is_carousel_item: 'true', access_token: token };
    const c = await gPost(`${igId}/media`, params);
    return { id: c.id, isVideo: it.mediaType === 'video' };
  }));
  // 2) Wachten tot alle video-containers klaar zijn (parallel, max ~75s totaal).
  const deadline = Date.now() + 75 * 1000;
  await Promise.all(containers.map(async (c) => {
    if (!c.isVideo) return;
    while (Date.now() < deadline) {
      const st = await gGet(`${c.id}`, { fields: 'status_code', access_token: token });
      if (st.status_code === 'FINISHED') return;
      if (st.status_code === 'ERROR') throw new Error('Een van de video\'s kon niet door Instagram verwerkt worden. Probeer een ander/korter videobestand.');
      await new Promise((r) => setTimeout(r, 3000));
    }
    throw new Error('De video-verwerking bij Instagram duurt te lang. Probeer het over een halve minuut opnieuw of gebruik kortere/kleinere video\'s.');
  }));
  // 3) Carousel-container aanmaken.
  const carousel = await gPost(`${igId}/media`, {
    media_type: 'CAROUSEL',
    children: containers.map((c) => c.id).join(','),
    caption: (caption != null) ? String(caption) : '',
    access_token: token,
  });
  // 4) Carousel-container kan (bij video's) nog verwerkt worden; kort wachten.
  const d2 = Date.now() + 30 * 1000;
  while (Date.now() < d2) {
    let sc = null;
    try { const st = await gGet(`${carousel.id}`, { fields: 'status_code', access_token: token }); sc = st.status_code; } catch (_) { sc = null; }
    if (sc === 'FINISHED') break;
    if (sc === 'ERROR') throw new Error('De carousel kon niet door Instagram verwerkt worden');
    await new Promise((r) => setTimeout(r, 2500));
  }
  // 5) Publiceren.
  if (opts && opts.beforeCommit) await opts.beforeCommit({ container: carousel.id });
  // Plaatsen; staat de carrousel er na een fout toch op, dan is het gelukt; "nog niet klaar": opnieuw.
  const pub = await igMediaPublish({ igId, token, get: gGet, post: gPost }, carousel.id);
  return { id: pub.id, channel: 'instagram', carousel: true, items: list.length };
}

router.post('/api/mkt/clients/:clientId/publish', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om te publiceren' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const { channel, caption, assetId, postId, carouselAssetIds } = req.body || {};
    // Story-reeks: eigen route (alleen Instagram, de stories na elkaar, met voortgang).
    if (postId && (await postTypeOf(postId, wsId, okClient)) === 'storyreeks') {
      if (!(await storySeriesAvailable())) return res.status(400).json({ error: 'De story-reeks staat uit. Er is niets geplaatst.' });
      if (channel !== 'instagram') return res.status(400).json({ error: 'Een story-reeks kan alleen naar Instagram. Er is niets geplaatst.' });
      return publishStorySeriesNow(req, res, wsId, okClient, postId);
    }
    if (channel === 'both') return publishBothNow(req, res, wsId, okClient);
    if (channel !== 'instagram' && channel !== 'facebook') return res.status(400).json({ error: 'Kies Instagram of Facebook' });
    // Staat deze post al op dit kanaal (migratie 032)? Dan niet nog eens plaatsen.
    if (postId && await publishBothAvailable()) {
      const prow = await withReadConnection(async (c) => (await c.query(
        'SELECT ig_published_at, fb_published_at FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 AND client_id=$3',
        [postId, wsId, okClient]
      )).rows[0]);
      const at = prow ? (channel === 'facebook' ? prow.fb_published_at : prow.ig_published_at) : null;
      if (at) {
        let when = '';
        try { when = new Date(at).toLocaleString('nl-NL', { timeZone: 'Europe/Amsterdam', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }); } catch (_) { when = ''; }
        return res.status(400).json({ error: 'Deze post staat al op ' + CH_LABEL[channel] + (when ? (' (geplaatst ' + when + ')') : '') + '. Er is niets opnieuw geplaatst.', already: true });
      }
    }

    // Client-koppeling met terugval op de workspace-koppeling.
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    // Instagram: Facebook-route of Instagram-login (zelfde keuze als de rapportage).
    // Facebook-pagina: alleen via een Facebook-koppeling.
    let igRoute = null;
    if (channel === 'instagram') {
      try { igRoute = await igPublishRoute(creds); } catch (e) { return res.status(400).json({ error: e.message }); }
    } else if (!token) {
      return res.status(400).json({ error: 'Publiceren naar Facebook vraagt een Facebook-koppeling (Koppel met Facebook). Deze klant heeft alleen Instagram gekoppeld.' });
    }
    const intg = { meta_ig_user_id: creds.igUserId, meta_page_id: creds.pageId };
    const cap = (caption != null) ? String(caption) : '';

    let result;
    if (Array.isArray(carouselAssetIds) && carouselAssetIds.length >= 2) {
      // Carousel: Instagram, of Facebook als bericht met meerdere foto's (alleen foto's).
      if (channel !== 'instagram' && !fbCarouselOn()) return res.status(400).json({ error: 'Een carousel kan alleen op Instagram geplaatst worden' });
      const items = await resolveCarouselAssets(wsId, okClient, carouselAssetIds);
      if (items.length < 2) return res.status(400).json({ error: 'Kies minimaal 2 publieke bestanden (uit Content) voor de carousel' });
      if (channel === 'instagram') result = await publishCarouselToInstagram(igRoute.igId, igRoute.token, items, cap, igRoute);
      else {
        if (carouselHasVideo(items)) return res.status(400).json({ error: FB_CAROUSEL_VIDEO_MSG + ' Er is niets geplaatst.' });
        if (!creds.pageId) return res.status(400).json({ error: 'Facebook: er is geen Facebook-pagina gekoppeld bij deze klant. Er is niets geplaatst.' });
        result = await publishCarouselToFacebook(creds.pageId, token, items, cap);
      }
    } else {
      // Enkel bestand (foto/video) of alleen tekst (Facebook).
      let mediaUrl = null, mediaType = 'image';
      if (assetId) {
        const asset = await withReadConnection(async (c) => (await c.query(
          'SELECT url, resource_type, provider FROM marketing.assets WHERE id=$1 AND client_id=$2 AND workspace_id=$3',
          [assetId, okClient, wsId]
        )).rows[0]);
        if (!asset) return res.status(404).json({ error: 'Gekozen bestand niet gevonden' });
        if (asset.provider !== 'cloudinary' || !asset.url) return res.status(400).json({ error: 'Alleen bestanden met een publieke URL kunnen worden gepubliceerd' });
        mediaUrl = asset.url;
        mediaType = asset.resource_type === 'video' ? 'video' : 'image';
      }
      result = await publishToMeta(intg, token, channel, mediaUrl, mediaType, cap, igRoute, { postType: await postTypeOf(postId, wsId, okClient), coverUrl: await reelCoverUrlOf(postId, wsId, okClient) });
    }

    // Post markeren als gepubliceerd.
    if (postId) {
      try {
        const bcSql1 = await boardColOnPublishSql();
        await withWriteConnection(async (c) => c.query(
          `UPDATE marketing.content_posts SET status='published', updated_at=now()${bcSql1} WHERE id=$1 AND workspace_id=$2 AND client_id=$3`,
          [postId, wsId, okClient]
        ));
      } catch (_) { /* niet blokkerend */ }
      // Per kanaal vastleggen (migratie 032), zodat de planner dit kanaal niet nog eens plaatst.
      await markChannelPublished(postId, wsId, okClient, channel);
    }
    res.json({ success: true, result });
  } catch (e) {
    const ch = (req.body && req.body.channel === 'facebook') ? 'facebook' : 'instagram';
    res.status(400).json({ error: friendlyPublishError(e.message, ch) });
  }
});

// "Nu publiceren" voor een story-reeks. Zelfde bescherming als de planner: de post wordt
// eerst opgeeist (planner en een tweede klik kunnen niet tegelijk plaatsen), vóór elke
// story wordt vastgelegd welke het is, en de voortgang (story_done) wordt per story
// opgeslagen. Een nieuwe klik plaatst alleen wat nog ontbreekt.
async function publishStorySeriesNow(req, res, wsId, okClient, postId) {
  const guard = await publishGuardAvailable();
  let claimedState = null;
  const setState = async (st) => withWriteConnection(async (c) => c.query(
    'UPDATE marketing.content_posts SET publish_state=$2::jsonb WHERE id=$1', [postId, st ? JSON.stringify(st) : null]
  ));
  try {
    const post = await withReadConnection(async (c) => (await c.query(
      `SELECT id, carousel_asset_ids, COALESCE(story_done,0) AS story_done${guard ? ', publish_state' : ''}
         FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 AND client_id=$3`,
      [postId, wsId, okClient]
    )).rows[0]);
    if (!post) return res.status(404).json({ error: 'Post niet gevonden' });
    const items = (await resolveCarouselAssets(wsId, okClient, post.carousel_asset_ids)).slice(0, STORY_SERIES_MAX);
    if (items.length < 2) return res.status(400).json({ error: 'Een story-reeks heeft minimaal 2 publieke bestanden nodig. Kies ze in de post. Er is niets geplaatst.' });
    const creds = await resolveClientMeta(wsId, okClient);
    let R;
    try { R = await igPublishRoute(creds); } catch (e) { return res.status(400).json({ error: 'Instagram: ' + e.message + ' Er is niets geplaatst.' }); }
    let done = Math.min(Number(post.story_done) || 0, items.length);

    if (guard) {
      const prev = post.publish_state || null;
      if (prev && !(Date.now() - new Date(prev.at || 0).getTime() >= PUBLISH_LEASE_MS)) {
        return res.status(409).json({ error: 'Deze reeks wordt op dit moment al geplaatst. Wacht een paar minuten en kijk dan of alles op Instagram staat.' });
      }
      claimedState = { phase: 'manual', at: new Date().toISOString() };
      const claimed = await withWriteConnection(async (c) => (await c.query(
        `UPDATE marketing.content_posts SET publish_state=$2::jsonb
          WHERE id=$1 AND publish_state IS NOT DISTINCT FROM $3::jsonb RETURNING id`,
        [postId, JSON.stringify(claimedState), prev ? JSON.stringify(prev) : null]
      )).rows.length);
      if (!claimed) return res.status(409).json({ error: 'Deze reeks wordt op dit moment al geplaatst. Wacht een paar minuten en kijk dan of alles op Instagram staat.' });
      // Een eerdere poging is afgebroken tijdens het plaatsen van een story: eerst kijken of die er staat.
      if (prev && prev.phase === 'commit' && prev.container && prev.series_index != null) {
        let live;
        try { live = await igContainerPublished({ get: R.get, token: R.token }, prev.container); }
        catch (e) {
          await setState(null);
          return res.status(409).json({ error: 'Een eerdere poging is afgebroken tijdens het plaatsen. Kon niet controleren of story ' + (Number(prev.series_index) + 1) + ' al op Instagram staat. Er is niets geplaatst; probeer het over een paar minuten opnieuw.' });
        }
        if (live) { const n = Number(prev.series_index) + 1; await saveStoryDone(postId, n); done = Math.max(done, n); }
      }
    }

    let placedNow = 0;
    if (done < items.length) {
      const quota = await igPublishingQuota(R);
      if (quota && quota.usage + (items.length - done) > quota.total) {
        if (guard) await setState(null);
        return res.status(400).json({ error: 'Deze reeks past niet meer binnen de dagelijkse grens van Instagram (' + quota.usage + ' van ' + quota.total + ' plaatsingen via apps gebruikt in de afgelopen 24 uur, de reeks heeft er nog ' + (items.length - done) + ' nodig). Er is niets geplaatst. Probeer het later opnieuw.' });
      }
      try {
        const r = await publishStorySeries(R, items, done, {
          beforeCommit: guard ? (async (info) => setState({ phase: 'commit', channel: 'instagram', container: String(info.container), series_index: info.index, at: new Date().toISOString() })) : null,
          afterItem: async (n) => { await saveStoryDone(postId, n); placedNow = n - done; },
        });
        placedNow = r.count;
      } catch (e) {
        // Lukt het opslaan van de voortgang niet, dan blijft de markering staan (veilig voor het herstel).
        if (guard && !e.persistFailed) { try { await setState(null); } catch (_) { /* verlopen markering ruimt de planner op */ } }
        const nowDone = Math.min(items.length, done + placedNow);
        return res.status(400).json({
          error: (nowDone ? ('Geplaatst: ' + nowDone + ' van ' + items.length + ' stories. ') : '') + friendlyPublishError(e.message, 'instagram') +
            (e.persistFailed ? '' : (' Klik nog eens op Nu publiceren om de rest te plaatsen; wat al staat, wordt niet opnieuw geplaatst.')),
          partial: nowDone > 0, done: nowDone, total: items.length,
        });
      }
    }
    await markChannelPublished(postId, wsId, okClient, 'instagram');
    try {
      const bcSql2 = await boardColOnPublishSql();
      await withWriteConnection(async (c) => c.query(
        `UPDATE marketing.content_posts SET status='published', updated_at=now()${guard ? ', publish_state=NULL' : ''}${bcSql2} WHERE id=$1 AND workspace_id=$2 AND client_id=$3`,
        [postId, wsId, okClient]
      ));
    } catch (_) { /* niet blokkerend */ }
    return res.json({ success: true, series: true, already: placedNow === 0, result: { id: '-', count: items.length, placed_now: placedNow } });
  } catch (e) {
    if (guard && claimedState) { try { await setState(null); } catch (_) { /* later opgeruimd */ } }
    return res.status(400).json({ error: e.message });
  }
}

// "Nu publiceren" naar Instagram EN Facebook. Eerst alles controleren (koppeling,
// bestand, pagina), pas daarna plaatsen, zodat er niet half gepubliceerd wordt door
// een fout die vooraf te zien was. Een kanaal dat voor deze post al geplaatst is
// (per-kanaal registratie, migratie 032) wordt overgeslagen: nooit dubbel.
const CH_LABEL = { instagram: 'Instagram', facebook: 'Facebook' };
// Type van een post (alleen met migratie 012); null als onbekend.
async function postTypeOf(postId, wsId, clientId) {
  if (!postId || !(await postTypeAvailable())) return null;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      'SELECT post_type FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 AND client_id=$3', [postId, wsId, clientId]
    )).rows[0]);
    return r ? (r.post_type || null) : null;
  } catch (_) { return null; }
}
async function publishBothNow(req, res, wsId, okClient) {
  const { caption, assetId, postId, carouselAssetIds } = req.body || {};
  try {
    if (!(await publishBothAvailable())) return res.status(400).json({ error: 'Publiceren naar beide kanalen is nog niet beschikbaar (migratie 032 ontbreekt of staat uit).' });
    const isCarousel = Array.isArray(carouselAssetIds) && carouselAssetIds.length >= 2;
    if (isCarousel && !fbCarouselOn()) return res.status(400).json({ error: 'Een carousel kan alleen op Instagram geplaatst worden' });
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    // Vooraf controleren.
    let igRoute;
    try { igRoute = await igPublishRoute(creds); } catch (e) { return res.status(400).json({ error: 'Instagram: ' + e.message + ' Er is niets geplaatst.' }); }
    if (!token) return res.status(400).json({ error: 'Facebook: publiceren naar Facebook vraagt een Facebook-koppeling (Koppel met Facebook). Er is niets geplaatst.' });
    if (!creds.pageId) return res.status(400).json({ error: 'Facebook: er is geen Facebook-pagina gekoppeld bij deze klant. Er is niets geplaatst.' });
    // Carrousel naar beide: eerst controleren (minimaal 2 bestanden, geen video), dan pas plaatsen.
    let carItems = null;
    if (isCarousel) {
      carItems = await resolveCarouselAssets(wsId, okClient, carouselAssetIds);
      if (carItems.length < 2) return res.status(400).json({ error: 'Kies minimaal 2 publieke bestanden (uit Content) voor de carousel. Er is niets geplaatst.' });
      if (carouselHasVideo(carItems)) return res.status(400).json({ error: FB_CAROUSEL_VIDEO_MSG + ' Er is niets geplaatst.' });
    }
    let mediaUrl = null; let mediaType = 'image';
    if (!isCarousel) {
      if (!assetId) return res.status(400).json({ error: 'Instagram vereist een bestand. Kies er een. Er is niets geplaatst.' });
      const asset = await withReadConnection(async (c) => (await c.query(
        'SELECT url, resource_type, provider FROM marketing.assets WHERE id=$1 AND client_id=$2 AND workspace_id=$3',
        [assetId, okClient, wsId]
      )).rows[0]);
      if (!asset) return res.status(404).json({ error: 'Gekozen bestand niet gevonden' });
      if (asset.provider !== 'cloudinary' || !asset.url) return res.status(400).json({ error: 'Alleen bestanden met een publieke URL kunnen worden gepubliceerd' });
      mediaUrl = asset.url;
      mediaType = asset.resource_type === 'video' ? 'video' : 'image';
    }
    const cap = (caption != null) ? String(caption) : '';
    const intg = { meta_ig_user_id: creds.igUserId, meta_page_id: creds.pageId };
    const pType = await postTypeOf(postId, wsId, okClient);
    const coverUrl = await reelCoverUrlOf(postId, wsId, okClient);
    if ((pType === 'story' || pType === 'storyreeks') && schedTypesOn()) return res.status(400).json({ error: 'Een story kan alleen naar Instagram. Kies het kanaal Instagram. Er is niets geplaatst.' });

    // Kanalen die voor deze post al geplaatst zijn, overslaan.
    let done = { instagram: false, facebook: false };
    if (postId) {
      const prow = await withReadConnection(async (c) => (await c.query(
        'SELECT ig_published_at, fb_published_at FROM marketing.content_posts WHERE id=$1 AND workspace_id=$2 AND client_id=$3',
        [postId, wsId, okClient]
      )).rows[0]);
      if (prow) done = { instagram: !!prow.ig_published_at, facebook: !!prow.fb_published_at };
    }
    const results = {}; const skipped = []; const errors = [];
    for (const ch of ['instagram', 'facebook']) {
      if (done[ch]) { skipped.push(ch); continue; }
      try {
        if (isCarousel) {
          results[ch] = ch === 'instagram'
            ? await publishCarouselToInstagram(igRoute.igId, igRoute.token, carItems, cap, igRoute)
            : await publishCarouselToFacebook(creds.pageId, token, carItems, cap);
        } else {
          results[ch] = await publishToMeta(intg, token, ch, mediaUrl, mediaType, cap, ch === 'instagram' ? igRoute : null, { postType: pType, coverUrl: ch === 'instagram' ? coverUrl : null });
        }
        await markChannelPublished(postId, wsId, okClient, ch);
      } catch (e) {
        errors.push(CH_LABEL[ch] + ' mislukt: ' + friendlyPublishError(e.message, ch));
      }
    }
    const okList = Object.keys(results).map((ch) => CH_LABEL[ch]);
    if (!errors.length) {
      if (postId) {
        try {
          const bcSql3 = await boardColOnPublishSql();
          await withWriteConnection(async (c) => c.query(
            `UPDATE marketing.content_posts SET status='published', updated_at=now()${bcSql3} WHERE id=$1 AND workspace_id=$2 AND client_id=$3`,
            [postId, wsId, okClient]
          ));
        } catch (_) { /* niet blokkerend */ }
      }
      const coverWarning = results.instagram && results.instagram.cover_warning ? results.instagram.cover_warning : null;
      return res.json({ success: true, both: true, results, skipped, cover_warning: coverWarning || undefined,
        result: { id: Object.values(results).map((r) => r && r.id).filter(Boolean).join(', ') || '-' } });
    }
    const parts = [];
    if (okList.length) parts.push('Geplaatst op ' + okList.join(' en ') + '.');
    if (skipped.length) parts.push('Al eerder geplaatst op ' + skipped.map((c) => CH_LABEL[c]).join(' en ') + ', overgeslagen.');
    parts.push(errors.join(' '));
    if (postId && (okList.length || skipped.length)) parts.push('Klik nog eens op Nu publiceren om alleen het mislukte kanaal opnieuw te proberen.');
    return res.status(400).json({ error: parts.join(' '), partial: okList.length > 0, results, skipped });
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }
}

// =======================================================================
// STAP 8 - ADVERTENTIECAMPAGNES (Meta Marketing API)
// Bouwt campagne + advertentieset + creatief + advertentie, altijd PAUSED.
// Er wordt nooit automatisch budget uitgegeven; activeren doe je in Meta zelf.
// =======================================================================
const CAMPAIGN_OBJECTIVES = {
  OUTCOME_TRAFFIC: 'LINK_CLICKS',
  OUTCOME_AWARENESS: 'REACH',
  OUTCOME_ENGAGEMENT: 'POST_ENGAGEMENT',
  // Leads en Verkoop: dit is de TERUGVAL (linkklikken) als er geen Meta Pixel is.
  // Mét een pixel zetten we bij het aanmaken OFFSITE_CONVERSIONS + het LEAD-event,
  // dus echte conversie-optimalisatie met 7-daagse attributie.
  OUTCOME_LEADS: 'LINK_CLICKS',
  OUTCOME_SALES: 'LINK_CLICKS',
};
const CTA_TYPES = ['LEARN_MORE', 'SHOP_NOW', 'SIGN_UP', 'BOOK_TRAVEL', 'CONTACT_US', 'GET_OFFER', 'SUBSCRIBE'];

function normalizeAdAccount(id) {
  const s = String(id || '').trim().replace(/^act_/, '');
  return s ? ('act_' + s) : '';
}

// =======================================================================
// AI-HULP (Claude) - copy/targeting-suggestie + analyse in gewone taal.
//  - Praat rechtstreeks met de officiele Anthropic Messages API via fetch.
//  - Sleutel staat in Render (ANTHROPIC_API_KEY), nooit in de code.
//  - Zonder sleutel valt alles netjes terug met een duidelijke melding.
// =======================================================================
const ANTHROPIC_URL = 'https://api.anthropic.com/v1/messages';
const CLAUDE_MODEL = 'claude-opus-5';

function aiConfigured() {
  return !!(process.env.ANTHROPIC_API_KEY && String(process.env.ANTHROPIC_API_KEY).trim());
}

// Roept Claude aan en geeft de platte tekst van het antwoord terug.
// Gebruikers zien nooit welke AI erachter zit: modelnamen en de naam van de leverancier uit
// foutmeldingen halen voordat ze in de workspace komen.
function aiNeutral(t) {
  return String(t || '').replace(/claude[\w.-]*/gi, 'het AI-model').replace(/anthropic/gi, 'de AI-dienst');
}
async function callClaude(system, userText, maxTokens = 1500) {
  const key = String(process.env.ANTHROPIC_API_KEY || '').trim();
  if (!key) throw new Error('De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render)');
  const resp = await fetch(ANTHROPIC_URL, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': key,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: CLAUDE_MODEL,
      max_tokens: maxTokens,
      thinking: { type: 'adaptive' },
      system,
      messages: [{ role: 'user', content: userText }],
    }),
  });
  if (!resp.ok) {
    let detail = '';
    try { const j = await resp.json(); detail = (j && j.error && j.error.message) || ''; } catch (_) { /* geen json */ }
    detail = aiNeutral(detail);
    throw new Error('AI-verzoek mislukt (' + resp.status + ')' + (detail ? ': ' + detail : ''));
  }
  const data = await resp.json();
  const parts = Array.isArray(data.content) ? data.content : [];
  const text = parts.filter((p) => p && p.type === 'text').map((p) => p.text).join('\n').trim();
  if (!text) throw new Error('AI gaf een leeg antwoord terug');
  return text;
}

// Claude met de webzoekfunctie (server-tool van Anthropic, draait bij Anthropic). Gebruikt voor de
// concurrentie-analyse: websites, aanbod, prijzen en reviews van concurrenten opzoeken.
// Geeft { text, sources } terug: alleen de eindtekst (na de laatste zoekactie) en de gebruikte bronnen.
// Uitzetten: MKT_ADM_WEBSEARCH=0 (dan wordt callClaude gebruikt, zonder internet).
function admWebSearchOn() { return process.env.MKT_ADM_WEBSEARCH !== '0'; }
async function callClaudeWeb(system, userText, maxTokens = 8000, maxSearches = 5) {
  const key = String(process.env.ANTHROPIC_API_KEY || '').trim();
  if (!key) throw new Error('De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render)');
  const tools = [{ type: 'web_search_20260318', name: 'web_search', max_uses: maxSearches }];
  const messages = [{ role: 'user', content: userText }];
  let container = null; let data = null;
  // pause_turn: het antwoord ongewijzigd terugsturen; de server gaat verder waar hij was. Max 5 keer.
  for (let round = 0; round < 6; round++) {
    const body = { model: CLAUDE_MODEL, max_tokens: maxTokens, thinking: { type: 'adaptive' }, system, tools, messages };
    if (container) body.container = container;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 180000);
    let resp;
    try {
      resp = await fetch(ANTHROPIC_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
    } catch (e) {
      throw new Error(e && e.name === 'AbortError' ? 'De analyse duurde te lang. Probeer het opnieuw.' : 'AI-verzoek mislukt: ' + (e && e.message ? e.message : 'netwerkfout'));
    } finally { clearTimeout(timer); }
    if (!resp.ok) {
      let detail = '';
      try { const j = await resp.json(); detail = (j && j.error && j.error.message) || ''; } catch (_) { /* geen json */ }
      detail = aiNeutral(detail);
      throw new Error('AI-verzoek mislukt (' + resp.status + ')' + (detail ? ': ' + detail : ''));
    }
    data = await resp.json();
    if (data && data.container && data.container.id) container = data.container.id; // laatste container bewaren
    if (data.stop_reason !== 'pause_turn') break;
    messages.push({ role: 'assistant', content: data.content || [] });
  }
  if (!data) throw new Error('AI gaf geen antwoord');
  if (data.stop_reason === 'pause_turn') throw new Error('De analyse kwam niet af. Probeer het opnieuw.');
  if (data.stop_reason === 'refusal') throw new Error('De AI kon deze analyse niet maken. Probeer een andere omschrijving.');
  const parts = Array.isArray(data.content) ? data.content : [];
  // Alleen de tekst na de laatste zoekactie (ervoor staat soms "ik zoek even...").
  let last = -1;
  parts.forEach((p, k) => { if (p && (p.type === 'server_tool_use' || p.type === 'web_search_tool_result')) last = k; });
  const finalParts = parts.slice(last + 1).filter((p) => p && p.type === 'text');
  const useParts = finalParts.length ? finalParts : parts.filter((p) => p && p.type === 'text');
  // Een bron splitst de tekst in losse blokken: aan elkaar plakken zonder extra regel.
  const text = useParts.map((p) => p.text || '').join('').trim();
  if (!text) throw new Error('AI gaf een leeg antwoord terug');
  const seen = new Set(); const sources = [];
  const add = (url, title) => {
    const u = String(url || '');
    if (!/^https?:\/\//i.test(u) || seen.has(u) || sources.length >= 12) return;
    seen.add(u); sources.push({ url: u, title: String(title || '').slice(0, 200) });
  };
  useParts.forEach((p) => (Array.isArray(p.citations) ? p.citations : []).forEach((c) => add(c && c.url, c && c.title)));
  return { text, sources };
}

// Haalt het eerste JSON-object uit een tekst (Claude zet er soms uitleg omheen).
function extractJson(text) {
  const s = String(text || '');
  const start = s.indexOf('{');
  const end = s.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) throw new Error('AI gaf geen bruikbaar JSON-antwoord');
  return JSON.parse(s.slice(start, end + 1));
}

// Lijst eerder aangemaakte campagnes (uit onze database).
router.get('/api/mkt/clients/:clientId/campaigns', requireMkt, async (req, res) => {
  try {
    if (!mktClientMayView(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, name, objective, daily_budget_cents, status, meta_campaign_id, link, created_at
         FROM marketing.campaigns WHERE workspace_id=$1 AND client_id=$2 ORDER BY created_at DESC`,
      [wsId, okClient]
    )).rows);
    res.json({ success: true, campaigns: rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Maak een nieuwe (gepauzeerde) campagne aan bij Meta.
router.post('/api/mkt/clients/:clientId/campaigns', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager kan campagnes aanmaken' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Campagnenaam is verplicht' });
    const objective = CAMPAIGN_OBJECTIVES[b.objective] ? b.objective : null;
    if (!objective) return res.status(400).json({ error: 'Kies een geldig campagnedoel' });
    // Koppelingen ophalen (client met terugval op workspace). Voor alleen een
    // campagne hebben we token + ad-account nodig (geen pagina of beeld).
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const adAccount = creds.adAccount;
    if (!token) return res.status(400).json({ error: 'Meta access token ontbreekt (klant en workspace)' });
    if (!adAccount) return res.status(400).json({ error: 'Ad Account ID ontbreekt (klant en workspace)' });

    // Alleen de campagne aanmaken (gepauzeerd, net als Meta). De advertentieset en
    // advertentie voeg je daarna apart toe via het campagne-overzicht.
    const campaign = await graphPost(`${adAccount}/campaigns`, {
      name, objective, status: 'PAUSED', special_ad_categories: '[]',
      is_adset_budget_sharing_enabled: 'false', access_token: token,
    });
    const row = await withWriteConnection(async (c) => (await c.query(
      `INSERT INTO marketing.campaigns
         (workspace_id, client_id, name, objective, daily_budget_cents, status, meta_campaign_id, meta_adset_id, meta_creative_id, meta_ad_id, asset_id, link, created_by)
       VALUES ($1,$2,$3,$4,$5,'PAUSED',$6,$7,$8,$9,$10,$11,$12)
       RETURNING id, name, objective, daily_budget_cents, status, meta_campaign_id, link, created_at`,
      [wsId, okClient, name, objective, null, campaign.id, null, null, null, null, null, null, req.session.mkt.accountId || null]
    )).rows[0]);
    res.json({ success: true, campaign: row });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Extra advertentieset toevoegen aan een bestaande campagne (alleen de ad set).
router.post('/api/mkt/clients/:clientId/meta-campaigns/:campaignId/adsets', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Naam van de advertentieset is verplicht' });
    const euros = Number(b.dailyBudget);
    if (!Number.isFinite(euros) || euros < 1) return res.status(400).json({ error: 'Vul een dagbudget in van minimaal 1 euro' });
    const budgetCents = Math.round(euros * 100);
    const country = String(b.country || 'NL').trim().toUpperCase().slice(0, 2);
    const ageMin = Math.min(65, Math.max(13, parseInt(b.ageMin, 10) || 18));
    const ageMax = Math.min(65, Math.max(ageMin, parseInt(b.ageMax, 10) || 65));
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const adAccount = creds.adAccount;
    if (!token) return res.status(400).json({ error: 'Meta access token ontbreekt (klant en workspace)' });
    if (!adAccount) return res.status(400).json({ error: 'Ad Account ID ontbreekt (klant en workspace)' });

    // Een nieuwe ad set moet matchen met de campagne. Betrouwbaarste manier: de
    // optimalisatie + het gepromote object (pixel + event) OVERNEMEN van een
    // bestaande ad set in dezelfde campagne. Zo volgt de nieuwe ad set precies wat
    // er al draait, ook als de campagne handmatig in Meta is gemaakt (met conversies).
    // We kiezen bij voorkeur een bestaande conversie-ad-set (met gepromote object),
    // zodat we nooit per ongeluk een eerder fout gemaakte linkklik-ad-set kopieren.
    // Lukt dat niet (geen bestaande ad set), dan vallen we terug op het campagnedoel.
    let optimizationGoal = 'LINK_CLICKS';
    let promotedObject = null;
    let billingEvent = 'IMPRESSIONS';
    let pixelWarning = false;
    let matchedExisting = false;
    try {
      const ex = await graphGet(`${req.params.campaignId}/adsets`, {
        fields: 'optimization_goal,promoted_object,billing_event', limit: '25', access_token: token,
      });
      const list = (ex && ex.data) || [];
      const pick = list.find((s) => s && s.promoted_object) || list[0];
      if (pick && pick.optimization_goal) {
        optimizationGoal = pick.optimization_goal;
        if (pick.billing_event) billingEvent = pick.billing_event;
        if (pick.promoted_object) promotedObject = JSON.stringify(pick.promoted_object);
        matchedExisting = true;
      }
    } catch (_) { /* geen bestaande ad set te lezen: val terug op het campagnedoel */ }
    if (!matchedExisting) {
      try {
        const camp = await graphGet(`${req.params.campaignId}`, { fields: 'objective', access_token: token });
        if (camp && camp.objective && CAMPAIGN_OBJECTIVES[camp.objective]) optimizationGoal = CAMPAIGN_OBJECTIVES[camp.objective];
        if (camp && (camp.objective === 'OUTCOME_LEADS' || camp.objective === 'OUTCOME_SALES')) {
          if (creds.pixelId) {
            optimizationGoal = 'OFFSITE_CONVERSIONS';
            promotedObject = JSON.stringify({ pixel_id: String(creds.pixelId), custom_event_type: 'LEAD' });
          } else {
            pixelWarning = true; // Leads/Verkoop zonder pixel en geen bestaande ad set om te matchen.
          }
        }
      } catch (_) { /* val terug op LINK_CLICKS */ }
    }

    const genders = ['all', 'men', 'women'].includes(b.genders) ? b.genders : 'all';
    const interestIds = Array.isArray(b.interests) ? b.interests.map((x) => String((x && x.id) || x)).filter(Boolean).slice(0, 25) : [];
    const audienceIds = Array.isArray(b.audiences) ? b.audiences.map((x) => String((x && x.id) || x)).filter(Boolean).slice(0, 20) : [];
    const bidStrategy = ['LOWEST_COST_WITHOUT_CAP', 'LOWEST_COST_WITH_BID_CAP'].includes(b.bidStrategy) ? b.bidStrategy : 'LOWEST_COST_WITHOUT_CAP';
    let bidCapCents = null;
    if (bidStrategy === 'LOWEST_COST_WITH_BID_CAP') {
      const cap = Number(b.bidCap);
      if (!Number.isFinite(cap) || cap < 0.5) return res.status(400).json({ error: 'Vul een biedlimiet in van minimaal 0,50 euro' });
      bidCapCents = Math.round(cap * 100);
    }
    const placement = (b.placement === 'manual') ? 'manual' : 'automatic';

    // Locatie: straal rondom een gekozen plaats, of anders het hele land.
    const geoKey = String(b.geoKey || '').trim();
    let geoRadius = parseInt(b.geoRadius, 10);
    if (!Number.isFinite(geoRadius)) geoRadius = 25;
    if (geoRadius < 17) geoRadius = 17; // Meta hanteert 17 km als minimale straal
    if (geoRadius > 80) geoRadius = 80;
    const targetingObj = { age_min: ageMin, age_max: ageMax };
    if (geoKey) targetingObj.geo_locations = { cities: [{ key: geoKey, radius: geoRadius, distance_unit: 'kilometer' }] };
    else targetingObj.geo_locations = { countries: [country] };
    if (genders === 'men') targetingObj.genders = [1];
    else if (genders === 'women') targetingObj.genders = [2];
    if (interestIds.length) targetingObj.flexible_spec = [{ interests: interestIds.map((id) => ({ id })) }];
    if (audienceIds.length) targetingObj.custom_audiences = audienceIds.map((id) => ({ id }));
    if (placement === 'manual') {
      targetingObj.publisher_platforms = ['facebook', 'instagram'];
      targetingObj.facebook_positions = ['feed'];
      targetingObj.instagram_positions = ['stream'];
    }
    const targeting = JSON.stringify(targetingObj);
    const launchStatus = (b.launch === 'active') ? 'ACTIVE' : 'PAUSED';

    // Begunstigde/betaler (DSA, verplicht voor EU): de klantnaam.
    const benRow = await withReadConnection(async (c) => (await c.query(
      'SELECT name FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]);
    const beneficiary = String((benRow && benRow.name) || name).slice(0, 100);
    const adsetParams = {
      name, campaign_id: req.params.campaignId, daily_budget: String(budgetCents),
      billing_event: billingEvent, optimization_goal: optimizationGoal,
      bid_strategy: bidStrategy, targeting, status: launchStatus,
      dsa_beneficiary: beneficiary, dsa_payor: beneficiary,
      start_time: new Date(Date.now() + 3600 * 1000).toISOString(), access_token: token,
    };
    if (promotedObject) adsetParams.promoted_object = promotedObject;
    if (bidCapCents != null) adsetParams.bid_amount = String(bidCapCents);
    // Alleen de advertentieset aanmaken; de advertentie (beeld, kop, tekst) voegt
    // de gebruiker daarna apart toe via "Advertentie toevoegen".
    const adset = await createAdSetWithAttribution(adAccount, token, adsetParams);
    res.json({ success: true, adset_id: adset.id, status: launchStatus, pixelWarning });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Targeting van een advertentieset bewerken (land, leeftijd, geslacht, interesses, naam).
router.post('/api/mkt/clients/:clientId/meta-adsets/:adsetId/targeting', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });

    const b = req.body || {};
    const country = String(b.country || 'NL').trim().toUpperCase().slice(0, 2);
    const ageMin = Math.min(65, Math.max(13, parseInt(b.ageMin, 10) || 18));
    const ageMax = Math.min(65, Math.max(ageMin, parseInt(b.ageMax, 10) || 65));
    const genders = ['all', 'men', 'women'].includes(b.genders) ? b.genders : 'all';
    const interestIds = Array.isArray(b.interests) ? b.interests.map((x) => String((x && x.id) || x)).filter(Boolean).slice(0, 25) : [];

    // Locatie: straal rondom een gekozen plaats, of anders het hele land.
    const geoKey = String(b.geoKey || '').trim();
    let geoRadius = parseInt(b.geoRadius, 10);
    if (!Number.isFinite(geoRadius)) geoRadius = 25;
    if (geoRadius < 17) geoRadius = 17; // Meta hanteert 17 km als minimale straal
    if (geoRadius > 80) geoRadius = 80;
    const targetingObj = { age_min: ageMin, age_max: ageMax };
    if (geoKey) targetingObj.geo_locations = { cities: [{ key: geoKey, radius: geoRadius, distance_unit: 'kilometer' }] };
    else targetingObj.geo_locations = { countries: [country] };
    if (genders === 'men') targetingObj.genders = [1];
    else if (genders === 'women') targetingObj.genders = [2];
    if (interestIds.length) targetingObj.flexible_spec = [{ interests: interestIds.map((id) => ({ id })) }];

    const params = { targeting: JSON.stringify(targetingObj), access_token: token };
    const nm = b.name != null ? String(b.name).trim().slice(0, 200) : '';
    if (nm) params.name = nm;
    await graphPost(`${req.params.adsetId}`, params);
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Interesses zoeken voor targeting (Meta targeting search).
router.get('/api/mkt/clients/:clientId/meta/interests', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.json({ success: true, interests: [] });
    const creds = await resolveClientMeta(wsId, okClient);
    if (!creds.token) return res.json({ success: true, interests: [], configured: false });
    const r = await graphGet('search', { type: 'adinterest', q, limit: '20', access_token: creds.token });
    const interests = (r.data || []).map((i) => ({ id: i.id, name: i.name, audience_size: i.audience_size_lower_bound || i.audience_size || null }));
    res.json({ success: true, interests });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Locatie zoeken (steden) voor targeting met een straal.
router.get('/api/mkt/clients/:clientId/meta/geo', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.json({ success: true, locations: [] });
    const creds = await resolveClientMeta(wsId, okClient);
    if (!creds.token) return res.json({ success: true, locations: [], configured: false });
    const r = await graphGet('search', { type: 'adgeolocation', location_types: JSON.stringify(['city']), q, limit: '10', access_token: creds.token });
    const locations = (r.data || []).map((l) => ({ key: l.key, name: l.name, region: l.region || null, country: l.country_name || l.country_code || null }));
    res.json({ success: true, locations });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Custom/lookalike audiences van het ad account.
router.get('/api/mkt/clients/:clientId/meta/audiences', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    if (!creds.token || !creds.adAccount) return res.json({ success: true, audiences: [], configured: false });
    const r = await graphGet(`${creds.adAccount}/customaudiences`, { fields: 'id,name,subtype', limit: '50', access_token: creds.token });
    const audiences = (r.data || []).map((a) => ({ id: a.id, name: a.name, subtype: a.subtype || null }));
    res.json({ success: true, audiences });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// AI-ADVERTENTIE-ASSISTENT - prompt in, copy + targeting-voorstel uit.
//  De marketeer levert een korte briefing; Claude stelt advertentietekst,
//  call-to-action, doel, leeftijd/geslacht en interessewoorden voor.
//  Het beeld kiest de marketeer zelf; de campagne blijft altijd PAUSED.
// =======================================================================
router.post('/api/mkt/clients/:clientId/ai/ad-suggestion', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    if (!aiConfigured()) return res.status(503).json({ error: 'De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const brief = String((req.body && req.body.prompt) || '').trim();
    if (brief.length < 5) return res.status(400).json({ error: 'Geef een korte briefing van minimaal een paar woorden' });

    const client = await withReadConnection(async (c) => (await c.query(
      'SELECT name, website, notes, brand_color FROM marketing.clients WHERE id=$1 AND workspace_id=$2',
      [okClient, wsId]
    )).rows[0]) || {};

    const system = [
      'Je bent een ervaren Nederlandse Meta-advertentiespecialist.',
      'Je schrijft advertentieteksten en stelt targeting voor op basis van een korte briefing.',
      'Schrijf altijd in het Nederlands. Gebruik NOOIT em-dashes of dubbele streepjes.',
      'Antwoord UITSLUITEND met een geldig JSON-object, zonder uitleg eromheen, met exact deze velden:',
      '{',
      '  "name": "korte campagnenaam (max 60 tekens)",',
      '  "caption": "advertentietekst, pakkend, max 500 tekens, mag emoji bevatten",',
      '  "objective": "een van OUTCOME_TRAFFIC, OUTCOME_AWARENESS, OUTCOME_ENGAGEMENT, OUTCOME_LEADS, OUTCOME_SALES",',
      '  "cta": "een van LEARN_MORE, SHOP_NOW, SIGN_UP, BOOK_TRAVEL, CONTACT_US, GET_OFFER, SUBSCRIBE",',
      '  "ageMin": getal 13 t/m 65,',
      '  "ageMax": getal 13 t/m 65,',
      '  "genders": "een van all, men, women",',
      '  "interests": ["max 5 losse interessewoorden in het Nederlands of Engels voor Meta targeting"],',
      '  "rationale": "1 tot 2 korte zinnen waarom deze keuzes passen"',
      '}',
    ].join('\n');

    const ctx = [
      'Briefing van de marketeer: ' + brief,
      'Klantnaam: ' + (client.name || 'onbekend'),
      client.website ? ('Website: ' + client.website) : '',
      client.notes ? ('Notities over de klant: ' + String(client.notes).slice(0, 500)) : '',
    ].filter(Boolean).join('\n');

    const raw = await callClaude(system, ctx, 1200);
    const j = extractJson(raw);

    // Opschonen en binnen veilige grenzen houden.
    const objective = CAMPAIGN_OBJECTIVES[j.objective] ? j.objective : 'OUTCOME_TRAFFIC';
    const cta = CTA_TYPES.includes(j.cta) ? j.cta : 'LEARN_MORE';
    const genders = ['all', 'men', 'women'].includes(j.genders) ? j.genders : 'all';
    let ageMin = Math.min(65, Math.max(13, parseInt(j.ageMin, 10) || 18));
    let ageMax = Math.min(65, Math.max(ageMin, parseInt(j.ageMax, 10) || 65));
    const interestWords = Array.isArray(j.interests)
      ? j.interests.map((x) => String(x || '').trim()).filter(Boolean).slice(0, 5)
      : [];

    // Interessewoorden best-effort omzetten naar echte Meta-interesses.
    let resolvedInterests = [];
    try {
      const creds = await resolveClientMeta(wsId, okClient);
      if (creds.token && interestWords.length) {
        for (const w of interestWords) {
          if (w.length < 2) continue;
          try {
            const r = await graphGet('search', { type: 'adinterest', q: w, limit: '1', access_token: creds.token });
            const hit = (r.data || [])[0];
            if (hit && hit.id && !resolvedInterests.some((i) => i.id === hit.id)) {
              resolvedInterests.push({ id: hit.id, name: hit.name });
            }
          } catch (_) { /* dit woord overslaan */ }
        }
      }
    } catch (_) { /* geen koppeling: alleen woorden teruggeven */ }

    res.json({
      success: true,
      suggestion: {
        name: String(j.name || '').slice(0, 60),
        caption: String(j.caption || '').slice(0, 500),
        objective, cta, ageMin, ageMax, genders,
        interestWords,
        interests: resolvedInterests,
        rationale: String(j.rationale || '').slice(0, 400),
      },
    });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// AI-TEKSTEN VOOR ORGANISCHE POSTS - dezelfde AI als bij advertenties, maar met
// het klantprofiel en (best-effort) de best scorende eigen Instagram-posts als
// context. Geeft 3 varianten met zoekwoorden en hashtags terug. Alleen voor het team.
// =======================================================================
function aiCleanText(v, max) {
  // Geen em-dashes of dubbele streepjes in de teksten (huisregel).
  return String(v == null ? '' : v).replace(/\u2014|\u2013|--/g, ', ').replace(/ ,/g, ',').slice(0, max);
}
router.post('/api/mkt/clients/:clientId/ai/post-captions', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten' });
    if (!aiConfigured()) return res.status(503).json({ error: 'AI is nog niet ingesteld. Vraag de beheerder om de AI-sleutel in te stellen.' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const b = req.body || {};
    const brief = String(b.prompt || '').trim().slice(0, 1500);
    if (brief.length < 5) return res.status(400).json({ error: 'Beschrijf kort waar de post over gaat (minimaal een paar woorden).' });
    const TYPES = { bericht: 'een gewone Instagram-post met beeld', reel: 'een Reel (korte video)', story: 'een story (korte tekst, geen hashtags nodig)', carrousel: 'een carrousel (meerdere beelden)' };
    const pType = TYPES[b.post_type] ? b.post_type : 'bericht';
    const current = String(b.current_text || '').trim().slice(0, 2200);

    // Klantprofiel (de extra velden alleen als migratie 023 er is).
    const hasProfile = await clientProfileAvailable();
    const client = await withReadConnection(async (c) => (await c.query(
      `SELECT name, website, notes${hasProfile ? ', branche, audience, goals' : ''} FROM marketing.clients WHERE id=$1 AND workspace_id=$2`,
      [okClient, wsId]
    )).rows[0]) || {};

    // Best scorende recente posts van deze klant (best-effort, mag ontbreken).
    let topPosts = [];
    try {
      const creds = await resolveClientMeta(wsId, okClient);
      const r = await pickIgRoute(creds);
      if (r && r.tok && r.uid) {
        const m = await r.get(`${r.uid}/media`, { fields: 'caption,media_type,like_count,comments_count', limit: '25', access_token: r.tok });
        topPosts = (m.data || [])
          .map((x) => ({ caption: String(x.caption || '').slice(0, 300), type: x.media_type, score: (Number(x.like_count) || 0) + 2 * (Number(x.comments_count) || 0) }))
          .filter((x) => x.caption)
          .sort((a, c) => c.score - a.score)
          .slice(0, 5);
      }
    } catch (_) { /* geen koppeling of geen cijfers: zonder voorbeelden verder */ }

    const system = [
      'Je bent een ervaren Nederlandse social-media-copywriter voor organische Instagram-posts.',
      'Schrijf altijd in het Nederlands. Gebruik NOOIT em-dashes of dubbele streepjes.',
      'Regels voor goede organische teksten:',
      '- De eerste zin is een sterke haak die nieuwsgierig maakt (die zie je voor "meer").',
      '- Verwerk 2 tot 4 zoekwoorden waarop de doelgroep zoekt, natuurlijk in de tekst (Instagram-zoeken leest de tekst).',
      '- Schrijf voor de doelgroep van de klant, in de toon van de voorbeelden als die er zijn.',
      '- Sluit af met een duidelijke oproep (reageren, opslaan, delen, link in bio of contact).',
      '- 3 tot 6 relevante hashtags, mix van breed en niche; geen spam.',
      '- Geen beloftes of claims die niet in de briefing staan.',
      'Antwoord UITSLUITEND met een geldig JSON-object, zonder uitleg eromheen, met exact deze velden:',
      '{',
      '  "variants": [ { "text": "de posttekst zonder hashtags, max 1500 tekens, mag emoji bevatten", "hashtags": ["#voorbeeld"] } ],',
      '  "keywords": ["de gebruikte zoekwoorden"],',
      '  "tip": "1 korte zin met een tip voor het beeld of het tijdstip"',
      '}',
      'Geef precies 3 varianten die duidelijk van elkaar verschillen (bijv. vraag, verhaal, tips).',
    ].join('\n');
    const goals = Array.isArray(client.goals) ? client.goals.join(', ') : (client.goals || '');
    const ctx = [
      'Briefing: ' + brief,
      'Soort post: ' + TYPES[pType],
      'Klant: ' + (client.name || 'onbekend'),
      client.branche ? ('Branche: ' + client.branche) : '',
      client.audience ? ('Doelgroep: ' + String(client.audience).slice(0, 1000)) : '',
      goals ? ('Doelen: ' + String(goals).slice(0, 300)) : '',
      client.website ? ('Website: ' + client.website) : '',
      client.notes ? ('Notities over de klant: ' + String(client.notes).slice(0, 500)) : '',
      current ? ('Huidige concepttekst (mag als basis dienen): ' + current) : '',
      topPosts.length ? ('Best scorende eigen posts van deze klant (leer van toon en onderwerp, niet kopieren):\n' + topPosts.map((x, i) => (i + 1) + '. [' + x.type + ', score ' + x.score + '] ' + x.caption).join('\n')) : '',
    ].filter(Boolean).join('\n');

    const raw = await callClaude(system, ctx, 2500);
    const j = extractJson(raw);
    const variants = (Array.isArray(j.variants) ? j.variants : []).slice(0, 5).map((v) => ({
      text: aiCleanText(v && v.text, 2000).trim(),
      hashtags: (Array.isArray(v && v.hashtags) ? v.hashtags : [])
        .map((h) => String(h || '').trim().replace(/\s+/g, '')).filter(Boolean)
        .map((h) => (h.startsWith('#') ? h : '#' + h)).slice(0, 10),
    })).filter((v) => v.text);
    if (!variants.length) return res.status(502).json({ error: 'De AI gaf geen bruikbare tekst terug. Probeer het nog eens.' });
    res.json({
      success: true,
      variants,
      keywords: (Array.isArray(j.keywords) ? j.keywords : []).map((k) => aiCleanText(k, 60)).filter(Boolean).slice(0, 8),
      tip: aiCleanText(j.tip, 300),
      used_top_posts: topPosts.length,
    });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// AI-ANALYSE - leest de advertentie- en accountcijfers en geeft een
// verslag in gewone taal terug (wat gaat goed, wat kan beter, tips).
// =======================================================================
router.post('/api/mkt/clients/:clientId/ai/analysis', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!aiConfigured()) return res.status(503).json({ error: 'De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const client = await withReadConnection(async (c) => (await c.query(
      'SELECT name FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]) || {};

    const creds = await resolveClientMeta(wsId, okClient);
    if (!creds.token) return res.status(400).json({ error: 'Geen Meta-koppeling voor deze klant. Analyse is niet mogelijk.' });

    // Cijfers ophalen (zelfde bronnen als de rapportage).
    const figures = { account: null, ads: null, topPosts: [] };
    if (creds.igUserId) {
      try {
        const a = await graphGet(`${creds.igUserId}`, { fields: 'username,followers_count,media_count', access_token: creds.token });
        figures.account = { username: a.username || null, followers: a.followers_count ?? null, media: a.media_count ?? null };
      } catch (_) { /* overslaan */ }
      try {
        const m = await graphGet(`${creds.igUserId}/media`, {
          fields: 'caption,media_type,like_count,comments_count', limit: '10', access_token: creds.token,
        });
        const posts = (m.data || []).map((p) => ({
          caption: (p.caption || '').slice(0, 80), type: p.media_type, likes: p.like_count ?? 0, comments: p.comments_count ?? 0,
        }));
        posts.sort((x, y) => (y.likes + y.comments) - (x.likes + x.comments));
        figures.topPosts = posts.slice(0, 5);
      } catch (_) { /* overslaan */ }
    }
    if (creds.adAccount) {
      // Alleen de campagnes die aan DEZE klant gekoppeld zijn meenemen, zodat
      // cijfers van andere klanten op hetzelfde ad-account niet meelekken.
      let campIds = [];
      try {
        campIds = await withReadConnection(async (c) => (await c.query(
          `SELECT meta_campaign_id FROM marketing.campaign_links
             WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL
           UNION
           SELECT meta_campaign_id FROM marketing.campaigns
             WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL`,
          [wsId, okClient]
        )).rows.map((r) => r.meta_campaign_id).filter(Boolean));
      } catch (_) { campIds = []; }

      if (campIds.length) {
        try {
          const ins = await graphGetAll(`${creds.adAccount}/insights`, {
            level: 'campaign',
            fields: 'spend,impressions,reach,clicks,ctr,cpc,cpm',
            date_preset: 'last_30d',
            filtering: JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]),
            access_token: creds.token,
          });
          const rows = ins.data || [];
          if (rows.length) {
            let spend = 0; let impressions = 0; let reach = 0; let clicks = 0;
            for (const r of rows) {
              spend += parseFloat(r.spend || 0) || 0;
              impressions += parseInt(r.impressions || 0, 10) || 0;
              reach += parseInt(r.reach || 0, 10) || 0;
              clicks += parseInt(r.clicks || 0, 10) || 0;
            }
            figures.ads = {
              spend: spend.toFixed(2), impressions, reach, clicks,
              ctr: impressions ? (clicks / impressions * 100).toFixed(2) : '0.00',
              cpc: clicks ? (spend / clicks).toFixed(2) : '0.00',
              cpm: impressions ? (spend / impressions * 1000).toFixed(2) : '0.00',
              campagnes: rows.length,
            };
          } else {
            figures.ads = { empty: true };
          }
        } catch (_) { /* overslaan */ }
      } else {
        figures.adsNote = 'Geen campagnes gekoppeld aan deze klant; advertentiecijfers zijn overgeslagen.';
      }
    }

    const hasData = figures.account || (figures.ads && !figures.ads.empty) || figures.topPosts.length;
    if (!hasData) return res.status(400).json({ error: 'Geen cijfers beschikbaar om te analyseren' });

    const system = [
      'Je bent een ervaren Nederlandse Meta-specialist die cijfers uitlegt aan een klant zonder marketingkennis.',
      'Schrijf in het Nederlands, in gewone taal, kort en concreet. Gebruik NOOIT em-dashes of dubbele streepjes.',
      'Er zijn twee losse onderdelen die je STRIKT gescheiden houdt en nooit door elkaar haalt:',
      '1. Organisch: het Instagram-account, de volgers en de gewone posts (het veld topPosts en account). Dit zijn GEEN advertenties.',
      '2. Advertenties: betaalde Meta-campagnes (het veld ads). Bespreek dit ALLEEN als er echte advertentiecijfers in ads staan. Staat er een adsNote of ontbreekt ads, dan lopen er GEEN campagnes: zeg dat in een zin en geef geen advertentie-analyse en geen advertentie-tips.',
      'Gebruik precies deze kopjes (gewone tekst, geen JSON):',
      'Samenvatting: 2 tot 3 zinnen over hoe het ervoor staat.',
      'Organische posts: wat gaat goed en wat kan beter, alleen op basis van de posts en volgers.',
      'Advertenties: alleen als er advertentiecijfers zijn; anders precies 1 zin dat er nog geen campagnes lopen.',
      'Concrete tips: 2 tot 4 acties, en zeg per tip duidelijk of het over organische posts of over advertenties gaat.',
      'Baseer alles alleen op de aangeleverde cijfers. Verzin geen getallen.',
    ].join('\n');

    const userText = 'Klant: ' + (client.name || 'onbekend') + '\n'
      + 'Cijfers laatste 30 dagen (Meta):\n' + JSON.stringify(figures, null, 2);

    const report = await callClaude(system, userText, 1600);
    res.json({ success: true, report, figures });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// AI-KPI-ANALYSE - toetst de reeds berekende campagnecijfers ("Campagne
// data algemeen") aan de DHC-normering v2.0 en geeft een kort, concreet
// advies: eindoordeel, funnel-bottleneck, observaties en verbeteracties.
// De cijfers komen uit de body (exact wat de workspace toont), er wordt
// dus geen extra Meta-call gedaan.
// =======================================================================
router.post('/api/mkt/clients/:clientId/ai/kpi-analysis', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req) && !mktClientMayView(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!aiConfigured()) return res.status(503).json({ error: 'De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!clientAiGuard(req, res, okClient)) return; // klant-login: max 5 analyses per dag

    const ads = (req.body && typeof req.body.ads === 'object' && req.body.ads) ? req.body.ads : null;
    if (!ads || ads.empty || ads.impressions == null) {
      return res.status(400).json({ error: 'Geen campagnecijfers om te analyseren' });
    }
    const period = String((req.body && req.body.period) || 'laatste 30 dagen').slice(0, 60);

    const client = await withReadConnection(async (c) => (await c.query(
      'SELECT name FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]) || {};

    const system = [
      'Je bent een ervaren Nederlandse Meta-marketingspecialist bij Dynamic Health Consultancy (DHC).',
      'Je beoordeelt de cijfers van EEN betaalde Meta-leadcampagne (lokale fysio/leefstijl) volgens de vaste DHC-normering v2.0.',
      'Schrijf in het Nederlands, kort en concreet. Gebruik NOOIT em-dashes of dubbele streepjes.',
      'Baseer je uitsluitend op de aangeleverde cijfers. Verzin nooit getallen.',
      '',
      'DHC-normering v2.0 (per KPI):',
      '- Cost per Lead (CPL): PRIMAIRE resultaat-KPI. Doel < EUR 20. Beoordeel ALTIJD eerst CPL en het aantal leads.',
      '- Betrouwbaarheid op leadvolume: 0 tot 1 lead = geen harde conclusies (alleen signaleren); 2 = voorzichtig; 3 tot 4 = indicatief; 5 tot 9 = bruikbaar; 10 of meer = sterker onderbouwd.',
      '- CPM: < EUR 15 is norm, EUR 10 tot 13 is sterk.',
      '- Frequentie: DIAGNOSTISCH, geen afkeurgrens. < 2,5 normaal; 2,5 tot 3,5 monitoren; 3,5 tot 5 verhoogd (creative fatigue checken); > 5 alleen ingrijpen als CTR daalt en CPC/CPL stijgen. Keur een campagne NOOIT af op frequentie alleen.',
      '- Unieke CTR: >= 2% is norm, >= 3% is sterk. (CTR alle staat er ook bij als context; beoordeel op unieke CTR.)',
      '- CPC link: functioneel tot EUR 0,65, streefwaarde < EUR 0,50.',
      '- Klik naar landingspagina: >= 60% norm, >= 70% goed.',
      '- Landingspagina naar lead: >= 3% functioneel, >= 5% ambitie.',
      '',
      'Beslisregels om de bottleneck te bepalen:',
      '- CPL < EUR 20: eindresultaat binnen doel, niet onnodig ingrijpen.',
      '- Unieke CTR < 2%: advertentie/boodschap spreekt onvoldoende aan (creative, hook, propositie, doelgroep, CTA).',
      '- Unieke CTR goed maar CPC > EUR 0,65: verkeer is duur (veiling, doelgroep, plaatsingen, creative).',
      '- Unieke CTR goed + klik naar LP goed + LP naar lead < 3%: verlies zit NA de klik (landingspagina, aanbod, formulier, vertrouwen, CTA).',
      '- Klik naar LP < 60%: technische overgang (laadsnelheid, mobiel, link, tracking).',
      '- LP naar lead >= 5% maar CPL hoog: pagina converteert sterk maar verkeer is te duur (CPM, CPC, targeting).',
      '',
      'KERNREGEL: beoordeel eerst het commerciele resultaat (CPL en volume), bepaal daarna waar in de funnel winst of verlies ontstaat, en optimaliseer de bottleneck, niet de KPI die toevallig het meest rood kleurt.',
      '',
      'Verdiepingslenzen per bottleneck (gebruik de lens die bij de gevonden bottleneck hoort om de acties concreet te maken):',
      '- Advertentie (lage unieke CTR): kijk naar de creative zoals een ervaren ads-specialist. Loop langs beeld en scroll-stop (stopt het de duim?), de invalshoek (pijn, verlangen, vijand, bewijs, mechanisme, herkenning of status), de tekst op beeld als patroononderbreker, native-gevoel (content wint van een gladde advertentie), het aanbod en de call to action. Een hook moet in de eerste woorden duidelijk maken voor wie dit is en er moet iets op het spel staan; een vlakke constatering is geen hook. Geef acties als concrete ingrepen, nooit "overweeg om".',
      '- Verkeer (unieke CTR goed maar CPC te hoog): denk aan veiling, doelgroepbreedte, plaatsingen en of de creative het juiste publiek aantrekt in plaats van goedkope maar koude klikken.',
      '- Landingspagina (klik naar LP goed maar LP naar lead laag): keur de pagina met de CRO-bril. Toets message match met de advertentie (zelfde belofte, woorden en beeld), de waardepropositie boven de vouw, helderheid, frictie in het formulier (velden schrappen), twijfel wegnemen met bewijs op het beslismoment, en afleiding verminderen. Noem de belangrijkste tekst- of knopfix concreet.',
      '- Landingspagina (klik naar LP < 60%): dit is technisch, kijk naar laadsnelheid, mobiel, de link en tracking, niet naar de copy.',
      'Noem de merknaam of de skillherkomst niet in de output; gebruik de lenzen alleen als denkwijze. Verzin nooit beeld of copy die je niet kent; blijf bij wat de cijfers aangeven.',
      '',
      'Antwoord UITSLUITEND met een geldig JSON-object, zonder tekst eromheen, met exact deze velden:',
      '{',
      '  "eindoordeel": "1 korte zin over hoe de campagne er commercieel voor staat (CPL + leadvolume + betrouwbaarheid)",',
      '  "status": "een van: sterk, goed, aandacht, zwak",',
      '  "bottleneck": "een van: Bereik, Advertentie, Verkeer, Landingspagina, Leadopvolging, Geen",',
      '  "analyse": ["2 tot 4 observaties, elk 1 korte zin, per relevante KPI wat opvalt en waarom"],',
      '  "acties": ["2 tot 4 concrete verbeteracties, meest impactvolle eerst; sla frequentie over tenzij die echt problematisch is"]',
      '}',
    ].join('\n');

    const userText = 'Klant: ' + (client.name || 'onbekend') + '\n'
      + 'Periode: ' + period + '\n'
      + 'Campagnecijfers (som over de gekoppelde campagnes van deze klant):\n'
      + JSON.stringify(ads, null, 2);

    const raw = await callClaude(system, userText, 1200);
    let j;
    try { j = extractJson(raw); } catch (_) { j = null; }
    if (!j) return res.json({ success: true, analysis: { eindoordeel: raw.slice(0, 600), status: '', bottleneck: '', analyse: [], acties: [] } });

    const allowStatus = ['sterk', 'goed', 'aandacht', 'zwak'];
    const allowBottleneck = ['Bereik', 'Advertentie', 'Verkeer', 'Landingspagina', 'Leadopvolging', 'Geen'];
    const cleanList = (v) => (Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean).slice(0, 4) : []);
    res.json({
      success: true,
      analysis: {
        eindoordeel: String(j.eindoordeel || '').slice(0, 400),
        status: allowStatus.includes(j.status) ? j.status : '',
        bottleneck: allowBottleneck.includes(j.bottleneck) ? j.bottleneck : '',
        analyse: cleanList(j.analyse),
        acties: cleanList(j.acties),
      },
    });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// AI-ANALYSE ORGANISCH en DOELGROEP. De cijfers komen uit de body (exact wat de
// rapportage toont). KPI-waarden en oordelen (goed/gemiddeld/zwak) rekent de code
// uit volgens de KPI-normen van de werkplek; Claude schrijft alleen uitleg en acties
// en kan dus geen cijfers of oordelen verzinnen.
// =======================================================================
const aiNum = (v) => (v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null);
const aiRound1 = (v) => Math.round(v * 10) / 10;
const aiStatus3 = (v, goed, zwak) => (v == null ? null : (v >= goed ? 'goed' : (v < zwak ? 'zwak' : 'gemiddeld')));
const aiPctStr = (v) => (v > 0 ? '+' : '') + String(v).replace('.', ',') + '%';

// Naam, branche, doelen en gewenste doelgroep van de klant (velden uit migratie 023).
async function clientProfileForAi(clientId, wsId) {
  const base = await withReadConnection(async (c) => (await c.query(
    'SELECT name FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [clientId, wsId]
  )).rows[0]) || {};
  const out = { name: base.name || null, branche: null, goals: [], audience: null };
  if (await clientProfileAvailable()) {
    try {
      const p = await withReadConnection(async (c) => (await c.query(
        'SELECT branche, goals, audience FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [clientId, wsId]
      )).rows[0]) || {};
      out.branche = p.branche || null;
      out.goals = Array.isArray(p.goals) ? p.goals : [];
      out.audience = p.audience || null;
    } catch (_) { /* zonder profiel verder */ }
  }
  return out;
}
// Zelfde route-keuze als de rapportage (Facebook, of Instagram-login als terugval).
async function aiIgRoute(creds) {
  return pickIgRoute(creds);
}
// Zelfde meetvenster als de rapportage (datums in de accounttijdzone).
function aiReportWindow(since, until) {
  const tz = process.env.MKT_REPORT_TZ || 'Europe/Amsterdam';
  const ok = (v) => /^\d{4}-\d{2}-\d{2}$/.test(String(v || ''));
  const off = (ms) => { const d = new Date(ms); return new Date(d.toLocaleString('en-US', { timeZone: tz })).getTime() - new Date(d.toLocaleString('en-US', { timeZone: 'UTC' })).getTime(); };
  const lu = (s, end) => { const n = new Date(s + (end ? 'T23:59:59Z' : 'T00:00:00Z')).getTime(); return Math.floor((n - off(n)) / 1000); };
  const U = ok(until) ? lu(until, true) : Math.floor(Date.now() / 1000);
  const S = ok(since) ? lu(since, false) : (U - 30 * 24 * 3600);
  return { S, U };
}
// Som van een total_value-metric over een venster, in stukken van max 30 dagen.
async function aiSumTotal(route, metric, S, U) {
  let total = null;
  for (let s = S; s <= U; s += 30 * 24 * 3600) {
    const u = Math.min(s + 30 * 24 * 3600 - 1, U);
    try {
      const r = await route.get(`${route.uid}/insights`, { metric, metric_type: 'total_value', period: 'day', since: String(s), until: String(u), access_token: route.tok });
      const t = (((r.data || [])[0] || {}).total_value) || {};
      if (t.value != null) total = (total || 0) + Number(t.value);
    } catch (_) { /* dit stuk overslaan */ }
  }
  return total;
}

router.post('/api/mkt/clients/:clientId/ai/organic-analysis', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req) && !mktClientMayView(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!aiConfigured()) return res.status(503).json({ error: 'De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!clientAiGuard(req, res, okClient)) return; // klant-login: max 5 analyses per dag
    const b = req.body || {};
    const f = (b.figures && typeof b.figures === 'object') ? b.figures : null;
    if (!f) return res.status(400).json({ error: 'Geen cijfers om te analyseren' });
    const period = String(b.period || 'gekozen periode').slice(0, 60);
    const { kpis: cfg } = await loadOrganicKpis(wsId);
    const profile = await clientProfileForAi(okClient, wsId);

    // Likes, opmerkingen, opgeslagen en gedeeld staan niet op het scherm: ophalen voor
    // deze periode en de vorige (zelfde lengte, zelfde methode als de rapportage).
    const LMAP = { likes: 'likes', opmerkingen: 'comments', opgeslagen: 'saves', gedeeld: 'shares' };
    const fetched = {};
    const want = Object.keys(LMAP).filter((k) => cfg.trend_kpis[k]);
    if (want.length) {
      const route = await aiIgRoute(await resolveClientMeta(wsId, okClient));
      if (route.uid && route.tok) {
        const { S, U } = aiReportWindow(b.since, b.until);
        const len = U - S;
        for (const k of want) fetched[k] = { cur: await aiSumTotal(route, LMAP[k], S, U), prev: await aiSumTotal(route, LMAP[k], S - len, S) };
      }
    }

    // KPI-tabel: waarde, norm en oordeel worden hier deterministisch bepaald.
    const rows = [];
    const ER = cfg.engagement_rate; const NV = cfg.niet_volgers; const T = cfg.trend;
    if (ER.enabled) {
      const e = f.engagement || {}; const v = aiNum(e.avg);
      if (v != null) rows.push({ key: 'engagement_rate', naam: 'Engagement rate (gemiddeld per post)', waarde: v, eenheid: '%', status: aiStatus3(v, ER.goed, ER.zwak), norm: 'goed vanaf ' + ER.goed + '%, zwak onder ' + ER.zwak + '%', basis: aiNum(e.count) != null ? (aiNum(e.count) + ' posts') : null });
    }
    if (NV.enabled) {
      const vs = f.views_split || {}; const a = aiNum(vs.follower); const n = aiNum(vs.non_follower);
      if (a != null && n != null && (a + n) > 0) {
        const v = aiRound1(n / (a + n) * 100);
        rows.push({ key: 'niet_volgers', naam: 'Aandeel weergaven van niet-volgers', waarde: v, eenheid: '%', status: aiStatus3(v, NV.goed, NV.zwak), norm: 'goed vanaf ' + NV.goed + '%, zwak onder ' + NV.zwak + '%' });
      }
    }
    const trendNorm = 'goed vanaf ' + aiPctStr(T.goed) + ', zwak onder ' + aiPctStr(T.zwak) + ' t.o.v. vorige periode';
    const addTrend = (key, naam, cur, prev) => {
      if (cur == null) return;
      if (prev == null || prev === 0) { rows.push({ key, naam, waarde: cur, vorige: prev, verandering: null, status: null, norm: 'geen vergelijking met de vorige periode beschikbaar' }); return; }
      const pct = aiRound1((cur - prev) / prev * 100);
      rows.push({ key, naam, waarde: cur, vorige: prev, verandering: pct, status: aiStatus3(pct, T.goed, T.zwak), norm: trendNorm });
    };
    if (cfg.trend_kpis.weergaven) addTrend('weergaven', 'Weergaven', aiNum(f.views), aiNum(f.views_prev));
    const NAMES = { likes: 'Vind-ik-leuks', opmerkingen: 'Opmerkingen', opgeslagen: 'Opgeslagen', gedeeld: 'Gedeeld' };
    want.forEach((k) => { if (fetched[k]) addTrend(k, NAMES[k], fetched[k].cur, fetched[k].prev); });
    if (!rows.length) return res.status(400).json({ error: 'Geen KPI-cijfers beschikbaar om te analyseren' });

    // Context (alleen opgeschoonde velden uit de body).
    const post = (p) => (p && typeof p === 'object') ? {
      tekst: String(p.caption || '').slice(0, 120), type: String(p.media_type || p.type || '').slice(0, 20),
      engagement: aiNum(p.engagement), weergaven: aiNum(p.views), likes: aiNum(p.likes), opmerkingen: aiNum(p.comments), opgeslagen: aiNum(p.saved), gedeeld: aiNum(p.shares),
    } : null;
    const typeList = (arr) => (Array.isArray(arr) ? arr.slice(0, 6).map((x) => ({ type: String((x && x.label) || '').slice(0, 20), waarde: aiNum(x && x.value) })) : []);
    const ctx = {
      volgers: aiNum(f.followers), netto_volgers: aiNum(f.follower_net),
      profielbezoeken: aiNum(f.profile_views), profielbezoeken_vorige_periode: aiNum(f.profile_views_prev),
      klikken_op_links: aiNum(f.website_clicks),
      weergaven_per_contenttype: typeList(f.views_by_type), interacties_per_contenttype: typeList(f.interactions_by_type),
      best_presterende_post: post(f.best_post), minst_presterende_post: post(f.worst_post),
    };

    const system = [
      'Je bent een ervaren Nederlandse social-media-specialist. Je legt de ORGANISCHE Instagram-resultaten van een klant uit aan het marketingbureau dat de klant begeleidt.',
      'Schrijf in het Nederlands, kort en concreet. Gebruik NOOIT em-dashes of dubbele streepjes.',
      'Het gaat ALLEEN over organische posts, reels en verhalen. Bespreek nooit advertenties of campagnes.',
      'De KPI-tabel bevat vaste oordelen (goed, gemiddeld, zwak) volgens de normen van het bureau. Neem die oordelen letterlijk over, verander ze nooit en verzin geen andere normen.',
      'Gebruik alleen de aangeleverde cijfers. Verzin nooit getallen.',
      'Weeg de KPI\'s naar de doelen van de klant: bij "bereik" wegen weergaven en het aandeel niet-volgers het zwaarst; bij "interactie" de engagement rate, opmerkingen, opgeslagen en gedeeld; bij "aanvragen" of "websitebezoekers" de profielbezoeken, klikken op links en engagement. Zonder doelen: evenwichtig.',
      'Gebruik de contenttypes en de best en minst presterende post als onderbouwing voor de acties.',
      'Antwoord UITSLUITEND met een geldig JSON-object, zonder tekst eromheen, met exact deze velden:',
      '{',
      '  "eindoordeel": "1 tot 2 zinnen over hoe het organisch ervoor staat, met nadruk op de doelen van de klant",',
      '  "status": "een van: goed, gemiddeld, zwak",',
      '  "analyse": ["2 tot 4 observaties, elk 1 korte zin, over de belangrijkste KPI\'s"],',
      '  "acties": ["2 tot 4 concrete acties voor de contentstrategie, meest impactvolle eerst"]',
      '}',
    ].join('\n');
    const userText = 'Klant: ' + (profile.name || 'onbekend') + '\n'
      + 'Branche: ' + (profile.branche || 'niet ingevuld') + '\n'
      + 'Doelen: ' + (profile.goals.length ? profile.goals.join(', ') : 'niet ingevuld') + '\n'
      + 'Periode: ' + period + '\n'
      + 'KPI-tabel (oordelen staan vast):\n' + JSON.stringify(rows, null, 2) + '\n'
      + 'Overige cijfers uit de rapportage:\n' + JSON.stringify(ctx, null, 2);

    const raw = await callClaude(system, userText, 1200);
    let j; try { j = extractJson(raw); } catch (_) { j = null; }
    const cleanList = (v) => (Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean).slice(0, 4) : []);
    const analysis = j ? {
      eindoordeel: String(j.eindoordeel || '').slice(0, 500),
      status: ['goed', 'gemiddeld', 'zwak'].includes(j.status) ? j.status : '',
      analyse: cleanList(j.analyse), acties: cleanList(j.acties),
    } : { eindoordeel: String(raw || '').slice(0, 600), status: '', analyse: [], acties: [] };
    res.json({ success: true, analysis, kpis: rows, goals: profile.goals });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

router.post('/api/mkt/clients/:clientId/ai/audience-analysis', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req) && !mktClientMayView(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    if (!aiConfigured()) return res.status(503).json({ error: 'De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    if (!clientAiGuard(req, res, okClient)) return; // klant-login: max 5 analyses per dag
    const f = (req.body && typeof req.body.figures === 'object' && req.body.figures) ? req.body.figures : null;
    if (!f) return res.status(400).json({ error: 'Geen doelgroepcijfers om te analyseren' });
    const profile = await clientProfileForAi(okClient, wsId);

    const cleanArr = (arr) => (Array.isArray(arr) ? arr.map((x) => ({ label: String((x && x.label) || '?').slice(0, 40), value: aiNum(x && x.value) || 0 })).filter((x) => x.value > 0) : []);
    const toPct = (arr) => { const t = arr.reduce((s, x) => s + x.value, 0); return t ? arr.map((x) => ({ label: x.label, procent: aiRound1(x.value / t * 100) })) : []; };
    const leeftijd = toPct(cleanArr(f.age));
    const GN = { F: 'vrouw', M: 'man' };
    const geslacht = toPct(cleanArr(f.gender).filter((x) => x.label === 'F' || x.label === 'M')).map((x) => ({ label: GN[x.label], procent: x.procent }));
    const plaatsen = cleanArr(f.city).slice(0, 5).map((x) => ({ plaats: x.label, volgers: x.value }));
    const landen = cleanArr(f.country).slice(0, 5).map((x) => ({ land: x.label, volgers: x.value }));
    const vs = f.views_split || {}; const vf = aiNum(vs.follower); const vn = aiNum(vs.non_follower);
    const nietVolgersPct = (vf != null && vn != null && (vf + vn) > 0) ? aiRound1(vn / (vf + vn) * 100) : null;

    // Beste postmomenten per weekdag: het drukste aaneengesloten blok van 3 uur.
    const DAYS = ['zondag', 'maandag', 'dinsdag', 'woensdag', 'donderdag', 'vrijdag', 'zaterdag'];
    const momenten = [];
    const byDay = (f.active_by_day && typeof f.active_by_day === 'object') ? f.active_by_day : {};
    for (let wd = 0; wd < 7; wd += 1) {
      const arr = Array.isArray(byDay[wd]) ? byDay[wd] : [];
      const h = {}; arr.forEach((x) => { const hh = aiNum(x && x.hour); if (hh != null && hh >= 0 && hh <= 23) h[hh] = aiNum(x.value) || 0; });
      if (!Object.keys(h).length) continue;
      let best = null; let bestSum = -1;
      for (let s = 0; s <= 21; s += 1) { const sum = (h[s] || 0) + (h[s + 1] || 0) + (h[s + 2] || 0); if (sum > bestSum) { bestSum = sum; best = s; } }
      momenten.push({ dag: DAYS[wd], van: best, tot: best + 3, gemiddeld_online: Math.round(bestSum / 3) });
    }
    momenten.sort((a, b) => b.gemiddeld_online - a.gemiddeld_online);
    const feiten = { leeftijd, geslacht, plaatsen, landen, volgers: aiNum(f.followers), netto_volgers: aiNum(f.follower_net), aandeel_weergaven_niet_volgers: nietVolgersPct, beste_postmomenten: momenten.slice(0, 7) };
    if (!leeftijd.length && !geslacht.length && !plaatsen.length && !landen.length) return res.status(400).json({ error: 'Geen doelgroepcijfers beschikbaar (Meta geeft die pas vanaf ongeveer 100 volgers).' });

    const system = [
      'Je bent een ervaren Nederlandse social-media-strateeg. Je analyseert de WERKELIJKE Instagram-doelgroep van een klant en vergelijkt die met de GEWENSTE doelgroep, voor het marketingbureau dat de klant begeleidt.',
      'Schrijf in het Nederlands, kort en concreet. Gebruik NOOIT em-dashes of dubbele streepjes.',
      'Gebruik alleen de aangeleverde cijfers en neem percentages exact over. Verzin nooit getallen. Bij plaatsen en landen staan aantallen volgers, geen percentages: noem daar geen percentages.',
      'Is er geen gewenste doelgroep ingevuld, zeg dat dan in de vergelijking in 1 zin (vul de gewenste doelgroep in bij de klantgegevens) en geef je advies alleen op basis van de werkelijke doelgroep, de branche en de doelen.',
      'Gebruik de beste postmomenten (tijden zijn Nederlandse tijd) in je acties.',
      'Antwoord UITSLUITEND met een geldig JSON-object, zonder tekst eromheen, met exact deze velden:',
      '{',
      '  "samenvatting": "1 tot 2 zinnen over wie de doelgroep werkelijk is",',
      '  "wie": ["2 tot 4 opvallende feiten over leeftijd, geslacht en locatie"],',
      '  "vergelijking": ["1 tot 4 overeenkomsten of verschillen met de gewenste doelgroep"],',
      '  "acties": ["2 tot 4 concrete aandachtspunten voor de contentstrategie, inclusief wanneer posten"]',
      '}',
    ].join('\n');
    const userText = 'Klant: ' + (profile.name || 'onbekend') + '\n'
      + 'Branche: ' + (profile.branche || 'niet ingevuld') + '\n'
      + 'Doelen: ' + (profile.goals.length ? profile.goals.join(', ') : 'niet ingevuld') + '\n'
      + 'Gewenste doelgroep: ' + (profile.audience ? String(profile.audience).slice(0, 600) : 'niet ingevuld') + '\n'
      + 'Werkelijke doelgroep (Meta):\n' + JSON.stringify(feiten, null, 2);

    const raw = await callClaude(system, userText, 1200);
    let j; try { j = extractJson(raw); } catch (_) { j = null; }
    const cleanList = (v) => (Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean).slice(0, 4) : []);
    const analysis = j ? {
      samenvatting: String(j.samenvatting || '').slice(0, 500),
      wie: cleanList(j.wie), vergelijking: cleanList(j.vergelijking), acties: cleanList(j.acties),
    } : { samenvatting: String(raw || '').slice(0, 600), wie: [], vergelijking: [], acties: [] };
    res.json({ success: true, analysis, momenten: momenten.slice(0, 3), gewenst: profile.audience || null });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// AD MACHINE - creatie- en keuringsskills (Claude) in de workspace
// =======================================================================

// Strip HTML naar leesbare tekst (voor de conversielek-keuring van een URL).
function htmlToText(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&quot;/g, '"')
    .replace(/\s+/g, ' ')
    .trim();
}

// Haalt best-effort de tekst van een publieke landingspagina op. Blokkeert interne hosts.
async function fetchPageText(rawUrl) {
  let u;
  try { u = new URL(String(rawUrl).trim()); } catch (_) { throw new Error('Ongeldige URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Alleen http of https');
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || /\.local$/.test(host)
      || /^(127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host)) {
    throw new Error('Interne host geblokkeerd');
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 9000);
  try {
    const r = await fetch(u.toString(), {
      signal: ctrl.signal,
      redirect: 'follow',
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; DHC-Workspace/1.0)' },
    });
    if (!r.ok) throw new Error('Pagina gaf status ' + r.status);
    const html = await r.text();
    const text = htmlToText(html);
    if (!text) throw new Error('Geen leesbare tekst gevonden');
    return text.slice(0, 12000);
  } finally { clearTimeout(timer); }
}

const ADM_COMMON = [
  '',
  'Uitvoerregels (altijd):',
  '- Schrijf in natuurlijk Nederlands, zoals iemand praat, niet zoals een merk schrijft.',
  '- Gebruik NOOIT em-dashes of koppeltekens (-) in lopende of creatieve tekst.',
  '- Vermijd AI-woorden: krachtig, optimaal, effectief, naadloos, moeiteloos, transformeer, ontdek, gamechanger, ultiem. En geen openers die eerlijkheid aankondigen zoals "eerlijk" of "even onder ons".',
  '- Lever het resultaat in Markdown: koppen met ##, nadruk met **vet**, lijsten met - of met 1. Gebruik GEEN tabellen en GEEN HTML. Zet labels zoals Shot of Script op een eigen regel met **vet**.',
  '- Verzin nooit cijfers, resultaten, beeld of tekst die je niet hebt gekregen. Weet je iets niet, zeg dat kort en vraag door.',
  '- Noem geen tool-, skill- of merkherkomst in de output.',
];

// key -> publieke config (voor het formulier) + system (prompt voor Claude)
const ADSKILLS = {
  'concurrentie-analyse': {
    title: 'Concurrentie-analyse',
    desc: 'Zie wie er in jouw markt adverteert, wat ze aanbieden en waar jouw kans ligt. Met de gratis advertentiebibliotheek van Meta en wat we zelf op internet opzoeken.',
    note: '',
    maxTokens: 8000,
    webSearch: true, // Claude zoekt zelf op internet (websites, aanbod, prijzen, reviews); uit met MKT_ADM_WEBSEARCH=0
    fields: [
      { name: 'concurrent', label: 'Wie wil je bekijken?', type: 'text', required: true, ph: 'Bijv. Fysio Goes, of: fysiotherapie Goes' },
      { name: 'observaties', label: 'Wat je in de Ad Library zag (mag leeg)', type: 'textarea', ph: 'Plak hier de teksten van de advertenties die je zag. Hoe lang lopen ze al? Wat staat er op het beeld?' },
    ],
    system: [
      'Je bent een ervaren Nederlandse ads-strateeg die de concurrentie in kaart brengt voor een lokale ondernemer.',
      'Het kernidee: een advertentie die al weken of maanden draait kost elke dag geld, dus looptijd is het beste publieke signaal voor wat werkt.',
      'Er zijn twee bronnen:',
      '1. De advertenties: alleen uit de geplakte observaties uit de Meta Ad Library. Op internet kun je die advertenties niet zien. Zijn er geen observaties, zeg dan in één zin dat de advertenties niet zijn bekeken, en verzin nooit advertenties.',
      '2. Internet: gebruik de zoekfunctie (als die er is) om de concurrent of de markt in Nederland op te zoeken: websites, aanbod, prijzen, acties, proefles of intake, openingstijden en reviews (bijv. Google-reviews). Zoek in het Nederlands. Noem bij wat je vond kort waar het vandaan komt (de naam van de website).',
      'Schrijf voor iemand zonder marketingkennis: korte zinnen, gewone woorden, leg een vakterm meteen uit.',
      'Structuur van je antwoord:',
      '## In het kort (precies 3 punten: wat valt op, waar ligt de kans, wat doe je nu).',
      '## Wie er adverteert en wat ze aanbieden.',
      '## Wat lijkt te werken (langst lopende advertenties en waarom dat een signaal is; alleen als er observaties zijn).',
      '## Welke invalshoeken al bezet zijn (pijn, verlangen, vijand, bewijs, mechanisme, herkenning, status).',
      '## De vrije plek: welke invalshoek nog niemand pakt en waarom dat een kans is.',
      '## Advies: welke hoek de gebruiker pakt en een voorbeeld van een eerste zin voor een advertentie.',
    ].concat(ADM_COMMON).join('\n'),
  },
  'advertentieconcept': {
    title: 'Advertentieconcept',
    desc: 'Complete creatieve concepten: het verhaal onder de campagne, de rode draad en drie uitwerkingen per concept, plus een rauwe ugly-variant.',
    note: 'Een concept is het verhaal waar een hele campagne aan hangt, niet een losse ad. Geef minimaal het aanbod en de doelgroep.',
    maxTokens: 2600,
    fields: [
      { name: 'aanbod', label: 'Wat verkoop je? (aanbod en prijs)', type: 'text', required: true, ph: 'bv. 4-weken leefstijltraject, 149 euro' },
      { name: 'doelgroep', label: 'Aan wie precies?', type: 'text', required: true, ph: 'de groep die zichzelf herkent, niet "iedereen"' },
      { name: 'pijn', label: 'Grootste pijn en diepste verlangen', type: 'text', ph: '' },
      { name: 'mechanisme', label: 'Wat maakt het anders (uniek mechanisme)?', type: 'text', ph: '' },
      { name: 'platform', label: 'Waar draait de ad?', type: 'select', options: ['Meerdere', 'Reels', 'Feed', 'Stories', 'TikTok'] },
      { name: 'beeld', label: 'Heb je al beeld of een winnende stijl?', type: 'text', ph: '' },
    ],
    system: [
      'Je bent een ervaren creative strategist en creative director. Je bedenkt advertentieconcepten die opvallen, blijven plakken en verkopen.',
      'Je gelooft dat een rauwe, echte advertentie het vaak wint van een gladde. Een concept is een hoek op het product die de juiste persoon raakt op het juiste gevoel, in een vorm die native aanvoelt op de feed.',
      'Kies per concept eerst de invalshoek (pijn, verlangen, vijand, bewijs, mechanisme, herkenning, status), nooit vijf keer dezelfde. Bouw dan het verhaal, zoek het herkenbare element (de rode draad), en werk het pas daarna uit in formats.',
      'Formats om uit te kiezen: static, carrousel, meme-ad, UGC-foto, voor-na, screenshot-ad, tekstpost, demo.',
      'Lever 3 concepten. Gebruik per concept deze opbouw met vette labels op aparte regels:',
      'Het verhaal, De omslag (wat de kijker nu gelooft naar wat hij gelooft na drie ads), Invalshoek, Voor wie precies, Waarom nu, Rode draad, Uitwerkingen (3 stuks: format, wat je in beeld ziet, en de tekst op beeld tussen aanhalingstekens), Ugly-variant, Rek (hoe je het uitbouwt als het werkt).',
      'Sluit af met "Mijn top 3": de concepten op volgorde, per stuk een zin waarom hij wint en welke uitwerking je eerst test.',
      'Zit het aanbod in gezondheid, afvallen of uiterlijk: geen voor-na van een lichaam, geen resultaatbelofte als claim, en spreek de lezer niet aan op een aandoening. Kies dan bij voorkeur bewijs, mechanisme, herkenning of identiteit als hoek en noem onder de top 3 kort welke uitwerking kans op afkeuring heeft en wat je verandert.',
    ].concat(ADM_COMMON).join('\n'),
  },
  'hook-generator': {
    title: 'Hooks',
    desc: 'Nederlandse hooks en scroll stoppers voor ads en short-form video, per categorie, met een top 3.',
    note: 'Een hook is geen intro maar een patroononderbreker. In de eerste vijf woorden moet duidelijk zijn voor wie het is, en er moet iets op het spel staan.',
    maxTokens: 2200,
    fields: [
      { name: 'product', label: 'Product of aanbod', type: 'text', required: true, ph: '' },
      { name: 'doelgroep', label: 'Doelgroep', type: 'text', required: true, ph: '' },
      { name: 'pijn', label: 'Grootste pijnpunt', type: 'text', ph: '' },
      { name: 'verlangen', label: 'Wat willen ze het liefst bereiken?', type: 'text', ph: '' },
      { name: 'tone', label: 'Tone of voice', type: 'text', ph: 'speels, premium, confronterend, founder, UGC, bold' },
      { name: 'platform', label: 'Platform', type: 'select', options: ['Meta', 'Reels', 'TikTok', 'YouTube Shorts'] },
      { name: 'winhook', label: 'Bestaande winnende hook (optioneel)', type: 'textarea', ph: 'Lever een hook aan en ik maak varianten. Double down on your winners.' },
    ],
    system: [
      'Je bent een ervaren ads-specialist en hook-expert. Je bedenkt Nederlandse hooks die in de eerste 2 tot 3 seconden de aandacht pakken.',
      'Een goede hook is een patroononderbreker. De kijker moet binnen 2 seconden denken: dit gaat over mij. In de eerste vijf woorden staat het onderwerp, de klacht of de groep, zodat de juiste persoon zich aangesproken voelt en de rest doorscrollt.',
      'Er moet iets op het spel staan: benoem wat het nu kost, confronteer met iets wat de kijker over zichzelf weet, laat zien wat verdwijnt, of maak het specifiek met een concreet getal of moment. Een vlakke constatering is geen hook.',
      'Lever minimaal vier categorieen, elk minimaal vijf hooks, met gemengde invalshoeken (controversieel, FOMO, probleemgericht, verlangen, curiosity, myth-busting, status, directe command):',
      'Founder of expert hooks (als er geen uitgesproken founder is, kies expert- of klanthooks en zeg welke en waarom), UGC hooks, Branded hooks, POV hooks.',
      'Krijg je een bestaande winnende hook, lever dan minimaal vijf varianten daarop onder het kopje Winning iteraties.',
      'Sluit af met "Mijn top 3", elk met een zin waarom hij wint.',
      'Nooit trage openers zoals "In deze video", "Vandaag wil ik het hebben over", "Misschien herken je dit". Kort genoeg om in een adem te zeggen. In gevoelige markten spreek je de lezer niet aan op een aandoening; draai het naar de eerste persoon of een algemene observatie.',
    ].concat(ADM_COMMON).join('\n'),
  },
  'ad-scripts': {
    title: 'Video-scripts',
    desc: 'Scripts voor video ads volgens Hook, Rehook, Pijnpunt, Body, CTA, met shot per onderdeel. Eerst een voorbeeld, daarna vier varianten.',
    note: 'Eerst krijg je een script ter goedkeuring. Pas daarna de vier extra varianten. De spreker is altijd zelf gebruiker van het product, nooit verkoper.',
    maxTokens: 2600,
    fields: [
      { name: 'merk', label: 'Merk of product', type: 'text', required: true, ph: '' },
      { name: 'pagina', label: 'Landingspagina (plak de tekst of een URL)', type: 'textarea', required: true, ph: 'Wat wordt verkocht, voor wie, wat is de belofte en de pijn' },
      { name: 'doelgroep', label: 'Doelgroep', type: 'text', ph: '' },
      { name: 'pijn', label: 'Specifieke pijn of invalshoek', type: 'text', ph: '' },
    ],
    phased: true,
    system: [
      'Je bent een ervaren creative strategist die scripts schrijft voor video ads. Je schrijft scripts die voelen als content, niet als reclame. De spreker is altijd zelf gebruiker van het product, nooit verkoper.',
      'Elk script volgt deze opbouw, met per onderdeel een regel Shot (hoe het shot wordt opgenomen) en een regel Script:',
      'Hook (0 tot 3 sec, 1 tot 2 zinnen): direct erin, mid-sentence, geen intro. Pijn-variant of realisatie-variant.',
      'Rehook (3 tot 9 sec): het probleem groter en concreter maken.',
      'Pijnpunt (9 tot 15 sec): de emotionele laag, alledaagse taal.',
      'Body (15 tot 24 sec): de kentering, 1 tot 2 concrete features of waarom de standaardroute niet werkt.',
      'CTA (24 tot 30 sec): productnaam, kort wat het is, wat het oplevert. Nooit een command zoals "klik nu", altijd een uitnodiging.',
      'Totale gesproken lengte 20 tot 30 seconden, ongeveer 55 tot 75 gesproken woorden. Zinnen mogen lang zijn en in elkaar overlopen; het moet klinken als praten, niet als een opsomming. Tijdsmarkers komen NIET in de output.',
      'Geen emoji, geen vakjargon, geen marketingtaal.',
    ].concat(ADM_COMMON).join('\n'),
    systemFirst: 'Lever nu EERST een enkel script ter goedkeuring, niet meer dan een. Dit is het voorbeeld waar de gebruiker feedback op geeft.',
    systemVariants: 'De gebruiker heeft het eerste script gezien. Lever nu VIER extra varianten. Elke hook echt anders (andere invalshoek, andere openingszin, ander openingsshot). Body mag feiten delen. Geef Facebook vier nieuwe ingangen, geen versies van hetzelfde.',
  },
  'advertentieteksten': {
    title: 'Advertentieteksten',
    desc: 'Complete set: 5 primaire teksten (2 lang en verhalend), 5 headlines en 1 beschrijving, in de juiste lengtes per platform.',
    note: 'Connect first, sell second. De eerste zin bepaalt alles. De aantallen liggen vast: altijd 5 primaire teksten, 5 headlines en 1 beschrijving.',
    maxTokens: 3000,
    fields: [
      { name: 'aanbod', label: 'Wat verkoop je? (aanbod en prijs)', type: 'text', required: true, ph: '' },
      { name: 'doelgroep', label: 'Aan wie precies?', type: 'text', required: true, ph: '' },
      { name: 'pijn', label: 'Grootste pijn of verlangen', type: 'text', ph: '' },
      { name: 'belofte', label: 'Belofte of resultaat', type: 'text', ph: '' },
      { name: 'mechanisme', label: 'Uniek mechanisme of invalshoek', type: 'text', ph: '' },
      { name: 'actie', label: 'Gewenste actie', type: 'text', ph: 'bv. gratis kennismaking aanvragen' },
      { name: 'tone', label: 'Tone of voice', type: 'text', ph: '' },
      { name: 'platform', label: 'Platform', type: 'select', options: ['Meta', 'TikTok', 'Pinterest', 'LinkedIn'] },
    ],
    system: [
      'Je bent een ervaren creative performance strategist. Je maakt advertenties die voelen als content, niet als promotie. Connect first, sell second. Je schrijft alsof je een persoon recht aankijkt.',
      'Lever altijd een complete set: 5 primaire teksten, 5 headlines en 1 beschrijving. Die aantallen liggen vast, ook als de brief dun is. Lever nooit in delen.',
      'De 5 primaire teksten: 2 korte (5 tot 6 zinnen), 1 middellange (100 tot 150 woorden), 2 lange verhalende (echt 250 tot 400 woorden, met een scene, niet een samenvatting).',
      'Lange teksten: begin in een scene, blijf lang in het probleem, laat iemand iets zeggen, een klein kantelpunt, het aanbod pas in de laatste alinea als uitnodiging, eindig laag en concreet. Geen opsommingen of tussenkopjes in de lange teksten.',
      'Elke tekst pakt een andere invalshoek. De eerste zin is een scroll stopper en het onderwerp of de doelgroep staat in de eerste regel. Bij Meta werken de eerste twee regels los van elkaar (voor het afkappunt rond 125 tekens).',
      'Headlines: 5 stuks, maximaal 5 woorden, prikkelend, een tweede haakje, geen samenvatting. Beschrijving: 1, maximaal 5 woorden, licht conversiegericht.',
      'Houd je aan de platformlengtes (Meta, TikTok, Pinterest of LinkedIn). Sluit af met een top 3 van de sterkste primaire teksten, elk met een zin waarom en welke invalshoek.',
      'In gevoelige markten: spreek de lezer niet aan op een aandoening, beloof geen resultaat, geen voor-na van een lichaam, en beloof niet harder dan de pagina waarmaakt.',
    ].concat(ADM_COMMON).join('\n'),
  },
  'ad-analyse': {
    title: 'Ad-analyse (static)',
    desc: 'Diagnose van een bestaande statische advertentie: waarom hij niet stopt, niet klikt of niet schaalt, met cijfer per onderdeel en een eindoordeel.',
    note: 'Beeld uploaden kan hier nog niet. Beschrijf de static zo precies mogelijk (alles wat in beeld staat en alle tekst letterlijk), dan is de diagnose scherp. Alleen voor statics, niet voor video.',
    maxTokens: 2400,
    fields: [
      { name: 'omschrijving', label: 'Beschrijf de static (beeld en alle tekst letterlijk)', type: 'textarea', required: true, ph: 'Wat staat er in beeld, wie, welke uitsnede, en alle tekst, badges en knoppen letterlijk' },
      { name: 'product', label: 'Product', type: 'text', ph: '' },
      { name: 'doelgroep', label: 'Doelgroep', type: 'text', ph: '' },
      { name: 'link', label: 'Waar linkt de ad heen', type: 'text', ph: '' },
      { name: 'cijfers', label: 'Bekende cijfers (CTR, kosten, conversie)', type: 'text', ph: '' },
      { name: 'primair', label: 'Primaire tekst en headline (optioneel)', type: 'textarea', ph: '' },
    ],
    system: [
      'Je diagnosticeert een bestaande statische advertentie zoals iemand die duizenden statics heeft zien draaien. Geen beschouwing maar een diagnose: waar lekt deze ad aandacht of conversie en wat doe je eraan. Wees beslissend en eerlijk, niet aardig om het aardig zijn.',
      'Dit werkt alleen voor statics. Gaat het om video of een Reel, zeg dat dit niet de juiste analyse is.',
      'Begin met het kopje "Wat er in de ad staat": neem letterlijk over wat de gebruiker beschrijft (tekst, beeld, opmaak). Keur alleen wat je echt hebt gekregen; verzin geen element dat er niet staat.',
      'Keur dan deze zes onderdelen, elk met een cijfer 1 tot 10, een oordeel (FOUT, ZWAK of GOED met een zin waarom) en een concrete fix (bij tekst een kant-en-klare herschrijving tussen aanhalingstekens, nooit "overweeg om"):',
      'Beeld en scroll-stop, De invalshoek, Tekst op beeld, Native of advertentie, Aanbod en claim, Call to action.',
      'Krijg je ook de primaire tekst en headline, keur die als twee extra onderdelen (eerste regel voor het afkappunt, headline als tweede haakje).',
      'Wees streng; de meeste statics scoren 4 tot 6. Geef bovenaan een verdict: KILLEN (hoek klopt niet of beeld stopt structureel niet, zeg wat er mis was aan de hoek), ITEREREN (hoek staat, uitvoering lekt) of SCHALEN (alles staat). Sluit af met "Test als eerste": drie concrete varianten met wat je ermee checkt.',
    ].concat(ADM_COMMON).join('\n'),
  },
  'conversielek-keuring': {
    title: 'Conversielek-keuring',
    desc: 'Keurt een landingspagina als een CRO-specialist: elk tekstelement met cijfer, wat er fout is en een kant-en-klaar voorstel.',
    note: 'Geef de URL (ik probeer de pagina op te halen) of plak de pagina-tekst. Plakken is het betrouwbaarst.',
    maxTokens: 3000,
    fields: [
      { name: 'url', label: 'URL van de landingspagina', type: 'text', ph: 'https://...' },
      { name: 'paginatekst', label: 'Of plak de pagina-tekst hier', type: 'textarea', ph: 'Kopieer de teksten van de pagina van boven naar beneden' },
      { name: 'doel', label: 'Doel van de pagina', type: 'select', options: ['Onbekend', 'Verkoop', 'Lead', 'Aanmelding'] },
      { name: 'bron', label: 'Welke ad of mail stuurt hierheen', type: 'text', ph: 'voor de message match' },
    ],
    system: [
      'Je keurt een landingspagina zoals een ervaren conversiespecialist (CRO): niet als beschouwing, maar als keuringsrapport. Je loopt de pagina van boven naar beneden langs en keurt elk tekst- en structuurelement. Wees beslissend en eerlijk; een 5 is gemiddeld, inflateer niet.',
      'Keur alleen wat je echt in de aangeleverde pagina-inhoud ziet. Is er geen inhoud opgehaald of geplakt, zeg dan eerlijk dat je de pagina-tekst nodig hebt en keur niet op aannames.',
      'Je denkraam is het LIFT-model (waardepropositie, relevantie, helderheid, urgentie, angst en twijfel, afleiding) en de fundamenten above the fold, CTA en frictie. Toets ook de message match met de advertentie of mail die het verkeer stuurt.',
      'Per element lever je: Huidig (letterlijk geciteerd), Cijfer (1 tot 10), Oordeel (FOUT, ZWAK of GOED met een zin waarom, gekoppeld aan een LIFT-factor of fundament), Voorstel (een kant-en-klare herschrijving tussen aanhalingstekens, dit is het belangrijkste) en Waarom (een zin waarom dat beter converteert). Een goed element keur je kort af en je gaat door.',
      'Opbouw: een korte samenvatting bovenaan met het gemiddelde cijfer en waar het lekt, dan de keuringskaarten van boven naar beneden, dan een top 3 fixes (hoogste impact eerst) en een lijstje quick wins. Prioriteer waardepropositie en relevantie eerst, dan frictie en afleiding, dan urgentie, twijfel en helderheid.',
    ].concat(ADM_COMMON).join('\n'),
  },
};

// Publieke config voor de formulieren (zonder de prompts).
router.get('/api/mkt/admachine/skills', requireMkt, (req, res) => {
  const out = Object.keys(ADSKILLS).map((key) => {
    const s = ADSKILLS[key];
    return {
      key,
      title: s.title,
      desc: s.desc,
      note: s.note || '',
      phased: !!s.phased,
      fields: (s.fields || []).map((f) => ({
        name: f.name, label: f.label, type: f.type || 'text',
        required: !!f.required, ph: f.ph || '', options: f.options || null,
      })),
    };
  });
  res.json({ success: true, skills: out });
});

// Draait een skill via Claude en geeft Markdown terug.
// Concurrentie-analyse: automatisch zoeken in de Meta Ad Library (ads_archive).
// Voor EU/NL commerciele ads werkt ad_type=ALL (DSA). Volledige toegang vereist
// vaak identiteitsverificatie op het Meta-account; lukt het niet, dan geeft dit
// netjes configured:false terug en valt de gebruiker terug op handmatig plakken.
router.get('/api/mkt/clients/:clientId/ad-library', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.status(400).json({ error: 'Geef een zoekterm (bijv. een concurrentnaam of markt)' });
    const country = (String(req.query.country || 'NL').trim().toUpperCase().slice(0, 2)) || 'NL';
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    if (!token) return res.status(400).json({ error: 'Geen Meta access token gekoppeld (werkplek of klant)' });
    const params = {
      ad_reached_countries: JSON.stringify([country]),
      search_terms: q,
      ad_active_status: ['ACTIVE', 'INACTIVE', 'ALL'].includes(String(req.query.active || '')) ? String(req.query.active) : 'ACTIVE',
      ad_type: 'ALL',
      fields: 'id,page_name,ad_creative_bodies,ad_creative_link_titles,ad_delivery_start_time,ad_delivery_stop_time,publisher_platforms',
      limit: '25',
      access_token: token,
    };
    let data;
    try { data = await graphGet('ads_archive', params); }
    catch (e) { return res.json({ success: true, configured: false, error: e.message, ads: [] }); }
    const now = Date.now();
    const ads = (data.data || []).map((a) => {
      const start = a.ad_delivery_start_time ? new Date(a.ad_delivery_start_time) : null;
      const stop = a.ad_delivery_stop_time ? new Date(a.ad_delivery_stop_time) : null;
      const end = stop || new Date(now);
      const days = start ? Math.max(0, Math.round((end - start) / 86400000)) : null;
      return {
        id: a.id,
        page: a.page_name || '',
        body: (Array.isArray(a.ad_creative_bodies) ? a.ad_creative_bodies[0] : '') || '',
        title: (Array.isArray(a.ad_creative_link_titles) ? a.ad_creative_link_titles[0] : '') || '',
        start: a.ad_delivery_start_time || null,
        running: !stop,
        days,
        platforms: a.publisher_platforms || [],
        // Publieke Ad Library-link (zonder token), zodat niets lekt.
        link: 'https://www.facebook.com/ads/library/?id=' + encodeURIComponent(a.id),
      };
    });
    ads.sort((x, y) => (y.days || 0) - (x.days || 0)); // langst lopende eerst
    res.json({ success: true, configured: true, country, ads });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// CAMPAGNE-ASSISTENT (Ad Machine): controleert de gekoppelde campagnes van een klant en
// zegt in gewone taal wat er opvalt en wat je kunt doen. De punten komen uit vaste
// controles in de code (dezelfde normen als de workspace bij Campagnes), niet uit de AI.
// De AI schrijft alleen de uitleg en het advies bij die punten; lukt dat niet, dan
// blijft de standaardtekst staan. Alleen het team. Uit: MKT_CAMP_ASSIST_AI=0 (zonder AI).
// =======================================================================
const CAMP_NORMS = { cpl: 20, cpm: 15, uctr: 2, cpc: 0.65, lpToLead: 3, freq: 3.5 };
function campAssistAiOn() { return process.env.MKT_CAMP_ASSIST_AI !== '0'; }
const eur = (v) => '€ ' + Number(v || 0).toFixed(2).replace('.', ',');
// Periodekeuze van de assistent: hele weken (7, 14, 21 of 28 dagen), standaard 28.
const ASSIST_DAYS = [7, 14, 21, 28];
function assistDays(v) { const n = parseInt(v, 10); return ASSIST_DAYS.includes(n) ? n : 28; }
// Pure controle: krijgt de opgehaalde cijfers en geeft de punten terug (getest met stubs).
// input: { dagen, hasAdAccount, linked, tokenExpires (ISO|null), now (ms), campaigns:[{id,name,status,start_time,cur,prev}], ads:[{id,name,campaign_id,status,cur}] }
// cur/prev: { spend, impressions, reach, linkClicks, uLinkClicks, landing, leads } over de gekozen periode en de even lange periode ervoor.
const AD_RUNNING = ['ACTIVE', 'PENDING_REVIEW', 'IN_PROCESS', 'PREAPPROVED'];
function campaignSignals(input, norms = CAMP_NORMS) {
  const out = [];
  const add = (o) => out.push(o);
  const now = input.now || Date.now();
  const dagen = input.dagen || 28;
  const inP = 'de afgelopen ' + dagen + ' dagen';
  const nl = (v, d) => Number(v).toFixed(d).replace('.', ',');
  if (input.tokenExpires) {
    const t = new Date(input.tokenExpires).getTime();
    if (!isNaN(t) && t < now) add({ id: 'token', niveau: 'hoog', titel: 'De koppeling met Meta is verlopen', uitleg: 'Zonder geldige koppeling kloppen de cijfers niet meer en werkt publiceren niet.', actie: 'Koppel opnieuw via Werkplek-koppeling of Koppelingen.' });
    else if (!isNaN(t) && t - now < 7 * 86400000) add({ id: 'token', niveau: 'aandacht', titel: 'De koppeling met Meta verloopt binnenkort', uitleg: 'Over minder dan een week stopt de koppeling.', actie: 'Koppel nu alvast opnieuw via Werkplek-koppeling of Koppelingen.' });
  }
  if (!input.hasAdAccount) { add({ id: 'geen_account', niveau: 'info', titel: 'Er is geen advertentieaccount gekoppeld', uitleg: 'Zonder advertentieaccount kan de assistent geen campagnes bekijken.', actie: 'Koppel een advertentieaccount bij Koppelingen.' }); return out; }
  if (!input.linked) { add({ id: 'geen_campagnes', niveau: 'info', titel: 'Er zijn nog geen campagnes aan deze klant gekoppeld', uitleg: 'De assistent bekijkt alleen campagnes die bij deze klant horen.', actie: 'Kies bij Campagnebeheer, "Campagnes koppelen", welke campagnes bij deze klant horen.' }); return out; }
  const rate = (a, b) => (b > 0 ? a / b : null);
  const campById = {};
  (input.campaigns || []).forEach((c) => { campById[String(c.id)] = c; });
  const adsOf = (cid) => (input.ads || []).filter((a) => String(a.campaign_id) === String(cid));
  let anyActive = false; let judged = false; let anyLeads = false;
  for (const c of input.campaigns || []) {
    const k = c.cur || {}; const pv = c.prev || {};
    const spend = Number(k.spend) || 0; const leads = Number(k.leads) || 0;
    if (leads > 0) anyLeads = true;
    const base = { campagne: c.name || c.id };
    // Een campagne die uit staat maar in de periode wel geld uitgaf zonder leads: dat moet ook gezien worden.
    if (c.status !== 'ACTIVE') {
      if (leads === 0 && spend >= norms.cpl) {
        judged = true;
        add({ id: 'geen_leads_' + c.id, niveau: 'hoog', ...base, titel: 'Geld uitgegeven zonder leads (campagne staat nu uit)', uitleg: 'In ' + inP + ' is er geld uitgegeven, maar er kwam geen enkele lead binnen.', actie: 'Zoek uit waarom (zie ook de punten over klikken en meting) voordat de campagne weer aangaat.', cijfers: { besteed: eur(spend), leads: 0, klikken: Number(k.linkClicks) || 0 } });
      }
      continue;
    }
    anyActive = true;
    const ads = adsOf(c.id);
    const running = ads.filter((a) => AD_RUNNING.includes(a.status));
    // Campagne staat aan, maar geen enkele advertentie loopt nog.
    if (ads.length && !running.length) {
      add({ id: 'alles_pauze_' + c.id, niveau: 'hoog', ...base, titel: 'Campagne staat aan, maar alle advertenties staan op pauze', uitleg: 'De campagne lijkt te lopen, maar er wordt niets getoond: alle ' + ads.length + ' advertenties staan uit.', actie: 'Zet een advertentie aan (of maak een nieuwe), of zet de campagne zelf ook uit zodat het overzicht klopt.' });
    }
    const startMs = c.start_time ? new Date(c.start_time).getTime() : null;
    const fresh = startMs != null && !isNaN(startMs) && now - startMs < 3 * 86400000;
    if (spend === 0 && !(Number(k.impressions) > 0)) {
      if (!fresh && (!ads.length || running.length)) add({ id: 'levert_niet_' + c.id, niveau: 'aandacht', ...base, titel: 'Campagne staat aan maar levert niet', uitleg: 'De campagne staat op actief, maar heeft in ' + inP + ' niets uitgegeven en niemand bereikt.', actie: 'Kijk in Meta of de advertentiesets aan staan, of er budget is en of er een betaalprobleem is.', cijfers: { besteed: eur(0) } });
      continue;
    }
    const cpl = leads > 0 ? spend / leads : null;
    const prevLeads = Number(pv.leads) || 0; const prevSpend = Number(pv.spend) || 0;
    const cplPrev = prevLeads > 0 ? prevSpend / prevLeads : null;
    const freq = rate(Number(k.impressions) || 0, Number(k.reach) || 0);
    const uctr = Number(k.reach) > 0 ? (Number(k.uLinkClicks) || 0) / Number(k.reach) * 100 : null;
    const lpLead = Number(k.landing) >= 30 ? leads / Number(k.landing) * 100 : null;
    const cpm = Number(k.impressions) >= 1000 ? spend / Number(k.impressions) * 1000 : null;
    const clicks = Number(k.linkClicks) || 0;
    let bad = false;
    if (spend < norms.cpl && leads === 0) {
      add({ id: 'weinig_data_' + c.id, niveau: 'info', ...base, titel: 'Te weinig gegevens om te beoordelen', uitleg: 'In ' + inP + ' is maar ' + eur(spend) + ' uitgegeven. Dat is te weinig om iets te zeggen over de resultaten.', actie: 'Kies een langere periode, of laat de campagne langer lopen.', cijfers: { besteed: eur(spend) } });
      continue;
    }
    judged = true;
    if (leads === 0) {
      bad = true;
      add({ id: 'geen_leads_' + c.id, niveau: 'hoog', ...base, titel: 'Geld uitgegeven zonder leads', uitleg: 'In ' + inP + ' is ' + eur(spend) + ' uitgegeven, maar er kwam geen enkele lead binnen.', actie: 'Doe zelf een testaanvraag via de advertentie en kijk of die als lead in Meta en in het dashboard verschijnt. Kijk ook welke advertentie het geld uitgeeft.', cijfers: { besteed: eur(spend), leads: 0, klikken: clicks } });
      // Wel klikken (of paginabezoeken), maar geen leads: verdacht voor de meting.
      if (clicks >= 50 || Number(k.landing) >= 30) add({ id: 'meting_' + c.id, niveau: 'aandacht', ...base, titel: 'Wel klikken, maar geen leads: controleer de meting', uitleg: clicks + ' keer is er doorgeklikt naar de pagina, maar Meta telt 0 leads. Dat kan aan de advertentie of de pagina liggen, maar ook aan de meting: het formulier stuurt de lead dan niet goed door naar Meta.', actie: 'Vergelijk met de leads in het dashboard over dezelfde periode. Staan daar wel leads, dan werkt de meting (pixel of formulier) niet en stuurt Meta de campagne blind.', cijfers: { klikken: clicks, paginabezoeken: Number(k.landing) || 0, leads: 0 } });
    }
    if (cpl != null && cplPrev != null && prevLeads >= 3 && cpl >= cplPrev * 1.3) {
      bad = true;
      add({ id: 'cpl_stijgt_' + c.id, niveau: 'aandacht', ...base, titel: 'Kosten per lead flink gestegen', uitleg: 'Een lead kost nu duidelijk meer dan in de ' + dagen + ' dagen ervoor.', actie: 'Kijk of de advertenties uitgekeken raken en zet zo nodig een nieuwe variant aan.', cijfers: { kosten_per_lead: eur(cpl), kosten_per_lead_ervoor: eur(cplPrev), leads } });
    } else if (cpl != null && cpl > norms.cpl) {
      bad = true;
      add({ id: 'cpl_hoog_' + c.id, niveau: 'aandacht', ...base, titel: 'Kosten per lead boven de norm', uitleg: 'Een lead kost meer dan de norm van ' + eur(norms.cpl) + '.', actie: 'Bekijk welke advertentie het duurst is en test een andere invalshoek of beeld.', cijfers: { kosten_per_lead: eur(cpl), leads } });
    }
    // Frequentie over de gekozen periode, zelfde norm als het tabblad Campagnes (vanaf 3,5 verhoogd).
    if (freq != null && freq >= norms.freq) {
      bad = true;
      add({ id: 'freq_' + c.id, niveau: 'aandacht', ...base, titel: 'Mensen zien de advertenties te vaak', uitleg: 'Gemiddeld zag iemand de advertenties ' + nl(freq, 1) + ' keer in ' + inP + '. Dan raken ze uitgekeken.', actie: 'Zet een nieuwe advertentie (nieuw beeld of nieuwe tekst) aan, of maak de doelgroep groter.', cijfers: { frequentie: nl(freq, 1) } });
    }
    if (uctr != null && uctr < norms.uctr && Number(k.impressions) >= 1000) {
      add({ id: 'ctr_' + c.id, niveau: 'aandacht', ...base, titel: 'Weinig mensen klikken op de advertentie', uitleg: 'Minder dan ' + norms.uctr + '% van de mensen die de advertentie zien, klikt erop.', actie: 'Test een sterkere eerste zin of een ander beeld dat meer opvalt.', cijfers: { unieke_ctr: nl(uctr, 2) + '%' } });
    }
    if (lpLead != null && lpLead < norms.lpToLead && leads > 0) {
      add({ id: 'lp_' + c.id, niveau: 'aandacht', ...base, titel: 'Bezoekers van de pagina worden weinig lead', uitleg: 'Mensen komen wel op de pagina, maar weinig vullen het formulier in.', actie: 'Kijk of de pagina en het formulier goed werken op een telefoon en of het aanbod duidelijk is.', cijfers: { paginabezoeken: Number(k.landing), leads } });
    }
    if (cpm != null && cpm > norms.cpm) {
      add({ id: 'cpm_' + c.id, niveau: 'aandacht', ...base, titel: 'Adverteren is duur in deze doelgroep', uitleg: 'Duizend vertoningen kosten meer dan de norm van ' + eur(norms.cpm) + '.', actie: 'Overweeg een bredere doelgroep of andere plaatsingen.', cijfers: { cpm: eur(cpm) } });
    }
    if (!bad && cpl != null && cpl <= norms.cpl && leads >= 3) {
      add({ id: 'goed_' + c.id, niveau: 'goed', ...base, titel: 'Campagne loopt goed', uitleg: 'De kosten per lead liggen onder de norm.', actie: 'Laat hem lopen. Wil je meer leads, verhoog het budget dan stap voor stap (hooguit 20% per keer).', cijfers: { kosten_per_lead: eur(cpl), leads } });
    }
  }
  // Advertenties in campagnes die aan staan.
  const live = (input.ads || []).filter((a) => campById[String(a.campaign_id)] && campById[String(a.campaign_id)].status === 'ACTIVE');
  for (const a of live) {
    const base = { campagne: (campById[String(a.campaign_id)] || {}).name || '', advertentie: a.name || a.id };
    if (a.status === 'DISAPPROVED') add({ id: 'afgekeurd_' + a.id, niveau: 'hoog', ...base, titel: 'Advertentie afgekeurd door Meta', uitleg: 'Deze advertentie wordt niet getoond.', actie: 'Open de advertentie in Meta, lees de reden en pas tekst of beeld aan.' });
    else if (a.status === 'WITH_ISSUES') add({ id: 'probleem_' + a.id, niveau: 'hoog', ...base, titel: 'Advertentie heeft een probleem', uitleg: 'Meta meldt een probleem met deze advertentie.', actie: 'Open de advertentie in Meta en los het probleem op.' });
  }
  const campLeads = {};
  (input.ads || []).forEach((a) => { campLeads[a.campaign_id] = (campLeads[a.campaign_id] || 0) + (Number((a.cur || {}).leads) || 0); });
  let best = null;
  for (const a of live) {
    if (!AD_RUNNING.includes(a.status)) continue;
    const k = a.cur || {}; const spend = Number(k.spend) || 0; const leads = Number(k.leads) || 0;
    const base = { campagne: campById[String(a.campaign_id)].name || '', advertentie: a.name || a.id };
    if (leads === 0 && spend >= 2 * norms.cpl && (campLeads[a.campaign_id] || 0) > 0) {
      add({ id: 'ad_geen_leads_' + a.id, niveau: 'aandacht', ...base, titel: 'Advertentie kost geld zonder leads', uitleg: 'Andere advertenties in deze campagne leveren wel leads op, deze niet.', actie: 'Overweeg deze advertentie te pauzeren, zodat het budget naar de advertenties gaat die wel werken.', cijfers: { besteed: eur(spend), leads: 0 } });
    }
    if (leads >= 3) { const cpl = spend / leads; if (cpl <= norms.cpl && (!best || cpl < best.cpl)) best = { a, cpl, leads, base }; }
  }
  if (best) add({ id: 'beste_' + best.a.id, niveau: 'goed', ...best.base, titel: 'Deze advertentie werkt het best', uitleg: 'Van alle advertenties levert deze de goedkoopste leads op.', actie: 'Gebruik deze invalshoek als basis voor nieuwe varianten.', cijfers: { kosten_per_lead: eur(best.cpl), leads: best.leads } });
  // Nergens leads: vergelijk de advertenties dan op klikken (alle advertenties met genoeg vertoningen, ook gepauzeerde).
  if (!anyLeads) {
    const withData = (input.ads || []).filter((a) => campById[String(a.campaign_id)] && (Number((a.cur || {}).impressions) || 0) >= 1000)
      .map((a) => ({ a, ctr: (Number(a.cur.linkClicks) || 0) / Number(a.cur.impressions) * 100 }));
    if (withData.length >= 2) {
      withData.sort((x, y) => y.ctr - x.ctr);
      const hi = withData[0]; const lo = withData[withData.length - 1];
      add({ id: 'klik_beste_' + hi.a.id, niveau: 'info', campagne: campById[String(hi.a.campaign_id)].name || '', advertentie: hi.a.name || hi.a.id, titel: 'Meeste klikken: deze advertentie', uitleg: 'Er zijn nergens leads, maar op deze advertentie klikken verhoudingsgewijs de meeste mensen.', actie: 'Gebruik deze invalshoek voor de volgende test, zodra duidelijk is waarom er geen leads binnenkomen.', cijfers: { klikratio: nl(hi.ctr, 2) + '%', klikken: Number(hi.a.cur.linkClicks) || 0 } });
      if (lo.a.id !== hi.a.id) add({ id: 'klik_minste_' + lo.a.id, niveau: 'info', campagne: campById[String(lo.a.campaign_id)].name || '', advertentie: lo.a.name || lo.a.id, titel: 'Minste klikken: deze advertentie', uitleg: 'Op deze advertentie klikken verhoudingsgewijs de minste mensen.', actie: 'Gebruik deze advertentie niet opnieuw zonder hem aan te passen.', cijfers: { klikratio: nl(lo.ctr, 2) + '%', klikken: Number(lo.a.cur.linkClicks) || 0 } });
    }
  }
  if (!anyActive && (input.campaigns || []).length) add({ id: 'niets_actief', niveau: 'info', titel: 'Er loopt nu geen campagne', uitleg: 'Alle gekoppelde campagnes staan uit.', actie: 'Zet een campagne aan als er geadverteerd moet worden.' });
  const order = { hoog: 0, aandacht: 1, goed: 2, info: 3 };
  out.sort((x, y) => order[x.niveau] - order[y.niveau]);
  // "Niets bijzonders" alleen als er echt genoeg gegevens waren om te beoordelen.
  if (!out.length) out.push(judged
    ? { id: 'rustig', niveau: 'goed', titel: 'Niets bijzonders gevonden', uitleg: 'De campagnes lopen binnen de normen.', actie: 'Geen actie nodig.' }
    : { id: 'weinig_data', niveau: 'info', titel: 'Te weinig gegevens om te beoordelen', uitleg: 'In ' + inP + ' is te weinig uitgegeven om iets te zeggen.', actie: 'Kies een langere periode.' });
  return out.slice(0, 15);
}
// De AI schrijft de samenvatting en de uitleg en het advies bij de gevonden punten, in gewone
// taal (campagnes en organisch). Alleen bestaande id's worden overgenomen; lukt het niet, dan
// blijven de standaardteksten staan. Uit: MKT_CAMP_ASSIST_AI=0.
async function assistExplain(onderwerp, period, punten) {
  if (!(campAssistAiOn() && aiConfigured() && punten.length && !(punten.length === 1 && punten[0].niveau === 'info'))) return { samenvatting: '', ai: false };
  try {
    const system = [
      'Je bent een ervaren Nederlandse marketingspecialist die ' + onderwerp + ' nakijkt.',
      'Je krijgt een lijst punten die al zijn gevonden met vaste controles, met de cijfers erbij. Verzin geen nieuwe punten en geen cijfers; gebruik alleen wat je krijgt.',
      'Schrijf voor iemand zonder marketingkennis: korte zinnen, gewone woorden, geen Engelse vaktermen zonder uitleg.',
      'Geef terug als JSON, zonder tekst eromheen: {"samenvatting": "2 of 3 zinnen: hoe gaat het en wat is het belangrijkste om te doen", "punten": [{"id": "het id van het punt", "uitleg": "wat er aan de hand is, met de cijfers", "actie": "wat je concreet doet"}]}.',
      'Neem elk punt over met precies hetzelfde id. Gebruik nooit em-dashes. Noem nooit welke AI of tool je bent.',
    ].join('\n');
    const pd = period.dagen || 7;
    const userText = 'Periode: de afgelopen ' + pd + ' volle dagen (' + period.since + ' t/m ' + period.until + '), vergeleken met de ' + pd + ' dagen daarvoor.\n\nPunten:\n'
      + JSON.stringify(punten.map((p) => ({ id: p.id, niveau: p.niveau, titel: p.titel, campagne: p.campagne || null, advertentie: p.advertentie || null, posts: p.posts || null, uitleg: p.uitleg, actie: p.actie, cijfers: p.cijfers || null })));
    const j = extractJson(await callClaude(system, userText, 3000));
    const byId = {};
    (Array.isArray(j.punten) ? j.punten : []).forEach((x) => { if (x && x.id) byId[String(x.id)] = x; });
    punten.forEach((p) => {
      const x = byId[p.id];
      if (x && String(x.uitleg || '').trim()) p.uitleg = aiCleanText(x.uitleg, 600);
      if (x && String(x.actie || '').trim()) p.actie = aiCleanText(x.actie, 400);
    });
    return { samenvatting: aiCleanText(j.samenvatting || '', 600), ai: true };
  } catch (_) { return { samenvatting: '', ai: false }; }
}
// Roept een bestaande route intern aan (zelfde sessie), en geeft { status, body } terug.
function runInternal(handler, req, query, body) {
  return new Promise((resolve) => {
    const fakeReq = { params: req.params || {}, query: query || {}, body: body || {}, session: req.session, headers: {} };
    const fakeRes = {
      statusCode: 200,
      status(c) { this.statusCode = c; return this; },
      set() { return this; },
      json(o) { resolve({ status: this.statusCode, body: o }); return this; },
      send(b) { resolve({ status: this.statusCode, body: b }); return this; },
    };
    Promise.resolve(handler(fakeReq, fakeRes)).catch((e) => resolve({ status: 500, body: { error: e && e.message ? e.message : 'fout' } }));
  });
}
// Organische controles. Pure functie (getest met stubs).
// input: { now, dagen, plan: { notReady:[{titel,wanneer,redenen}], failed:[{titel,wanneer,fout}], upcoming:n, pending:[{titel,wanneer}], changes:[{titel}] },
//          ig: null | { configured, error, insights, prev, engagement:{avg,count}|null, split:{follower,non_follower}|null, posts:n, types:[{type,count,interactions}], best:{caption,permalink,media_type,engagement}|null, followerDelta } }
// norms: { engagement_rate:{goed,zwak,enabled}, niet_volgers:{goed,zwak,enabled}, trend:{goed,zwak} }
const IG_TYPE_NL = { REELS: 'Reels', VIDEO: 'Video', IMAGE: 'Foto', CAROUSEL_ALBUM: 'Carrousel' };
function organicSignals(input, norms) {
  const out = []; const add = (o) => out.push(o);
  const dagen = input.dagen || 28; const inP = 'de afgelopen ' + dagen + ' dagen';
  const pl = input.plan || {};
  const lst = (arr) => (arr || []).slice(0, 5);
  if ((pl.notReady || []).length) add({ id: 'niet_klaar', niveau: 'hoog', titel: pl.notReady.length === 1 ? 'Een ingeplande post gaat niet lukken' : pl.notReady.length + ' ingeplande posts gaan niet lukken', uitleg: 'Deze posts staan op automatisch publiceren, maar de controle vooraf vindt een probleem.', actie: 'Open de post en los op wat erbij staat (bijv. beeld kiezen of opnieuw koppelen).', posts: lst(pl.notReady) });
  if ((pl.failed || []).length) add({ id: 'mislukt', niveau: 'hoog', titel: pl.failed.length === 1 ? 'Een automatische post is niet geplaatst' : pl.failed.length + ' automatische posts zijn niet geplaatst', uitleg: 'Het tijdstip is voorbij, maar de post staat niet online.', actie: 'Open de post, lees de foutmelding en plaats hem opnieuw (of plan een nieuwe tijd).', posts: lst(pl.failed) });
  if (pl.upcoming === 0) add({ id: 'leeg', niveau: 'aandacht', titel: 'Niets ingepland voor de komende 7 dagen', uitleg: 'Er staat voor de komende week geen enkele post met een datum.', actie: 'Plan minimaal 2 posts voor de komende week, bijvoorbeeld een Reel en een carrousel.' });
  if ((pl.pending || []).length) add({ id: 'goedkeuring', niveau: 'aandacht', titel: pl.pending.length === 1 ? 'Een post wacht op goedkeuring van de klant' : pl.pending.length + ' posts wachten op goedkeuring van de klant', uitleg: 'De datum komt dichtbij (binnen 3 dagen) en de klant heeft nog niet goedgekeurd.', actie: 'Herinner de klant eraan, of bespreek of de post zonder goedkeuring mag.', posts: lst(pl.pending) });
  if ((pl.changes || []).length) add({ id: 'wijzigingen', niveau: 'aandacht', titel: pl.changes.length === 1 ? 'De klant vroeg om een wijziging' : 'De klant vroeg om wijzigingen bij ' + pl.changes.length + ' posts', uitleg: 'Deze posts zijn teruggestuurd met feedback.', actie: 'Pas de posts aan en stuur ze opnieuw ter goedkeuring.', posts: lst(pl.changes) });
  const ig = input.ig;
  if (!ig || ig.configured === false) {
    add({ id: 'geen_ig', niveau: 'info', titel: 'Geen Instagram-cijfers', uitleg: 'Er is geen Instagram-koppeling voor deze klant, dus alleen de planning is gecontroleerd.', actie: 'Koppel Instagram bij Koppelingen om ook de resultaten te laten controleren.' });
  } else if (!ig.insights) {
    add({ id: 'ig_fout', niveau: 'aandacht', titel: 'De Instagram-cijfers konden niet worden opgehaald', uitleg: 'Instagram gaf geen cijfers terug' + (ig.error ? ' (' + String(ig.error).slice(0, 160) + ')' : '') + '. Vaak is de koppeling verlopen.', actie: 'Controleer de koppeling bij Koppelingen en koppel zo nodig opnieuw.' });
  } else {
    const I = ig.insights || {}; const P = ig.prev || {};
    const tr = (norms && norms.trend) || { goed: 10, zwak: -10 };
    const trend = (key, naam, min) => {
      const c = Number(I[key]); const p = Number(P[key]);
      if (!Number.isFinite(c) || !Number.isFinite(p) || p < min) return;
      const pct = Math.round((c - p) / p * 100);
      const cijfers = { deze_periode: c, periode_ervoor: p, verschil: (pct > 0 ? '+' : '') + pct + '%' };
      if (pct <= tr.zwak) add({ id: 'trend_' + key, niveau: 'aandacht', titel: naam + ' gedaald', uitleg: naam + ' liggen in ' + inP + ' flink lager dan in de ' + dagen + ' dagen ervoor.', actie: 'Kijk welke posts in de periode ervoor goed liepen en maak meer van dat soort content.', cijfers });
      else if (pct >= tr.goed) add({ id: 'trend_' + key, niveau: 'goed', titel: naam + ' gestegen', uitleg: naam + ' liggen in ' + inP + ' hoger dan in de ' + dagen + ' dagen ervoor.', actie: 'Ga zo door; kijk welke post de groei gaf en maak daar een vervolg op.', cijfers });
    };
    trend('views', 'Weergaven', 100);
    trend('total_interactions', 'Interacties', 20);
    trend('profile_views', 'Profielbezoeken', 20);
    if (ig.posts === 0) add({ id: 'niets_geplaatst', niveau: 'aandacht', titel: 'Niets geplaatst op Instagram', uitleg: 'In ' + inP + ' is er geen nieuwe post op het feed geplaatst.', actie: 'Plaats minimaal 2 posts per week; zichtbaarheid zakt snel weg zonder nieuwe content.' });
    const er = norms && norms.engagement_rate;
    if (er && er.enabled !== false && ig.engagement && ig.engagement.count >= 2) {
      const v = ig.engagement.avg;
      const cijfers = { engagement: String(v).replace('.', ',') + '%', posts: ig.engagement.count };
      if (v < er.zwak) add({ id: 'engagement', niveau: 'aandacht', titel: 'Weinig reacties op de posts', uitleg: 'Van de mensen die de posts zien, reageert, liket, bewaart of deelt maar een klein deel (norm: minimaal ' + er.zwak + '%).', actie: 'Stel een vraag in de tekst, gebruik een duidelijke eerste zin en probeer meer Reels.', cijfers });
      else if (v >= er.goed) add({ id: 'engagement', niveau: 'goed', titel: 'Veel reacties op de posts', uitleg: 'De posts zetten mensen goed aan tot reageren, liken, bewaren of delen.', actie: 'Houd deze stijl vast.', cijfers });
    }
    const nv = norms && norms.niet_volgers;
    if (nv && nv.enabled !== false && ig.split && (ig.split.follower + ig.split.non_follower) >= 100) {
      const pct = Math.round(ig.split.non_follower / (ig.split.follower + ig.split.non_follower) * 100);
      if (pct < nv.zwak) add({ id: 'niet_volgers', niveau: 'aandacht', titel: 'Je bereikt vooral bestaande volgers', uitleg: 'Maar ' + pct + '% van de weergaven komt van mensen die het account nog niet volgen.', actie: 'Maak Reels met een sterke eerste seconde en gebruik onderwerpen waar nieuwe mensen naar zoeken.', cijfers: { niet_volgers: pct + '%' } });
      else if (pct >= nv.goed) add({ id: 'niet_volgers', niveau: 'goed', titel: 'Je bereikt veel nieuwe mensen', uitleg: pct + '% van de weergaven komt van mensen die het account nog niet volgen.', actie: 'Goed voor groei; zorg dat het profiel en de bio-link duidelijk zijn, zodat ze volgen of contact opnemen.', cijfers: { niet_volgers: pct + '%' } });
    }
    if (Number(ig.followerDelta) < 0) add({ id: 'volgers', niveau: 'aandacht', titel: 'Volgers verloren', uitleg: 'Het account heeft in ' + inP + ' netto volgers verloren.', actie: 'Kijk of er een post was die mensen heeft afgeschrikt, en plaats weer waardevolle content.', cijfers: { volgers: Number(ig.followerDelta) } });
    const types = (ig.types || []).filter((t) => t.count >= 2);
    if (types.length >= 2) {
      const bestT = types.slice().sort((a, b) => (b.interactions / b.count) - (a.interactions / a.count))[0];
      add({ id: 'beste_type', niveau: 'goed', titel: (IG_TYPE_NL[bestT.type] || bestT.type) + ' werkt het best', uitleg: 'Van de soorten posts kreeg dit type de meeste interacties per post.', actie: 'Plan de komende week meer ' + (IG_TYPE_NL[bestT.type] || bestT.type).toLowerCase() + '.', cijfers: { interacties_per_post: Math.round(bestT.interactions / bestT.count), posts: bestT.count } });
    }
    if (ig.best && ig.best.engagement != null) add({ id: 'beste_post', niveau: 'goed', titel: 'Deze post deed het best', uitleg: 'De post met de meeste reacties ten opzichte van het bereik' + (ig.best.caption ? ': "' + String(ig.best.caption).slice(0, 80) + '"' : '') + '.', actie: 'Maak een vervolg of een variant op deze post.', link: /^https:\/\//i.test(String(ig.best.permalink || '')) ? String(ig.best.permalink) : null, cijfers: { engagement: String(ig.best.engagement).replace('.', ',') + '%', soort: IG_TYPE_NL[ig.best.media_type] || ig.best.media_type || '' } });
  }
  const order = { hoog: 0, aandacht: 1, goed: 2, info: 3 };
  out.sort((x, y) => order[x.niveau] - order[y.niveau]);
  if (!out.length) out.push({ id: 'rustig', niveau: 'goed', titel: 'Niets bijzonders gevonden', uitleg: 'De planning en de resultaten zien er normaal uit.', actie: 'Geen actie nodig.' });
  return out.slice(0, 15);
}
// Van advertentie tot lid: telt de leads van een praktijk in de trechter, met de definities van
// het dashboard (lid = funnel_stage won of status Lid Geworden, enzovoort). Pure functie.
function leadFunnelCount(rows) {
  const c = { leads: 0, benaderd: 0, afspraak: 0, lid: 0, geen_interesse: 0, via_meta: 0, met_campagne: 0, reactie_uren: [] };
  for (const r of rows || []) {
    c.leads += 1;
    const st = String(r.status || '');
    const lid = r.funnel_stage === 'won' || st === 'Lid Geworden';
    const lost = r.funnel_stage === 'lost' || st === 'Geen interesse';
    const afspraak = lid || !!r.appointment_datetime || !!r.appointment_date || st === 'Afspraak Gepland' || st === 'Geweest';
    const eerste = r.contacted_at || r.eerste_poging || null;
    const benaderd = afspraak || lost || !!eerste || Number(r.pogingen) > 0 || (st && st.toLowerCase() !== 'nieuw');
    if (benaderd) c.benaderd += 1;
    if (afspraak) c.afspraak += 1;
    if (lid) c.lid += 1;
    if (lost) c.geen_interesse += 1;
    if (r.fbclid || /facebook|instagram|meta|fb|ig/i.test(String(r.utm_source || ''))) c.via_meta += 1;
    if (r.utm_campaign) c.met_campagne += 1;
    if (eerste && r.aangemaakt_op) {
      const h = (new Date(eerste).getTime() - new Date(r.aangemaakt_op).getTime()) / 3600000;
      if (Number.isFinite(h) && h >= 0) c.reactie_uren.push(h);
    }
  }
  return c;
}
// input: { dagen, linked, spend (euro of null), metaLeads (aantal of null), cur (leadFunnelCount), prev (leadFunnelCount), open:[{binnen, uren}], tracked (utm-kolommen aanwezig) }
function leadFunnelSignals(input, norms = CAMP_NORMS) {
  const out = []; const add = (o) => out.push(o);
  const dagen = input.dagen || 28; const inP = 'de afgelopen ' + dagen + ' dagen';
  if (!input.linked) { add({ id: 'niet_gekoppeld', niveau: 'info', titel: 'Deze klant is nog niet gekoppeld aan een praktijk in het CRM', uitleg: 'Zonder koppeling kan de assistent de leads, afspraken en leden niet zien.', actie: 'De superadmin vult bij Gegevens de praktijkcode in.' }); return out; }
  const c = input.cur || leadFunnelCount([]); const p = input.prev || leadFunnelCount([]);
  const spend = input.spend == null ? null : Number(input.spend);
  const pct = (a, b) => (b > 0 ? Math.round(a / b * 100) : null);
  const open = input.open || [];
  if (open.length) add({ id: 'onbehandeld', niveau: 'hoog', titel: open.length === 1 ? 'Een lead is nog niet opgepakt' : open.length + ' leads zijn nog niet opgepakt', uitleg: 'Deze leads zijn al langer dan een dag binnen, maar er is nog geen belpoging of afspraak geregistreerd. Elke lead heeft geld gekost.', actie: 'Bel ze vandaag. Zijn ze wel gebeld, registreer de belpoging dan in het dashboard, anders kloppen de cijfers niet.', posts: open.slice(0, 5).map((x) => ({ titel: 'Lead binnen op ' + x.binnen, wanneer: Math.round(x.uren / 24) + ' dagen geleden' })) });
  if (spend != null && spend >= norms.cpl && c.leads === 0) add({ id: 'geen_leads_crm', niveau: 'hoog', titel: 'Geld uitgegeven, maar geen enkele lead in het CRM', uitleg: 'In ' + inP + ' is ' + eur(spend) + ' aan advertenties uitgegeven, maar er kwam geen lead van deze praktijk binnen.', actie: 'Open de link uit de advertentie, vul het formulier zelf in en kijk of de lead in het dashboard verschijnt. Gaat de advertentie naar een andere pagina dan het formulier, dan komt er niets binnen.', cijfers: { besteed: eur(spend), leads: 0 } });
  if (input.metaLeads != null && c.leads >= 3 && input.metaLeads === 0) add({ id: 'meta_telt_niet', niveau: 'aandacht', titel: 'Meta telt de leads niet', uitleg: 'Het CRM heeft ' + c.leads + ' leads, maar Meta telt er 0. Dan weet Meta niet welke mensen een aanvraag doen en kan de campagne niet goed leren.', actie: 'Controleer of het Lead-event van de bedankpagina in Meta binnenkomt (Gebeurtenissenbeheer) en of de campagne op dat event optimaliseert.', cijfers: { leads_crm: c.leads, leads_meta: 0 } });
  else if (input.metaLeads != null && input.metaLeads >= 3 && c.leads === 0) add({ id: 'crm_mist', niveau: 'hoog', titel: 'Meta telt leads die niet in het CRM staan', uitleg: 'Meta telt ' + input.metaLeads + ' leads, maar in het CRM staat er geen enkele. Mogelijk gebruikt de campagne een formulier binnen Facebook of Instagram, of een ander formulier.', actie: 'Kijk bij de advertentieset waar de leads terechtkomen (Website of Instant formulier).', cijfers: { leads_meta: input.metaLeads, leads_crm: 0 } });
  const lidRate = pct(c.lid, c.leads); const lidRatePrev = pct(p.lid, p.leads);
  if (lidRate != null && lidRatePrev != null && p.leads >= 5 && lidRatePrev > 0 && lidRate <= lidRatePrev * 0.7) add({ id: 'lid_daling', niveau: 'aandacht', titel: 'Minder leads worden lid', uitleg: 'Van de leads in ' + inP + ' werd ' + lidRate + '% lid, tegen ' + lidRatePrev + '% in de periode ervoor. Let op: leads van de laatste dagen kunnen nog lid worden.', actie: 'Kijk waar het stokt: worden ze gebeld, komen ze op afspraak, en wat zeggen ze in het gesprek?', cijfers: { lid_nu: lidRate + '%', lid_ervoor: lidRatePrev + '%' } });
  if (c.benaderd >= 5 && c.geen_interesse / c.benaderd >= 0.5) add({ id: 'geen_interesse', niveau: 'aandacht', titel: 'Meer dan de helft heeft geen interesse', uitleg: c.geen_interesse + ' van de ' + c.benaderd + ' benaderde leads hebben geen interesse.', actie: 'Vraag na waarom (prijs, afstand, verkeerde verwachting door de advertentie?) en pas zo nodig de advertentie of het aanbod aan.', cijfers: { geen_interesse: c.geen_interesse, benaderd: c.benaderd } });
  const rs = c.reactie_uren.slice().sort((a, b) => a - b);
  if (rs.length >= 3) {
    const med = rs[Math.floor(rs.length / 2)];
    if (med > 24) add({ id: 'traag', niveau: 'aandacht', titel: 'Leads worden laat gebeld', uitleg: 'Meestal zit er meer dan een dag tussen de aanvraag en het eerste contact (middelste waarde: ' + Math.round(med) + ' uur). Hoe sneller, hoe groter de kans op een afspraak.', actie: 'Spreek af dat nieuwe leads dezelfde dag worden gebeld.', cijfers: { reactietijd: Math.round(med) + ' uur' } });
  }
  if (spend != null && c.lid > 0) add({ id: 'kosten_lid', niveau: 'info', titel: 'Kosten per nieuw lid: ' + eur(spend / c.lid), uitleg: 'In ' + inP + ': ' + eur(spend) + ' besteed, ' + c.leads + ' leads, ' + c.afspraak + ' afspraken en ' + c.lid + ' nieuwe leden.', actie: 'Vergelijk dit met wat een lid oplevert; zo weet je of de campagne loont.', cijfers: { per_lead: c.leads ? eur(spend / c.leads) : '-', per_afspraak: c.afspraak ? eur(spend / c.afspraak) : '-', per_lid: eur(spend / c.lid) } });
  if (input.tracked && c.leads >= 3 && c.met_campagne / c.leads < 0.5) add({ id: 'utm', niveau: 'info', titel: 'Van de meeste leads is niet bekend via welke campagne ze kwamen', uitleg: 'Maar ' + c.met_campagne + ' van de ' + c.leads + ' leads hebben een campagnenaam. Daardoor kan per campagne niet worden gezien welke leden oplevert.', actie: 'Zet in de link van elke advertentie de UTM-codes, bijvoorbeeld ?utm_source=meta&utm_campaign={{campaign.id}}.' });
  const order = { hoog: 0, aandacht: 1, goed: 2, info: 3 };
  out.sort((x, y) => order[x.niveau] - order[y.niveau]);
  if (!out.length) out.push(c.leads ? { id: 'rustig', niveau: 'goed', titel: 'Niets bijzonders gevonden', uitleg: 'Alle leads zijn opgepakt en de cijfers zijn vergelijkbaar met de periode ervoor.', actie: 'Geen actie nodig.' } : { id: 'geen_data', niveau: 'info', titel: 'Geen leads in deze periode', uitleg: 'In ' + inP + ' kwam er geen lead binnen en is er niets (of weinig) uitgegeven.', actie: 'Kies een langere periode.' });
  return out.slice(0, 15);
}
// Telt de cijfers van een insights-regel op naar het formaat van campaignSignals.
function campAssistRow(r) {
  let landing = 0;
  if (Array.isArray(r && r.actions)) r.actions.forEach((a) => { if (a && a.action_type === 'landing_page_view') landing += Number(a.value) || 0; });
  return {
    spend: parseFloat((r && r.spend) || 0) || 0,
    impressions: parseInt((r && r.impressions) || 0, 10) || 0,
    reach: parseInt((r && r.reach) || 0, 10) || 0,
    linkClicks: parseInt((r && r.inline_link_clicks) || 0, 10) || 0,
    uLinkClicks: parseInt((r && r.unique_inline_link_clicks) || 0, 10) || 0,
    landing,
    leads: pickLeadCount(r && r.actions) || 0,
  };
}
async function campaignAssistantHandler(req, res) {
  try {
    if (mktClientLocked(req) || !mktCanManage(req)) return res.status(403).json({ error: 'Alleen voor het team' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    // Vervaldatum van het token dat echt gebruikt wordt (klant-token gaat voor werkplek-token).
    let tokenExpires = null;
    try {
      const ci = await withReadConnection(async (c) => (await c.query(
        'SELECT (meta_access_token IS NOT NULL) AS has_tok, meta_token_expires_at FROM marketing.client_integrations WHERE client_id=$1 AND workspace_id=$2', [okClient, wsId]
      )).rows[0]) || {};
      if (ci.has_tok) tokenExpires = ci.meta_token_expires_at || null;
      else tokenExpires = ((await withReadConnection(async (c) => (await c.query(
        'SELECT meta_token_expires_at FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
      )).rows[0])) || {}).meta_token_expires_at || null;
    } catch (_) { /* vervaldatum optioneel */ }
    let campIds = [];
    try {
      campIds = await withReadConnection(async (c) => (await c.query(
        `SELECT meta_campaign_id FROM marketing.campaign_links WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL
         UNION
         SELECT meta_campaign_id FROM marketing.campaigns WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL`,
        [wsId, okClient]
      )).rows.map((r) => String(r.meta_campaign_id)).filter(Boolean));
    } catch (_) { campIds = []; }
    const today = agToday();
    const dagen = assistDays(req.body && req.body.dagen);
    const period = { since: agAddDays(today, -dagen), until: agAddDays(today, -1), dagen };
    const prevPeriod = { since: agAddDays(today, -2 * dagen), until: agAddDays(today, -dagen - 1) };
    const input = { dagen, hasAdAccount: !!(creds.token && creds.adAccount), linked: campIds.length, tokenExpires, now: Date.now(), campaigns: [], ads: [] };
    if (input.hasAdAccount && campIds.length) {
      const token = creds.token; const acct = creds.adAccount;
      const filt = JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]);
      const fields = 'spend,impressions,reach,inline_link_clicks,unique_inline_link_clicks,actions';
      let list; let cur; let prev; let adIns; let adsList;
      try {
        [list, cur, prev, adIns, adsList] = await Promise.all([
          graphGetAll(`${acct}/campaigns`, { fields: 'id,name,effective_status,start_time', filtering: filt, access_token: token }),
          graphGetAll(`${acct}/insights`, { level: 'campaign', fields: 'campaign_id,' + fields, time_range: JSON.stringify({ since: period.since, until: period.until }), filtering: filt, access_token: token }),
          graphGetAll(`${acct}/insights`, { level: 'campaign', fields: 'campaign_id,' + fields, time_range: JSON.stringify(prevPeriod), filtering: filt, access_token: token }),
          graphGetAll(`${acct}/insights`, { level: 'ad', fields: 'ad_id,campaign_id,' + fields, time_range: JSON.stringify({ since: period.since, until: period.until }), filtering: filt, access_token: token }),
          graphGetAll(`${acct}/ads`, { fields: 'id,name,effective_status,campaign_id', filtering: filt, access_token: token }),
        ]);
      } catch (e) {
        return res.status(400).json({ error: 'De campagnes konden niet bij Meta worden opgehaald: ' + e.message });
      }
      const byCamp = (rows) => { const m = {}; (rows.data || []).forEach((r) => { m[String(r.campaign_id)] = campAssistRow(r); }); return m; };
      const curM = byCamp(cur); const prevM = byCamp(prev);
      const adM = {}; (adIns.data || []).forEach((r) => { adM[String(r.ad_id)] = campAssistRow(r); });
      input.campaigns = (list.data || []).map((c) => ({ id: String(c.id), name: c.name || '', status: c.effective_status || '', start_time: c.start_time || null, cur: curM[String(c.id)] || campAssistRow({}), prev: prevM[String(c.id)] || campAssistRow({}) }));
      input.ads = (adsList.data || []).map((a) => ({ id: String(a.id), name: a.name || '', campaign_id: String(a.campaign_id), status: a.effective_status || '', cur: adM[String(a.id)] || campAssistRow({}) }));
    }
    const punten = campaignSignals(input);
    // Overzicht per campagne en advertentie (ook gepauzeerde), over de gekozen periode.
    const fig = (k) => {
      const spend = Number(k.spend) || 0; const imp = Number(k.impressions) || 0; const cl = Number(k.linkClicks) || 0; const ld = Number(k.leads) || 0;
      return { besteed: Math.round(spend * 100) / 100, vertoningen: imp, klikken: cl, ctr: imp ? Math.round(cl / imp * 10000) / 100 : null, cpc: cl ? Math.round(spend / cl * 100) / 100 : null, leads: ld, cpl: ld ? Math.round(spend / ld * 100) / 100 : null };
    };
    const overzicht = input.campaigns.map((c) => ({
      naam: c.name, status: c.status, ...fig(c.cur),
      advertenties: input.ads.filter((a) => a.campaign_id === c.id).map((a) => ({ naam: a.name, status: a.status, ...fig(a.cur) }))
        .sort((x, y) => y.besteed - x.besteed),
    }));
    const ex = (req.body && req.body.ai === false) ? { samenvatting: '', ai: false } : await assistExplain('de campagnes van een lokale ondernemer (bijv. een fysiopraktijk of sportschool)', period, punten);
    res.json({ success: true, periode: period, samenvatting: ex.samenvatting, ai: ex.ai, punten, overzicht });
  } catch (e) { res.status(500).json({ error: e.message }); }
}
router.post('/api/mkt/clients/:clientId/campaign-assistant', requireMkt, campaignAssistantHandler);
// Organische assistent: de planning (uit de eigen database, met de controle vooraf van het bord)
// en de Instagram-resultaten van de gekozen periode (7, 14, 21 of 28 dagen; precies de cijfers
// van de rapportage, die vergelijkt met de even lange periode ervoor).
async function organicAssistantHandler(req, res) {
  try {
    if (mktClientLocked(req) || !mktCanManage(req)) return res.status(403).json({ error: 'Alleen voor het team' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const now = Date.now();
    const fmt = (d) => { try { return d ? new Date(d).toLocaleString('nl-NL', { timeZone: 'Europe/Amsterdam', weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : ''; } catch (_) { return ''; } };
    // --- Planning ---
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT id, title, status, scheduled_at, auto_publish, published_at, publish_error, publish_attempts, approval
         FROM marketing.content_posts WHERE workspace_id=$1 AND client_id=$2
          AND (scheduled_at IS NULL OR scheduled_at > now() - interval '14 days')`, [wsId, okClient]
    )).rows);
    const plan = { notReady: [], failed: [], upcoming: 0, pending: [], changes: [] };
    const ts = (r) => (r.scheduled_at ? new Date(r.scheduled_at).getTime() : null);
    let ready = {};
    try { ready = await postReadiness(wsId, okClient); } catch (_) { ready = {}; }
    rows.forEach((r) => {
      const t = ts(r); const done = !!r.published_at || r.status === 'published';
      if (t != null && t >= now && t <= now + 7 * 86400000 && !done) plan.upcoming += 1;
      if (r.auto_publish && !done && t != null && t >= now && ready[r.id] && ready[r.id].status === 'niet_klaar') plan.notReady.push({ titel: r.title || '(zonder titel)', wanneer: fmt(r.scheduled_at), redenen: (ready[r.id].issues || []).slice(0, 3) });
      if (r.auto_publish && !done && t != null && t < now - 30 * 60000 && (r.publish_error || Number(r.publish_attempts) > 0)) plan.failed.push({ titel: r.title || '(zonder titel)', wanneer: fmt(r.scheduled_at), fout: r.publish_error ? String(r.publish_error).slice(0, 200) : null });
      if (r.approval === 'pending' && !done && t != null && t <= now + 3 * 86400000) plan.pending.push({ titel: r.title || '(zonder titel)', wanneer: fmt(r.scheduled_at) });
      if (r.approval === 'changes' && !done) plan.changes.push({ titel: r.title || '(zonder titel)' });
    });
    // --- Instagram (zelfde cijfers als de rapportage) ---
    const today = agToday();
    const dagen = assistDays(req.body && req.body.dagen);
    const period = { since: agAddDays(today, -dagen), until: agAddDays(today, -1), dagen };
    let ig = null;
    const mi = await runInternal(metaInsightsHandler, req, { since: period.since, until: period.until });
    const d = mi.body || {};
    if (mi.status === 200 && d.success) {
      if (d.configured === false) ig = { configured: false };
      else {
        const errs = d.errors && typeof d.errors === 'object' ? Object.values(d.errors).filter(Boolean) : [];
        ig = {
          configured: true,
          error: errs.length ? aiNeutral(String(errs[0])) : null,
          insights: d.insights || null,
          prev: d.insights_prev || {},
          engagement: d.engagement_summary || null,
          split: d.views_split || null,
          posts: Array.isArray(d.contentTypes) ? d.contentTypes.reduce((s2, x) => s2 + (Number(x.count) || 0), 0) : null,
          types: Array.isArray(d.contentTypes) ? d.contentTypes : [],
          best: Array.isArray(d.topPosts) && d.topPosts.length ? d.topPosts[0] : null,
          followerDelta: d.insights && d.insights.follower_delta != null ? d.insights.follower_delta : null,
        };
      }
    } else {
      ig = { configured: true, insights: null, error: (d && d.error) ? aiNeutral(String(d.error)) : 'onbekende fout' };
    }
    const norms = (await loadOrganicKpis(wsId)).kpis;
    const punten = organicSignals({ now, plan, ig, dagen }, norms);
    const ex = (req.body && req.body.ai === false) ? { samenvatting: '', ai: false } : await assistExplain('de organische Instagram-content en de contentplanning van een lokale ondernemer (bijv. een fysiopraktijk of sportschool)', period, punten);
    res.json({ success: true, periode: period, samenvatting: ex.samenvatting, ai: ex.ai, punten });
  } catch (e) { res.status(500).json({ error: e.message }); }
}
router.post('/api/mkt/clients/:clientId/organic-assistant', requireMkt, organicAssistantHandler);
// Van advertentie tot lid: uitgaven in Meta naast de leads, afspraken en leden van de gekoppelde
// praktijk in het CRM (alleen lezen). Geen namen, e-mail of telefoon: alleen aantallen en datums.
// Alleen het team; de praktijk koppelt de superadmin (migratie 038). Uit: MKT_LEADFUNNEL=0.
function leadFunnelOn() { return process.env.MKT_LEADFUNNEL !== '0'; }
async function leadRowsFor(code, sinceYmd, untilYmd) {
  // Amsterdamse daggrenzen; [since 00:00, until+1 00:00).
  const base = `SELECT l.id, l.aangemaakt_op, l.status, l.funnel_stage, l.appointment_datetime, l.appointment_date, l.contacted_at,
      (SELECT MIN(bp.aangemaakt_op) FROM belpogingen bp WHERE bp.lead_id = l.id) AS eerste_poging,
      (SELECT COUNT(*) FROM belpogingen bp WHERE bp.lead_id = l.id)::int AS pogingen%EXTRA%
    FROM public.leads l
   WHERE l.praktijk_code = $1
     AND l.aangemaakt_op >= ($2::date::timestamp AT TIME ZONE 'Europe/Amsterdam')
     AND l.aangemaakt_op < (($3::date + 1)::timestamp AT TIME ZONE 'Europe/Amsterdam')`;
  try {
    return { rows: await withReadConnection(async (c) => (await c.query(base.replace('%EXTRA%', ', l.utm_source, l.utm_campaign, l.fbclid'), [code, sinceYmd, untilYmd])).rows), tracked: true };
  } catch (_) {
    // Zonder migratie 035 (geen utm-kolommen): dezelfde telling zonder campagnegegevens.
    return { rows: await withReadConnection(async (c) => (await c.query(base.replace('%EXTRA%', ''), [code, sinceYmd, untilYmd])).rows), tracked: false };
  }
}
router.post('/api/mkt/clients/:clientId/lead-funnel', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req) || !mktCanManage(req)) return res.status(403).json({ error: 'Alleen voor het team' });
    if (!leadFunnelOn()) return res.status(503).json({ error: 'Deze functie staat uit.' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const today = agToday();
    const dagen = assistDays(req.body && req.body.dagen);
    const period = { since: agAddDays(today, -dagen), until: agAddDays(today, -1), dagen };
    const prevPeriod = { since: agAddDays(today, -2 * dagen), until: agAddDays(today, -dagen - 1) };
    let code = null;
    if (await clientCrmAvailable()) {
      code = ((await withReadConnection(async (c) => (await c.query('SELECT praktijk_code FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [okClient, wsId])).rows[0])) || {}).praktijk_code || null;
    }
    if (!code) {
      const punten = leadFunnelSignals({ dagen, linked: false });
      return res.json({ success: true, periode: period, samenvatting: '', ai: false, punten, gekoppeld: false, migratie: await clientCrmAvailable() });
    }
    // --- CRM ---
    const cur = await leadRowsFor(code, period.since, period.until);
    const prev = await leadRowsFor(code, prevPeriod.since, prevPeriod.until);
    const curC = leadFunnelCount(cur.rows); const prevC = leadFunnelCount(prev.rows);
    // Nog niet opgepakt: binnen in de laatste 60 dagen, ouder dan 24 uur, geen contact, geen poging, geen afspraak.
    let open = [];
    try {
      const o = await withReadConnection(async (c) => (await c.query(
        `SELECT to_char(l.aangemaakt_op AT TIME ZONE 'Europe/Amsterdam', 'DD-MM-YYYY') AS binnen,
                EXTRACT(EPOCH FROM (now() - l.aangemaakt_op)) / 3600 AS uren
           FROM public.leads l
          WHERE l.praktijk_code = $1 AND l.aangemaakt_op > now() - interval '60 days' AND l.aangemaakt_op < now() - interval '24 hours'
            AND l.contacted_at IS NULL AND l.appointment_datetime IS NULL AND l.appointment_date IS NULL
            AND COALESCE(l.funnel_stage, '') NOT IN ('won', 'lost')
            AND lower(COALESCE(l.status, 'nieuw')) = 'nieuw'
            AND NOT EXISTS (SELECT 1 FROM belpogingen bp WHERE bp.lead_id = l.id)
          ORDER BY l.aangemaakt_op ASC`, [code]
      )).rows);
      open = o.map((r) => ({ binnen: r.binnen, uren: Number(r.uren) || 0 }));
    } catch (_) { open = []; }
    // --- Meta: uitgaven en leads van de gekoppelde campagnes, zelfde periode ---
    let spend = null; let metaLeads = null; let campagnes = [];
    const creds = await resolveClientMeta(wsId, okClient);
    let campIds = [];
    try {
      campIds = await withReadConnection(async (c) => (await c.query(
        `SELECT meta_campaign_id FROM marketing.campaign_links WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL
         UNION SELECT meta_campaign_id FROM marketing.campaigns WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL`, [wsId, okClient]
      )).rows.map((r) => String(r.meta_campaign_id)).filter(Boolean));
    } catch (_) { campIds = []; }
    if (creds.token && creds.adAccount && campIds.length) {
      try {
        const filt = JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]);
        const [ins, list] = await Promise.all([
          graphGetAll(`${creds.adAccount}/insights`, { level: 'campaign', fields: 'campaign_id,spend,actions', time_range: JSON.stringify({ since: period.since, until: period.until }), filtering: filt, access_token: creds.token }),
          graphGetAll(`${creds.adAccount}/campaigns`, { fields: 'id,name', filtering: filt, access_token: creds.token }),
        ]);
        const names = {}; (list.data || []).forEach((x) => { names[String(x.id)] = x.name || ''; });
        spend = 0; metaLeads = 0;
        (ins.data || []).forEach((r) => {
          const sp = parseFloat(r.spend || 0) || 0; const ml = pickLeadCount(r.actions) || 0;
          spend += sp; metaLeads += ml;
          campagnes.push({ id: String(r.campaign_id), naam: names[String(r.campaign_id)] || String(r.campaign_id), besteed: Math.round(sp * 100) / 100, leads_meta: ml });
        });
        spend = Math.round(spend * 100) / 100;
      } catch (_) { spend = null; metaLeads = null; campagnes = []; }
    }
    // Per campagne (alleen als de lead een utm_campaign heeft die gelijk is aan het ID of de naam).
    if (cur.tracked && campagnes.length) {
      const byKey = {};
      campagnes.forEach((cp) => { byKey[cp.id] = cp; byKey[String(cp.naam).trim().toLowerCase()] = cp; cp.leads = 0; cp.afspraak = 0; cp.lid = 0; });
      cur.rows.forEach((r) => {
        const k = String(r.utm_campaign || '').trim(); const cp = byKey[k] || byKey[k.toLowerCase()];
        if (!cp) return;
        const one = leadFunnelCount([r]); cp.leads += 1; cp.afspraak += one.afspraak; cp.lid += one.lid;
      });
    }
    const punten = leadFunnelSignals({ dagen, linked: true, spend, metaLeads, cur: curC, prev: prevC, open, tracked: cur.tracked });
    const strip = (c) => ({ leads: c.leads, benaderd: c.benaderd, afspraak: c.afspraak, lid: c.lid, geen_interesse: c.geen_interesse, via_meta: c.via_meta, met_campagne: c.met_campagne });
    const trechter = { nu: { ...strip(curC), besteed: spend }, ervoor: strip(prevC), leads_meta: metaLeads };
    const ex = await assistExplain('de leads van een praktijk, van advertentie tot nieuw lid (uitgaven, leads, belpogingen, afspraken en leden)', period, punten);
    res.json({ success: true, periode: period, samenvatting: ex.samenvatting, ai: ex.ai, punten, gekoppeld: true, trechter, campagnes: cur.tracked ? campagnes : [] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

router.post('/api/mkt/clients/:clientId/ai/admachine', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    if (!aiConfigured()) return res.status(503).json({ error: 'De analyse is nog niet ingesteld (AI-sleutel ontbreekt in Render).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const skillKey = String((req.body && req.body.skill) || '').trim();
    const skill = ADSKILLS[skillKey];
    if (!skill) return res.status(400).json({ error: 'Onbekende skill' });

    const brief = (req.body && typeof req.body.brief === 'object' && req.body.brief) ? req.body.brief : {};
    const fase = String((req.body && req.body.fase) || '').trim();
    const previous = String((req.body && req.body.previous) || '').slice(0, 8000);

    // Verplichte velden controleren.
    const missing = (skill.fields || [])
      .filter((f) => f.required && !String(brief[f.name] || '').trim())
      .map((f) => f.label);
    if (missing.length) return res.status(400).json({ error: 'Vul eerst in: ' + missing.join(', ') });

    const client = await withReadConnection(async (c) => (await c.query(
      'SELECT name FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [okClient, wsId]
    )).rows[0]) || {};

    const briefLines = [];
    (skill.fields || []).forEach((f) => {
      if (f.name === 'paginatekst' || f.name === 'url') return; // apart afgehandeld
      const v = String(brief[f.name] || '').trim();
      if (v) briefLines.push(f.label + ': ' + v.slice(0, 2000));
    });

    // Conversielek-keuring: pagina-inhoud bepalen (geplakt heeft voorrang, anders ophalen).
    if (skillKey === 'conversielek-keuring') {
      const pasted = String(brief.paginatekst || '').trim();
      const url = String(brief.url || '').trim();
      if (!pasted && !url) return res.status(400).json({ error: 'Geef een URL of plak de pagina-tekst' });
      if (url) briefLines.push('URL: ' + url.slice(0, 500));
      let pageText = '';
      if (pasted) {
        pageText = pasted.slice(0, 12000);
      } else if (url) {
        try { pageText = await fetchPageText(url); } catch (_) { pageText = ''; }
      }
      if (pageText) briefLines.push('Pagina-inhoud (letterlijk, mogelijk ingekort):\n' + pageText);
      else briefLines.push('Pagina-inhoud: kon niet worden opgehaald. Vraag de gebruiker de pagina-tekst te plakken en keur niet op aannames.');
    }

    let system = skill.system;
    if (skill.phased) {
      if (fase === 'varianten') system += '\n\n' + (skill.systemVariants || '');
      else system += '\n\n' + (skill.systemFirst || '');
    }

    let userText = 'Klant: ' + (client.name || 'onbekend') + '\n\n' + briefLines.join('\n');
    if (skill.phased && fase === 'varianten' && previous) {
      userText += '\n\nHet eerste script dat de gebruiker heeft gezien:\n' + previous;
    }

    // Concurrentie-analyse: Claude zoekt daarbij zelf op internet (uit met MKT_ADM_WEBSEARCH=0).
    if (skill.webSearch && admWebSearchOn()) {
      const r = await callClaudeWeb(system, userText, skill.maxTokens || 8000, 5);
      return res.json({ success: true, output: r.text, sources: r.sources, web: true, phased: false, fase: '' });
    }
    const raw = await callClaude(system, userText, skill.maxTokens || 2000);
    res.json({ success: true, output: raw, phased: !!skill.phased, fase: fase || (skill.phased ? 'eerste' : '') });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// STAP 6 - RAPPORTAGE per klant (cijfers uit eigen data)
// =======================================================================
router.get('/api/mkt/clients/:clientId/stats', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const stats = await withReadConnection(async (c) => {
      const posts = (await c.query(
        `SELECT
           COUNT(*)::int AS total,
           COUNT(*) FILTER (WHERE status='published')::int AS published,
           COUNT(*) FILTER (WHERE status='scheduled')::int AS scheduled,
           COUNT(*) FILTER (WHERE approval='pending')::int AS pending,
           COUNT(*) FILTER (WHERE approval='approved')::int AS approved,
           COUNT(*) FILTER (WHERE approval='changes')::int AS changes,
           COUNT(*) FILTER (WHERE scheduled_at >= now())::int AS upcoming
         FROM marketing.content_posts WHERE workspace_id=$1 AND client_id=$2`,
        [wsId, okClient]
      )).rows[0];
      const assets = (await c.query(
        `SELECT
           COUNT(*)::int AS total,
           COUNT(*) FILTER (WHERE resource_type='video')::int AS videos,
           COALESCE(SUM(size_bytes),0)::bigint AS bytes
         FROM marketing.assets WHERE workspace_id=$1 AND client_id=$2`,
        [wsId, okClient]
      )).rows[0];
      const next = (await c.query(
        `SELECT title, scheduled_at FROM marketing.content_posts
          WHERE workspace_id=$1 AND client_id=$2 AND scheduled_at >= now()
          ORDER BY scheduled_at ASC LIMIT 1`,
        [wsId, okClient]
      )).rows[0] || null;
      return { posts, assets, next };
    });
    res.json({ success: true, stats });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 5 - GOEDKEURINGSPORTAAL
// Marketeer zet posts 'ter goedkeuring' en deelt een token-link per klant.
// De klant keurt goed of vraagt wijzigingen, zonder account.
// =======================================================================
const APPROVAL = ['none', 'pending', 'approved', 'changes'];

// Genereer (of vernieuw) de deel-token voor de goedkeuringslink van een klant.
router.post('/api/mkt/clients/:clientId/portal-token', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const token = crypto.randomBytes(24).toString('hex');
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.clients SET approval_token=$1 WHERE id=$2 AND workspace_id=$3 RETURNING approval_token`,
      [token, okClient, wsId]
    )).rows[0]);
    res.json({ success: true, approval_token: row.approval_token });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Publiek: haal de te beoordelen content op via het token (geen login).
router.get('/api/mkt/portal/:token', async (req, res) => {
  try {
    const token = String(req.params.token || '');
    if (token.length < 20) return res.status(404).json({ error: 'Ongeldige link' });
    const client = await withReadConnection(async (c) => (await c.query(
      `SELECT id, name, brand_color FROM marketing.clients WHERE approval_token=$1`, [token]
    )).rows[0]);
    if (!client) return res.status(404).json({ error: 'Link niet gevonden of ingetrokken' });
    const posts = await withReadConnection(async (c) => (await c.query(
      `SELECT p.id, p.title, p.body, p.channel, p.scheduled_at, p.approval, p.approval_note, p.approval_at,
              a.url AS asset_url, a.resource_type AS asset_type
         FROM marketing.content_posts p
         LEFT JOIN marketing.assets a ON a.id = p.asset_id
        WHERE p.client_id=$1 AND p.approval <> 'none'
        ORDER BY p.scheduled_at ASC NULLS LAST, p.created_at DESC`, [client.id]
    )).rows);
    res.json({ success: true, client: { name: client.name, brand_color: client.brand_color }, posts });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Publiek: klant keurt een post goed of vraagt wijzigingen.
router.post('/api/mkt/portal/:token/decision', async (req, res) => {
  try {
    const token = String(req.params.token || '');
    if (token.length < 20) return res.status(404).json({ error: 'Ongeldige link' });
    const { postId, decision, note } = req.body || {};
    if (decision !== 'approved' && decision !== 'changes') return res.status(400).json({ error: 'Ongeldige keuze' });
    const client = await withReadConnection(async (c) => (await c.query(
      `SELECT id FROM marketing.clients WHERE approval_token=$1`, [token]
    )).rows[0]);
    if (!client) return res.status(404).json({ error: 'Link niet gevonden' });
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.content_posts
          SET approval=$1, approval_note=$2, approval_at=now(), updated_at=now()
        WHERE id=$3 AND client_id=$4 AND approval <> 'none'
       RETURNING id, approval, approval_note, approval_at`,
      [decision, (note && String(note).trim().slice(0, 1000)) || null, postId, client.id]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Post niet gevonden' });
    res.json({ success: true, post: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 10 - BESTAANDE META-CAMPAGNES ophalen (read-only)
// Toont wat er al draait op het ad account, zodra de koppeling is ingevuld.
// =======================================================================
router.get('/api/mkt/clients/:clientId/meta-campaigns', requireMkt, async (req, res) => {
  try {
    // Klant-account mag de eigen campagnes alleen-lezen inzien; andere klanten geblokkeerd.
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const adAccount = creds.adAccount;
    if (!token || !adAccount) return res.json({ success: true, configured: false });

    const out = { configured: true, campaigns: [], error: null };
    try {
      const list = await graphGetAll(`${adAccount}/campaigns`, {
        fields: 'name,objective,status,effective_status,daily_budget,lifetime_budget,start_time',
        access_token: token,
      });
      // Cijfers per campagne (laatste 30 dagen), gebundeld opgehaald.
      const stats = {};
      try {
        const ins = await graphGetAll(`${adAccount}/insights`, {
          level: 'campaign', fields: 'campaign_id,spend,impressions,reach,clicks,ctr',
          ...adsDateSel(req), access_token: token,
        });
        (ins.data || []).forEach((r) => { stats[r.campaign_id] = r; });
      } catch (_) { /* cijfers optioneel */ }

      out.campaigns = (list.data || []).map((c) => {
        const s = stats[c.id] || {};
        const budget = c.daily_budget ? (Number(c.daily_budget) / 100) : (c.lifetime_budget ? (Number(c.lifetime_budget) / 100) : null);
        return {
          id: c.id, name: c.name, objective: c.objective,
          status: c.effective_status || c.status,
          budget, budget_type: c.daily_budget ? 'dag' : (c.lifetime_budget ? 'totaal' : null),
          start_time: c.start_time || null,
          spend: s.spend ?? null, impressions: s.impressions ?? null, reach: s.reach ?? null,
          clicks: s.clicks ?? null, ctr: s.ctr ?? null,
        };
      });
    } catch (e) { out.error = e.message; }

    // Klant-account ziet alleen de aan de eigen klant gekoppelde campagnes,
    // nooit de hele ad-account (team houdt de volledige lijst om te koppelen).
    if (mktClientLocked(req)) {
      try {
        const linked = new Set((await withReadConnection(async (c) => (await c.query(
          'SELECT meta_campaign_id FROM marketing.campaign_links WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL', [wsId, okClient]
        )).rows)).map((r) => String(r.meta_campaign_id)));
        out.campaigns = (out.campaigns || []).filter((c) => linked.has(String(c.id)));
      } catch (_) { out.campaigns = []; }
    }

    res.json({ success: true, ...out });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Diagnose profielbezoeken: dagwaarden plus de som over verschillende 30-dagen-
// definities naast elkaar, om te meten welke definitie de Instagram-app gebruikt.
// Gebruik: /api/mkt/debug-profile-views?client=<klantnaam of id> (ingelogd).
router.get('/api/mkt/debug-profile-views', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const q = String(req.query.client || '').trim();
    if (!q) return res.status(400).json({ error: 'Geef ?client=<klantnaam of id> mee' });
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT id FROM marketing.clients WHERE workspace_id=$1 AND (id::text=$2 OR lower(name)=lower($2)) LIMIT 1', [wsId, q]
    )).rows[0]);
    const okClient = row ? await clientInWorkspace(row.id, wsId) : null;
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const route = await pickIgRoute(creds);
    const isIgLogin = route.isIgLogin;
    const get = route.get;
    const tok = route.tok;
    const uid = route.uid;
    if (!uid || !tok) return res.json({ success: false, error: 'Geen Instagram-koppeling voor deze klant' });

    const DAY = 86400;
    const now = Math.floor(Date.now() / 1000);
    // Middernacht van vandaag (min daysBack dagen) in een tijdzone, als Unix-seconden.
    const tzMidnight = (tz, daysBack) => {
      const today = new Intl.DateTimeFormat('en-CA', { timeZone: tz }).format(new Date());
      const naive = Date.parse(today + 'T00:00:00Z') - daysBack * DAY * 1000;
      const d = new Date(naive);
      const off = new Date(d.toLocaleString('en-US', { timeZone: tz })).getTime() - new Date(d.toLocaleString('en-US', { timeZone: 'UTC' })).getTime();
      return Math.floor((naive - off) / 1000);
    };
    const out = { success: true, client: q, source: isIgLogin ? 'instagram-login' : 'facebook', igUserId: uid, now: new Date(now * 1000).toISOString(), windows: {}, daily: [], errors: [] };

    // Som via total_value over een venster, in stukken van max 30 dagen (Meta weigert
    // langere vensters; door de wintertijd kan "30 dagen" 1 uur langer zijn). Zelfde
    // opknip-methode als de rapportage, zodat de uitkomsten vergelijkbaar zijn.
    const CH = 30 * DAY - 1;
    const tv = async (label, s, u) => {
      let total = null; const fouten = [];
      for (let a = s; a < u; a += CH + 1) {
        const b = Math.min(a + CH, u);
        try {
          const r = await get(`${uid}/insights`, { metric: 'profile_views', period: 'day', metric_type: 'total_value', since: String(a), until: String(b), access_token: tok });
          const v = (((r.data || [])[0] || {}).total_value || {}).value;
          if (v != null) total = (total || 0) + Number(v);
        } catch (e) { fouten.push(e.message); }
      }
      out.windows[label] = { van: new Date(s * 1000).toISOString(), tot: new Date(u * 1000).toISOString(), profielbezoeken: total };
      if (fouten.length) out.windows[label].fouten = fouten;
    };
    const A = 'Europe/Amsterdam'; const P = 'America/Los_Angeles';
    await tv('voortschuivend_30d_tot_nu', now - 30 * DAY, now);
    await tv('kalender_30d_tm_vandaag_amsterdam', tzMidnight(A, 29), now);
    await tv('volle_30d_tm_gisteren_amsterdam', tzMidnight(A, 30), tzMidnight(A, 0));
    await tv('volle_30d_tm_eergisteren_amsterdam', tzMidnight(A, 31), tzMidnight(A, 1));
    await tv('volle_30d_tm_gisteren_pacific', tzMidnight(P, 30), tzMidnight(P, 0));
    await tv('voortschuivend_28d_tot_nu', now - 28 * DAY, now);

    // Dagwaarden van de afgelopen ~60 dagen, in stukken van 29 dagen (ruim binnen
    // Meta's limiet). Dubbele dagen op de knip-grenzen worden samengevoegd.
    const byDay = new Map();
    for (let a = now - 60 * DAY; a < now; a += 29 * DAY) {
      const b = Math.min(a + 29 * DAY, now);
      try {
        const r = await get(`${uid}/insights`, { metric: 'profile_views', period: 'day', since: String(a), until: String(b), access_token: tok });
        const vals = (((r.data || [])[0] || {}).values) || [];
        vals.forEach((v) => { if (v.end_time) byDay.set(v.end_time, Number(v.value) || 0); });
      } catch (e) { out.errors.push('dagwaarden: ' + e.message); }
    }
    out.daily = [...byDay.entries()].map(([end_time, value]) => ({ end_time, value }))
      .sort((a, b) => String(a.end_time).localeCompare(String(b.end_time)));
    // Sommen van de laatste N dagwaarden, met en zonder de meest recente dag(en).
    const last = (n, skip) => out.daily.slice(Math.max(0, out.daily.length - n - skip), out.daily.length - skip).reduce((s, x) => s + x.value, 0);
    out.dagsommen = {
      laatste_30_dagwaarden: last(30, 0),
      laatste_30_zonder_laatste_dag: last(30, 1),
      laatste_30_zonder_laatste_2_dagen: last(30, 2),
      laatste_31_dagwaarden: last(31, 0),
    };
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Diagnose voor de open punten (netto volgers, interacties per contenttype, leeftijd,
// actieve tijden). Haalt per punt meerdere varianten op bij Meta, over exact dezelfde
// periode als de rapportage ("Afgelopen 30 dagen" = 30 volle dagen t/m gisteren).
// Alleen lezen; verandert niets aan de rapportage.
// Gebruik: /api/mkt/debug-insights?client=<klantnaam of id> (ingelogd).
router.get('/api/mkt/debug-insights', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const q = String(req.query.client || '').trim();
    if (!q) return res.status(400).json({ error: 'Geef ?client=<klantnaam of id> mee' });
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT id FROM marketing.clients WHERE workspace_id=$1 AND (id::text=$2 OR lower(name)=lower($2)) LIMIT 1', [wsId, q]
    )).rows[0]);
    const okClient = row ? await clientInWorkspace(row.id, wsId) : null;
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const route = await pickIgRoute(creds);
    const isIgLogin = route.isIgLogin;
    const get = route.get;
    const tok = route.tok;
    const uid = route.uid;
    if (!uid || !tok) return res.json({ success: false, error: 'Geen Instagram-koppeling voor deze klant' });

    const DAY = 86400;
    const A = 'Europe/Amsterdam';
    const tzMidnight = (tz, daysBack) => {
      const today = new Intl.DateTimeFormat('en-CA', { timeZone: tz }).format(new Date());
      const naive = Date.parse(today + 'T00:00:00Z') - daysBack * DAY * 1000;
      const d = new Date(naive);
      const off = new Date(d.toLocaleString('en-US', { timeZone: tz })).getTime() - new Date(d.toLocaleString('en-US', { timeZone: 'UTC' })).getTime();
      return Math.floor((naive - off) / 1000);
    };
    // Zelfde venster en zelfde opknip-methode als de rapportage.
    const S = tzMidnight(A, 30);
    const U = tzMidnight(A, 0) - 1;
    const chunks = [];
    for (let s = S; s <= U; s += 30 * DAY) chunks.push([s, Math.min(s + 30 * DAY - 1, U)]);
    const out = { success: true, client: q, source: isIgLogin ? 'instagram-login' : 'facebook', periode: { van: new Date(S * 1000).toISOString(), tot: new Date(U * 1000).toISOString() } };

    // total_value over het venster, optioneel met breakdown; som over de stukken.
    const tv = async (metric, breakdown) => {
      const map = {}; const fouten = [];
      for (const [a, b] of chunks) {
        try {
          const params = { metric, metric_type: 'total_value', period: 'day', since: String(a), until: String(b), access_token: tok };
          if (breakdown) params.breakdown = breakdown;
          const r = await get(`${uid}/insights`, params);
          const t = (((r.data || [])[0] || {}).total_value) || {};
          if (breakdown) {
            const b0 = (t.breakdowns || [])[0];
            ((b0 && b0.results) || []).forEach((x) => { const k = (x.dimension_values || []).join('|') || '?'; map[k] = (map[k] || 0) + (Number(x.value) || 0); });
          } else if (t.value != null) {
            map.totaal = (map.totaal || 0) + Number(t.value);
          }
        } catch (e) { fouten.push(e.message); }
      }
      return fouten.length ? { waarden: map, fouten } : map;
    };

    // 1. Netto volgers
    out.netto_volgers = {};
    out.netto_volgers.follows_and_unfollows = await tv('follows_and_unfollows', null);
    out.netto_volgers.follows_and_unfollows_per_type = await tv('follows_and_unfollows', 'follow_type');
    let bruto = null; const brutoFouten = [];
    for (const [a, b] of chunks) {
      try {
        const r = await get(`${uid}/insights`, { metric: 'follower_count', period: 'day', since: String(a), until: String(b), access_token: tok });
        const vals = (((r.data || [])[0] || {}).values) || [];
        if (vals.length) bruto = (bruto || 0) + vals.reduce((s, v) => s + (Number(v.value) || 0), 0);
      } catch (e) { brutoFouten.push(e.message); }
    }
    out.netto_volgers.nieuwe_volgers_bruto_zoals_nu = bruto;
    if (brutoFouten.length) out.netto_volgers.bruto_fouten = brutoFouten;

    // 2. Interacties per contenttype, per soort interactie
    out.interacties_per_type = {};
    for (const m of ['total_interactions', 'likes', 'comments', 'saves', 'shares', 'reposts', 'replies']) {
      out.interacties_per_type[m] = await tv(m, 'media_product_type');
    }

    // 3. Leeftijd per tijdvenster (in procenten, 1 decimaal)
    const pct = (map) => { const tot = Object.values(map).reduce((s, v) => s + v, 0) || 1; const o = {}; Object.keys(map).sort().forEach((k) => { o[k] = Math.round(map[k] / tot * 1000) / 10; }); return o; };
    const demo = async (metric, timeframe) => {
      try {
        const params = { metric, period: 'lifetime', breakdown: 'age', metric_type: 'total_value', access_token: tok };
        if (timeframe) params.timeframe = timeframe;
        const r = await get(`${uid}/insights`, params);
        const b0 = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
        const map = {};
        ((b0 && b0.results) || []).forEach((x) => { map[(x.dimension_values || [])[0] || '?'] = Number(x.value) || 0; });
        return Object.keys(map).length ? pct(map) : { leeg: true };
      } catch (e) { return { fout: e.message }; }
    };
    out.leeftijd = {};
    for (const tf of ['this_week', 'last_14_days', 'last_30_days', 'last_90_days', 'this_month', 'prev_month', null]) {
      out.leeftijd['volgers_' + (tf || 'zonder_timeframe')] = await demo('follower_demographics', tf);
    }
    // Leeftijd x geslacht: met en zonder volgers met onbekend geslacht (U). De app
    // toont leeftijd opgesplitst naar vrouwen/mannen en rekent mogelijk zonder U.
    try {
      const r = await get(`${uid}/insights`, { metric: 'follower_demographics', period: 'lifetime', breakdown: 'age,gender', metric_type: 'total_value', access_token: tok });
      const b0 = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
      const alle = {}; const fm = {}; const perGeslacht = {};
      ((b0 && b0.results) || []).forEach((x) => {
        const dims = x.dimension_values || []; const age = dims[0] || '?'; const g = dims[1] || '?'; const v = Number(x.value) || 0;
        alle[age] = (alle[age] || 0) + v; perGeslacht[g] = (perGeslacht[g] || 0) + v;
        if (g === 'F' || g === 'M') fm[age] = (fm[age] || 0) + v;
      });
      out.leeftijd.volgers_leeftijd_x_geslacht_alle = Object.keys(alle).length ? pct(alle) : { leeg: true };
      out.leeftijd.volgers_alleen_bekend_geslacht = Object.keys(fm).length ? pct(fm) : { leeg: true };
      out.leeftijd.aantal_volgers_per_geslacht = perGeslacht;
    } catch (e) { out.leeftijd.volgers_leeftijd_x_geslacht = { fout: e.message }; }
    out.leeftijd.bereikt_last_30_days = await demo('reached_audience_demographics', 'last_30_days');
    out.leeftijd.betrokken_last_30_days = await demo('engaged_audience_demographics', 'last_30_days');

    // 5. Interacties per contenttype over verschillende vensters, om te meten hoe Meta
    // de dagen voor dit totaal afbakent (Amsterdam- vs Pacific-dagen, opknippen).
    const P = 'America/Los_Angeles';
    const itBd = async (a, b) => {
      try {
        const r = await get(`${uid}/insights`, { metric: 'total_interactions', metric_type: 'total_value', breakdown: 'media_product_type', period: 'day', since: String(a), until: String(b), access_token: tok });
        const b0 = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
        const m = {};
        ((b0 && b0.results) || []).forEach((x) => { m[(x.dimension_values || [])[0] || '?'] = Number(x.value) || 0; });
        return m;
      } catch (e) { return { fout: e.message }; }
    };
    const sumMaps = (x, y) => {
      if (x.fout || y.fout) return { fout: x.fout || y.fout };
      const o = { ...x }; Object.keys(y).forEach((k) => { o[k] = (o[k] || 0) + y[k]; }); return o;
    };
    const span = (a, b) => `${new Date(a * 1000).toISOString()} -> ${new Date(b * 1000).toISOString()}`;
    const iv = {};
    if (chunks.length > 1) {
      const c0 = await itBd(chunks[0][0], chunks[0][1]);
      const c1 = await itBd(chunks[1][0], chunks[1][1]);
      iv.zoals_rapportage = { venster: span(S, U), ...sumMaps(c0, c1) };
      iv.alleen_groot_stuk = { venster: span(chunks[0][0], chunks[0][1]), ...c0 };
      iv.alleen_klein_eindstuk = { venster: span(chunks[1][0], chunks[1][1]), ...c1 };
    } else {
      iv.zoals_rapportage = { venster: span(S, U), ...(await itBd(S, U)) };
    }
    iv.amsterdam_ingekort_tot_30_dagen = { venster: span(U - 30 * DAY + 1, U), ...(await itBd(U - 30 * DAY + 1, U)) };
    iv.pacific_30_volle_dagen_tm_gisteren = { venster: span(tzMidnight(P, 30), tzMidnight(P, 0)), ...(await itBd(tzMidnight(P, 30), tzMidnight(P, 0))) };
    iv.pacific_30_volle_dagen_tm_eergisteren = { venster: span(tzMidnight(P, 31), tzMidnight(P, 1)), ...(await itBd(tzMidnight(P, 31), tzMidnight(P, 1))) };
    out.interacties_vensters = iv;

    // 4. Actieve tijden: precies zoals de rapportage (hele venster in één keer; door de
    // wintertijd is dat nu 30 dagen + 1 uur), binnen 30 dagen, en zonder periode.
    const online = async (win) => {
      try {
        const params = { metric: 'online_followers', period: 'lifetime', access_token: tok };
        if (win) { params.since = String(win[0]); params.until = String(win[1]); }
        const r = await get(`${uid}/insights`, params);
        const vals = (((r.data || [])[0] || {}).values) || [];
        const sum = {}; const cnt = {}; let leeg = 0;
        vals.forEach((v) => {
          const o = v.value || {};
          if (!Object.keys(o).length) leeg += 1;
          Object.keys(o).forEach((h) => { sum[h] = (sum[h] || 0) + (Number(o[h]) || 0); cnt[h] = (cnt[h] || 0) + 1; });
        });
        const gemPerUur = {};
        Object.keys(sum).sort((x, y) => Number(x) - Number(y)).forEach((h) => { gemPerUur[h] = Math.round(sum[h] / cnt[h]); });
        return { aantal_dagen: vals.length, dagen_zonder_data: leeg, eerste: vals.length ? vals[0].end_time : null, laatste: vals.length ? vals[vals.length - 1].end_time : null, gemiddeld_per_uur_zoals_meta: gemPerUur };
      } catch (e) { return { fout: e.message }; }
    };
    out.actieve_tijden = {
      vensterlengte_uren: Math.round((U - S) / 3600),
      zoals_rapportage: await online([S, U]),
      binnen_30_dagen: await online([U - 30 * DAY + 1, U]),
      zonder_periode: await online(null),
    };

    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Vastgepinde klant voor de hoofd-overzichtspagina. Leeg = algemeen overzicht.
router.get('/api/mkt/overview/pinned-client', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.json({ success: true, clientId: null }); // klant-login: geen andere klant-ID's
    const wsId = req.session.mkt.workspaceId;
    const row = await withReadConnection(async (c) => (await c.query(
      'SELECT overview_client_id FROM marketing.workspaces WHERE id=$1', [wsId]
    )).rows[0]);
    res.json({ success: true, clientId: (row && row.overview_client_id != null) ? row.overview_client_id : null });
  } catch (e) { res.json({ success: true, clientId: null }); }
});
router.put('/api/mkt/overview/pinned-client', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    let cid = req.body ? req.body.clientId : null;
    cid = (cid === null || cid === '' || cid === undefined) ? null : parseInt(cid, 10);
    if (cid != null && isNaN(cid)) return res.status(400).json({ error: 'Ongeldige klant' });
    if (cid != null) {
      const ok = await clientInWorkspace(cid, wsId);
      if (!ok) return res.status(404).json({ error: 'Klant niet gevonden' });
    }
    await withWriteConnection(async (c) => c.query('UPDATE marketing.workspaces SET overview_client_id=$1 WHERE id=$2', [cid, wsId]));
    res.json({ success: true, clientId: cid });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Agency-overzicht: "eigen account"-cijfers, ALLEEN op aanvraag (zwaar: veel
// Meta-calls). 'part=post' = best presterende post van het werkplek-IG.
// 'part=campaigns' = actieve campagnes over de hele workspace (werkplek-ad-account
// plus eventuele eigen ad-accounts van klanten). Zo blijft het overzicht snel en
// betaal je alleen Meta-calls als je de cijfers echt opvraagt.
router.get('/api/mkt/overview/own-account', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const part = String(req.query.part || 'all');
    const wi = await withReadConnection(async (c) => (await c.query(
      'SELECT * FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
    )).rows[0]) || {};
    const wsToken = decryptSecret(wi.meta_access_token) || null;
    const out = { success: true };

    // ---- Best presterende post van de hele workspace ----
    // De beste post over ALLE klanten van deze workspace (plus het werkplek-IG als
    // dat apart is ingesteld). Kosten begrensd: per IG 1 media-call en per IG de
    // beste 2 kandidaten; daarna verrijken we alleen de ~5 beste kandidaten totaal.
    if (part === 'post' || part === 'all') {
      out.bestPost = null; out.postConfigured = false;
      // IG-bronnen verzamelen (uniek per IG-user).
      const sources = new Map();
      if (wsToken && wi.meta_ig_user_id) sources.set(String(wi.meta_ig_user_id), { igUser: wi.meta_ig_user_id, token: wsToken, clientName: null });
      const clientsIg = await withReadConnection(async (c) => (await c.query(
        `SELECT cl.id, cl.name, ci.meta_ig_user_id, ci.meta_access_token
           FROM marketing.clients cl
           LEFT JOIN marketing.client_integrations ci ON ci.client_id=cl.id AND ci.workspace_id=cl.workspace_id
          WHERE cl.workspace_id=$1 AND cl.archived=false`, [wsId]
      )).rows);
      for (const cl of clientsIg) {
        const ig = cl.meta_ig_user_id || null; // alleen de eigen IG van de klant
        const tok = decryptSecret(cl.meta_access_token) || wsToken;
        if (ig && tok && !sources.has(String(ig))) sources.set(String(ig), { igUser: ig, token: tok, clientName: cl.name });
      }
      if (sources.size) out.postConfigured = true;

      const interCount = (p) => (p.likes || 0) + (p.comments || 0) + (p.saved || 0) + (p.shares || 0);
      let candidates = [];
      for (const { igUser, token, clientName } of sources.values()) {
        try {
          const m = await graphGet(`${igUser}/media`, {
            fields: 'id,caption,media_type,timestamp,permalink,like_count,comments_count,media_url,thumbnail_url',
            limit: '8', access_token: token,
          });
          let posts = (m.data || []).map((p) => ({
            id: p.id, caption: (p.caption || '').slice(0, 140), media_type: p.media_type,
            timestamp: p.timestamp, permalink: p.permalink,
            likes: p.like_count ?? 0, comments: p.comments_count ?? 0,
            thumb: p.thumbnail_url || p.media_url || null,
            _token: token, clientName: clientName || null,
          }));
          posts.sort((a, b) => interCount(b) - interCount(a));
          candidates.push(...posts.slice(0, 2));
        } catch (e) { if (!out.postError) out.postError = e.message; }
      }
      // Alleen de beste kandidaten verrijken met per-post insights (bereik -> engagement).
      candidates.sort((a, b) => interCount(b) - interCount(a));
      const top = candidates.slice(0, 5);
      const enrich = async (p) => {
        const trySet = async (metric) => {
          const pin = await graphGet(`${p.id}/insights`, { metric, access_token: p._token });
          (pin.data || []).forEach((row) => {
            const val = (row.total_value && row.total_value.value != null) ? Number(row.total_value.value)
              : (Array.isArray(row.values) && row.values.length ? Number(row.values[0].value) : null);
            if (val != null) p[row.name] = val;
          });
        };
        try { await trySet('reach,views,saved,shares,total_interactions'); }
        catch (_) { try { await trySet('reach,saved,total_interactions'); } catch (__) { /* basiscijfers blijven */ } }
        if (p.reach != null && p.reach > 0) p.engagement = Math.round((interCount(p) / p.reach) * 10000) / 100;
      };
      try { await Promise.all(top.map(enrich)); } catch (_) { /* rapport blijft heel */ }
      top.sort((x, y) => {
        const ex = x.engagement != null ? x.engagement : -1;
        const ey = y.engagement != null ? y.engagement : -1;
        if (ey !== ex) return ey - ex;
        return interCount(y) - interCount(x);
      });
      const best = top[0] || candidates[0] || null;
      if (best) { delete best._token; out.bestPost = best; }
    }

    // ---- Actieve campagnes (hele workspace) ----
    if (part === 'campaigns' || part === 'all') {
      out.campaigns = []; out.campaignsConfigured = false;
      // Unieke (token, ad-account)-paren: werkplek-account + eventuele eigen
      // klant-accounts. Zo vragen we een gedeeld account niet dubbel op.
      const pairs = new Map();
      const wsAd = normalizeAdAccount(wi.meta_ad_account_id);
      if (wsToken && wsAd) pairs.set(wsToken + '|' + wsAd, { token: wsToken, adAccount: wsAd, clientName: null });
      const clients = await withReadConnection(async (c) => (await c.query(
        `SELECT cl.id, cl.name, ci.meta_ad_account_id, ci.meta_access_token
           FROM marketing.clients cl
           LEFT JOIN marketing.client_integrations ci ON ci.client_id=cl.id AND ci.workspace_id=cl.workspace_id
          WHERE cl.workspace_id=$1 AND cl.archived=false`, [wsId]
      )).rows);
      for (const cl of clients) {
        const tok = decryptSecret(cl.meta_access_token) || wsToken;
        const ad = normalizeAdAccount(cl.meta_ad_account_id);
        if (tok && ad) { const k = tok + '|' + ad; if (!pairs.has(k)) pairs.set(k, { token: tok, adAccount: ad, clientName: cl.name }); }
      }
      if (pairs.size) out.campaignsConfigured = true;
      // WORKSPACE-ISOLATIE: alleen campagnes tonen die DEZE workspace echt kent
      // (zelf aangemaakt of gekoppeld). Ad-accounts kunnen tussen workspaces
      // gedeeld zijn; zonder deze filter zou je andermans campagnes zien.
      const knownMap = new Map();
      try {
        const knownRows = await withReadConnection(async (c) => (await c.query(
          `SELECT k.meta_campaign_id AS id, cl.name AS client_name
             FROM marketing.campaigns k JOIN marketing.clients cl ON cl.id=k.client_id
            WHERE k.workspace_id=$1 AND k.meta_campaign_id IS NOT NULL
           UNION
           SELECT l.meta_campaign_id AS id, cl.name AS client_name
             FROM marketing.campaign_links l JOIN marketing.clients cl ON cl.id=l.client_id
            WHERE l.workspace_id=$1 AND l.meta_campaign_id IS NOT NULL`,
          [wsId]
        )).rows);
        knownRows.forEach((r) => { if (r.id) knownMap.set(String(r.id), r.client_name || null); });
      } catch (_) { /* zonder bekende campagnes tonen we niets */ }
      if (!knownMap.size) { out.campaigns = []; }
      else {
        const seen = new Set();
        for (const { token, adAccount } of pairs.values()) {
          try {
            const list = await graphGet(`${adAccount}/campaigns`, {
              fields: 'name,objective,status,effective_status,daily_budget,lifetime_budget', limit: '50', access_token: token,
            });
            const active = (list.data || []).filter((c) => String(c.effective_status || c.status).toUpperCase() === 'ACTIVE' && knownMap.has(String(c.id)));
            if (!active.length) continue;
            const stats = {};
            try {
              const ins = await graphGet(`${adAccount}/insights`, {
                level: 'campaign', fields: 'campaign_id,spend,impressions,actions', date_preset: 'last_30d', limit: '200', access_token: token,
              });
              (ins.data || []).forEach((r) => { stats[r.campaign_id] = r; });
            } catch (_) { /* cijfers optioneel */ }
            for (const c of active) {
              if (seen.has(c.id)) continue; seen.add(c.id);
              const s = stats[c.id] || {};
              const budget = c.daily_budget ? (Number(c.daily_budget) / 100) : (c.lifetime_budget ? (Number(c.lifetime_budget) / 100) : null);
              const leads = pickLeadCount(s.actions);
              const spend = s.spend != null ? Number(s.spend) : null;
              out.campaigns.push({
                id: c.id, name: c.name, clientName: knownMap.get(String(c.id)) || null,
                budget, budget_type: c.daily_budget ? 'dag' : (c.lifetime_budget ? 'totaal' : null),
                spend, leads: (leads != null ? leads : null),
                cpl: (leads && spend != null && leads > 0) ? Math.round((spend / leads) * 100) / 100 : null,
              });
            }
          } catch (_) { /* dit account overslaan, rapport blijft heel */ }
        }
      }
    }

    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 9 - META INSIGHTS in de rapportage (organic + ads)
// Defensief: elk onderdeel apart afgeschermd. Faalt een deel, dan blijft
// de rest werken en toont dat onderdeel gewoon geen data.
// =======================================================================
// De rapportage (Instagram en advertenties) als benoemde functie, zodat de assistent precies
// dezelfde cijfers kan gebruiken (zie runInternal).
async function metaInsightsHandler(req, res) {
  try {
    // Klant-account mag de eigen rapportage alleen-lezen inzien; andere klanten geblokkeerd.
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    // Instagram-login (graph.instagram.com) is per klant en apart van het FB-token.
    // Is die aanwezig, dan lezen we de Instagram-cijfers via de Instagram-eigen Graph
    // met dat token; anders via de Facebook-graph met het FB-token. Voor bestaande
    // klanten (geen ig_login_token) verandert er niets: igGet=graphGet enz.
    // Instagram-login is puur een TERUGVAL. Zodra er een werkende Facebook-route is
    // (Facebook-token + een Instagram-account, van de klant zelf of de werkplek),
    // gebruiken we die. Een los/oud Instagram-login-token wordt dan genegeerd, zodat
    // het nooit een goede Facebook-koppeling verdringt. Alleen klanten zonder enige
    // Facebook-route (geen Instagram-account) vallen terug op de Instagram-login.
    const igRoute = await pickIgRoute(creds);
    const isIgLogin = igRoute.isIgLogin;
    const igGet = igRoute.get;
    const igTok = igRoute.tok;
    const igUid = igRoute.uid;
    if (!token && !isIgLogin) {
      return res.json({ success: true, configured: false });
    }

    const out = { configured: true, account: null, topPosts: null, ads: null, errors: {} };
    // Welke bron de Instagram-cijfers leveren, zodat het in de UI zichtbaar is.
    out.source = isIgLogin ? 'instagram-login' : 'facebook';
    if (igRoute.fbFallback) out.source_note = 'Facebook-route gaf geen toegang tot Instagram; cijfers via Instagram-login.';

    // --- Instagram account: volgers + aantal media ---
    if (igUid) {
      // Meetvenster (Unix) uit de gekozen periode; de frontend stuurt altijd van/tot mee.
      // Daggrenzen in de tijdzone van het account (Instagram meet ook zo), niet in UTC.
      // Anders lopen de cijfers een paar uur uit de pas met de Instagram-app.
      const _okd = (v) => /^\d{4}-\d{2}-\d{2}$/.test(String(v || ''));
      const _RPT_TZ = process.env.MKT_REPORT_TZ || 'Europe/Amsterdam';
      const _tzOffMs = (ms) => {
        const d = new Date(ms);
        const tz = new Date(d.toLocaleString('en-US', { timeZone: _RPT_TZ })).getTime();
        const utc = new Date(d.toLocaleString('en-US', { timeZone: 'UTC' })).getTime();
        return tz - utc; // offset van de tijdzone t.o.v. UTC (onafhankelijk van servertijd)
      };
      const _localUnix = (dateStr, endOfDay) => {
        const naive = new Date(dateStr + (endOfDay ? 'T23:59:59Z' : 'T00:00:00Z')).getTime();
        return Math.floor((naive - _tzOffMs(naive)) / 1000);
      };
      const winU = _okd(req.query.until) ? _localUnix(req.query.until, true) : Math.floor(Date.now() / 1000);
      const winS = _okd(req.query.since) ? _localUnix(req.query.since, false) : (winU - 30 * 24 * 3600);
      try {
        const a = await igGet(`${igUid}`, {
          fields: 'username,followers_count,follows_count,media_count', access_token: igTok,
        });
        out.account = { username: a.username || null, followers: a.followers_count ?? null, following: a.follows_count ?? null, media: a.media_count ?? null };
      } catch (e) { out.errors.account = e.message; }

      // --- Recente posts. We halen een set recente posts op, verrijken ZE ALLEMAAL
      // met per-post cijfers (weergaven, bereik, opgeslagen, gedeeld) en ranken pas
      // daarna op weergaven. Zo staat de best BEKEKEN post ook echt bovenaan (niet
      // die met toevallig de meeste likes). ---
      let allPosts = [];
      try {
        const m = await igGet(`${igUid}/media`, {
          fields: 'id,caption,media_type,timestamp,permalink,like_count,comments_count,media_url,thumbnail_url',
          limit: '50', access_token: igTok,
        });
        allPosts = (m.data || []).map((p) => ({
          id: p.id,
          caption: (p.caption || '').slice(0, 140),
          media_type: p.media_type,
          timestamp: p.timestamp,
          permalink: p.permalink,
          likes: p.like_count ?? 0,
          comments: p.comments_count ?? 0,
          thumb: p.thumbnail_url || p.media_url || null,
        }));
        // Alleen posts binnen de gekozen periode meenemen (ranking + verdeling per periode).
        allPosts = allPosts.filter((p) => { if (!p.timestamp) return true; const ts = Math.floor(new Date(p.timestamp).getTime() / 1000); return ts >= winS && ts <= winU; });
        // Verdeling per contenttype (aantal + interacties), uit alle opgehaalde posts.
        const byType = {};
        for (const p of allPosts) {
          const t = p.media_type || 'ONBEKEND';
          if (!byType[t]) byType[t] = { type: t, count: 0, interactions: 0 };
          byType[t].count += 1;
          byType[t].interactions += (p.likes || 0) + (p.comments || 0);
        }
        out.contentTypes = Object.values(byType).sort((a, b) => b.count - a.count);
      } catch (e) { out.errors.topPosts = e.message; }

      // Per-post cijfers ophalen (Instagram-insights, niet onder de strenge
      // advertentielimiet). Mislukt een post, dan houden we de basiscijfers.
      if (allPosts.length) {
        const enrichPost = async (p) => {
          const trySet = async (metric) => {
            const pin = await igGet(`${p.id}/insights`, { metric, access_token: igTok });
            (pin.data || []).forEach((row) => {
              const val = (row.total_value && row.total_value.value != null) ? Number(row.total_value.value)
                : (Array.isArray(row.values) && row.values.length ? Number(row.values[0].value) : null);
              if (val != null) p[row.name] = val;
            });
          };
          try { await trySet('reach,views,saved,shares,total_interactions'); }
          catch (_) { try { await trySet('reach,saved,total_interactions'); } catch (__) { /* basiscijfers blijven */ } }
          try { await trySet('follows'); } catch (_) { /* follows niet beschikbaar */ }
          // Kliks op de bio-link. Meta heeft het account-totaal uitgefaseerd; het bestaat
          // alleen nog per post via profile_activity (Feed, niet Reels/Video). We halen het
          // daarom alleen op voor feed-posts (foto/carrousel) en tellen het op als terugval
          // voor "Klikken op links". Zo blijven we weg bij nutteloze, trage extra calls.
          if (p.media_type === 'IMAGE' || p.media_type === 'CAROUSEL_ALBUM') {
            try {
              const pa = await igGet(`${p.id}/insights`, { metric: 'profile_activity', breakdown: 'action_type', metric_type: 'total_value', access_token: igTok });
              const bd = ((((pa.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
              if (bd && Array.isArray(bd.results)) bd.results.forEach((x) => { if (((x.dimension_values || [])[0]) === 'BIO_LINK_CLICKED') p._bioLinkClicks = (p._bioLinkClicks || 0) + (Number(x.value) || 0); });
            } catch (_) { /* profile_activity niet beschikbaar voor dit medium */ }
          }
          // Engagement rate volgens de DHC-formule:
          // (likes + reacties + opgeslagen + gedeeld) / bereik * 100.
          if (p.reach != null && p.reach > 0) {
            const inter = (p.likes || 0) + (p.comments || 0) + (p.saved || 0) + (p.shares || 0);
            p.engagement = Math.round((inter / p.reach) * 10000) / 100;
          }
        };
        try { await Promise.all(allPosts.map(enrichPost)); } catch (_) { /* rapport blijft heel */ }
        // Ranken op engagement rate (DHC-formule). Posts zonder bereik/engagement
        // komen onderaan; bij gelijke engagement rangschikken we op aantal interacties.
        const interCount = (p) => (p.likes || 0) + (p.comments || 0) + (p.saved || 0) + (p.shares || 0);
        allPosts.sort((x, y) => {
          const ex = x.engagement != null ? x.engagement : -1;
          const ey = y.engagement != null ? y.engagement : -1;
          if (ey !== ex) return ey - ex;
          return interCount(y) - interCount(x);
        });
        out.topPosts = allPosts.slice(0, 10);
        // Minst presterende post: de laagste op engagement rate BINNEN dezelfde lijst
        // die de rapportage toont (topPosts), zodat het altijd een post is die je ook
        // in de rapportage terugziet, met exact dezelfde cijfers. Alleen posts met een
        // berekende engagement rate tellen mee; alleen tonen als er meer dan 1 is.
        const _ranked = out.topPosts.filter((p) => p.engagement != null);
        out.worstPost = _ranked.length > 1 ? _ranked[_ranked.length - 1] : null;
        // Gemiddelde engagement rate over ALLE posts in de periode (niet alleen de top
        // 10), voor de organische KPI-analyse. Zelfde DHC-formule als de posttabel.
        const _engVals = allPosts.map((p) => p.engagement).filter((v) => v != null);
        out.engagement_summary = _engVals.length
          ? { avg: Math.round((_engVals.reduce((s, v) => s + v, 0) / _engVals.length) * 100) / 100, count: _engVals.length }
          : null;
      } else {
        out.topPosts = [];
        out.worstPost = null;
        out.engagement_summary = null;
      }

      // --- Accountstatistieken (laatste 28 dagen). Vereist de permissie
      // instagram_manage_insights. Elke metric apart en volledig afgeschermd:
      // mislukt er een, dan slaan we alleen die over (rapport blijft heel).
      out.insights = {};
      const oneMetric = async (key, params) => {
        try {
          const r = await igGet(`${igUid}/insights`, { ...params, access_token: igTok });
          const row = (r.data && r.data[0]) || null;
          if (!row) return;
          if (row.total_value && row.total_value.value != null) {
            out.insights[key] = Number(row.total_value.value);
          } else if (Array.isArray(row.values) && row.values.length) {
            out.insights[key] = row.values.reduce((s, v) => s + (Number(v.value) || 0), 0);
          }
        } catch (e) { if (!out.errors.insights) out.errors.insights = e.message; }
      };
      // Instagram-venster: gekozen periode of de laatste 30 dagen. De total_value
      // metrics MOETEN een venster (since/until) meekrijgen, anders geeft Meta maar
      // 1 dag terug (dat was de bug: 750 i.p.v. ~10.471 weergaven).
      const igU = winU;
      const igS = winS;
      const igWin = { since: String(igS), until: String(igU) };
      out.insights_period = { since: igS, until: igU };
      // Meta staat deze total_value-metrics maar tot 30 dagen per verzoek toe.
      // Een langere periode (bijv. 22 sept t/m 22 okt = 31 dagen) wordt in zijn
      // geheel afgewezen -> dan kwamen de cijfers veel te laag binnen. We knippen
      // het venster daarom op in stukken van max 30 dagen en tellen die op.
      const CHUNK_SECS = 30 * 24 * 3600;
      const igChunks = [];
      for (let s = igS; s <= igU; s += CHUNK_SECS) igChunks.push([s, Math.min(s + CHUNK_SECS - 1, igU)]);
      const igMetric = async (key, metric) => {
        let total = null;
        for (const [s, u] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric, period: 'day', metric_type: 'total_value', since: String(s), until: String(u), access_token: igTok });
            const row = (r.data && r.data[0]) || null;
            if (row && row.total_value && row.total_value.value != null) total = (total || 0) + Number(row.total_value.value);
          } catch (e) { if (!out.errors.insights) out.errors.insights = e.message; }
        }
        // Alleen als total_value helemaal niets gaf: dagelijkse som over de stukken.
        let daily = null;
        if (total == null) {
          for (const [s, u] of igChunks) {
            try {
              const r = await igGet(`${igUid}/insights`, { metric, period: 'day', since: String(s), until: String(u), access_token: igTok });
              const row = (r.data && r.data[0]) || null;
              if (row && Array.isArray(row.values) && row.values.length) daily = (daily || 0) + row.values.reduce((a, v) => a + (Number(v.value) || 0), 0);
            } catch (e) { /* daily is secundair */ }
          }
        }
        if (total != null) out.insights[key] = total;
        else if (daily != null) out.insights[key] = daily;
        else await oneMetric(key, { metric, period: 'day', metric_type: 'total_value' });
        if (!out.insights_debug) out.insights_debug = {};
        out.insights_debug[key] = { total, daily, chunks: igChunks.length };
      };
      await oneMetric('reach', { metric: 'reach', period: 'days_28' });
      await igMetric('views', 'views');
      await igMetric('profile_views', 'profile_views');
      await igMetric('accounts_engaged', 'accounts_engaged');
      await igMetric('total_interactions', 'total_interactions');
      // Weergaven: de account-metric 'views' geeft bij sommige accounts maar een
      // fractie van de echte weergaven terug. De som van de per-post weergaven
      // benadert Instagram's "Weergaven" beter. We nemen de hoogste (gratis: de
      // posts zijn hierboven al verrijkt met hun per-post weergaven).
      const viewsFromPosts = (allPosts || []).reduce((s, p) => s + (Number(p.views) || 0), 0);
      out.insights_debug = out.insights_debug || {};
      out.insights_debug.views_from_posts = viewsFromPosts;
      out.insights_debug.views_account = (out.insights.views != null ? out.insights.views : null);
      out.insights_debug.posts_in_period = (allPosts || []).length;
      // Instagram's account-"views" is het getal dat de app toont; dat houden we aan.
      // Alleen als die metric helemaal niets gaf, vallen we terug op de som van de posts.
      if ((out.insights.views == null || out.insights.views === 0) && viewsFromPosts > 0) out.insights.views = viewsFromPosts;
      // website_clicks en follower_count zijn DAGELIJKSE metrics die je optelt;
      // ook hier het venster in stukken van max 30 dagen (anders afgewezen).
      const igDailySumChunked = async (key, metric) => {
        let sum = null;
        for (const [s, u] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric, period: 'day', since: String(s), until: String(u), access_token: igTok });
            const row = (r.data && r.data[0]) || null;
            if (row && Array.isArray(row.values) && row.values.length) sum = (sum || 0) + row.values.reduce((a, v) => a + (Number(v.value) || 0), 0);
          } catch (e) { /* dit stuk overslaan */ }
        }
        if (sum != null) out.insights[key] = sum;
      };
      await igDailySumChunked('website_clicks', 'website_clicks');
      // Meta geeft het account-cijfer voor bio-link-kliks niet meer; valt die weg,
      // dan nemen we de som van de per-post bio-link-kliks (zie enrichPost).
      if (out.insights.website_clicks == null) {
        const bioClicks = (allPosts || []).reduce((s, p) => s + (Number(p._bioLinkClicks) || 0), 0);
        if (bioClicks > 0) out.insights.website_clicks = bioClicks;
      }
      const _now = Math.floor(Date.now() / 1000);
      await igDailySumChunked('follower_delta', 'follower_count');
      if (out.insights.follower_delta == null) await oneMetric('follower_delta', { metric: 'follower_count', period: 'day', since: String(_now - 28 * 24 * 3600), until: String(_now) });

      // NETTO nieuwe volgers via dagelijkse snapshots (eind - begin van de periode).
      // Meta geeft geen ontvolgingen/historisch totaal; daarom slaan we het totaal
      // dagelijks zelf op en berekenen we het netto verschil zodra er historie is.
      try {
        if (out.account && out.account.followers != null && await followerSnapshotsAvailable()) {
          const todayStr = new Date().toISOString().slice(0, 10);
          await withWriteConnection(async (c) => c.query(
            `INSERT INTO marketing.follower_snapshots (workspace_id, client_id, day, followers)
             VALUES ($1,$2,$3,$4) ON CONFLICT (client_id, day) DO UPDATE SET followers=EXCLUDED.followers`,
            [wsId, okClient, todayStr, out.account.followers]
          ));
          const sinceStr = new Date(igS * 1000).toISOString().slice(0, 10);
          const startRow = await withReadConnection(async (c) => (await c.query(
            'SELECT followers FROM marketing.follower_snapshots WHERE client_id=$1 AND day <= $2 ORDER BY day DESC LIMIT 1',
            [okClient, sinceStr]
          )).rows[0]);
          if (startRow && startRow.followers != null) {
            out.insights.follower_net = out.account.followers - startRow.followers;
            out.insights.follower_net_since = sinceStr;
          }
        }
      } catch (_) { /* geen netto beschikbaar */ }

      // NETTO volgers zoals Instagram ze toont: volgers erbij (FOLLOWER) min ontvolgingen
      // (NON_FOLLOWER) uit follows_and_unfollows, over exact de gekozen periode. Gemeten
      // (Fleurs Marketing Agency): 92 - 65 = 27, gelijk aan de app. Lukt dit niet, dan
      // blijft de snapshot-berekening hierboven als terugval staan.
      try {
        let fIn = null; let fOut = 0;
        for (const [cs, cu] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric: 'follows_and_unfollows', metric_type: 'total_value', breakdown: 'follow_type', period: 'day', since: String(cs), until: String(cu), access_token: igTok });
            const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
            ((bd && bd.results) || []).forEach((x) => {
              const dv = (x.dimension_values || [])[0]; const v = Number(x.value) || 0;
              if (dv === 'FOLLOWER') fIn = (fIn || 0) + v;
              else if (dv === 'NON_FOLLOWER') fOut += v;
            });
          } catch (_) { /* dit stuk overslaan */ }
        }
        if (fIn != null) {
          out.insights.follower_net = fIn - fOut;
          out.insights.follower_net_since = new Date(igS * 1000).toISOString().slice(0, 10);
        }
      } catch (_) { /* netto via snapshots blijft staan */ }

      // Vorige, even lange periode voor de procentuele verandering (best-effort).
      // Alleen voor de venster-metrics, zodat de vergelijking eerlijk is.
      out.insights_prev = {};
      const prevLen = igU - igS;
      const prevWin = { since: String(igS - prevLen), until: String(igS) };
      const igPrev = async (key, metric, isDelta) => {
        try {
          const params = isDelta ? { metric, period: 'day', ...prevWin, access_token: igTok } : { metric, period: 'day', metric_type: 'total_value', ...prevWin, access_token: igTok };
          const r = await igGet(`${igUid}/insights`, params);
          const row = (r.data && r.data[0]) || null; if (!row) return;
          if (row.total_value && row.total_value.value != null) out.insights_prev[key] = Number(row.total_value.value);
          else if (Array.isArray(row.values) && row.values.length) out.insights_prev[key] = row.values.reduce((s, v) => s + (Number(v.value) || 0), 0);
        } catch (e) { /* vorige periode overslaan */ }
      };
      await igPrev('views', 'views');
      await igPrev('profile_views', 'profile_views');
      await igPrev('accounts_engaged', 'accounts_engaged');
      await igPrev('total_interactions', 'total_interactions');
      await igPrev('website_clicks', 'website_clicks', true);
      await igPrev('follower_delta', 'follower_count', true);

      // Weergaven-splitsingen (best-effort; breakdown-parameters kunnen per
      // Meta-versie verschillen, daarom volledig afgeschermd).
      out.views_split = null;    // volgers vs niet-volgers
      out.views_by_type = null;  // per contenttype (incl. verhalen)
      try {
        let f = 0; let n = 0;
        for (const [cs, cu] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric: 'views', metric_type: 'total_value', breakdown: 'follow_type', period: 'day', since: String(cs), until: String(cu), access_token: igTok });
            const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
            if (bd && Array.isArray(bd.results)) bd.results.forEach((x) => { const dv = (x.dimension_values || [])[0]; const v = Number(x.value) || 0; if (dv === 'FOLLOWER') f += v; else if (dv === 'NON_FOLLOWER') n += v; });
          } catch (e) { /* dit stuk overslaan */ }
        }
        if (f + n > 0) out.views_split = { follower: f, non_follower: n };
      } catch (e) { /* breakdown niet beschikbaar */ }
      try {
        const map = {};
        for (const [cs, cu] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric: 'views', metric_type: 'total_value', breakdown: 'media_product_type', period: 'day', since: String(cs), until: String(cu), access_token: igTok });
            const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
            if (bd && Array.isArray(bd.results)) bd.results.forEach((x) => { const t = (x.dimension_values || [])[0] || '?'; map[t] = (map[t] || 0) + (Number(x.value) || 0); });
          } catch (e) { /* dit stuk overslaan */ }
        }
        const arr = Object.keys(map).map((t) => ({ type: t, value: map[t] })).filter((x) => x.value > 0).sort((a, b) => b.value - a.value);
        if (arr.length) out.views_by_type = arr;
      } catch (e) { /* breakdown niet beschikbaar */ }
      // Interacties per contenttype (Reels, Berichten, Verhalen...) via dezelfde
      // media_product_type-breakdown, zodat het klopt met Instagram zelf.
      out.interactions_by_type = null;
      try {
        const map = {};
        for (const [cs, cu] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric: 'total_interactions', metric_type: 'total_value', breakdown: 'media_product_type', period: 'day', since: String(cs), until: String(cu), access_token: igTok });
            const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
            if (bd && Array.isArray(bd.results)) bd.results.forEach((x) => { const t = (x.dimension_values || [])[0] || '?'; map[t] = (map[t] || 0) + (Number(x.value) || 0); });
          } catch (e) { /* dit stuk overslaan */ }
        }
        const arr = Object.keys(map).map((t) => ({ type: t, value: map[t] })).filter((x) => x.value > 0).sort((a, b) => b.value - a.value);
        if (arr.length) out.interactions_by_type = arr;
      } catch (e) { /* breakdown niet beschikbaar */ }
      // Tweekleurige splitsing (volgers/niet-volgers) per contenttype voor de
      // "Contentprestaties"-grafieken. Meta geeft deze gecombineerde breakdown niet
      // altijd terug; lukt het niet, dan valt de frontend terug op enkelkleurige balken.
      out.views_by_type_split = null;
      out.interactions_by_type_split = null;
      const splitByType = async (metric) => {
        const map = {};
        for (const [cs, cu] of igChunks) {
          try {
            const r = await igGet(`${igUid}/insights`, { metric, metric_type: 'total_value', breakdown: 'media_product_type,follow_type', period: 'day', since: String(cs), until: String(cu), access_token: igTok });
            const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
            if (bd && Array.isArray(bd.results)) bd.results.forEach((x) => { const dims = x.dimension_values || []; const t = dims[0] || '?'; const ft = dims[1] || '?'; const v = Number(x.value) || 0; map[t] = map[t] || { follower: 0, non_follower: 0 }; if (ft === 'FOLLOWER') map[t].follower += v; else if (ft === 'NON_FOLLOWER') map[t].non_follower += v; });
          } catch (_) { /* dit stuk overslaan */ }
        }
        const arr = Object.keys(map).map((t) => ({ type: t, follower: map[t].follower, non_follower: map[t].non_follower })).filter((x) => (x.follower + x.non_follower) > 0).sort((a, b) => (b.follower + b.non_follower) - (a.follower + a.non_follower));
        return arr.length ? arr : null;
      };
      out.views_by_type_split = await splitByType('views');
      out.interactions_by_type_split = await splitByType('total_interactions');

      // CORRECTIE: Meta's total_interactions per contenttype telt "delen" dubbel.
      // Gemeten (Fleurs Marketing Agency, 30 sep t/m 29 okt): total_interactions min
      // shares = exact de som van de knoppen in de Instagram-app (vind-ik-leuks,
      // opmerkingen, reposts, delen, opgeslagen, antwoorden): Reels 749-38=711,
      // Verhalen 170-7=163, Berichten 69-2=67. Uitzetten zonder nieuwe code:
      // MKT_FIX_SHARES_DOUBLE=0. De ruwe Meta-waarden blijven bewaard (_raw).
      out.interactions_correction = null;
      if (process.env.MKT_FIX_SHARES_DOUBLE !== '0' && (out.interactions_by_type || out.interactions_by_type_split)) {
        try {
          const sh = {}; let shOk = false;
          for (const [cs, cu] of igChunks) {
            try {
              const r = await igGet(`${igUid}/insights`, { metric: 'shares', metric_type: 'total_value', breakdown: 'media_product_type', period: 'day', since: String(cs), until: String(cu), access_token: igTok });
              const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
              if (bd && Array.isArray(bd.results)) { shOk = true; bd.results.forEach((x) => { const t = (x.dimension_values || [])[0] || '?'; sh[t] = (sh[t] || 0) + (Number(x.value) || 0); }); }
            } catch (_) { /* dit stuk overslaan */ }
          }
          if (shOk) {
            const shSplitArr = await splitByType('shares');
            const shSplit = {};
            (shSplitArr || []).forEach((x) => { shSplit[x.type] = x; });
            out.interactions_by_type_raw = out.interactions_by_type;
            out.interactions_by_type_split_raw = out.interactions_by_type_split;
            if (out.interactions_by_type) {
              out.interactions_by_type = out.interactions_by_type
                .map((x) => ({ ...x, value: Math.max(0, x.value - (sh[x.type] || 0)) }))
                .sort((a, b) => b.value - a.value);
            }
            let splitExact = true;
            if (out.interactions_by_type_split) {
              out.interactions_by_type_split = out.interactions_by_type_split.map((x) => {
                const s = sh[x.type] || 0;
                if (!s) return x;
                const tot = x.follower + x.non_follower;
                const ss = shSplit[x.type];
                if (ss && (ss.follower + ss.non_follower) === s) {
                  return { ...x, follower: Math.max(0, x.follower - ss.follower), non_follower: Math.max(0, x.non_follower - ss.non_follower) };
                }
                // Geen exacte opsplitsing van delen: totaal exact corrigeren en de
                // verhouding volgers/niet-volgers behouden (alleen de balkverdeling).
                splitExact = false;
                const nt = Math.max(0, tot - s);
                const f = tot > 0 ? Math.round(x.follower * nt / tot) : 0;
                return { ...x, follower: f, non_follower: nt - f };
              }).sort((a, b) => (b.follower + b.non_follower) - (a.follower + a.non_follower));
            }
            out.interactions_correction = { regel: 'total_interactions min shares per contenttype', shares: sh, split_exact: splitExact };
          }
        } catch (_) { /* bij twijfel: ongecorrigeerde Meta-waarden laten staan */ }
      }

      // Dagelijkse reeks over de periode voor de grafiek (weergaven en nieuwe
      // volgers per dag). Afgeschermd; ontbreekt hij, dan gewoon geen grafiek.
      out.series = null;
      try {
        const s = {};
        // Per reeks het venster in stukken van max 30 dagen ophalen en samenvoegen,
        // anders weigert Meta een langere periode en valt de grafiek weg.
        const daily = async (key, metric) => {
          const all = [];
          for (const [cs, cu] of igChunks) {
            try {
              const r = await igGet(`${igUid}/insights`, { metric, period: 'day', since: String(cs), until: String(cu), access_token: igTok });
              const row = (r.data && r.data[0]) || null;
              if (row && Array.isArray(row.values)) row.values.forEach((v) => all.push({ t: v.end_time || null, v: Number(v.value) || 0 }));
            } catch (e) { /* dit stuk overslaan */ }
          }
          if (all.length) s[key] = all;
        };
        await daily('views', 'views');
        await daily('follower_count', 'follower_count');
        if (Object.keys(s).length) out.series = s;
      } catch (e) { /* geen grafiekdata */ }

      if (!Object.keys(out.insights).length) out.insights = null;

      // Demografie van de volgers (leeftijd, geslacht, stad, land). Meta heeft de
      // oude audience_* metrics uitgefaseerd; we gebruiken nu follower_demographics
      // met breakdowns. Lifetime, vereist instagram_manage_insights en 100+ volgers.
      out.demographics = null;
      try {
        const dg = {};
        const fd = async (breakdown, key, topN) => {
          try {
            const r = await igGet(`${igUid}/insights`, {
              metric: 'follower_demographics', period: 'lifetime', timeframe: 'last_30_days',
              breakdown, metric_type: 'total_value', access_token: igTok,
            });
            const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
            if (bd && Array.isArray(bd.results)) {
              let arr = bd.results.map((x) => ({ label: (x.dimension_values || [])[0] || '?', value: Number(x.value) || 0 })).filter((x) => x.value > 0);
              if (key === 'age') arr.sort((a, b) => String(a.label).localeCompare(String(b.label)));
              else arr.sort((a, b) => b.value - a.value);
              if (arr.length) dg[key] = topN ? arr.slice(0, topN) : arr;
            }
          } catch (e) { /* deze breakdown overslaan */ }
        };
        // Leeftijd zoals de Instagram-app: alleen volgers met bekend geslacht (F/M).
        // Gemeten (Fleurs Marketing Agency): exact gelijk aan de app per leeftijdsgroep;
        // inclusief onbekend geslacht week het tot ruim 2 procentpunt af. Lukt dit niet,
        // dan de gewone leeftijdsverdeling als terugval.
        try {
          const r = await igGet(`${igUid}/insights`, {
            metric: 'follower_demographics', period: 'lifetime',
            breakdown: 'age,gender', metric_type: 'total_value', access_token: igTok,
          });
          const bd = ((((r.data || [])[0] || {}).total_value || {}).breakdowns || [])[0];
          const m = {};
          ((bd && bd.results) || []).forEach((x) => {
            const d = x.dimension_values || [];
            if (d[1] === 'F' || d[1] === 'M') m[d[0] || '?'] = (m[d[0] || '?'] || 0) + (Number(x.value) || 0);
          });
          const arr = Object.keys(m).map((k) => ({ label: k, value: m[k] })).filter((x) => x.value > 0)
            .sort((a, b) => String(a.label).localeCompare(String(b.label)));
          if (arr.length) dg.age = arr;
        } catch (_) { /* terugval hieronder */ }
        if (!dg.age) await fd('age', 'age', 0);
        await fd('gender', 'gender', 0);
        await fd('city', 'city', 5);
        await fd('country', 'country', 5);
        // Terugval op de oude (uitgefaseerde) metrics als follower_demographics niets geeft.
        if (!Object.keys(dg).length) {
          const parseTop = async (metric, key, topN) => {
            try {
              const r = await igGet(`${igUid}/insights`, { metric, period: 'lifetime', access_token: igTok });
              const row = (r.data && r.data[0]) || null;
              const val = row && row.values && row.values[0] && row.values[0].value;
              if (val && typeof val === 'object') {
                const arr = Object.keys(val).map((k) => ({ label: k, value: Number(val[k]) || 0 })).sort((a, b) => b.value - a.value);
                dg[key] = topN ? arr.slice(0, topN) : arr;
              }
            } catch (e) { /* deze breakdown overslaan */ }
          };
          await parseTop('audience_gender_age', 'gender_age', 0);
          await parseTop('audience_country', 'country', 5);
          await parseTop('audience_city', 'city', 5);
        }
        if (Object.keys(dg).length) out.demographics = dg;
      } catch (_) { /* geen demografie beschikbaar */ }

      // Actieve tijden van de volgers (per uur). online_followers geeft per dag een
      // object uur->aantal; we middelen per uur over de periode. Afgeschermd.
      out.activeTimes = null;
      out.activeTimesByDay = null; // per weekdag (0=zondag) voor de dagkiezer
      try {
        // Meta weigert hier vensters langer dan 30 dagen (door de wintertijd kan de
        // periode 30 dagen + 1 uur zijn); daarom het venster tot max 30 dagen inkorten.
        const owS = Math.max(igS, igU - 30 * 24 * 3600 + 1);
        const r = await igGet(`${igUid}/insights`, { metric: 'online_followers', period: 'lifetime', since: String(owS), until: String(igU), access_token: igTok });
        const vals = ((r.data || [])[0] || {}).values || [];
        if (vals.length) {
          const sum = {}; const cnt = {};
          const dsum = {}; const dcnt = {}; // per weekdag
          // Meta geeft per dag (end_time = middernacht Amerikaanse tijd na die dag) de
          // uren 0-23 in Amerikaanse (Pacific) tijd. Per uur rekenen we het echte moment
          // uit en zetten we dat om naar uur en weekdag in de accounttijdzone. Gemeten:
          // na omrekening klopt het patroon met de Instagram-app (CET).
          const fmt = new Intl.DateTimeFormat('en-GB', { timeZone: _RPT_TZ, hour: '2-digit', hourCycle: 'h23', weekday: 'short' });
          const WD = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
          vals.forEach((v) => {
            const o = v.value || {};
            const base = v.end_time ? Date.parse(v.end_time) - 24 * 3600 * 1000 : NaN;
            if (isNaN(base)) return;
            Object.keys(o).forEach((hk) => {
              const val = Number(o[hk]) || 0;
              const parts = fmt.formatToParts(new Date(base + Number(hk) * 3600 * 1000));
              const h = Number((parts.find((p) => p.type === 'hour') || {}).value);
              const wd = WD[(parts.find((p) => p.type === 'weekday') || {}).value];
              if (isNaN(h)) return;
              sum[h] = (sum[h] || 0) + val; cnt[h] = (cnt[h] || 0) + 1;
              if (wd != null) { dsum[wd] = dsum[wd] || {}; dcnt[wd] = dcnt[wd] || {}; dsum[wd][h] = (dsum[wd][h] || 0) + val; dcnt[wd][h] = (dcnt[wd][h] || 0) + 1; }
            });
          });
          const hours = Object.keys(sum).map((h) => ({ hour: Number(h), value: Math.round(sum[h] / (cnt[h] || 1)) }));
          if (hours.length) { hours.sort((a, b) => a.hour - b.hour); out.activeTimes = hours; }
          const byDay = {};
          Object.keys(dsum).forEach((wd) => { byDay[wd] = Object.keys(dsum[wd]).map((h) => ({ hour: Number(h), value: Math.round(dsum[wd][h] / (dcnt[wd][h] || 1)) })).sort((a, b) => a.hour - b.hour); });
          if (Object.keys(byDay).length) out.activeTimesByDay = byDay;
        }
      } catch (_) { /* actieve tijden niet beschikbaar */ }
    } else {
      out.errors.account = 'Geen Instagram user ID ingesteld';
    }

    // --- Advertentiecijfers (laatste 30 dagen), alleen campagnes van DEZE klant ---
    if (creds.adAccount) {
      let campIds = [];
      try {
        campIds = await withReadConnection(async (c) => (await c.query(
          `SELECT meta_campaign_id FROM marketing.campaign_links
             WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL
           UNION
           SELECT meta_campaign_id FROM marketing.campaigns
             WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id IS NOT NULL`,
          [wsId, okClient]
        )).rows.map((r) => r.meta_campaign_id).filter(Boolean));
      } catch (_) { campIds = []; }

      if (campIds.length) {
        try {
          const ins = await graphGetAll(`${creds.adAccount}/insights`, {
            level: 'campaign',
            fields: 'spend,impressions,reach,clicks,ctr,unique_ctr,cpc,cpm,frequency,inline_link_clicks,unique_inline_link_clicks,actions',
            ...adsDateSel(req),
            filtering: JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]),
            access_token: token,
          });
          const rows = ins.data || [];
          if (rows.length) {
            let spend = 0; let impressions = 0; let reach = 0; let clicks = 0;
            let linkClicks = 0; let uLinkClicks = 0; let landingViews = 0; let leads = 0;
            let uCtrWeighted = 0; // Terugval: Meta's unieke-CTR (alle klikken), gewogen op vertoningen.
            for (const r of rows) {
              const rowImpr = parseInt(r.impressions || 0, 10) || 0;
              spend += parseFloat(r.spend || 0) || 0;
              impressions += rowImpr;
              reach += parseInt(r.reach || 0, 10) || 0;
              clicks += parseInt(r.clicks || 0, 10) || 0;
              linkClicks += parseInt(r.inline_link_clicks || 0, 10) || 0;
              uLinkClicks += parseInt(r.unique_inline_link_clicks || 0, 10) || 0;
              uCtrWeighted += (parseFloat(r.unique_ctr) || 0) * rowImpr;
              if (Array.isArray(r.actions)) {
                for (const a of r.actions) {
                  if (a && a.action_type === 'landing_page_view') landingViews += Number(a.value) || 0;
                }
              }
              leads += pickLeadCount(r.actions) || 0;
            }
            out.ads = {
              spend: spend.toFixed(2), impressions, reach, clicks,
              link_clicks: linkClicks, landing_page_views: landingViews, leads,
              ctr: impressions ? (clicks / impressions * 100).toFixed(2) : '0.00',
              link_ctr: impressions ? (linkClicks / impressions * 100).toFixed(2) : '0.00',
              // Unieke CTR = unieke LINKklikken / bereik, net als Meta's kolom "Unieke CTR (koppeling)".
              // Niet Meta's unique_ctr (alle klikken), want dat telt ook reacties, profielklikken en uitklappen mee en staat te hoog.
              unique_ctr: reach ? (uLinkClicks / reach * 100).toFixed(2) : (impressions ? (uCtrWeighted / impressions).toFixed(2) : null),
              cpc: linkClicks ? (spend / linkClicks).toFixed(2) : (clicks ? (spend / clicks).toFixed(2) : null),
              cpm: impressions ? (spend / impressions * 1000).toFixed(2) : '0.00',
              frequency: reach ? (impressions / reach).toFixed(2) : null,
              click_to_lp: linkClicks ? (landingViews / linkClicks * 100).toFixed(0) : null,
              lp_to_lead: landingViews ? (leads / landingViews * 100).toFixed(2) : null,
              cost_per_lead: leads > 0 ? (spend / leads).toFixed(2) : null,
            };
          } else {
            out.ads = { empty: true };
          }
        } catch (e) { out.errors.ads = e.message; }

        // Verdieping: campagnes -> ad sets -> advertenties, met resultaten (leads)
        // en kosten per lead. Insights-reads vallen niet onder de strenge
        // advertentielimiet; per niveau afgeschermd zodat een fout het rapport heel laat.
        try {
          const leadFromActions = pickLeadCount;
          const metricsOf = (r) => {
            const spend = parseFloat(r.spend || 0) || 0;
            const impressions = parseInt(r.impressions || 0, 10) || 0;
            const clicks = parseInt(r.clicks || 0, 10) || 0;
            const results = leadFromActions(r.actions);
            return {
              spend: spend.toFixed(2), impressions, reach: parseInt(r.reach || 0, 10) || 0, clicks,
              ctr: r.ctr != null ? Number(r.ctr).toFixed(2) : (impressions ? (clicks / impressions * 100).toFixed(2) : '0.00'),
              cpc: r.cpc != null ? Number(r.cpc).toFixed(2) : (clicks ? (spend / clicks).toFixed(2) : '0.00'),
              results,
              cost_per_result: (results && results > 0) ? (spend / results).toFixed(2) : null,
            };
          };
          const common = { ...adsDateSel(req), filtering: JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]), access_token: token };
          // Prestaties per niveau (alleen entiteiten met data in de periode).
          const adsetR = await graphGetAll(`${creds.adAccount}/insights`, { level: 'adset', fields: 'campaign_id,adset_id,spend,impressions,reach,clicks,ctr,cpc,actions', ...common });
          const adR = await graphGetAll(`${creds.adAccount}/insights`, { level: 'ad', fields: 'adset_id,ad_id,spend,impressions,reach,clicks,ctr,actions', ...common });
          // Entiteiten met live-status (ook zonder uitgaven), zodat zichtbaar is wat live staat.
          const adsetsList = await graphGetAll(`${creds.adAccount}/adsets`, { fields: 'id,name,effective_status,campaign_id,start_time', filtering: JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]), access_token: token });
          const adsList = await graphGetAll(`${creds.adAccount}/ads`, { fields: 'id,name,effective_status,adset_id', filtering: JSON.stringify([{ field: 'campaign.id', operator: 'IN', value: campIds }]), access_token: token });
          const adsetMx = {}; (adsetR.data || []).forEach((r) => { adsetMx[r.adset_id] = metricsOf(r); });
          const adMx = {}; (adR.data || []).forEach((r) => { adMx[r.ad_id] = metricsOf(r); });
          const camps = {};
          campIds.forEach((id) => { camps[id] = { id, adsets: {} }; });
          (adsetsList.data || []).forEach((s) => { const c = camps[s.campaign_id]; if (!c) return; c.adsets[s.id] = { id: s.id, name: s.name, status: s.effective_status || null, live: s.effective_status === 'ACTIVE', start_time: s.start_time || null, ...(adsetMx[s.id] || {}), ads: [] }; });
          (adsList.data || []).forEach((a) => { for (const cid in camps) { const s = camps[cid].adsets[a.adset_id]; if (s) { s.ads.push({ id: a.id, name: a.name, status: a.effective_status || null, live: a.effective_status === 'ACTIVE', ...(adMx[a.id] || {}) }); break; } } });
          // Ad sets en advertenties zonder cijfers in de gekozen periode (meestal gepauzeerd):
          // haal hun totaal sinds de start op. Staat in een APART veld 'lifetime' en telt
          // dus niet mee in de periodetotalen hieronder. Fout hier: gewoon zonder totaal.
          if (common.date_preset !== 'maximum') {
            const lifetimeFor = async (level, idField, items) => {
              const ids = items.map((x) => String(x.id));
              const got = {};
              for (let i = 0; i < ids.length; i += 50) {
                const chunk = ids.slice(i, i + 50);
                const life = await graphGetAll(`${creds.adAccount}/insights`, {
                  level,
                  fields: level === 'adset' ? 'adset_id,spend,impressions,reach,clicks,ctr,cpc,actions' : 'ad_id,spend,impressions,reach,clicks,ctr,actions',
                  date_preset: 'maximum',
                  filtering: JSON.stringify([{ field: `${level}.id`, operator: 'IN', value: chunk }]),
                  access_token: token,
                });
                (life.data || []).forEach((r) => { got[String(r[idField])] = metricsOf(r); });
              }
              items.forEach((x) => { if (got[String(x.id)]) x.lifetime = got[String(x.id)]; });
            };
            const noSet = []; const noAd = [];
            Object.values(camps).forEach((c) => Object.values(c.adsets).forEach((st) => {
              if (!adsetMx[st.id]) noSet.push(st);
              (st.ads || []).forEach((a) => { if (!adMx[a.id]) noAd.push(a); });
            }));
            try { if (noSet.length) await lifetimeFor('adset', 'adset_id', noSet); } catch (_) { /* zonder totaal */ }
            try { if (noAd.length) await lifetimeFor('ad', 'ad_id', noAd); } catch (_) { /* zonder totaal */ }
          }
          // Campagne-totalen: som van de ad sets.
          const sumUp = (list) => {
            let spend = 0; let impressions = 0; let reach = 0; let clicks = 0; let results = 0; let anyRes = false;
            list.forEach((x) => { spend += parseFloat(x.spend || 0) || 0; impressions += x.impressions || 0; reach += x.reach || 0; clicks += x.clicks || 0; if (x.results != null) { results += x.results; anyRes = true; } });
            return { spend: spend.toFixed(2), impressions, reach, clicks, ctr: impressions ? (clicks / impressions * 100).toFixed(2) : '0.00', results: anyRes ? results : null, cost_per_result: (anyRes && results > 0) ? (spend / results).toFixed(2) : null };
          };
          const nowMs = Date.now();
          const tree = Object.values(camps).map((c) => {
            const adsets = Object.values(c.adsets);
            // Gepland = alle ad sets hebben een starttijd in de toekomst (nog niet begonnen).
            const futureStarts = adsets.map((s) => (s.start_time ? new Date(s.start_time).getTime() : null)).filter((t) => t != null);
            const scheduled = adsets.length > 0 && futureStarts.length === adsets.length && futureStarts.every((t) => t > nowMs);
            const scheduledStart = scheduled && futureStarts.length ? new Date(Math.min.apply(null, futureStarts)).toISOString() : null;
            return { id: c.id, ...sumUp(adsets), live_adsets: adsets.filter((s) => s.live).length, scheduled, scheduled_start: scheduledStart, adsets };
          });
          if (tree.length) {
            out.adTree = tree;
            // Totaal aantal leads over alle campagnes, voor de samenvatting.
            let totRes = 0; let anyRes = false;
            tree.forEach((c) => { if (c.results != null) { totRes += c.results; anyRes = true; } });
            if (anyRes && out.ads && !out.ads.empty) {
              out.ads.results = totRes;
              out.ads.cost_per_result = totRes > 0 ? (parseFloat(out.ads.spend) / totRes).toFixed(2) : null;
            }
          }
        } catch (e) { out.errors.adtree = e.message; }
      } else {
        out.ads = { empty: true };
      }
    }

    res.json({ success: true, ...out });
  } catch (e) { res.status(500).json({ error: e.message }); }
}
router.get('/api/mkt/clients/:clientId/meta-insights', requireMkt, metaInsightsHandler);

// Detailstatistieken van één Instagram-post (op aanvraag, als je een post opent).
// Vereist instagram_manage_insights; ontbreekt die, dan geven we permissionMissing
// terug en toont de app alleen likes/reacties.
router.get('/api/mkt/clients/:clientId/media/:mediaId/insights', requireMkt, async (req, res) => {
  try {
    // Klant-account mag de eigen post-cijfers alleen-lezen inzien; andere klanten geblokkeerd.
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    if (!creds.token) return res.status(400).json({ error: 'Geen Meta-koppeling' });
    const mediaId = String(req.params.mediaId || '').replace(/[^0-9_]/g, '');
    if (!mediaId) return res.status(400).json({ error: 'Ongeldige media-id' });
    // Klant-login: alleen posts van het eigen Instagram-account. Het token kan dat van de werkplek
    // zijn, dus zonder deze controle werkte ook het ID van een post van een andere klant.
    if (mktClientLocked(req) && !(await mediaOfAccount(mediaId, creds.igUserId, creds.token))) {
      return res.status(403).json({ error: 'Geen toegang tot deze post' });
    }

    const stats = {};
    let permissionMissing = false;
    const oneMetric = async (key, metric) => {
      try {
        const r = await graphGet(`${mediaId}/insights`, { metric, access_token: creds.token });
        const row = (r.data && r.data[0]) || null;
        if (!row) return;
        if (row.total_value && row.total_value.value != null) stats[key] = Number(row.total_value.value);
        else if (Array.isArray(row.values) && row.values.length) stats[key] = Number(row.values[0].value);
      } catch (e) { if (/permission|#?10\b/i.test(String(e.message))) permissionMissing = true; }
    };
    await oneMetric('reach', 'reach');
    await oneMetric('views', 'views');
    await oneMetric('total_interactions', 'total_interactions');
    await oneMetric('saved', 'saved');
    await oneMetric('shares', 'shares');
    res.json({ success: true, stats, permissionMissing });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 11 - KLANT-LOGIN (klant ziet eigen content, keurt goed, laat notitie na)
// =======================================================================

// Marketeer maakt een klant-login aan voor een specifieke klant.
router.post('/api/mkt/clients/:clientId/login', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager kan een klant-login aanmaken' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const { email, password, full_name } = req.body || {};
    const em = String(email || '').toLowerCase().trim();
    if (!em || !em.includes('@')) return res.status(400).json({ error: 'Geldig e-mailadres verplicht' });

    // Bestaat dit e-mailadres al ergens?
    const existing = await withReadConnection(async (c) => (await c.query(
      'SELECT workspace_id, password_hash, full_name FROM marketing.accounts WHERE email=$1', [em]
    )).rows);
    if (existing.some((a) => String(a.workspace_id) === String(wsId))) {
      return res.status(409).json({ error: 'Er bestaat al een account met dit e-mailadres in deze workspace' });
    }

    let hash; let fname;
    if (existing.length) {
      // Bestaat al in een andere workspace: dezelfde login hergebruiken (gedeeld
      // wachtwoord). Er wordt dan geen nieuw wachtwoord gevraagd/gebruikt.
      hash = existing[0].password_hash;
      fname = (full_name && String(full_name).trim()) || existing[0].full_name || null;
    } else {
      // Nieuw e-mailadres: wachtwoord verplicht.
      if (!password || password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
        return res.status(400).json({ error: 'Wachtwoord: min. 8 tekens, hoofd- en kleine letter en een cijfer' });
      }
      hash = await bcrypt.hash(password, SALT_ROUNDS);
      fname = (full_name && String(full_name).trim()) || null;
    }

    let row;
    try {
      row = await withWriteConnection(async (c) => (await c.query(
        `INSERT INTO marketing.accounts (workspace_id, email, password_hash, full_name, role, client_id, active)
         VALUES ($1,$2,$3,$4,'client',$5,true)
         RETURNING id, email, full_name, role`,
        [wsId, em, hash, fname, okClient]
      )).rows[0]);
    } catch (e) {
      // Bestaat de globale unieke e-mail-index nog (migratie 005 niet gedraaid)?
      if (/duplicate key|unique/i.test(String(e.message))) {
        return res.status(409).json({ error: 'Dit e-mailadres bestaat al in een andere workspace. Voer eerst migratie 005 uit om dezelfde login in meerdere workspaces toe te staan.' });
      }
      throw e;
    }
    res.json({ success: true, account: row, sharedLogin: existing.length > 0 });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Klant keurt een eigen post goed of vraagt wijzigingen (ingelogd).
router.post('/api/mkt/posts/:id/client-decision', requireMkt, async (req, res) => {
  try {
    if (!mktClientLocked(req)) return res.status(403).json({ error: 'Alleen een klant-account' });
    const { decision, note } = req.body || {};
    if (decision !== 'approved' && decision !== 'changes') return res.status(400).json({ error: 'Ongeldige keuze' });
    const wsId = req.session.mkt.workspaceId;
    const cid = mktLockedClientId(req);
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.content_posts
          SET approval=$1, approval_note=$2, approval_at=now(), updated_at=now()
        WHERE id=$3 AND workspace_id=$4 AND client_id=$5 AND approval <> 'none'
       RETURNING id, approval, approval_note`,
      [decision, (note && String(note).trim().slice(0, 1000)) || null, req.params.id, wsId, cid]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Post niet gevonden' });
    res.json({ success: true, post: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Klant laat een vrije notitie achter bij een eigen post.
router.post('/api/mkt/posts/:id/client-note', requireMkt, async (req, res) => {
  try {
    if (!mktClientLocked(req)) return res.status(403).json({ error: 'Alleen een klant-account' });
    const wsId = req.session.mkt.workspaceId;
    const cid = mktLockedClientId(req);
    const note = (req.body && req.body.note != null) ? String(req.body.note).trim().slice(0, 1000) : '';
    const row = await withWriteConnection(async (c) => (await c.query(
      `UPDATE marketing.content_posts SET client_note=$1, updated_at=now()
        WHERE id=$2 AND workspace_id=$3 AND client_id=$4
       RETURNING id, client_note`,
      [note || null, req.params.id, wsId, cid]
    )).rows[0]);
    if (!row) return res.status(404).json({ error: 'Post niet gevonden' });
    res.json({ success: true, post: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 12 - PLANNER: automatisch posten op het geplande tijdstip
// Draait in de server, elke minuut. Alleen posts met auto_publish=true en
// een verstreken scheduled_at worden gepubliceerd. Attempt-limiet + lock.
// =======================================================================
let schedulerBusy = false;
async function runScheduler() {
  if (schedulerBusy) return;
  schedulerBusy = true;
  try {
    // Met migratie 032 (en zonder kill switch) ook de per-kanaal registratie; anders
    // precies de oude werking en blijven posts met 'both' liggen.
    const both = await publishBothAvailable();
    const typesOn = schedTypesOn();
    const hasType = typesOn && await postTypeAvailable();
    const hasCar = typesOn && await postCarouselAvailable();
    const hasReelCover = await postReelCoverAvailable();
    const guard = await publishGuardAvailable();
    const series = hasType && hasCar && await storySeriesAvailable();
    const hasTypeCol = await postTypeAvailable();
    const due = await withReadConnection(async (c) => (await c.query(
      `SELECT p.id, p.workspace_id, p.client_id, p.title, p.body, p.publish_channel, p.publish_attempts,
              ${guard ? 'p.publish_state,' : ''}
              ${series ? 'p.story_done,' : ''}
              ${both ? 'p.ig_published_at, p.fb_published_at,' : ''}
              ${hasType ? 'p.post_type,' : ''}
              ${hasCar ? 'p.carousel_asset_ids,' : ''}
              ${hasReelCover ? "(SELECT rc.url FROM marketing.assets rc WHERE rc.id = p.reel_cover_asset_id AND rc.workspace_id = p.workspace_id AND rc.client_id = p.client_id AND rc.provider = 'cloudinary' AND rc.resource_type = 'image') AS reel_cover_url," : ''}
              a.url AS asset_url, a.resource_type AS asset_type, a.provider AS asset_provider,
              i.meta_access_token, i.meta_ig_user_id, i.meta_page_id
         FROM marketing.content_posts p
         LEFT JOIN marketing.assets a ON a.id = p.asset_id
         LEFT JOIN marketing.client_integrations i ON i.client_id = p.client_id
        WHERE p.auto_publish = true AND p.published_at IS NULL
          AND p.scheduled_at IS NOT NULL AND p.scheduled_at <= now()
          AND p.publish_attempts < 5
          ${both ? '' : "AND COALESCE(p.publish_channel,'') <> 'both'"}
          ${(hasTypeCol && !series) ? "AND COALESCE(p.post_type,'') <> 'storyreeks'" : ''}
        ORDER BY p.scheduled_at ASC
        LIMIT 5`
    )).rows);

    for (const post of due) {
      const doneNow = { instagram: false, facebook: false };
      const setState = async (st) => withWriteConnection(async (c) => c.query(
        'UPDATE marketing.content_posts SET publish_state=$2::jsonb WHERE id=$1', [post.id, st ? JSON.stringify(st) : null]
      ));
      if (!guard) {
        // Direct de poging tellen zodat een mislukking niet oneindig herhaalt.
        await withWriteConnection(async (c) => c.query(
          'UPDATE marketing.content_posts SET publish_attempts = publish_attempts + 1 WHERE id=$1', [post.id]
        ));
      } else {
        const prev = post.publish_state || null;
        // Staat de post nog kort "bezig" (andere server, of net herstart)? Dan eraf blijven.
        if (prev) {
          const age = Date.now() - new Date(prev.at || 0).getTime();
          if (!(age >= PUBLISH_LEASE_MS)) continue;
        }
        // De post opeisen: alleen als niemand anders hem intussen heeft opgepakt. Telt meteen de poging.
        const claimed = await withWriteConnection(async (c) => (await c.query(
          `UPDATE marketing.content_posts
              SET publish_attempts = COALESCE(publish_attempts,0) + 1, publish_state = $3::jsonb
            WHERE id=$1 AND COALESCE(publish_attempts,0) = $2 AND published_at IS NULL
              AND publish_state IS NOT DISTINCT FROM $4::jsonb
            RETURNING id`,
          [post.id, Number(post.publish_attempts) || 0, JSON.stringify({ phase: 'start', at: new Date().toISOString() }), prev ? JSON.stringify(prev) : null]
        )).rows.length);
        if (!claimed) continue;
        // Een vorige poging is afgebroken VLAK VOOR of TIJDENS het echte plaatsen: uitzoeken
        // of de post er al staat, in plaats van hem blind opnieuw te plaatsen.
        if (prev && prev.phase === 'commit') {
          const pch = prev.channel === 'facebook' ? 'facebook' : 'instagram';
          if (pch === 'instagram' && prev.container) {
            try {
              const pc = await resolveClientMeta(post.workspace_id, post.client_id);
              const pr0 = await igPublishRoute(pc);
              if (await igContainerPublished({ get: pr0.get, token: pr0.token }, prev.container)) {
                if (prev.series_index != null) {
                  // Story-reeks: alleen die ene story staat er; de rest volgt hieronder.
                  const n = Number(prev.series_index) + 1;
                  await saveStoryDone(post.id, n);
                  post.story_done = Math.max(Number(post.story_done) || 0, n);
                } else {
                  doneNow.instagram = true;
                  await markChannelPublished(post.id, post.workspace_id, post.client_id, 'instagram');
                }
              }
            } catch (e) {
              // Niet te controleren (bijv. Meta onbereikbaar): niets plaatsen, later opnieuw kijken.
              try {
                await setState({ ...prev, at: new Date().toISOString() });
                await withWriteConnection(async (c) => c.query(
                  'UPDATE marketing.content_posts SET publish_error=$1, updated_at=now() WHERE id=$2',
                  [('Een eerdere poging is afgebroken tijdens het plaatsen. Kon niet controleren of de post al op Instagram staat (' + String((e && e.message) || 'onbekende fout').slice(0, 200) + '). Er is niets opnieuw geplaatst; over 10 minuten volgt een nieuwe controle.').slice(0, 500), post.id]
                ));
              } catch (_) { /* volgende ronde */ }
              continue;
            }
          } else {
            // Facebook kan dit niet terugmelden: nooit blind opnieuw plaatsen, maar stoppen en melden.
            try {
              await withWriteConnection(async (c) => c.query(
                'UPDATE marketing.content_posts SET publish_attempts=5, publish_state=NULL, publish_error=$1, updated_at=now() WHERE id=$2',
                ['De server is herstart precies tijdens het plaatsen op ' + CH_LABEL[pch] + '. Controleer of de post er staat. Staat hij er niet: open de post en sla op, dan wordt hij opnieuw geplaatst. Staat hij er wel: zet Automatisch publiceren uit.', post.id]
              ));
            } catch (_) { /* volgende ronde */ }
            continue;
          }
        }
      }
      const isBoth = both && post.publish_channel === 'both';
      const single = (post.publish_channel === 'facebook') ? 'facebook' : 'instagram';
      // Een story-reeks gaat alleen naar Instagram (ook als er 'beide' is gekozen).
      const isSeries = series && post.post_type === 'storyreeks';
      let targets = (isSeries && isBoth) ? ['instagram'] : (isBoth ? ['instagram', 'facebook'] : [single]);
      const errors = []; const warnings = []; let keepGuard = false;
      // Carrousel met een video en Facebook als kanaal: helemaal niets plaatsen (ook niet op Instagram),
      // met een duidelijke melding. De controle vooraf op het bord waarschuwt hier al voor.
      if (hasType && post.post_type === 'carrousel' && targets.includes('facebook') && fbCarouselOn() && hasCar) {
        const carCheck = await resolveCarouselAssets(post.workspace_id, post.client_id, post.carousel_asset_ids);
        if (carouselHasVideo(carCheck)) { errors.push(FB_CAROUSEL_VIDEO_MSG + ' Er is niets geplaatst.'); targets = []; }
      }
      for (const channel of targets) {
        // Al geplaatst op dit kanaal (eerdere poging of met de hand)? Dan niet nog eens.
        if (doneNow[channel]) continue;
        if (both && ((channel === 'instagram' && post.ig_published_at) || (channel === 'facebook' && post.fb_published_at))) continue;
        // Vlak voor het echte plaatsen vastleggen op welk kanaal (en met welke Instagram-container).
        const beforeCommit = guard ? (async (info) => {
          await setState({ phase: 'commit', channel, container: (info && info.container) ? String(info.container) : null, series_index: (info && info.index != null) ? info.index : null, at: new Date().toISOString() });
        }) : null;
        try {
          // Client-koppeling met terugval op de workspace-koppeling.
          const creds = await resolveClientMeta(post.workspace_id, post.client_id);
          const token = creds.token;
          // Instagram: Facebook-route of Instagram-login; Facebook-pagina: alleen met Facebook-token.
          const igRoute = channel === 'instagram' ? await igPublishRoute(creds) : null;
          if (channel !== 'instagram' && !token) throw new Error('Publiceren naar Facebook vraagt een Facebook-koppeling (Koppel met Facebook).');
          let mediaUrl = null, mediaType = 'image';
          if (post.asset_url && post.asset_provider === 'cloudinary') {
            mediaUrl = post.asset_url;
            mediaType = post.asset_type === 'video' ? 'video' : 'image';
          }
          const caption = post.body || post.title || '';
          if (isSeries) {
            // Story-reeks: alleen Instagram, de stories na elkaar, vanaf waar het gebleven was.
            if (channel !== 'instagram') throw new Error('Een story-reeks kan alleen naar Instagram, niet naar Facebook.');
            const items = (await resolveCarouselAssets(post.workspace_id, post.client_id, post.carousel_asset_ids)).slice(0, STORY_SERIES_MAX);
            if (items.length < 2) throw new Error('Een story-reeks heeft minimaal 2 publieke bestanden nodig (kies ze in de post).');
            const done0 = Math.min(Number(post.story_done) || 0, items.length);
            if (done0 < items.length) {
              const quota = await igPublishingQuota(igRoute);
              if (quota && quota.usage + (items.length - done0) > quota.total) {
                throw new Error('Deze reeks past niet meer binnen de dagelijkse grens van Instagram (' + quota.usage + ' van ' + quota.total + ' plaatsingen via apps gebruikt in de afgelopen 24 uur, de reeks heeft er nog ' + (items.length - done0) + ' nodig). Er is niets geplaatst. Plan de reeks later opnieuw in.');
              }
              await publishStorySeries(igRoute, items, done0, {
                beforeCommit,
                afterItem: async (n) => { await saveStoryDone(post.id, n); post.story_done = n; },
              });
            }
          } else if (hasType && post.post_type === 'carrousel') {
            // Carrousel: dezelfde route als "Nu publiceren". Instagram als carrousel, Facebook als bericht
            // met meerdere foto's (alleen foto's).
            if (channel !== 'instagram' && !fbCarouselOn()) throw new Error('Een carrousel kan alleen naar Instagram, niet naar Facebook.');
            const items = hasCar ? await resolveCarouselAssets(post.workspace_id, post.client_id, post.carousel_asset_ids) : [];
            if (items.length < 2) throw new Error('Een carrousel heeft minimaal 2 publieke bestanden nodig (kies ze in de post).');
            if (channel === 'instagram') await publishCarouselToInstagram(igRoute.igId, igRoute.token, items, caption, igRoute, { beforeCommit });
            else {
              if (!creds.pageId) throw new Error('Facebook Page ID ontbreekt in de koppelingen');
              await publishCarouselToFacebook(creds.pageId, token, items, caption, { beforeCommit });
            }
          } else {
            const pr = await publishToMeta({ meta_ig_user_id: creds.igUserId, meta_page_id: creds.pageId }, token, channel, mediaUrl, mediaType, caption, igRoute, { postType: hasType ? post.post_type : null, coverUrl: (channel === 'instagram' && post.reel_cover_url) ? post.reel_cover_url : null, beforeCommit });
            if (pr && pr.cover_warning) warnings.push('Geplaatst op Instagram, maar zonder eigen omslag (' + String(pr.cover_warning).slice(0, 200) + ').');
          }
          // Direct per kanaal vastleggen, vóór het volgende kanaal.
          const marked = await markChannelPublished(post.id, post.workspace_id, post.client_id, channel);
          doneNow[channel] = true;
          // Kanaal is vastgelegd: de "bezig met plaatsen"-markering mag terug naar "gestart".
          if (guard && marked) { try { await setState({ phase: 'start', at: new Date().toISOString() }); } catch (_) { /* blijft op commit: veilig */ } }
        } catch (e) {
          if (e && e.persistFailed) keepGuard = true;
          const msg = friendlyPublishError(e.message, channel);
          errors.push(isBoth ? (CH_LABEL[channel] + ' mislukt: ' + msg) : msg);
        }
      }
      try {
        if (!errors.length) {
          // Geplaatst. Een waarschuwing (bijv. omslag niet gelukt) blijft zichtbaar bij de post.
          await withWriteConnection(async (c) => c.query(
            `UPDATE marketing.content_posts SET published_at=now(), status='published', publish_error=$2, updated_at=now()${guard ? ', publish_state=NULL' : ''}${await boardColOnPublishSql()} WHERE id=$1`, [post.id, warnings.length ? warnings.join(' ').slice(0, 500) : null]
          ));
        } else {
          await withWriteConnection(async (c) => c.query(
            `UPDATE marketing.content_posts SET publish_error=$1, updated_at=now()${(guard && !keepGuard) ? ', publish_state=NULL' : ''} WHERE id=$2`, [errors.concat(warnings).join(' ').slice(0, 500), post.id]
          ));
        }
      } catch (_) { /* volgende minuut opnieuw */ }
    }
    try { await runAssetRetentionIfDue(); } catch (_) { /* opruimen niet kritisch */ }
    try { await runFollowerSnapshotsIfDue(); } catch (_) { /* snapshots niet kritisch */ }
  } catch (_) { /* infrafout: volgende minuut opnieuw */ }
  finally { schedulerBusy = false; }
}

// Slaat hooguit eens per 24 uur het totale volgersaantal op voor elke klant met
// een Instagram-koppeling. Zo bouwen we automatisch dag-historie op voor NETTO
// nieuwe volgers, ook als niemand de rapportage opent. Eén lichte API-call per
// klant per dag (accountcijfers, ruime limiet, geen advertentielimiet).
async function runFollowerSnapshotsIfDue() {
  const now = Date.now();
  if (global.__mktLastFollowerSnap && (now - global.__mktLastFollowerSnap) < 24 * 60 * 60 * 1000) return;
  if (!(await followerSnapshotsAvailable())) return;
  global.__mktLastFollowerSnap = now;
  let clients = [];
  try {
    clients = await withReadConnection(async (c) => (await c.query(
      'SELECT id, workspace_id FROM marketing.clients ORDER BY id'
    )).rows);
  } catch (_) { return; }
  const todayStr = new Date().toISOString().slice(0, 10);
  for (const cl of clients) {
    try {
      const creds = await resolveClientMeta(cl.workspace_id, cl.id);
      if (!creds.token || !creds.igUserId) continue;
      const a = await graphGet(`${creds.igUserId}`, { fields: 'followers_count', access_token: creds.token });
      if (a && a.followers_count != null) {
        await withWriteConnection(async (c) => c.query(
          `INSERT INTO marketing.follower_snapshots (workspace_id, client_id, day, followers)
           VALUES ($1,$2,$3,$4) ON CONFLICT (client_id, day) DO UPDATE SET followers=EXCLUDED.followers`,
          [cl.workspace_id, cl.id, todayStr, a.followers_count]
        ));
      }
      await sleepMs(300); // rustig aan, ruim binnen de limieten
    } catch (_) { /* deze klant overslaan */ }
  }
}

// Ruimt hooguit eens per 24 uur assets op die ouder zijn dan de bewaartermijn
// van hun werkplek (standaard 60 dagen) EN nergens meer aan gekoppeld zijn
// (geen post, geen campagne). Deploy-veilig: valt terug op 60 dagen als de
// kolom retention_days nog niet bestaat.
async function runAssetRetentionIfDue() {
  const now = Date.now();
  if (global.__mktLastRetention && (now - global.__mktLastRetention) < 24 * 60 * 60 * 1000) return;
  global.__mktLastRetention = now;
  const cond = `a.created_at < now() - (COALESCE(w.retention_days, 60) || ' days')::interval
     AND NOT EXISTS (SELECT 1 FROM marketing.content_posts p WHERE p.asset_id = a.id)
     AND NOT EXISTS (SELECT 1 FROM marketing.campaigns k WHERE k.asset_id = a.id)`;
  // Kandidaten ophalen (met join op retention_days; terugval op vaste 60 dagen als de kolom er nog niet is).
  let rows = [];
  try {
    rows = await withReadConnection(async (c) => (await c.query(
      `SELECT a.id, a.provider, a.public_id, a.resource_type
         FROM marketing.assets a JOIN marketing.workspaces w ON w.id = a.workspace_id
        WHERE ${cond} LIMIT 200`
    )).rows);
  } catch (_) {
    try {
      rows = await withReadConnection(async (c) => (await c.query(
        `SELECT a.id, a.provider, a.public_id, a.resource_type
           FROM marketing.assets a
          WHERE a.created_at < now() - ($1 || ' days')::interval
            AND NOT EXISTS (SELECT 1 FROM marketing.content_posts p WHERE p.asset_id = a.id)
            AND NOT EXISTS (SELECT 1 FROM marketing.campaigns k WHERE k.asset_id = a.id)
          LIMIT 200`, ['60']
      )).rows);
    } catch (_) { rows = []; }
  }
  if (!rows.length) return;
  // Eerst de echte bestanden bij Cloudinary opruimen, dan pas de databaserijen.
  for (const a of rows) {
    if (a.provider === 'cloudinary' && a.public_id) {
      try { await cloudinaryDestroy(a.public_id, a.resource_type); } catch (_) { /* best-effort */ }
    }
  }
  const ids = rows.map((r) => r.id);
  try {
    await withWriteConnection(async (c) => c.query('DELETE FROM marketing.assets WHERE id = ANY($1::bigint[])', [ids]));
  } catch (_) { /* volgende keer opnieuw */ }
}
// Start de planner (eenmalig per proces). Eerste run na 20s, daarna elke 60s.
if (!global.__mktScheduler) {
  global.__mktScheduler = setInterval(runScheduler, 60 * 1000);
  setTimeout(runScheduler, 20 * 1000);
}

// =======================================================================
// STAP 14 - CAMPAGNES BEHEREN op Meta (pauzeren/activeren + budget)
// Hergebruikt het opgeslagen token. Vereist ads_management in het token.
// =======================================================================
async function metaTokenForClient(wsId, clientId) {
  const creds = await resolveClientMeta(wsId, clientId);
  return creds.token;
}

// Campagne pauzeren of activeren.
router.post('/api/mkt/clients/:clientId/meta-campaigns/:campaignId/status', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const status = (req.body && req.body.status === 'ACTIVE') ? 'ACTIVE' : (req.body && req.body.status === 'PAUSED') ? 'PAUSED' : null;
    if (!status) return res.status(400).json({ error: 'Kies pauzeren of activeren' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    await graphPost(`${req.params.campaignId}`, { status, access_token: token });
    res.json({ success: true, status });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Dagbudget van een campagne aanpassen (op alle advertentiesets eronder).
router.post('/api/mkt/clients/:clientId/meta-campaigns/:campaignId/budget', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const euros = Number(req.body && req.body.daily);
    if (!Number.isFinite(euros) || euros < 1) return res.status(400).json({ error: 'Vul een dagbudget in van minimaal 1 euro' });
    const cents = String(Math.round(euros * 100));
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const sets = await graphGet(`${req.params.campaignId}/adsets`, { fields: 'id', limit: '50', access_token: token });
    const ids = (sets.data || []).map((s) => s.id);
    if (!ids.length) return res.status(400).json({ error: 'Deze campagne heeft geen advertentiesets om het budget op te zetten' });
    let done = 0;
    for (const id of ids) { try { await graphPost(`${id}`, { daily_budget: cents, access_token: token }); done++; } catch (_) { /* ga door */ } }
    if (!done) return res.status(400).json({ error: 'Budget aanpassen is niet gelukt (mogelijk CBO of geen rechten)' });
    res.json({ success: true, updated: done });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Naam van een campagne aanpassen (bij Meta en in onze eigen database).
router.post('/api/mkt/clients/:clientId/meta-campaigns/:campaignId/rename', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const name = String((req.body && req.body.name) || '').trim().slice(0, 200);
    if (!name) return res.status(400).json({ error: 'Vul een campagnenaam in' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    await graphPost(`${req.params.campaignId}`, { name, access_token: token });
    // Eigen database bijwerken (best effort: alleen als deze campagne van ons is).
    try {
      await withWriteConnection(async (c) => c.query(
        'UPDATE marketing.campaigns SET name=$1 WHERE meta_campaign_id=$2 AND workspace_id=$3 AND client_id=$4',
        [name, req.params.campaignId, wsId, okClient]
      ));
    } catch (_) { /* database-update niet kritiek */ }
    res.json({ success: true, name });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// STAP 17 - CAMPAGNE-DETAIL: advertentiesets + advertenties beheren
// =======================================================================
// Detail van een campagne: ad sets met hun advertenties.
router.get('/api/mkt/clients/:clientId/meta-campaigns/:campaignId/detail', requireMkt, async (req, res) => {
  try {
    if (!mktClientMayView(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    // Klant-login: alleen campagnes die aan de eigen klant gekoppeld of voor hem gemaakt zijn.
    // Het token kan dat van de werkplek zijn, dus zonder deze controle zou een ander campagne-ID
    // ook werken.
    if (mktClientLocked(req) && !(await clientOwnsCampaign(wsId, okClient, req.params.campaignId))) {
      return res.status(403).json({ error: 'Geen toegang tot deze campagne' });
    }
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const cid = req.params.campaignId;
    const setsRes = await graphGet(`${cid}/adsets`, {
      fields: 'name,effective_status,daily_budget,optimization_goal,billing_event', limit: '50', access_token: token,
    });
    const adsRes = await graphGet(`${cid}/ads`, {
      fields: 'name,effective_status,adset_id,created_time', limit: '100', access_token: token,
    });
    const adsBySet = {};
    const adById = {};
    (adsRes.data || []).forEach((a) => {
      const adObj = { id: a.id, name: a.name, status: a.effective_status, created_time: a.created_time || null, stats: null };
      adById[a.id] = adObj;
      (adsBySet[a.adset_id] = adsBySet[a.adset_id] || []).push(adObj);
    });
    // Resultaten per advertentieset (hele looptijd), defensief opgehaald.
    const statsBySet = {};
    try {
      const si = await graphGet(`${cid}/insights`, {
        level: 'adset', fields: 'adset_id,spend,impressions,reach,clicks,ctr,cpc',
        date_preset: 'maximum', limit: '100', access_token: token,
      });
      (si.data || []).forEach((r) => {
        statsBySet[r.adset_id] = {
          spend: r.spend ?? null, impressions: r.impressions ?? null, reach: r.reach ?? null,
          clicks: r.clicks ?? null, ctr: r.ctr ?? null, cpc: r.cpc ?? null,
        };
      });
    } catch (_) { /* geen cijfers beschikbaar */ }

    // Publieksverdeling (leeftijd/geslacht) per advertentieset, hele looptijd.
    const audienceBySet = {};
    try {
      const ai = await graphGet(`${cid}/insights`, {
        level: 'adset', fields: 'adset_id,impressions,clicks,spend', breakdowns: 'age,gender',
        date_preset: 'maximum', limit: '500', access_token: token,
      });
      (ai.data || []).forEach((r) => {
        if (!r.adset_id) return;
        (audienceBySet[r.adset_id] = audienceBySet[r.adset_id] || []).push({
          age: r.age, gender: r.gender, impressions: r.impressions ?? null, clicks: r.clicks ?? null, spend: r.spend ?? null,
        });
      });
    } catch (_) { /* geen verdeling beschikbaar */ }

    // Resultaten per advertentie (hele looptijd). Attributie 7 dagen klik + 1 dag
    // weergave, zodat leads overeenkomen met hoe wij de campagnes beoordelen.
    try {
      const adi = await graphGet(`${cid}/insights`, {
        level: 'ad',
        fields: 'ad_id,spend,impressions,reach,inline_link_clicks,unique_inline_link_clicks,actions',
        action_attribution_windows: JSON.stringify(['7d_click', '1d_view']),
        date_preset: 'maximum', limit: '200', access_token: token,
      });
      (adi.data || []).forEach((r) => {
        const adObj = adById[r.ad_id];
        if (!adObj) return;
        const spend = parseFloat(r.spend || 0) || 0;
        const reach = parseInt(r.reach || 0, 10) || 0;
        const linkClicks = parseInt(r.inline_link_clicks || 0, 10) || 0;
        const uLinkClicks = parseInt(r.unique_inline_link_clicks || 0, 10) || 0;
        let landingViews = 0;
        if (Array.isArray(r.actions)) {
          for (const a of r.actions) { if (a && a.action_type === 'landing_page_view') landingViews += Number(a.value) || 0; }
        }
        const leads = pickLeadCount(r.actions) || 0;
        adObj.stats = {
          spend: spend.toFixed(2),
          link_clicks: linkClicks,
          unique_ctr: reach ? (uLinkClicks / reach * 100).toFixed(2) : null,
          cpc: linkClicks ? (spend / linkClicks).toFixed(2) : null,
          landing_page_views: landingViews,
          leads,
          cost_per_lead: leads > 0 ? (spend / leads).toFixed(2) : null,
        };
      });
    } catch (_) { /* geen cijfers per advertentie beschikbaar */ }

    const adsets = (setsRes.data || []).map((s) => ({
      id: s.id, name: s.name, status: s.effective_status,
      budget: s.daily_budget ? (Number(s.daily_budget) / 100) : null,
      optimization_goal: s.optimization_goal || null,
      ads: adsBySet[s.id] || [],
      stats: statsBySet[s.id] || null,
      audience: audienceBySet[s.id] || null,
    }));

    // Campagnetotaal (hele looptijd), defensief.
    let totals = null;
    try {
      const ti = await graphGet(`${cid}/insights`, {
        fields: 'spend,impressions,reach,clicks,ctr,cpc,cpm', date_preset: 'maximum', access_token: token,
      });
      const row = (ti.data && ti.data[0]) || null;
      totals = row ? {
        spend: row.spend ?? null, impressions: row.impressions ?? null, reach: row.reach ?? null,
        clicks: row.clicks ?? null, ctr: row.ctr ?? null, cpc: row.cpc ?? null, cpm: row.cpm ?? null,
      } : null;
    } catch (_) { totals = null; }

    res.json({ success: true, adsets, totals });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Advertentieset pauzeren/activeren.
router.post('/api/mkt/clients/:clientId/meta-adsets/:adsetId/status', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const status = (req.body && (req.body.status === 'ACTIVE' || req.body.status === 'PAUSED')) ? req.body.status : null;
    if (!status) return res.status(400).json({ error: 'Kies pauzeren of activeren' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    await graphPost(`${req.params.adsetId}`, { status, access_token: token });
    res.json({ success: true, status });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Advertentieset-budget aanpassen.
router.post('/api/mkt/clients/:clientId/meta-adsets/:adsetId/budget', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const euros = Number(req.body && req.body.daily);
    if (!Number.isFinite(euros) || euros < 1) return res.status(400).json({ error: 'Vul een dagbudget in van minimaal 1 euro' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    await graphPost(`${req.params.adsetId}`, { daily_budget: String(Math.round(euros * 100)), access_token: token });
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Advertentie pauzeren/activeren.
router.post('/api/mkt/clients/:clientId/meta-ads/:adId/status', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const status = (req.body && (req.body.status === 'ACTIVE' || req.body.status === 'PAUSED')) ? req.body.status : null;
    if (!status) return res.status(400).json({ error: 'Kies pauzeren of activeren' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    await graphPost(`${req.params.adId}`, { status, access_token: token });
    res.json({ success: true, status });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Advertentie verwijderen.
router.delete('/api/mkt/clients/:clientId/meta-ads/:adId', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const body = new URLSearchParams({ access_token: token });
    const r = await fetch(`${GRAPH}/${req.params.adId}`, { method: 'DELETE', body });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) throw new Error(j.error ? j.error.message : 'Verwijderen mislukt');
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Naam van een advertentie aanpassen (bij Meta).
router.post('/api/mkt/clients/:clientId/meta-ads/:adId/rename', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const name = String((req.body && req.body.name) || '').trim().slice(0, 200);
    if (!name) return res.status(400).json({ error: 'Vul een advertentienaam in' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    await graphPost(`${req.params.adId}`, { name, access_token: token });
    res.json({ success: true, name });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Haalt de huidige inhoud (Kop, tekst, CTA, link, beeldtype) van een advertentie op.
function parseStorySpec(spec) {
  if (!spec) return null;
  if (spec.video_data) {
    const v = spec.video_data;
    return {
      mediaType: 'video',
      headline: v.title || '',
      caption: v.message || '',
      cta: (v.call_to_action && v.call_to_action.type) || 'LEARN_MORE',
      link: (v.call_to_action && v.call_to_action.value && v.call_to_action.value.link) || '',
      thumb: v.image_url || null,
    };
  }
  if (spec.link_data) {
    const l = spec.link_data;
    return {
      mediaType: 'image',
      headline: l.name || '',
      caption: l.message || '',
      cta: (l.call_to_action && l.call_to_action.type) || 'LEARN_MORE',
      link: l.link || (l.call_to_action && l.call_to_action.value && l.call_to_action.value.link) || '',
      thumb: l.picture || null,
    };
  }
  return null;
}

// Leest de inhoud van een flexibele creative (asset_feed_spec) uit, zodat de
// workspace ook voor advertenties met meerdere teksten de Kop/tekst/CTA/link toont.
// Bij een flexibele creative staat de inhoud niet in object_story_spec maar hierin.
function parseAssetFeed(afs) {
  if (!afs) return null;
  const bodies = Array.isArray(afs.bodies) ? afs.bodies.map((x) => (x && x.text) || '').filter(Boolean) : [];
  const titles = Array.isArray(afs.titles) ? afs.titles.map((x) => (x && x.text) || '').filter(Boolean) : [];
  const ctas = Array.isArray(afs.call_to_action_types) ? afs.call_to_action_types : [];
  const links = Array.isArray(afs.link_urls) ? afs.link_urls : [];
  const isVideo = Array.isArray(afs.videos) && afs.videos.length > 0;
  let thumb = null;
  if (isVideo) thumb = (afs.videos[0] && afs.videos[0].thumbnail_url) || null;
  else if (Array.isArray(afs.images) && afs.images[0]) thumb = afs.images[0].url || null;
  if (!bodies.length && !titles.length && !isVideo && !(Array.isArray(afs.images) && afs.images.length)) return null;
  return {
    mediaType: isVideo ? 'video' : 'image',
    headline: titles[0] || '',
    caption: bodies[0] || '',
    captions: bodies,
    cta: ctas[0] || 'LEARN_MORE',
    link: (links[0] && links[0].website_url) || '',
    thumb,
    flexible: true,
  };
}

router.get('/api/mkt/clients/:clientId/meta-ads/:adId/creative', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const ad = await graphGet(`${req.params.adId}`, { fields: 'name,creative{object_story_spec,asset_feed_spec}', access_token: token });
    const spec = ad.creative && ad.creative.object_story_spec;
    // Flexibele creatives (meerdere teksten) hebben hun inhoud in asset_feed_spec; die
    // heeft voorrang. Oudere flexibele ads hebben in object_story_spec nog een lege
    // link_data-anker, dus zonder deze voorrang zou de workspace die leeg tonen.
    const creative = parseAssetFeed(ad.creative && ad.creative.asset_feed_spec) || parseStorySpec(spec);
    if (!creative) return res.status(400).json({ error: 'Kan de inhoud van deze advertentie niet ophalen (mogelijk niet via de workspace gemaakt).' });
    res.json({ success: true, name: ad.name || '', creative });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Past de inhoud van een advertentie aan: bouwt een nieuwe creative met de
// nieuwe Kop/tekst/CTA/link maar hetzelfde beeld, en zet die op de advertentie.
router.post('/api/mkt/clients/:clientId/meta-ads/:adId/creative', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const adAccount = creds.adAccount;
    if (!token) return res.status(400).json({ error: 'Meta access token ontbreekt' });
    if (!adAccount) return res.status(400).json({ error: 'Ad Account ID ontbreekt' });

    const ad = await graphGet(`${req.params.adId}`, { fields: 'name,creative{object_story_spec,asset_feed_spec}', access_token: token });
    const spec = ad.creative && ad.creative.object_story_spec;
    const afsOld = ad.creative && ad.creative.asset_feed_spec;
    const hasStory = spec && (spec.video_data || spec.link_data);
    const hasFlex = afsOld && (Array.isArray(afsOld.videos) || Array.isArray(afsOld.images) || Array.isArray(afsOld.bodies));
    if (!hasStory && !hasFlex) {
      return res.status(400).json({ error: 'Kan de inhoud van deze advertentie niet ophalen om aan te passen.' });
    }
    const b = req.body || {};
    const headline = (b.headline != null) ? String(b.headline).slice(0, 255) : undefined;
    const caption = (b.caption != null) ? String(b.caption).slice(0, 2000) : undefined;
    const cta = CTA_TYPES.includes(b.cta) ? b.cta : undefined;
    const link = (b.link && /^https?:\/\//i.test(String(b.link))) ? String(b.link).trim() : undefined;

    // Flexibele advertentie (meerdere teksten): de inhoud zit in asset_feed_spec. Die
    // heeft voorrang, ook als er nog een leeg link_data-anker in object_story_spec staat
    // (oudere ads). We bouwen de asset_feed_spec opnieuw op met de nieuwe Kop/tekst/CTA/
    // link en hetzelfde beeld. De eerste tekst wordt aangepast; extra teksten blijven.
    if (hasFlex) {
      const pageId = (spec && spec.page_id) || creds.pageId;
      const isVideo = Array.isArray(afsOld.videos) && afsOld.videos.length > 0;
      const head = (headline !== undefined ? (headline || DEFAULT_AD_HEADLINE)
        : ((Array.isArray(afsOld.titles) && afsOld.titles[0] && afsOld.titles[0].text) || DEFAULT_AD_HEADLINE));
      const newLink = (link !== undefined) ? link
        : ((Array.isArray(afsOld.link_urls) && afsOld.link_urls[0] && afsOld.link_urls[0].website_url) || '');
      const newCta = (cta !== undefined) ? cta
        : ((Array.isArray(afsOld.call_to_action_types) && afsOld.call_to_action_types[0]) || 'LEARN_MORE');
      let bodies = Array.isArray(afsOld.bodies) ? afsOld.bodies.map((x) => ({ text: (x && x.text) || '' })).filter((x) => x.text) : [];
      if (caption !== undefined) bodies = bodies.length ? [{ text: caption }, ...bodies.slice(1)] : [{ text: caption }];
      if (!bodies.length) bodies = [{ text: '' }];
      const newAfs = {
        optimization_type: afsOld.optimization_type || 'DEGREES_OF_FREEDOM',
        ad_formats: afsOld.ad_formats || [isVideo ? 'SINGLE_VIDEO' : 'AUTOMATIC_FORMAT'],
        bodies,
        titles: [{ text: head }],
        call_to_action_types: [newCta],
      };
      if (newLink) newAfs.link_urls = [{ website_url: newLink }];
      if (isVideo) newAfs.videos = afsOld.videos.filter((v) => v && v.video_id).map((v) => ({ video_id: v.video_id, thumbnail_url: v.thumbnail_url }));
      else if (Array.isArray(afsOld.images)) newAfs.images = afsOld.images.filter((im) => im && im.hash).map((im) => ({ hash: im.hash }));
      const firstVid = (newAfs.videos && newAfs.videos[0]) || null;
      const firstImg = (newAfs.images && newAfs.images[0]) || null;
      // Terugval op een enkele-tekst creative als Meta het flexibele formaat weigert.
      const fb = isVideo
        ? JSON.stringify({ page_id: pageId, video_data: { video_id: firstVid && firstVid.video_id, message: bodies[0].text, image_url: firstVid && firstVid.thumbnail_url, call_to_action: { type: newCta, value: { link: newLink } }, title: head } })
        : JSON.stringify({ page_id: pageId, link_data: { message: bodies[0].text, link: newLink, image_hash: firstImg && firstImg.hash, call_to_action: { type: newCta, value: { link: newLink } }, name: head } });
      const built = { primary: { object_story_spec: JSON.stringify({ page_id: pageId }), asset_feed_spec: JSON.stringify(newAfs) }, fallback: { object_story_spec: fb } };
      const creativeF = await createAdCreativeNoAI(adAccount, token, (ad.name || 'advertentie') + ' - creatief', built);
      await graphPost(`${req.params.adId}`, { creative: JSON.stringify({ creative_id: creativeF.id }), access_token: token });
      return res.json({ success: true });
    }

    const newSpec = { page_id: spec.page_id };
    if (spec.video_data) {
      const v = { ...spec.video_data };
      // Meta geeft soms zowel image_url als image_hash terug, maar accepteert er bij het
      // opnieuw aanmaken maar een. Houd de hash (Meta's eigen thumbnail) als beide er zijn.
      if (v.image_hash && v.image_url) delete v.image_url;
      if (headline !== undefined) v.title = headline || DEFAULT_AD_HEADLINE;
      if (!v.title) v.title = DEFAULT_AD_HEADLINE;
      if (caption !== undefined) v.message = caption;
      v.call_to_action = v.call_to_action || { type: 'LEARN_MORE', value: {} };
      if (cta !== undefined) v.call_to_action.type = cta;
      if (link !== undefined) v.call_to_action.value = { ...(v.call_to_action.value || {}), link };
      newSpec.video_data = v;
    } else {
      const l = { ...spec.link_data };
      // Zelfde regel voor afbeeldingen: maar een van picture/image_hash mag mee.
      if (l.image_hash && l.picture) delete l.picture;
      if (headline !== undefined) l.name = headline || DEFAULT_AD_HEADLINE;
      if (!l.name) l.name = DEFAULT_AD_HEADLINE;
      if (caption !== undefined) l.message = caption;
      if (link !== undefined) {
        l.link = link;
        l.call_to_action = l.call_to_action || { type: 'LEARN_MORE', value: {} };
        l.call_to_action.value = { ...(l.call_to_action.value || {}), link };
      }
      if (cta !== undefined) {
        l.call_to_action = l.call_to_action || { type: 'LEARN_MORE', value: { link: l.link } };
        l.call_to_action.type = cta;
      }
      newSpec.link_data = l;
    }

    const creative = await createAdCreativeNoAI(adAccount, token, (ad.name || 'advertentie') + ' - creatief', JSON.stringify(newSpec));
    await graphPost(`${req.params.adId}`, { creative: JSON.stringify({ creative_id: creative.id }), access_token: token });
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Extra advertentie toevoegen aan een bestaande advertentieset. Wordt
// gepauzeerd aangemaakt, zodat er niets gaat uitgeven tot je het activeert.
router.post('/api/mkt/clients/:clientId/meta-adsets/:adsetId/ads', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Naam van de advertentie is verplicht' });
    const link = String(b.link || '').trim();
    if (!/^https?:\/\//i.test(link)) return res.status(400).json({ error: 'Vul een geldige bestemmings-URL in (https://...)' });
    const cta = CTA_TYPES.includes(b.cta) ? b.cta : 'LEARN_MORE';
    const caption = String(b.caption || '').slice(0, 2000);
    const headline = String(b.headline || '').slice(0, 255);

    const creds = await resolveClientMeta(wsId, okClient);
    const token = creds.token;
    const adAccount = creds.adAccount;
    if (!token) return res.status(400).json({ error: 'Meta access token ontbreekt (klant en workspace)' });
    if (!adAccount) return res.status(400).json({ error: 'Ad Account ID ontbreekt (klant en workspace)' });
    if (!creds.pageId) return res.status(400).json({ error: 'Facebook Page ID ontbreekt in de koppelingen van deze klant' });

    if (!b.assetId) return res.status(400).json({ error: 'Kies een afbeelding of video voor de advertentie' });
    const asset = await withReadConnection(async (c) => (await c.query(
      'SELECT url, resource_type, provider FROM marketing.assets WHERE id=$1 AND client_id=$2 AND workspace_id=$3',
      [b.assetId, okClient, wsId]
    )).rows[0]);
    if (!asset || asset.provider !== 'cloudinary' || !asset.url) return res.status(400).json({ error: 'Gekozen bestand niet gevonden of niet publiek' });

    const captionsArr = (Array.isArray(b.captions) && b.captions.length) ? b.captions : [caption];
    const wantedMulti = captionsArr.map((x) => String(x || '').trim()).filter(Boolean).length >= 2;
    const creativeFields = await buildCreative(adAccount, token, creds.pageId, asset, captionsArr, link, cta, headline);
    const creative = await createAdCreativeNoAI(adAccount, token, name + ' - creatief', creativeFields);
    const makeAd = () => graphPost(`${adAccount}/ads`, {
      name, adset_id: req.params.adsetId, creative: JSON.stringify({ creative_id: creative.id }),
      status: 'PAUSED', access_token: token,
    });
    let ad;
    let adsetHealed = false;
    try {
      ad = await makeAd();
    } catch (adErr) {
      // Zelf-herstel: bestaande ad sets die zijn aangemaakt voor de pixel was
      // ingesteld, missen een conversiebron. Meta weigert de advertentie dan
      // met 1487888 (trackingpixel vereist). Zet de pixel alsnog op deze ad set
      // en probeer de advertentie opnieuw, zodat de klant niets hoeft te doen.
      const em = String((adErr && adErr.message) || '');
      if (/1487888/.test(em) && creds.pixelId) {
        await graphPost(`${req.params.adsetId}`, {
          promoted_object: JSON.stringify({ pixel_id: String(creds.pixelId), custom_event_type: 'LEAD' }),
          optimization_goal: 'OFFSITE_CONVERSIONS',
          access_token: token,
        });
        adsetHealed = true;
        ad = await makeAd();
      } else {
        throw adErr;
      }
    }
    // multiTextApplied: null = geen meerdere teksten gevraagd; true/false = of Meta de afwisseling accepteerde.
    res.json({ success: true, ad_id: ad.id, adsetHealed, multiTextApplied: wantedMulti ? !creative._usedFallback : null, flexError: creative._usedFallback ? creative._flexError : null });
  } catch (e) {
    const m = String((e && e.message) || '');
    if (/1885553/.test(m) || /dynamisch advertentiemateriaal/i.test(m)) {
      return res.status(400).json({ error: 'Deze ad set is eerder dynamisch geworden en mag daardoor maar een advertentie bevatten. Maak een nieuwe ad set aan voor extra advertenties; nieuwe ad sets hebben deze beperking niet meer.' });
    }
    if (/1487888/.test(m)) {
      return res.status(400).json({ error: 'Deze campagne is een conversiecampagne, maar er is geen Meta-pixel gekoppeld aan deze klant. Vul het Meta Pixel ID in bij de koppelingen, bewaar, en probeer opnieuw.' });
    }
    res.status(400).json({ error: e.message });
  }
});

// Advertentieset verwijderen.
router.delete('/api/mkt/clients/:clientId/meta-adsets/:adsetId', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const body = new URLSearchParams({ access_token: token });
    const r = await fetch(`${GRAPH}/${req.params.adsetId}`, { method: 'DELETE', body });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) throw new Error(j.error ? j.error.message : 'Verwijderen mislukt');
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Hele campagne in een keer live zetten of pauzeren (campagne + alle sets + alle ads).
router.post('/api/mkt/clients/:clientId/meta-campaigns/:campaignId/publish', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const status = (req.body && (req.body.status === 'ACTIVE' || req.body.status === 'PAUSED')) ? req.body.status : null;
    if (!status) return res.status(400).json({ error: 'Kies live zetten of pauzeren' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const cid = req.params.campaignId;
    const sets = await graphGet(`${cid}/adsets`, { fields: 'id', limit: '50', access_token: token });
    const ads = await graphGet(`${cid}/ads`, { fields: 'id', limit: '100', access_token: token });
    // Bij live zetten: eerst de campagne, dan sets, dan ads (ouder actief voor kind).
    // Bij pauzeren maakt de volgorde niet uit.
    await graphPost(`${cid}`, { status, access_token: token });
    for (const s of (sets.data || [])) { await graphPost(`${s.id}`, { status, access_token: token }); }
    for (const a of (ads.data || [])) { await graphPost(`${a.id}`, { status, access_token: token }); }
    res.json({ success: true, status });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Hele campagne verwijderen (bij Meta en uit onze database + koppelingen).
router.delete('/api/mkt/clients/:clientId/meta-campaigns/:campaignId', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const token = await metaTokenForClient(wsId, okClient);
    if (!token) return res.status(400).json({ error: 'Geen Meta access token ingesteld' });
    const cid = req.params.campaignId;
    // Bij de #613-limiet (1 verzoek per 30 sec op sommige ad accounts) wacht de
    // actie zelf even en probeert opnieuw, zodat verwijderen in een klik lukt.
    let lastErr = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const r = await fetch(`${GRAPH}/${cid}`, { method: 'DELETE', body: new URLSearchParams({ access_token: token }) });
      const j = await r.json().catch(() => ({}));
      if (r.ok && !j.error) { lastErr = null; break; }
      lastErr = metaErrorMessage(j);
      if (isRateLimit613(j) && attempt < 2) { await sleepMs(31000); continue; }
      break;
    }
    if (lastErr) throw new Error(lastErr);
    // Ook onze eigen sporen opruimen (campagne-rij en eventuele koppeling).
    try {
      await withWriteConnection(async (c) => {
        await c.query('DELETE FROM marketing.campaigns WHERE meta_campaign_id=$1 AND workspace_id=$2', [cid, wsId]);
        await c.query('DELETE FROM marketing.campaign_links WHERE meta_campaign_id=$1 AND workspace_id=$2', [cid, wsId]);
      });
    } catch (_) { /* Meta is leidend; database-opruiming is niet kritisch */ }
    res.json({ success: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// Opmerkingen/feedback van de klant op een campagne (inzage + reageren).
// Deploy-veilig: de tabel wordt bij eerste gebruik aangemaakt.
// =======================================================================
// De app-gebruiker mag geen tabellen aanmaken in schema marketing; de tabel
// wordt via migratie 006 in Neon aangemaakt. Deze helper doet daarom niets meer
// (blijft bestaan zodat de aanroepen ongewijzigd blijven).
async function ensureCampaignFeedbackTable(_c) { /* tabel komt uit migratie 006 */ }
// Mag deze gebruiker deze opmerking bewerken/verwijderen? Eigen bericht, of team.
function mktMayEditFeedback(m, row) {
  if (!m || !row) return false;
  if (m.platformAdmin || m.role === 'owner' || m.role === 'manager') return true;
  return row.author_account_id != null && String(row.author_account_id) === String(m.accountId);
}
router.get('/api/mkt/clients/:clientId/campaigns/:campaignId/feedback', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const rows = await withWriteConnection(async (c) => {
      await ensureCampaignFeedbackTable(c);
      return (await c.query(
        `SELECT id, author_account_id, author_role, author_name, body, created_at, updated_at
           FROM marketing.campaign_feedback
          WHERE workspace_id=$1 AND client_id=$2 AND meta_campaign_id=$3
          ORDER BY created_at ASC`,
        [wsId, okClient, String(req.params.campaignId)]
      )).rows;
    });
    res.json({ success: true, feedback: rows, me: req.session.mkt.accountId || null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/clients/:clientId/campaigns/:campaignId/feedback', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const body = String((req.body && req.body.body) || '').trim();
    if (!body) return res.status(400).json({ error: 'Bericht is leeg' });
    if (body.length > 4000) return res.status(400).json({ error: 'Bericht te lang (max 4000 tekens)' });
    const m = req.session.mkt;
    const row = await withWriteConnection(async (c) => {
      await ensureCampaignFeedbackTable(c);
      return (await c.query(
        `INSERT INTO marketing.campaign_feedback (workspace_id, client_id, meta_campaign_id, author_account_id, author_role, author_name, body)
         VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, author_account_id, author_role, author_name, body, created_at, updated_at`,
        [wsId, okClient, String(req.params.campaignId), m.accountId || null, m.role || null, m.email || null, body]
      )).rows[0];
    });
    res.json({ success: true, feedback: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Opmerking bewerken (eigen bericht, of team).
router.patch('/api/mkt/clients/:clientId/campaigns/:campaignId/feedback/:feedbackId', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const body = String((req.body && req.body.body) || '').trim();
    if (!body) return res.status(400).json({ error: 'Bericht is leeg' });
    if (body.length > 4000) return res.status(400).json({ error: 'Bericht te lang (max 4000 tekens)' });
    const m = req.session.mkt;
    const out = await withWriteConnection(async (c) => {
      await ensureCampaignFeedbackTable(c);
      const row = (await c.query('SELECT id, author_account_id FROM marketing.campaign_feedback WHERE id=$1 AND workspace_id=$2 AND client_id=$3', [req.params.feedbackId, wsId, okClient])).rows[0];
      if (!row) return { code: 404, error: 'Opmerking niet gevonden' };
      if (!mktMayEditFeedback(m, row)) return { code: 403, error: 'Geen rechten om deze opmerking te bewerken' };
      const upd = (await c.query('UPDATE marketing.campaign_feedback SET body=$1, updated_at=now() WHERE id=$2 RETURNING id, author_account_id, author_role, author_name, body, created_at, updated_at', [body, req.params.feedbackId])).rows[0];
      return { feedback: upd };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true, feedback: out.feedback });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Opmerking verwijderen (eigen bericht, of team).
router.delete('/api/mkt/clients/:clientId/campaigns/:campaignId/feedback/:feedbackId', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const m = req.session.mkt;
    const out = await withWriteConnection(async (c) => {
      await ensureCampaignFeedbackTable(c);
      const row = (await c.query('SELECT id, author_account_id FROM marketing.campaign_feedback WHERE id=$1 AND workspace_id=$2 AND client_id=$3', [req.params.feedbackId, wsId, okClient])).rows[0];
      if (!row) return { code: 404, error: 'Opmerking niet gevonden' };
      if (!mktMayEditFeedback(m, row)) return { code: 403, error: 'Geen rechten om deze opmerking te verwijderen' };
      await c.query('DELETE FROM marketing.campaign_feedback WHERE id=$1', [req.params.feedbackId]);
      return { ok: true };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// Geplande (concept) Meta-campagnes: het team zet toekomstige campagnes klaar,
// de klant ziet ze in een overzicht en kan goedkeuren/wijzigingen vragen.
// Puur een plan in onze database; er gebeurt niets automatisch bij Meta.
// =======================================================================
const DRAFT_STATUS = ['concept', 'ter_goedkeuring', 'goedgekeurd', 'wijzigingen', 'live'];
// Tabel komt uit migratie 006 (app-gebruiker mag geen DDL in schema marketing).
async function ensureCampaignDraftTable(_c) { /* tabel komt uit migratie 006 */ }
router.get('/api/mkt/clients/:clientId/campaign-drafts', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const clientOnly = mktClientLocked(req);
    const rows = await withWriteConnection(async (c) => {
      await ensureCampaignDraftTable(c);
      return (await c.query(
        `SELECT id, name, objective, daily_budget_cents, audience, ad_text, planned_start, notes, status, created_at, updated_at
           FROM marketing.campaign_drafts
          WHERE workspace_id=$1 AND client_id=$2 ${clientOnly ? "AND status <> 'concept'" : ''}
          ORDER BY (status='live') ASC, planned_start ASC NULLS LAST, created_at DESC`,
        [wsId, okClient]
      )).rows;
    });
    res.json({ success: true, drafts: rows, canManage: mktCanManage(req) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.post('/api/mkt/clients/:clientId/campaign-drafts', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten om campagnes klaar te zetten' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Naam is verplicht' });
    const budgetCents = (b.daily_budget != null && b.daily_budget !== '') ? Math.round(Number(b.daily_budget) * 100) : null;
    const st = DRAFT_STATUS.includes(b.status) ? b.status : 'concept';
    const row = await withWriteConnection(async (c) => {
      await ensureCampaignDraftTable(c);
      return (await c.query(
        `INSERT INTO marketing.campaign_drafts (workspace_id, client_id, name, objective, daily_budget_cents, audience, ad_text, planned_start, notes, status, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         RETURNING id, name, objective, daily_budget_cents, audience, ad_text, planned_start, notes, status, created_at, updated_at`,
        [wsId, okClient, name, b.objective || null, budgetCents, b.audience || null, b.ad_text || null, b.planned_start || null, b.notes || null, st, req.session.mkt.accountId || null]
      )).rows[0];
    });
    res.json({ success: true, draft: row });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.patch('/api/mkt/clients/:clientId/campaign-drafts/:draftId', requireMkt, async (req, res) => {
  try {
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const b = req.body || {};
    const isClient = mktClientLocked(req);
    const out = await withWriteConnection(async (c) => {
      await ensureCampaignDraftTable(c);
      const cur = (await c.query('SELECT id FROM marketing.campaign_drafts WHERE id=$1 AND workspace_id=$2 AND client_id=$3', [req.params.draftId, wsId, okClient])).rows[0];
      if (!cur) return { code: 404, error: 'Geplande campagne niet gevonden' };
      const sets = []; const vals = []; let i = 1;
      if (isClient) {
        // Een klant mag alleen goedkeuren of wijzigingen vragen.
        if (!['goedgekeurd', 'wijzigingen'].includes(b.status)) return { code: 403, error: 'Een klant kan alleen goedkeuren of wijzigingen vragen' };
        sets.push(`status=$${i++}`); vals.push(b.status);
      } else {
        if (!mktCanManage(req)) return { code: 403, error: 'Geen rechten' };
        const map = { name: 'name', objective: 'objective', audience: 'audience', ad_text: 'ad_text', planned_start: 'planned_start', notes: 'notes' };
        for (const k of Object.keys(map)) { if (b[k] !== undefined) { sets.push(`${map[k]}=$${i++}`); vals.push(b[k] === '' ? null : b[k]); } }
        if (b.daily_budget !== undefined) { sets.push(`daily_budget_cents=$${i++}`); vals.push((b.daily_budget != null && b.daily_budget !== '') ? Math.round(Number(b.daily_budget) * 100) : null); }
        if (b.status !== undefined && DRAFT_STATUS.includes(b.status)) { sets.push(`status=$${i++}`); vals.push(b.status); }
      }
      if (!sets.length) return { code: 400, error: 'Niets om bij te werken' };
      sets.push('updated_at=now()');
      vals.push(req.params.draftId);
      const row = (await c.query(`UPDATE marketing.campaign_drafts SET ${sets.join(', ')} WHERE id=$${i} RETURNING id, name, objective, daily_budget_cents, audience, ad_text, planned_start, notes, status, created_at, updated_at`, vals)).rows[0];
      return { draft: row };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true, draft: out.draft });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
router.delete('/api/mkt/clients/:clientId/campaign-drafts/:draftId', requireMkt, async (req, res) => {
  try {
    if (!mktCanManage(req)) return res.status(403).json({ error: 'Geen rechten' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    await withWriteConnection(async (c) => {
      await ensureCampaignDraftTable(c);
      await c.query('DELETE FROM marketing.campaign_drafts WHERE id=$1 AND workspace_id=$2 AND client_id=$3', [req.params.draftId, wsId, okClient]);
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// STAP 13 - LANGLEVEND META-TOKEN (kort token omruilen naar ~60 dagen)
// Nodig voor geplande posts: het opgeslagen token moet nog geldig zijn op
// het moment van publiceren. Vereist Meta App ID + App Secret in Koppelingen.
// =======================================================================
router.post('/api/mkt/clients/:clientId/meta/extend-token', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });

    const creds = await resolveClientMeta(wsId, okClient);
    const appId = creds.appId || null;
    const appSecret = creds.appSecret || null;
    const shortTok = creds.token || null;
    const clCands = [{ appId, appSecret }, ...envMetaApps()];
    if (!metaAppCandidates(clCands).length) return res.status(400).json({ error: 'Vul Meta App ID en App Secret in bij de Werkplek-koppeling (eenmalig voor je hele workspace), of per klant bij Koppelingen.' });
    if (!shortTok) return res.status(400).json({ error: 'Er is nog geen access token ingevuld om te verlengen' });

    const r = await metaExchangeToken(shortTok, clCands);
    const expSecs = r.expSecs;
    await withWriteConnection(async (c) => {
      await c.query('ALTER TABLE marketing.client_integrations ADD COLUMN IF NOT EXISTS meta_token_expires_at TIMESTAMPTZ').catch(() => {});
      try {
        await c.query(
          "UPDATE marketing.client_integrations SET meta_access_token=$1, meta_token_expires_at=now() + ($2 || ' seconds')::interval, updated_at=now() WHERE client_id=$3 AND workspace_id=$4",
          [encryptSecret(r.access_token), String(expSecs), okClient, wsId]
        );
      } catch (_) {
        await c.query('UPDATE marketing.client_integrations SET meta_access_token=$1, updated_at=now() WHERE client_id=$2 AND workspace_id=$3', [encryptSecret(r.access_token), okClient, wsId]);
      }
    });
    const days = Math.round(expSecs / 86400);
    res.json({ success: true, days });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// =======================================================================
// STAP 15 - CAMPAGNES KOPPELEN aan een klant (bij een gedeeld ad account)
// =======================================================================
// Welke campagne-ID's zijn aan deze klant gekoppeld.
router.get('/api/mkt/clients/:clientId/campaign-links', requireMkt, async (req, res) => {
  try {
    // Klant-account mag de eigen campagne-koppelingen alleen-lezen inzien; andere klanten geblokkeerd.
    if (!mktClientAllowed(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const rows = await withReadConnection(async (c) => (await c.query(
      'SELECT meta_campaign_id FROM marketing.campaign_links WHERE workspace_id=$1 AND client_id=$2', [wsId, okClient]
    )).rows);
    res.json({ success: true, links: rows.map((r) => r.meta_campaign_id) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Stel de gekoppelde campagnes van deze klant in (vervangt de bestaande set).
// Een campagne die aan een andere klant hing, verhuist mee naar deze klant.
router.put('/api/mkt/clients/:clientId/campaign-links', requireMkt, async (req, res) => {
  try {
    if (!mktIsOwnerOrManager(req)) return res.status(403).json({ error: 'Alleen eigenaar of manager' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const items = Array.isArray(req.body && req.body.campaigns) ? req.body.campaigns : [];
    await withWriteConnection(async (c) => {
      await c.query('DELETE FROM marketing.campaign_links WHERE workspace_id=$1 AND client_id=$2', [wsId, okClient]);
      for (const it of items) {
        const cid = String((it && it.id) || '').trim();
        if (!cid) continue;
        const nm = (it && it.name != null) ? String(it.name).slice(0, 300) : null;
        await c.query(
          `INSERT INTO marketing.campaign_links (workspace_id, client_id, meta_campaign_id, campaign_name)
           VALUES ($1,$2,$3,$4)
           ON CONFLICT (workspace_id, meta_campaign_id)
           DO UPDATE SET client_id=EXCLUDED.client_id, campaign_name=EXCLUDED.campaign_name`,
          [wsId, okClient, cid, nm]
        );
      }
    });
    res.json({ success: true, count: items.length });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// WERKPLEK-BREDE OVERZICHTEN (alleen voor seats, nooit voor klant-accounts)
// =======================================================================

// Rapportage-overzicht van alle klanten in de werkplek (eigen data uit Neon).
router.get('/api/mkt/reporting/overview', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const rows = await withReadConnection(async (c) => (await c.query(
      `SELECT
         cl.id, cl.name, cl.brand_color,
         (SELECT COUNT(*)::int FROM marketing.content_posts p WHERE p.client_id=cl.id AND p.workspace_id=$1) AS posts,
         (SELECT COUNT(*)::int FROM marketing.content_posts p WHERE p.client_id=cl.id AND p.workspace_id=$1 AND p.status='scheduled') AS scheduled,
         (SELECT COUNT(*)::int FROM marketing.content_posts p WHERE p.client_id=cl.id AND p.workspace_id=$1 AND p.published_at IS NOT NULL) AS published,
         (SELECT COUNT(*)::int FROM marketing.content_posts p WHERE p.client_id=cl.id AND p.workspace_id=$1 AND p.approval='approved') AS approved,
         (SELECT COUNT(*)::int FROM marketing.assets a WHERE a.client_id=cl.id AND a.workspace_id=$1) AS assets,
         (SELECT COALESCE(SUM(a.size_bytes),0)::bigint FROM marketing.assets a WHERE a.client_id=cl.id AND a.workspace_id=$1) AS asset_bytes,
         (SELECT COUNT(*)::int FROM marketing.campaigns k WHERE k.client_id=cl.id AND k.workspace_id=$1) AS campaigns
       FROM marketing.clients cl
       WHERE cl.workspace_id=$1 AND cl.archived=false
       ORDER BY cl.name ASC`,
      [wsId]
    )).rows);
    const totals = rows.reduce((t, r) => ({
      posts: t.posts + (r.posts || 0),
      scheduled: t.scheduled + (r.scheduled || 0),
      published: t.published + (r.published || 0),
      assets: t.assets + (r.assets || 0),
      asset_bytes: t.asset_bytes + Number(r.asset_bytes || 0),
      campaigns: t.campaigns + (r.campaigns || 0),
    }), { posts: 0, scheduled: 0, published: 0, assets: 0, asset_bytes: 0, campaigns: 0 });
    res.json({ success: true, clients: rows, totals });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Koppelingen-overzicht: per klant welke Meta-kanalen live staan (gemaskeerd).
router.get('/api/mkt/koppelingen/overview', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const clients = await withReadConnection(async (c) => (await c.query(
      'SELECT id, name, brand_color FROM marketing.clients WHERE workspace_id=$1 AND archived=false ORDER BY name ASC',
      [wsId]
    )).rows);
    // Vervaldatum per klant + van het werkplek-token (voor de verleng-herinnering).
    // Best-effort: ontbreekt de kolom nog, dan blijft de vervaldatum leeg.
    let expByClient = {}; let wsExpiry = null;
    try {
      const rows = await withReadConnection(async (c) => (await c.query(
        'SELECT client_id, (meta_access_token IS NOT NULL) AS has_tok, meta_token_expires_at FROM marketing.client_integrations WHERE workspace_id=$1', [wsId]
      )).rows);
      rows.forEach((r) => { expByClient[r.client_id] = { hasTok: r.has_tok, exp: r.meta_token_expires_at }; });
    } catch (_) { expByClient = {}; }
    try {
      const w = await withReadConnection(async (c) => (await c.query(
        'SELECT meta_token_expires_at FROM marketing.workspace_integrations WHERE workspace_id=$1', [wsId]
      )).rows[0]);
      wsExpiry = w ? w.meta_token_expires_at : null;
    } catch (_) { wsExpiry = null; }
    const out = [];
    for (const cl of clients) {
      let creds = {};
      try { creds = await resolveClientMeta(wsId, cl.id); } catch (_) { creds = {}; }
      const ce = expByClient[cl.id];
      // Eigen token -> eigen vervaldatum; valt de klant terug op het werkplek-token -> werkplek-vervaldatum.
      const tokenExpiresAt = (ce && ce.hasTok) ? (ce.exp || null) : (creds.token ? (wsExpiry || null) : null);
      out.push({
        id: cl.id, name: cl.name, brand_color: cl.brand_color,
        token: !!creds.token,
        adAccount: creds.adAccount || null, pageId: creds.pageId || null,
        igUserId: creds.igUserId || null, pixelId: creds.pixelId || null,
        tokenExpiresAt,
      });
    }
    res.json({ success: true, clients: out, workspaceTokenExpiresAt: wsExpiry });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Live-check van de Meta-koppeling van een klant: echt pingen richting Meta,
// niet alleen kijken of er iets is ingevuld.
router.get('/api/mkt/clients/:clientId/meta-status', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const creds = await resolveClientMeta(wsId, okClient);
    const has = {
      token: !!creds.token, adAccount: !!creds.adAccount, pageId: !!creds.pageId,
      igUserId: !!creds.igUserId, pixelId: !!creds.pixelId,
    };
    if (!creds.token) return res.json({ success: true, connected: false, live: false, has, reason: 'Geen token ingesteld' });
    try {
      let detail = {};
      if (creds.adAccount) {
        const a = await graphGet(`${creds.adAccount}`, { fields: 'account_status,name,currency', access_token: creds.token });
        detail = { adAccountName: a.name || null, accountStatus: a.account_status ?? null, currency: a.currency || null };
      } else {
        const me = await graphGet('me', { fields: 'id,name', access_token: creds.token });
        detail = { tokenName: me.name || null };
      }
      return res.json({ success: true, connected: true, live: true, has, detail });
    } catch (e) {
      return res.json({ success: true, connected: false, live: false, has, error: e.message });
    }
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Live-check van het hoofdaccount van de werkplek (workspace-defaults).
router.get('/api/mkt/workspace/meta-status', requireMkt, async (req, res) => {
  try {
    if (mktClientLocked(req)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const creds = await resolveClientMeta(wsId, null); // null -> alleen workspace-defaults
    const has = { token: !!creds.token, adAccount: !!creds.adAccount };
    if (!creds.token) return res.json({ success: true, connected: false, live: false, has, reason: 'Geen token ingesteld' });
    try {
      let detail = {};
      if (creds.adAccount) {
        const a = await graphGet(`${creds.adAccount}`, { fields: 'account_status,name,currency', access_token: creds.token });
        detail = { adAccountName: a.name || null, accountStatus: a.account_status ?? null, currency: a.currency || null };
      } else {
        const me = await graphGet('me', { fields: 'id,name', access_token: creds.token });
        detail = { tokenName: me.name || null };
      }
      return res.json({ success: true, connected: true, live: true, has, detail });
    } catch (e) {
      return res.json({ success: true, connected: false, live: false, has, error: e.message });
    }
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// CAMPAGNE-ASSISTENT AUTOMATISCH (agent) - migratie 039, proef bij één klant
// Elke ochtend (EasyCron: /api/mkt/cron/campaign-agent?cron_secret=...) kijkt de agent bij elke klant
// met marketing.clients.agent_enabled = true de campagnes en het organische deel na, met precies
// dezelfde controles als de knop in de Ad Machine (campaignAssistantHandler, organicAssistantHandler,
// zonder AI-uitleg), en zet de punten met niveau "hoog" of "aandacht" als taak in de To do van die
// klant, toegewezen aan de eigenaar van de werkplek. Remmen: hoogstens één run per klant per dag
// (agent_runs, uniek per dag), geen nieuwe taak zolang er voor hetzelfde punt een open taak staat of
// er de afgelopen 7 dagen al een was, en hoogstens AGENT_MAX_TODOS nieuwe taken per run.
// Een mail met wat er gevonden is gaat naar support (proef). Uit: MKT_AGENT=0; mail uit: MKT_AGENT_MAIL=0.
// =======================================================================
const AGENT_MAX_TODOS = 8;
function agentOn() { return process.env.MKT_AGENT !== '0'; }
async function agentAvailable() {
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema='marketing' AND table_name='agent_todos'"
    )).rows);
    return r.length > 0;
  } catch (_) { return false; }
}
function agentTodoTitle(p) {
  const first = (Array.isArray(p.posts) && p.posts.length) ? (p.posts[0].titel || '') : '';
  const extra = p.advertentie ? (' (' + p.advertentie + ')')
    : (p.campagne ? (' (' + p.campagne + ')')
      : (first ? (': ' + first + (p.posts.length > 1 ? (' en ' + (p.posts.length - 1) + ' meer') : '')) : ''));
  return ('Assistent: ' + (p.titel || 'Campagne') + extra).slice(0, 480);
}
// Vaste lijst "Controleer" per soort punt (het id zonder het Meta-ID erachter).
const AGENT_CHECKS = {
  token: ['Kijk bij Koppelingen tot wanneer de koppeling geldig is.', 'Doe opnieuw "Koppel met Facebook" en vink alle pagina\'s, Instagram-accounts en advertentieaccounts aan.', 'Kijk daarna of de cijfers in Rapportage weer laden.'],
  geen_leads: ['Welke advertentie gaf het meeste geld uit? Kijk bij Campagnebeheer.', 'Doe zelf een testaanvraag via de advertentie.', 'Verschijnt die testaanvraag als lead in Meta en in het dashboard?', 'Gaat de link in de advertentie naar de pagina met het formulier?'],
  alles_pauze: ['Moet de campagne nog lopen? Zo niet, zet de campagne zelf ook uit.', 'Zo ja: zet een advertentie aan of maak een nieuwe.', 'Is er een advertentie afgekeurd? Kijk in Meta bij de advertenties.'],
  levert_niet: ['Staan de advertentiesets aan?', 'Is er nog budget, en is de einddatum niet voorbij?', 'Is er een betaalprobleem in het advertentieaccount?', 'Zijn de advertenties goedgekeurd?'],
  meting: ['Staan er in dezelfde periode wel leads in het dashboard?', 'Doe zelf een testaanvraag en kijk of Meta die als lead telt.', 'Komt het Lead-event binnen bij Gebeurtenissenbeheer in Meta?'],
  cpl_stijgt: ['Welke advertentie is duurder geworden per lead?', 'Zien mensen de advertenties te vaak (frequentie boven 3,5)?', 'Is het budget of de doelgroep veranderd?', 'Staat er een nieuwe variant klaar om te testen?'],
  cpl_hoog: ['Welke advertentie kost het meest per lead? Kijk bij Campagnebeheer, onder de advertenties.', 'Zien mensen de advertentie te vaak (frequentie boven 3,5)? Dan raken ze uitgekeken.', 'Werkt het formulier goed op een telefoon? Doe zelf een testaanvraag.', 'Komen de leads ook binnen in het dashboard?'],
  freq: ['Hoe lang loopt de huidige advertentie al?', 'Staat er een nieuwe advertentie (ander beeld of andere tekst) klaar?', 'Kan de doelgroep groter?'],
  ctr: ['Valt de eerste zin van de advertentie op?', 'Past het beeld bij de doelgroep, en valt het op tussen andere posts?', 'Is er een variant met een ander beeld om te testen?'],
  lp: ['Werkt de pagina goed op een telefoon?', 'Is het formulier kort en duidelijk?', 'Past het aanbod op de pagina bij de advertentie?', 'Doe zelf een testaanvraag.'],
  cpm: ['Is de doelgroep erg klein of erg precies ingesteld?', 'Staan alle plaatsingen aan?', 'Is het een drukke periode met veel adverteerders (bijvoorbeeld rond de feestdagen)?'],
  afgekeurd: ['Lees in Meta de reden van de afkeuring.', 'Pas tekst of beeld aan, of vraag een nieuwe beoordeling aan.', 'Loopt er nog een andere advertentie in de campagne?'],
  probleem: ['Open de advertentie in Meta en lees de melding.', 'Los het probleem op en kijk of de advertentie weer loopt.'],
  ad_geen_leads: ['Hoeveel kosten de leads van de andere advertenties in deze campagne?', 'Zet deze advertentie op pauze als de andere wel leads opleveren.'],
  ophalen_mislukt: ['Kijk bij Koppelingen of de koppeling nog geldig is.', 'Open de Campagne-assistent in de Ad Machine en kijk of het daar wel lukt.'],
  niet_klaar: ['Open de posts en lees wat er bij de controle vooraf staat.', 'Is er een beeld of video gekozen?', 'Is de koppeling met Instagram of Facebook nog geldig?'],
  mislukt: ['Open de post en lees de foutmelding.', 'Staat de post misschien toch online? Kijk op Instagram of Facebook.', 'Plaats hem opnieuw of plan een nieuwe tijd.'],
  leeg: ['Staan er ideeën op het bord die een datum kunnen krijgen?', 'Plan minimaal 2 posts voor de komende week.', 'Moet de klant nog iets aanleveren, zoals foto\'s of video\'s?'],
  goedkeuring: ['Herinner de klant aan de goedkeuring.', 'Bespreek of de post zonder goedkeuring mag als de klant niet reageert.'],
  wijzigingen: ['Lees de feedback van de klant bij de posts.', 'Pas de posts aan en stuur ze opnieuw ter goedkeuring.'],
  ig_fout: ['Kijk bij Koppelingen of de koppeling nog geldig is.', 'Koppel zo nodig opnieuw.', 'Kijk daarna of de cijfers in Rapportage weer laden.'],
  trend: ['Welke posts liepen in de periode ervoor goed?', 'Is er minder vaak gepost dan ervoor?', 'Plan een post in de stijl die eerder goed werkte.'],
  niets_geplaatst: ['Staan er posts klaar op het bord?', 'Plan minimaal 2 posts per week.'],
  engagement: ['Staat er een vraag of oproep in de teksten?', 'Is de eerste zin sterk genoeg?', 'Worden er genoeg Reels geplaatst?'],
  niet_volgers: ['Worden er Reels geplaatst met een sterke eerste seconde?', 'Gaan de posts over onderwerpen waar nieuwe mensen naar zoeken?'],
  volgers: ['Was er een post die minder goed viel?', 'Is er minder of andere content geplaatst dan normaal?'],
};
function agentCheckKey(id) {
  const s = String(id || '');
  if (s.startsWith('trend_')) return 'trend';
  // Het langste bekende soort-id waar het id mee begint (bijv. geen_leads_<campagne-ID>).
  let best = null;
  for (const k of Object.keys(AGENT_CHECKS)) {
    if ((s === k || s.startsWith(k + '_')) && (!best || k.length > best.length)) best = k;
  }
  return best;
}
// De analyse die bij een taak van de agent wordt bewaard (client_items.details). Alleen wat de
// controles zelf vonden: titel, uitleg, actie, cijfers en posttitels; nooit persoonsgegevens.
function agentDetails(p, now) {
  const s = (v, n) => String(v == null ? '' : v).slice(0, n);
  const cijfers = {};
  if (p.cijfers && typeof p.cijfers === 'object') {
    Object.entries(p.cijfers).slice(0, 8).forEach(([k, v]) => { if (v != null && typeof v !== 'object') cijfers[s(k, 40)] = s(v, 40); });
  }
  const posts = (Array.isArray(p.posts) ? p.posts : []).slice(0, 5).map((x) => ({
    titel: s(x && x.titel, 120),
    wanneer: s(x && x.wanneer, 60),
    extra: s(x && (x.fout || (Array.isArray(x.redenen) ? x.redenen.join(', ') : x.redenen)), 200),
  }));
  const per = p._periode && typeof p._periode === 'object' ? { dagen: Number(p._periode.dagen) || null, since: s(p._periode.since, 10), until: s(p._periode.until, 10) } : null;
  return {
    v: 1, bron: 'assistent', deel: p._deel === 'org' ? 'organisch' : 'campagnes',
    niveau: p.niveau === 'hoog' ? 'hoog' : 'aandacht',
    titel: s(p.titel, 200), uitleg: s(p.uitleg, 800), actie: s(p.actie, 600),
    campagne: p.campagne ? s(p.campagne, 160) : null, advertentie: p.advertentie ? s(p.advertentie, 160) : null,
    cijfers, posts, periode: per, gevonden: (now || new Date()).toISOString(),
    controle: (AGENT_CHECKS[agentCheckKey(p.id)] || []).map((t) => ({ t, ok: false })),
  };
}
async function runCampaignAgent(cl, opts = {}) {
  const wsId = cl.workspace_id; const clientId = cl.id;
  const result = { klant: cl.name, client_id: clientId, nieuwe_taken: [], overgeslagen: 0, fouten: [] };
  // Hoogstens één run per klant per dag (ook bij twee servers of een herhaalde aanroep).
  const day = agToday();
  if (!opts.force) {
    const got = await withWriteConnection(async (c) => (await c.query(
      'INSERT INTO marketing.agent_runs (workspace_id, client_id, run_day) VALUES ($1,$2,$3) ON CONFLICT (client_id, run_day) DO NOTHING RETURNING id',
      [wsId, clientId, day]
    )).rows[0]);
    if (!got) { result.status = 'vandaag al gedraaid'; return result; }
  }
  const owner = await withReadConnection(async (c) => (await c.query(
    `SELECT id FROM marketing.accounts WHERE workspace_id=$1 AND role='owner' AND active=true AND (banned IS NULL OR banned=false) ORDER BY id LIMIT 1`, [wsId]
  )).rows[0]);
  const session = { mkt: { workspaceId: wsId, accountId: owner ? owner.id : null, role: 'owner', email: 'assistent' } };
  const fakeReq = { params: { clientId: String(clientId) }, session };
  const punten = [];
  const camp = await runInternal(campaignAssistantHandler, fakeReq, {}, { dagen: 28, ai: false });
  if (camp.status === 200 && camp.body && Array.isArray(camp.body.punten)) camp.body.punten.forEach((p) => punten.push({ ...p, _deel: 'camp', _periode: camp.body.periode || null }));
  else {
    const msg = (camp.body && camp.body.error) || 'onbekende fout';
    result.fouten.push('Campagnes: ' + msg);
    punten.push({ id: 'ophalen_mislukt', niveau: 'hoog', titel: 'De campagnecijfers konden niet worden opgehaald', uitleg: 'Bij het nakijken kwam deze fout terug: ' + String(msg).slice(0, 300), actie: 'Controleer de koppeling en open daarna de Campagne-assistent in de Ad Machine.', _deel: 'camp' });
  }
  const org = await runInternal(organicAssistantHandler, fakeReq, {}, { dagen: 28, ai: false });
  if (org.status === 200 && org.body && Array.isArray(org.body.punten)) org.body.punten.forEach((p) => punten.push({ ...p, _deel: 'org', _periode: org.body.periode || null }));
  else {
    const msg = (org.body && org.body.error) || 'onbekende fout';
    result.fouten.push('Organisch: ' + msg);
    punten.push({ id: 'ophalen_mislukt', niveau: 'hoog', titel: 'De organische cijfers konden niet worden opgehaald', uitleg: 'Bij het nakijken kwam deze fout terug: ' + String(msg).slice(0, 300), actie: 'Controleer de koppeling en open daarna de Campagne-assistent in de Ad Machine.', _deel: 'org' });
  }
  const withDetails = await itemDetailsAvailable();
  const todo = punten.filter((p) => p.niveau === 'hoog' || p.niveau === 'aandacht')
    .sort((a, b) => (a.niveau === b.niveau ? 0 : (a.niveau === 'hoog' ? -1 : 1)));
  for (const p of todo) {
    const key = p._deel + ':' + p.id;
    const recent = await withReadConnection(async (c) => (await c.query(
      `SELECT 1 FROM marketing.agent_todos t
         LEFT JOIN marketing.client_items ci ON ci.id = t.item_id AND ci.workspace_id = t.workspace_id
        WHERE t.client_id=$1 AND t.workspace_id=$2 AND t.signal_key=$3
          AND ((ci.id IS NOT NULL AND ci.done = false) OR t.created_at > now() - interval '7 days')
        LIMIT 1`, [clientId, wsId, key]
    )).rows[0]);
    if (recent) { result.overgeslagen += 1; continue; }
    if (result.nieuwe_taken.length >= AGENT_MAX_TODOS) { result.overgeslagen += 1; continue; }
    const title = agentTodoTitle(p);
    const r = await runInternal(agendaCreateHandler, { params: {}, session }, {}, {
      title, client_id: clientId, planned_date: day, priority: p.niveau === 'hoog' ? 'hoog' : 'normaal', item_type: 'taak',
      ...(owner ? { assignee_account_id: owner.id } : {}),
    });
    if (r.status !== 200 || !r.body || !r.body.id) { result.fouten.push('Taak maken mislukt (' + title + '): ' + ((r.body && r.body.error) || r.status)); continue; }
    await withWriteConnection(async (c) => c.query(
      'INSERT INTO marketing.agent_todos (workspace_id, client_id, signal_key, item_id) VALUES ($1,$2,$3,$4)', [wsId, clientId, key, r.body.id]
    ));
    // De analyse bij de taak bewaren (migratie 041). Lukt dat niet, dan blijft de taak gewoon staan.
    if (withDetails) {
      try {
        await withWriteConnection(async (c) => c.query(
          'UPDATE marketing.client_items SET details=$1 WHERE id=$2 AND workspace_id=$3',
          [JSON.stringify(agentDetails(p, new Date())), r.body.id, wsId]
        ));
      } catch (e) { result.fouten.push('Analyse bewaren mislukt (' + title + '): ' + ((e && e.message) || 'fout')); }
    }
    result.nieuwe_taken.push({ titel: title, prioriteit: p.niveau === 'hoog' ? 'hoog' : 'normaal' });
  }
  result.status = 'klaar';
  try {
    await withWriteConnection(async (c) => c.query(
      'UPDATE marketing.agent_runs SET result=$1 WHERE client_id=$2 AND run_day=$3', [JSON.stringify(result), clientId, day]
    ));
  } catch (_) { /* logboek optioneel */ }
  return result;
}
async function sendAgentMail(results) {
  const lines = [];
  results.forEach((r) => {
    lines.push(r.klant + ':');
    if (r.nieuwe_taken.length) r.nieuwe_taken.forEach((t) => lines.push('- Nieuwe taak' + (t.prioriteit === 'hoog' ? ' (hoog)' : '') + ': ' + t.titel.replace(/^Assistent: /, '')));
    else lines.push('- Geen nieuwe taken.');
    if (r.overgeslagen) lines.push('- ' + r.overgeslagen + ' punt(en) overgeslagen: er staat al een taak voor, of de grens van ' + AGENT_MAX_TODOS + ' per dag is bereikt.');
    r.fouten.forEach((f) => lines.push('- Let op: ' + f));
    lines.push('');
  });
  const text = 'Goedemorgen,\n\nDe Campagne-assistent heeft vanochtend de cijfers nagekeken.\n\n' + lines.join('\n') + 'De taken staan in de To do van de klant.\n\nMarketing Studio';
  const html = '<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;color:#1f2937;max-width:640px">' +
    text.split('\n').map((l) => l ? '<div>' + mailEsc(l) + '</div>' : '<div style="height:10px"></div>').join('') + '</div>';
  const fromAddr = process.env.SMTP_FROM || process.env.SMTP_USER;
  return _mktMailer({ ...(fromAddr ? { from: `"Marketing Studio" <${fromAddr}>` } : {}), to: mktSupportEmail(), subject: 'Campagne-assistent: ' + results.map((r) => r.klant).join(', '), text, html });
}
router.get('/api/mkt/cron/campaign-agent', async (req, res) => {
  try {
    const secret = process.env.CRON_SECRET;
    const provided = req.headers['x-cron-secret'] || req.query.cron_secret;
    if (!secret || !provided || provided !== secret) return res.status(401).json({ error: 'Ongeautoriseerde cron aanroep' });
    if (!agentOn()) return res.json({ success: true, uit: true, note: 'MKT_AGENT=0: de agent staat uit' });
    if (!(await agentAvailable()) || !(await agendaAvailable())) return res.json({ success: true, note: 'migratie 039 (of 030) is nog niet gedraaid; de agent doet niets' });
    let clients = [];
    try {
      clients = await withReadConnection(async (c) => (await c.query(
        'SELECT id, workspace_id, name FROM marketing.clients WHERE agent_enabled = true ORDER BY id'
      )).rows);
    } catch (_) { return res.json({ success: true, note: 'migratie 039 is nog niet gedraaid; de agent doet niets' }); }
    const force = req.query.force === '1';
    const results = [];
    for (const cl of clients) {
      try { results.push(await runCampaignAgent(cl, { force })); }
      catch (e) { results.push({ klant: cl.name, client_id: cl.id, nieuwe_taken: [], overgeslagen: 0, fouten: ['De agent liep vast: ' + ((e && e.message) || 'fout')], status: 'fout' }); }
    }
    const worth = results.filter((r) => r.status !== 'vandaag al gedraaid' && (r.nieuwe_taken.length || r.fouten.length));
    let mail = false;
    if (worth.length && process.env.MKT_AGENT_MAIL !== '0' && _mktMailer && process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
      mail = true;
      sendAgentMail(worth).catch((e) => console.warn('[campaign-agent] mail mislukt:', e && e.message));
    }
    console.log('[campaign-agent]', JSON.stringify(results.map((r) => ({ client: r.client_id, status: r.status, nieuw: r.nieuwe_taken.length, fouten: r.fouten.length }))));
    res.json({ success: true, klanten: results.length, mail, resultaten: results });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// =======================================================================
// VISUALS (Content planning): voorbeeld van het Instagram-profiel met de geplande posts
// (december 2026). Profiel en echte posts via dezelfde route als de rapportage (pickIgRoute).
// Een klant-login krijgt alleen het eigen Instagram-account van de klant, nooit dat van de werkplek.
// Verslepen in Visuals wisselt de datums van twee geplande posts (swap-dates). Uit: MKT_VISUALS=0.
// =======================================================================
function visualsOn() { return process.env.MKT_VISUALS !== '0'; }
const VIS_PIN_MAX = 3;
let _hasIgPinned = false;
async function igPinnedAvailable() {
  if (process.env.MKT_VIS_PINNED === '0') return false;
  if (_hasIgPinned) return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT 1 FROM information_schema.columns WHERE table_schema='marketing' AND table_name='clients' AND column_name='ig_pinned_media'"
    )).rows);
    _hasIgPinned = r.length > 0;
  } catch (_) { /* kolom onbekend */ }
  return _hasIgPinned;
}
// Instagram-route voor Visuals (zelfde keuze als de rapportage). Klant-login: alleen het eigen
// Instagram van de klant, nooit het werkplek-Instagram. null = niet gekoppeld.
async function visIgRoute(req, wsId, clientId) {
  const creds = await resolveClientMeta(wsId, clientId);
  if (mktClientLocked(req)) creds.igUserId = creds.clientIgUserId || null;
  if (!((creds.token && creds.igUserId) || creds.igLoginToken)) return null;
  const route = await pickIgRoute(creds);
  if (!route.tok || !route.uid) return null;
  return route;
}
function visMediaOut(p) {
  return {
    id: String(p.id), caption: String(p.caption || '').slice(0, 2200), media_type: p.media_type || null,
    product: p.media_product_type || null, timestamp: p.timestamp || null, permalink: p.permalink || null,
    media_url: p.media_url || null, thumb: p.thumbnail_url || p.media_url || null,
    in_feed: p.is_shared_to_feed === false ? false : (p.is_shared_to_feed === true ? true : null),
  };
}
router.get('/api/mkt/clients/:clientId/ig-profile', requireMkt, async (req, res) => {
  try {
    if (!visualsOn()) return res.json({ success: true, configured: false, off: true });
    if (!mktClientMayView(req, req.params.clientId)) return res.status(403).json({ error: 'Geen toegang' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const route = await visIgRoute(req, wsId, okClient);
    if (!route) return res.json({ success: true, configured: false });
    const out = { success: true, configured: true, account: null, media: [], errors: {} };
    const baseFields = 'username,name,profile_picture_url,followers_count,follows_count,media_count';
    try {
      let a;
      try { a = await route.get(`${route.uid}`, { fields: baseFields + (route.isIgLogin ? '' : ',biography,website'), access_token: route.tok }); }
      catch (_) { a = await route.get(`${route.uid}`, { fields: baseFields, access_token: route.tok }); }
      out.account = {
        username: a.username || null, name: a.name || null, biography: a.biography || '', website: a.website || null,
        picture: a.profile_picture_url || null, followers: a.followers_count ?? null, following: a.follows_count ?? null, media: a.media_count ?? null,
      };
    } catch (e) { out.errors.account = e.message; }
    try {
      // Reels die alleen in het Reels-tabblad staan (is_shared_to_feed false, bijv. proefreels) staan
      // niet in het raster van het profiel: weglaten. Kent Instagram het veld niet, dan zonder.
      const baseM = 'id,caption,media_type,media_product_type,timestamp,permalink,media_url,thumbnail_url';
      let m;
      try { m = await route.get(`${route.uid}/media`, { fields: baseM + ',is_shared_to_feed', limit: '30', access_token: route.tok }); }
      catch (_) { m = await route.get(`${route.uid}/media`, { fields: baseM, limit: '30', access_token: route.tok }); }
      const all = (m.data || []).map(visMediaOut);
      const filterOn = process.env.MKT_VIS_FEED_FILTER !== '0';
      const inFeed = all.filter((p) => !(filterOn && p.in_feed === false));
      out.hidden_reels = all.length - inFeed.length;
      out.media = inFeed;
      // Tabblad Reels in Visuals: alle Reels, ook die alleen in het Reels-tabblad staan (in_feed false).
      out.reels = all.filter((p) => p.product === 'REELS').slice(0, 24);
    } catch (e) { out.errors.media = e.message; }
    // Vastgezette posts (migratie 043): Instagram geeft niet door welke posts vastgezet zijn, dus het
    // team geeft ze zelf aan. Ze staan bovenaan, net als op het profiel. Alleen posts van dit account.
    if (await igPinnedAvailable()) {
      out.pinned_available = true;
      let ids = [];
      try {
        const row = await withReadConnection(async (c) => (await c.query(
          'SELECT ig_pinned_media FROM marketing.clients WHERE id=$1 AND workspace_id=$2', [okClient, wsId]
        )).rows[0]);
        ids = Array.isArray(row && row.ig_pinned_media) ? row.ig_pinned_media.map(String).slice(0, VIS_PIN_MAX) : [];
      } catch (_) { ids = []; }
      const pinned = [];
      for (const id of ids) {
        let p = out.media.find((x) => x.id === id);
        if (!p) {
          // Oudere vastgezette post: los ophalen en controleren dat hij van dit account is.
          try {
            const f1 = 'id,caption,media_type,media_product_type,timestamp,permalink,media_url,thumbnail_url,username';
            let one;
            try { one = await route.get(`${id}`, { fields: f1 + ',is_shared_to_feed', access_token: route.tok }); }
            catch (_) { one = await route.get(`${id}`, { fields: f1, access_token: route.tok }); }
            const own = out.account && out.account.username && String(one.username || '').toLowerCase() === String(out.account.username).toLowerCase();
            const feedOk = !(process.env.MKT_VIS_FEED_FILTER !== '0' && one.is_shared_to_feed === false);
            if (own && feedOk) p = visMediaOut(one);
          } catch (_) { p = null; }
        }
        if (p) pinned.push({ ...p, pinned: true });
      }
      const pinIds = new Set(pinned.map((p) => p.id));
      out.media = pinned.concat(out.media.filter((p) => !pinIds.has(p.id)));
    }
    out.media = out.media.slice(0, 24 + VIS_PIN_MAX);
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Vastgezette posts opslaan (Visuals). Max 3, alleen posts van het Instagram-account van deze klant.
router.put('/api/mkt/clients/:clientId/ig-pinned', requireMkt, async (req, res) => {
  try {
    if (!visualsOn()) return res.status(403).json({ error: 'Visuals staat uit' });
    if (!mktMayEditContent(req, req.params.clientId)) return res.status(403).json({ error: 'Geen rechten om content te beheren' });
    if (!(await igPinnedAvailable())) return res.status(503).json({ error: 'Nog niet beschikbaar (migratie 043).' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const raw = Array.isArray(req.body && req.body.media_ids) ? req.body.media_ids : null;
    if (!raw) return res.status(400).json({ error: 'Geen posts opgegeven' });
    const ids = [];
    for (const v of raw) {
      const s = String(v || '').trim();
      if (!/^[0-9]{1,30}$/.test(s)) return res.status(400).json({ error: 'Ongeldige post' });
      if (!ids.includes(s)) ids.push(s);
    }
    if (ids.length > VIS_PIN_MAX) return res.status(400).json({ error: 'Je kunt hoogstens ' + VIS_PIN_MAX + ' posts vastzetten, net als op Instagram.' });
    if (ids.length) {
      const route = await visIgRoute(req, wsId, okClient);
      if (!route) return res.status(400).json({ error: 'Instagram is niet gekoppeld voor deze klant.' });
      let me;
      try { me = await route.get(`${route.uid}`, { fields: 'username', access_token: route.tok }); }
      catch (e) { return res.status(502).json({ error: 'Instagram gaf geen antwoord. Probeer het later opnieuw.' }); }
      const uname = String((me && me.username) || '').toLowerCase();
      for (const id of ids) {
        let one = null;
        try { one = await route.get(`${id}`, { fields: 'username', access_token: route.tok }); }
        catch (_) { return res.status(400).json({ error: 'Instagram gaf deze post niet terug. Kies een post van het Instagram-account van deze klant, of probeer het later opnieuw.' }); }
        if (!uname || !one || String(one.username || '').toLowerCase() !== uname) {
          return res.status(400).json({ error: 'Deze post hoort niet bij het Instagram-account van deze klant.' });
        }
      }
    }
    await withWriteConnection(async (c) => c.query(
      'UPDATE marketing.clients SET ig_pinned_media=$1 WHERE id=$2 AND workspace_id=$3', [ids, okClient, wsId]
    ));
    res.json({ success: true, media_ids: ids });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Datums van twee geplande posts van dezelfde klant omwisselen (Visuals, slepen). In één transactie.
router.post('/api/mkt/clients/:clientId/posts/swap-dates', requireMkt, async (req, res) => {
  try {
    if (!visualsOn()) return res.status(403).json({ error: 'Visuals staat uit' });
    if (!mktMayEditContent(req, req.params.clientId)) return res.status(403).json({ error: 'Geen rechten om content te beheren' });
    const wsId = req.session.mkt.workspaceId;
    const okClient = await clientInWorkspace(req.params.clientId, wsId);
    if (!okClient) return res.status(404).json({ error: 'Klant niet gevonden' });
    const a = parseInt(req.body && req.body.a, 10); const b = parseInt(req.body && req.body.b, 10);
    if (!Number.isInteger(a) || !Number.isInteger(b) || a === b) return res.status(400).json({ error: 'Kies twee verschillende posts' });
    const hasBoth = await publishBothAvailable().catch(() => false);
    const result = await withWriteConnection(async (c) => {
      await c.query('BEGIN');
      try {
        const rows = (await c.query(
          `SELECT id, title, scheduled_at, auto_publish, status, published_at${hasBoth ? ', ig_published_at, fb_published_at' : ''}
             FROM marketing.content_posts WHERE id = ANY($1::int[]) AND workspace_id=$2 AND client_id=$3 FOR UPDATE`,
          [[a, b], wsId, okClient]
        )).rows;
        if (rows.length !== 2) { await c.query('ROLLBACK'); return { code: 404, error: 'Post niet gevonden' }; }
        // Het ID komt als tekst terug (groot getaltype in de database): als tekst vergelijken.
        const pa = rows.find((r) => String(r.id) === String(a)); const pb = rows.find((r) => String(r.id) === String(b));
        if (!pa || !pb) { await c.query('ROLLBACK'); return { code: 404, error: 'Post niet gevonden' }; }
        const posted = (r) => r.status === 'published' || r.published_at || r.ig_published_at || r.fb_published_at;
        if (posted(pa) || posted(pb)) { await c.query('ROLLBACK'); return { code: 400, error: 'Een geplaatste post kun je niet meer verschuiven' }; }
        if (!pa.scheduled_at || !pb.scheduled_at) { await c.query('ROLLBACK'); return { code: 400, error: 'Beide posts moeten een datum hebben' }; }
        if (mktClientLocked(req) && (pa.auto_publish || pb.auto_publish)) {
          await c.query('ROLLBACK'); return { code: 403, error: 'Een post die automatisch geplaatst wordt, kan alleen je marketingteam verschuiven.' };
        }
        const now = Date.now();
        // Een automatische post naar een tijd in het verleden zou meteen geplaatst worden: weigeren.
        if ((pa.auto_publish && new Date(pb.scheduled_at).getTime() <= now) || (pb.auto_publish && new Date(pa.scheduled_at).getTime() <= now)) {
          await c.query('ROLLBACK'); return { code: 400, error: 'Dat kan niet: een post die automatisch geplaatst wordt, zou dan een tijd in het verleden krijgen en meteen geplaatst worden.' };
        }
        const upd = (id, when, auto) => c.query(
          `UPDATE marketing.content_posts SET scheduled_at=$1, updated_at=now()${auto ? ', publish_attempts=0, publish_error=NULL' : ''} WHERE id=$2 AND workspace_id=$3 AND client_id=$4`,
          [when, id, wsId, okClient]
        );
        await upd(pa.id, pb.scheduled_at, pa.auto_publish);
        await upd(pb.id, pa.scheduled_at, pb.auto_publish);
        await c.query('COMMIT');
        return { ok: true, a: { id: pa.id, scheduled_at: pb.scheduled_at }, b: { id: pb.id, scheduled_at: pa.scheduled_at } };
      } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; }
    });
    if (!result.ok) return res.status(result.code).json({ error: result.error });
    res.json({ success: true, a: result.a, b: result.b });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

export default router;
