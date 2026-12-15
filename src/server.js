// src/server.js — NL + Neon + SMTP + TESTMAIL + EVENTS + METRICS + safe rate-limit + SMTP retry + TRAINING RESULTS + CHURN ANALYTICS

import dns from 'dns';
dns.setDefaultResultOrder?.('ipv4first');

import express from 'express';
import morgan from 'morgan';
import helmet from 'helmet';
import cors from 'cors';
import 'dotenv/config';
import path from 'path';
import { fileURLToPath } from 'url';
import Joi from 'joi';
import nodemailer from 'nodemailer';
import rateLimit from 'express-rate-limit';
import crypto from 'crypto';
import bcrypt from 'bcrypt';
import session from 'express-session';
import pgSession from 'connect-pg-simple';
import { withReadConnection, withWriteConnection } from './db.js';
import axios from 'axios';
import MetaService from './service/MetaService.js';
import EclubService from './service/EclubService.js';
import marketingRouter, { setMktMailer } from './marketing/router.js';

const app = express();

/** ✅ Safe proxy config for Render (one hop) */
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || '';
console.log('[ADMIN] key length =', ADMIN_KEY?.length || 0);

/** Formatting for Europe/Amsterdam (display only) */
function formatAms(ts) {
  const d = new Date(ts || Date.now());
  return new Intl.DateTimeFormat('nl-NL', {
    timeZone: 'Europe/Amsterdam',
    dateStyle: 'full',
    timeStyle: 'short',
  }).format(d);
}

/** Action-token helpers (basic) */
function maandenVoorLicentie(type) {
  if (type === '3m') return 3;
  if (type === '6m') return 6;
  if (type === '12m') return 12;
  if (type === '24m') return 24;
  return 12;
}

function generateActionToken(leadId, practiceCode) {
  const secret = process.env.ACTION_TOKEN_SECRET || 'your-secret-key-change-this';
  const data = `${leadId}-${practiceCode}`;
  return crypto.createHmac('sha256', secret).update(data).digest('hex');
}
function validateActionToken(token, leadId, practiceCode) {
  if (!token || !leadId || !practiceCode) return false;
  const expected = generateActionToken(leadId, practiceCode);
  try {
    return crypto.timingSafeEqual(Buffer.from(token, 'hex'), Buffer.from(expected, 'hex'));
  } catch {
    return false;
  }
}

/** SMTP config base (we'll also add a 465 fallback) */
const SMTP = {
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: String(process.env.SMTP_SECURE || 'false') === 'true',
  user: process.env.SMTP_USER,
  pass: process.env.SMTP_PASS,
  from: process.env.SMTP_FROM || 'no-reply@example.com',
};

/** Create a transporter with sane timeouts */
function makeTransport({ port, secure }) {
  return nodemailer.createTransport({
    host: SMTP.host,
    port,
    secure,
    auth: { user: SMTP.user, pass: SMTP.pass },
    connectionTimeout: 5000,
    greetingTimeout: 5000,
    socketTimeout: 10000,
    tls: { rejectUnauthorized: process.env.NODE_ENV === 'production' },
  });
}

/** Try to send; if 587 fails, retry with 465 */
async function sendMailResilient(options) {
  if (!SMTP.host || !SMTP.user || !SMTP.pass) {
    throw new Error('SMTP config ontbreekt');
  }
  try {
    const t1 = makeTransport({ port: SMTP.port || 587, secure: SMTP.secure || false });
    return await t1.sendMail(options);
  } catch (e1) {
    console.warn('MAIL primary failed:', e1?.message);
    try {
      const t2 = makeTransport({ port: 465, secure: true });
      return await t2.sendMail(options);
    } catch (e2) {
      console.warn('MAIL fallback failed:', e2?.message);
      throw e2;
    }
  }
}

app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
  })
);

// Extra beveiligingsheaders (securityheaders.com).
// - Permissions-Policy: browserfuncties die de site niet gebruikt staan uit.
// - Basis-CSP: beperkt insluiten (frame-ancestors), <base>-manipulatie en plug-ins, en
//   dwingt HTTPS af voor alles wat geladen wordt. Scripts en stijlen worden (nog) niet
//   beperkt: de pagina's gebruiken veel inline scripts. Een strengere CSP is een aparte stap.
// Terugdraaien zonder deploy van code: env SECURITY_HEADERS_EXTRA=0.
const SECURITY_HEADERS_EXTRA = process.env.SECURITY_HEADERS_EXTRA !== '0';
app.use((req, res, next) => {
  if (SECURITY_HEADERS_EXTRA) {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    res.setHeader('Content-Security-Policy', "base-uri 'self'; object-src 'none'; frame-ancestors 'self'; upgrade-insecure-requests");
  }
  next();
});

app.use(cors({
  origin: ['https://dynamic-health-consultancy.nl', 'https://dynamiccrm.onrender.com', 'https://cap-it.eu', 'https://www.cap-it.eu'],
  credentials: true,
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(morgan('dev'));

// Session middleware with PostgreSQL store
const PgStore = pgSession(session);

// Favicon — voorkom 404 in browser
app.get('/favicon.ico', (req, res) => res.status(204).end());



app.use(session({
  name: 'dhc.sid',
  store: new PgStore({
    conString: process.env.PG_WRITE_URL,
    tableName: 'session',
    createTableIfMissing: false,
    pruneSessionInterval: 60 * 15 // Clean up expired sessions every 15 minutes
  }),
  secret: process.env.SESSION_SECRET || 'change-this-secret-in-production-ASAP',
  resave: false,
  saveUninitialized: false,
  rolling: true, // Reset expiry on activity
  cookie: {
    secure: true,
    httpOnly: true,
    maxAge: 60 * 60 * 1000, // 1 hour idle timeout
    sameSite: 'lax',
  },
  proxy: true
}));

// ==================== MARKETING STUDIO (geisoleerde module) ====================
// Volledig losgekoppeld van het churn-dashboard: eigen schema marketing.*,
// eigen routes /marketing en /api/mkt/*, eigen sessie-namespace req.session.mkt.
app.use(marketingRouter);
setMktMailer(sendMailResilient); // workspace: o.a. de mail na het wijzigen van een wachtwoord

// ==================== ERROR-TRIGGER: superadmin + centrale error-logging ====================
// Alleen dit account mag tickets/errors BEHEREN. Andere admins mogen lezen.
const SUPERADMIN_EMAIL = 'admin@dynamic-health-consultancy.nl';
const isSuperadmin = (req) =>
  !!req.session && req.session.role === 'admin' &&
  String(req.session.email || '').toLowerCase() === SUPERADMIN_EMAIL;

// ==================== TOEGANG TOT CREATE-USER ====================
// Alleen de superadmin, plus admins die de superadmin daar expliciet toegang toe geeft
// (public.users.create_user_access, migratie 029). Zonder migratie: alleen de superadmin.
// Terugval (oude situatie, elke admin): env CREATE_USER_ALL_ADMINS=1.
async function hasCreateUserAccess(req) {
  if (!req.session || req.session.role !== 'admin') return false;
  if (isSuperadmin(req)) return true;
  if (process.env.CREATE_USER_ALL_ADMINS === '1') return true;
  try {
    const r = await withReadConnection(async (c) => (await c.query(
      "SELECT create_user_access FROM public.users WHERE id=$1 AND role='admin' AND active=TRUE AND (banned IS NULL OR banned=FALSE)",
      [req.session.userId]
    )).rows[0]);
    return !!(r && r.create_user_access === true);
  } catch (e) {
    return false; // kolom ontbreekt (migratie 029) of infrafout: alleen de superadmin
  }
}
async function requireCreateUserAccess(req, res, next) {
  if (await hasCreateUserAccess(req)) return next();
  return res.status(403).json({ error: 'Geen toegang tot create-user' });
}

// Centrale error-logger: schrijft naar error_log, groepeert op fingerprint.
// Faalt altijd stil (mag zelf nooit een request laten crashen).
async function logError(errOrMsg, ctx = {}) {
  try {
    const message = (errOrMsg && errOrMsg.message) ? String(errOrMsg.message) : String(errOrMsg || 'Onbekende fout');
    // Verwachte, goedaardige condities die geen systeemfout zijn en dus niet op
    // de trigger horen. Een praktijk zonder eClub-koppeling is normaal, geen bug.
    if (ctx.bron !== 'test' && /geen eclub branch\s?id/i.test(message)) return;
    const stack = (errOrMsg && errOrMsg.stack) ? String(errOrMsg.stack) : null;
    const route = ctx.route || null;
    const method = ctx.method || null;
    const praktijkCode = ctx.praktijkCode || null;
    const bron = ctx.bron || 'app';
    // Fingerprint: message + route, met cijfers/uuids genormaliseerd zodat
    // varianten van dezelfde fout samen gegroepeerd worden.
    const norm = (message + '|' + (route || ''))
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '#uuid')
      .replace(/\d+/g, '#')
      .slice(0, 400);
    const fingerprint = crypto.createHash('sha1').update(norm).digest('hex');
    await withWriteConnection(async (client) => {
      // Geen praktijkcode uit de sessie? Probeer een echte code uit de tekst te
      // halen (bijv. "praktijk H5R9KM" of in de route) en valideer tegen de
      // praktijken-tabel, zodat de error toch aan de juiste praktijk hangt.
      let pc = praktijkCode;
      if (!pc) {
        const hooi = (message + ' ' + (route || '') + ' ' + (stack || '')).toUpperCase();
        const kandidaten = Array.from(new Set(hooi.match(/\b[A-Z0-9]{6}\b/g) || [])).slice(0, 50);
        if (kandidaten.length) {
          const found = await client.query('SELECT code FROM praktijken WHERE code = ANY($1) LIMIT 1', [kandidaten]);
          if (found.rows[0]) pc = found.rows[0].code;
        }
      }
      const tip = knownTip(message);
      const upd = await client.query(
        `UPDATE error_log
            SET aantal = aantal + 1,
                laatste_keer = NOW(),
                status = CASE WHEN status = 'opgelost' THEN 'nieuw' ELSE status END,
                praktijk_code = COALESCE($2, praktijk_code),
                oplossing = COALESCE(oplossing, $3)
          WHERE fingerprint = $1 AND laatste_keer > NOW() - INTERVAL '7 days'
          RETURNING id`,
        [fingerprint, pc, tip]
      );
      if (upd.rowCount === 0) {
        const ins = await client.query(
          `INSERT INTO error_log (fingerprint, message, stack, route, method, praktijk_code, bron, oplossing)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
          [fingerprint, message.slice(0, 2000), stack ? stack.slice(0, 6000) : null, route, method, pc, bron, tip]
        );
        const newId = ins.rows[0] && ins.rows[0].id;
        // Niet-blokkerend: verrijk met een AI-analyse als er een API-key is.
        if (newId && process.env.ANTHROPIC_API_KEY) {
          setImmediate(() => generateAiSolution(newId, message, stack, route).catch(() => {}));
        }
      }
    });
  } catch (e) {
    console.error('logError faalde:', e.message);
  }
}

// Bekende foutpatronen: directe, gratis tip zonder AI. Eerste match wint.
const ERROR_PATTERNS = [
  { re: /eclub|branch.?id/i, tip: 'Deze praktijk heeft geen (geldige) eClub branch-id gekoppeld. Vul eclub_branch_id in bij de praktijk in de database, of sla de eClub-sync over voor praktijken zonder koppeling.' },
  { re: /must be owner of (?:table|relation|view)/i, tip: 'Een ALTER/DDL wordt uitgevoerd door een rol zonder eigenaarrechten. Voer de wijziging als tabel-eigenaar uit in Neon, of haal de runtime-ALTER weg en draai de migratie handmatig.' },
  { re: /column .* does not exist/i, tip: 'Een query verwijst naar een kolom die (nog) niet bestaat. Controleer of de ALTER/migratie in Neon is gedraaid en of de kolomnaam exact klopt.' },
  { re: /relation .* does not exist/i, tip: 'De tabel bestaat niet in deze database. Draai de bijbehorende CREATE TABLE in Neon.' },
  { re: /duplicate key value|unique constraint/i, tip: 'Er wordt een record ingevoegd dat een uniek veld dupliceert. Gebruik een upsert (ON CONFLICT) of controleer op bestaan voor de insert.' },
  { re: /invalid input syntax for type/i, tip: 'Een waarde heeft het verkeerde type voor de kolom (bijv. lege string naar date/int). Valideer en normaliseer de input voor de query.' },
  { re: /ETIMEDOUT|ECONNREFUSED|timeout/i, tip: 'Een externe verbinding (DB of API) reageert niet. Controleer netwerk/credentials en gebruik een retry met backoff.' },
  { re: /Cannot read propert(y|ies) of (undefined|null)/i, tip: 'Er wordt een eigenschap gelezen van undefined/null. Voeg een null-check of optional chaining toe rond de betreffende variabele.' },
  { re: /JSON|Unexpected token/i, tip: 'Ongeldige JSON wordt geparsed. Controleer de payload/bron en vang parse-fouten af met try/catch.' },
];
function knownTip(message) {
  for (const p of ERROR_PATTERNS) if (p.re.test(String(message || ''))) return p.tip;
  return null;
}

// Verwijder gevoelige data (e-mail, lange nummers) voordat we naar de AI sturen.
const scrubForAi = (s) => String(s || '')
  .replace(/[\w.+-]+@[\w.-]+\.\w+/g, '[email]')
  .replace(/\b\d{9,}\b/g, '[nr]');

// AI-analyse via Claude. Faalt altijd stil; vult error_log.oplossing.
async function generateAiSolution(errorId, message, stack, route) {
  try {
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) return;
    const prompt =
`Je bent een senior Node.js/Express + Postgres (Neon) engineer. Analyseer deze productie-error en geef in het Nederlands een korte, concrete diagnose plus stappen om het op te lossen. Maximaal 6 regels, geen inleiding.

Route: ${route || '-'}
Error: ${scrubForAi(message)}
${stack ? 'Stacktrace:\n' + scrubForAi(stack).slice(0, 2000) : ''}`;
    const resp = await axios.post('https://api.anthropic.com/v1/messages', {
      model: 'claude-haiku-4-5-20251001',
      max_tokens: 400,
      messages: [{ role: 'user', content: prompt }]
    }, {
      headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      timeout: 20000
    });
    const txt = resp.data && resp.data.content && resp.data.content[0] && resp.data.content[0].text;
    if (txt && txt.trim()) {
      await withWriteConnection(async (client) =>
        client.query(`UPDATE error_log SET oplossing = $2 WHERE id = $1`, [errorId, txt.trim().slice(0, 4000)])
      );
    }
  } catch (e) {
    console.error('AI-oplossing faalde:', e.message);
  }
}

// Interceptor: vangt elke 5xx-respons op (zo loggen we ook de fouten die routes
// zelf met res.status(500).json(...) afhandelen). Staat na session, dus
// req.session is beschikbaar. De global error-handler zet __errLogged om
// dubbel loggen te voorkomen.
app.use((req, res, next) => {
  const origStatus = res.status.bind(res);
  const origJson = res.json.bind(res);
  let statusCode = 200;
  res.status = (c) => { statusCode = c; return origStatus(c); };
  res.json = (body) => {
    try {
      if (statusCode >= 500 && !res.locals.__errLogged) {
        res.locals.__errLogged = true;
        const msg = (body && body.error) ? body.error : ('HTTP ' + statusCode);
        logError(msg, { route: req.originalUrl, method: req.method, praktijkCode: req.session && req.session.practiceCode, bron: 'http' });
      }
    } catch (_) { /* nooit de respons breken */ }
    return origJson(body);
  };
  next();
});

const postLimiter = rateLimit({
  windowMs: Number(process.env.RATE_LIMIT_WINDOW || 60_000),
  max: Number(process.env.RATE_LIMIT_MAX || 30),
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(['/leads', '/events', '/api/training-results'], postLimiter);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minuten
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Te veel pogingen, probeer het over 15 minuten opnieuw.' }
});
app.use(['/api/auth/login', '/api/auth/request-password-reset', '/api/auth/change-password'], authLimiter);

// Initialize MetaService with connection wrappers
const metaService = new MetaService(withReadConnection, withWriteConnection);
const eclubService = new EclubService(withReadConnection, withWriteConnection);

// Redirect landing.html direct naar juist formulier per praktijkcode
// Zodat QR codes op flyers direct het formulier tonen zonder landingspagina
app.get('/landing.html', (req, res) => {
  const s = (req.query.s || '').toUpperCase();
  const formMap = {
    'FF42F5': '/form-scholten-active.html',
    'T6PV9A': '/form-vitaal-fysiotherapie.html',
    '952A92': '/form-gezond-vitaal-krommenie.html',
    'S7F2MW': '/form.html',
  };
  const target = formMap[s];
  if (target) return res.redirect(301, `${target}?s=${req.query.s}`);
  return res.redirect(301, req.query.s ? `/form.html?s=${req.query.s}` : '/');
});

// ✅ FIX: Serve index.html as homepage (removed landing.html redirect)
// Root route now serves index.html by default via express.static
// app.get('/', (req, res) => {
//   const q = req.url.includes('?') ? req.url.split('?')[1] : '';
//   res.redirect(302, q ? `/landing.html?${q}` : '/landing.html');
// });

app.get('/admin', (_req, res) => res.redirect(302, '/admin.html'));
app.get('/dashboard', (_req, res) => res.redirect(302, '/churn-dashboard.html'));
app.get('/trigger', (_req, res) => res.redirect(302, '/trigger.html'));
app.get('/training', (_req, res) => res.redirect(302, '/training-form.html'));
app.get(['/form.html/:code', '/r/:code'], (req, res) => {
  const { code } = req.params;
  res.redirect(302, `/form.html?s=${encodeURIComponent(code)}`);
});
app.get(['/training-form.html/:code', '/training/:code'], (req, res) => {
  const { code } = req.params;
  res.redirect(302, `/training-form.html?p=${encodeURIComponent(code)}`);
});

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(
  '/',
  express.static(path.join(__dirname, '..', 'public'), {
    setHeaders: (res, filePath) => {
      if (filePath.endsWith('.html')) {
        res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
      }
    },
  })
);

app.get('/health', (_req, res) =>
  res.json({ ok: true, time: new Date().toISOString() })
);

// Telefoonnummer gelijktrekken voordat het gecontroleerd en opgeslagen wordt:
// alleen cijfers, en een Nederlandse landcode wordt een 0. Zo worden "06-12345678",
// "06 1234 5678", "+31 6 12345678", "+31 (0)6 12345678" en "0031 6 ..." allemaal
// 0612345678. Andere landen blijven als cijfers staan (minimaal 10, zoals voorheen).
// Terugdraaien zonder codewijziging: env LEADS_PHONE_NORMALIZE=0.
function normalizePhoneNL(raw) {
  if (typeof raw !== 'string') return raw;
  if (process.env.LEADS_PHONE_NORMALIZE === '0') return raw;
  let d = raw.replace(/\D/g, '');
  if (d.startsWith('0031')) d = d.slice(4);
  else if (d.startsWith('31') && (d.length === 11 || (d.length === 12 && d[2] === '0'))) d = d.slice(2);
  else return d;
  if (!d.startsWith('0')) d = '0' + d;
  return d;
}

// ---- Leads koppelen aan Meta (klik-ID's en UTM) ----
// Uitzetten (oude werking: niets extra meesturen of bewaren): LEADS_TRACKING=0.
function leadsTrackingOn() { return process.env.LEADS_TRACKING !== '0'; }
// Een cookie uit de aanvraag lezen (er is geen cookie-parser; req.cookies bestaat niet).
function readCookie(req, name) {
  const raw = String((req && req.headers && req.headers.cookie) || '');
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) {
      try { return decodeURIComponent(part.slice(i + 1).trim()); } catch (_) { return part.slice(i + 1).trim(); }
    }
  }
  return null;
}
// Haalt uit de cookies, de link van het formulier en de ingestuurde velden wat nodig is om
// een lead aan een advertentieklik te koppelen. Alles is optioneel; ontbreekt het, dan null.
function leadTrackingInfo({ cookieFbc, cookieFbp, eventSourceUrl, body }) {
  const clean = (v, max) => { const t = String(v == null ? '' : v).trim(); return t ? t.slice(0, max) : null; };
  const okId = (v) => (v && /^[A-Za-z0-9._-]{6,400}$/.test(v)) ? v : null;
  let url = null;
  try { url = eventSourceUrl ? new URL(String(eventSourceUrl)) : null; } catch (_) { url = null; }
  const qp = (k) => (url ? url.searchParams.get(k) : null);
  const fbp = okId(clean(cookieFbp, 400));
  let fbc = okId(clean(cookieFbc, 400));
  let fbclid = okId(clean(qp('fbclid'), 400));
  // Geen _fbc-cookie maar wel een fbclid in de link: de vorm die Meta voorschrijft.
  if (!fbc && fbclid) fbc = 'fb.1.' + Date.now() + '.' + fbclid;
  // Geen fbclid in de link maar wel een _fbc-cookie: het klik-ID is het laatste deel.
  if (!fbclid && fbc) { const parts = fbc.split('.'); if (parts.length >= 4) fbclid = okId(parts.slice(3).join('.')); }
  const b = body || {};
  return {
    fbc, fbp, fbclid,
    utm_source: clean(b.utm_source, 150) || clean(qp('utm_source'), 150),
    utm_medium: clean(b.utm_medium, 150) || clean(qp('utm_medium'), 150),
    utm_campaign: clean(b.utm_campaign, 200) || clean(qp('utm_campaign'), 200),
    // Alleen het adres van de pagina, zonder de rest van de link.
    landing_url: url ? clean(url.origin + url.pathname, 300) : null,
  };
}
// Telefoonnummer zoals Meta het verwacht voor de koppeling: cijfers met landcode.
// Onze nummers staan als 06... / 010...; dat wordt 316... / 3110...
function capiPhone(tel) {
  const d = String(tel == null ? '' : tel).replace(/\D/g, '');
  if (!d) return null;
  if (!leadsTrackingOn()) return d;
  if (d.startsWith('00')) return d.slice(2);
  if (d.startsWith('0')) return '31' + d.slice(1);
  return d;
}

const leadSchema = Joi.object({
  volledige_naam: Joi.string().min(2).max(200).required(),
  emailadres: Joi.string().email().required().messages({
    'string.empty': 'Email adres is verplicht',
    'string.email': 'Voer een geldig email adres in',
    'any.required': 'Email adres is verplicht'
  }),
  telefoon: Joi.string().pattern(/^[0-9]{10,}$/).required().messages({
    'string.empty': 'Telefoonnummer is verplicht',
    'string.pattern.base': 'Voer een geldig telefoonnummer in (minimaal 10 cijfers)',
    'any.required': 'Telefoonnummer is verplicht'
  }),
  bron: Joi.string().max(100).allow('', null),
  doel: Joi.string().max(200).allow('', null),
  toestemming: Joi.boolean().truthy('on').falsy('off').default(false),
  praktijk_code: Joi.string().max(64).allow('', null),
  status: Joi.string().allow('', null),
  utm_source: Joi.string().allow('', null),
  utm_medium: Joi.string().allow('', null),
  utm_campaign: Joi.string().allow('', null),
  meta_event_id: Joi.string().max(100).allow('', null),
  event_source_url: Joi.string().max(500).allow('', null),
});

async function recordEvent({ lead_id = null, practice_code, event_type, actor = 'system', metadata = {} }) {
  if (!practice_code || !event_type) {
    throw new Error('Missing fields for event (practice_code, event_type)');
  }
  const sql = `
    INSERT INTO lead_events (lead_id, practice_code, event_type, actor, metadata)
    VALUES ($1, $2, $3, $4, $5::jsonb)
    RETURNING id, occurred_at
  `;
  return withWriteConnection(async (client) => {
    const res = await client.query(sql, [
      lead_id,
      practice_code,
      event_type,
      actor,
      JSON.stringify(metadata || {}),
    ]);
    return res.rows[0];
  });
}

/** 
 * Send conversion event to Meta Conversions API
 * @param {Object} leadData - Lead information
 * @param {string} practiceCode - Practice code
 * @param {Object} requestInfo - Request metadata (IP, user agent, etc.)
 */
async function sendMetaConversionEvent(leadData, practiceCode, requestInfo) {
  const pixelId = process.env.META_PIXEL_ID;
  const accessToken = process.env.META_ACCESS_TOKEN;

  // Skip if no pixel ID or access token configured
  if (!pixelId || !accessToken) {
    console.log(`⚠️ Meta Conversions API not configured for ${practiceCode}`);
    return { success: false, reason: 'not_configured' };
  }

  try {
    // Hash user data for privacy (GDPR compliant)
    const hashSHA256 = (text) => {
      if (!text) return null;
      return crypto.createHash('sha256')
        .update(text.toLowerCase().trim())
        .digest('hex');
    };

    // event_source_url moet de thankyou-URL met praktijkcode zijn, zodat het
    // server-side CAPI Lead event dezelfde custom conversie matcht als het
    // browser-pixel Lead event (custom conversies zijn op thankyou.html?s=CODE gedefinieerd).
    // Beide events delen event_id voor deduplicatie; door identieke URL matchen ze
    // ongeacht welk event na dedup overblijft.
    const sourceUrl = `https://dynamic-health-consultancy.nl/thankyou.html?s=${practiceCode}`;

    // Bouw event data
    const eventPayload = {
      event_name: 'Lead',
      event_time: Math.floor(Date.now() / 1000),
      action_source: 'website',
      event_source_url: sourceUrl,
      user_data: {
        em: hashSHA256(leadData.emailadres),
        ph: hashSHA256(capiPhone(leadData.telefoon)),
        client_ip_address: requestInfo.ip,
        client_user_agent: requestInfo.userAgent,
        fbc: requestInfo.fbc || null,
        fbp: requestInfo.fbp || null
      },
      custom_data: {
        practice_code: practiceCode,
        lead_source: leadData.bron || 'website',
        value: 1.00,
        currency: 'EUR',
        content_name: 'Fysio Lead Form'
      }
    };

    // event_id meesturen voor deduplicatie met pixel Lead event op thankyou pagina
    if (requestInfo.eventId) {
      eventPayload.event_id = requestInfo.eventId;
    }

    const eventData = { data: [eventPayload] };

    // Add test event code if in development
    if (process.env.META_TEST_EVENT_CODE) {
      eventData.test_event_code = process.env.META_TEST_EVENT_CODE;
    }

    // Send to Meta Conversions API
    const response = await axios.post(
      `https://graph.facebook.com/v22.0/${pixelId}/events`,
      eventData,
      {
        params: { access_token: accessToken },
        headers: { 'Content-Type': 'application/json' },
        timeout: 5000
      }
    );

    console.log(`✅ Meta conversion event sent for ${practiceCode}:`, response.data);
    return { success: true, data: response.data };

  } catch (error) {
    console.error(`❌ Meta conversion event failed for ${practiceCode}:`, error.response?.data || error.message);
    return { success: false, error: error.message };
  }
}

app.post('/events', async (req, res) => {
  try {
    const { lead_id = null, practice_code, event_type, metadata } = req.body || {};
    const okTypes = ['clicked', 'lead_submitted', 'appointment_booked', 'registered'];
    if (!okTypes.includes(event_type)) {
      return res.status(400).json({ error: 'event_type must be one of ' + okTypes.join(', ') });
    }
    const saved = await recordEvent({
      lead_id: lead_id ?? null,
      practice_code,
      event_type,
      actor: 'public',
      metadata: metadata || {},
    });
    res.json({ ok: true, event_id: saved.id, occurred_at: saved.occurred_at });
  } catch (e) {
    console.error('POST /events error:', e);
    res.status(500).json({ error: 'Failed to record event' });
  }
});

app.get('/api/leads', requireAdmin, async (_req, res) => {
  try {
    const rows = await withReadConnection(async (client) => {
      const sql = `
        SELECT
          l.id,
          l.volledige_naam,
          l.emailadres,
          l.telefoon,
          l.bron,
          l.toestemming,
          l.doel,
          l.praktijk_code,
          p.naam AS praktijk_naam,
          l.aangemaakt_op
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        ORDER BY l.aangemaakt_op DESC
        LIMIT 500
      `;
      const r = await client.query(sql);
      return r.rows;
    });
    res.json(rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Database error' });
  }
});

// ✅ FIX: GET /api/validate-practice - Valideer of practice code bestaat en actief is
app.get('/api/validate-practice', async (req, res) => {
  try {
    const { code } = req.query;
    
    if (!code) {
      return res.status(400).json({ valid: false, error: 'Practice code is required' });
    }

    const rows = await withReadConnection(async (client) => {
      const sql = `
        SELECT code, naam, actief
        FROM public.praktijken
        WHERE code = $1 AND actief = TRUE
      `;
      const r = await client.query(sql, [code]);
      return r.rows;
    });

    if (rows.length === 0) {
      return res.json({ valid: false });
    }

    res.json({ 
      valid: true, 
      practice: rows[0] 
    });
  } catch (e) {
    console.error('validate-practice error:', e);
    res.status(500).json({ valid: false, error: e.message });
  }
});

// ============================================================
// GET /api/practice/:code - Dynamic practice info (path param)
// Used by landing.html and form.html for dynamic name loading
// ============================================================
app.get('/api/practice/:code', async (req, res) => {
  try {
    const { code } = req.params;
    
    if (!code) {
      return res.status(400).json({ 
        success: false, 
        error: 'Practice code is required' 
      });
    }
    
    const practice = await withReadConnection(async (client) => {
      const sql = `
        SELECT code, naam, actief 
        FROM public.praktijken 
        WHERE code = $1 
        LIMIT 1
      `;
      const result = await client.query(sql, [code]);
      return result.rows[0] || null;
    });
    
    if (!practice) {
      return res.status(404).json({ 
        success: false, 
        error: 'Practice not found' 
      });
    }
    
    if (!practice.actief) {
      return res.status(403).json({ 
        success: false, 
        error: 'Practice is not active' 
      });
    }
    
    res.json({ 
      success: true, 
      practice: {
        code: practice.code,
        naam: practice.naam,
        actief: practice.actief
      }
    });
    
  } catch (error) {
    console.error('Error fetching practice:', error);
    res.status(500).json({ 
      success: false, 
      error: 'Server error' 
    });
  }
});
// ============================================================

app.post('/leads', async (req, res) => {
  try {
    if (req.body && typeof req.body.telefoon === 'string') req.body.telefoon = normalizePhoneNL(req.body.telefoon);
    const { value, error } = leadSchema.validate(req.body, { abortEarly: false, stripUnknown: true });
    if (error) {
      return res.status(400).json({ error: 'Validation failed', details: error.details.map(d => d.message) });
    }

    const {
      volledige_naam,
      emailadres,
      telefoon,
      bron,
      doel,
      toestemming,
      praktijk_code,
      meta_event_id,
      event_source_url
    } = value;

    const inserted = await withWriteConnection(async (client) => {
      const sql = `
        INSERT INTO public.leads
          (volledige_naam, emailadres, telefoon, bron, doel, toestemming, praktijk_code)
        VALUES
          ($1, $2, $3, $4, $5, $6, $7)
        RETURNING id, aangemaakt_op
      `;
      const params = [
        volledige_naam,
        emailadres || null,
        telefoon || null,
        bron || null,
        doel || null,
        !!toestemming,
        praktijk_code || null
      ];
      const r = await client.query(sql, params);
      return r.rows[0];
    });

    // Gegevens om de lead aan Meta te koppelen. Apart en best-effort opgeslagen
    // (migratie 035): mislukt het of ontbreken de kolommen, dan is de lead al veilig binnen.
    const tracking = leadsTrackingOn()
      ? leadTrackingInfo({ cookieFbc: readCookie(req, '_fbc'), cookieFbp: readCookie(req, '_fbp'), eventSourceUrl: event_source_url, body: value })
      : { fbc: null, fbp: null };
    if (leadsTrackingOn()) {
      withWriteConnection(async (client) => client.query(
        `UPDATE public.leads SET meta_event_id=$2, fbclid=$3, utm_source=$4, utm_medium=$5, utm_campaign=$6, landing_url=$7 WHERE id=$1`,
        [inserted.id, meta_event_id || null, tracking.fbclid, tracking.utm_source, tracking.utm_medium, tracking.utm_campaign, tracking.landing_url]
      )).catch(() => { /* kolommen nog niet aanwezig: geen probleem */ });
    }

    recordEvent({
      lead_id: inserted.id,
      practice_code: praktijk_code || 'UNKNOWN',
      event_type: 'lead_submitted',
      actor: 'system',
      metadata: { bron: bron || null }
    }).catch(e => console.warn('recordEvent failed:', e?.message));

    if (praktijk_code) {
      const practice = await withReadConnection(async (client) => {
        const r = await client.query(
          `SELECT code, naam, email_to, email_cc
           FROM public.praktijken
           WHERE actief = TRUE AND code = $1`,
          [praktijk_code]
        );
        return r.rows[0] || null;
      });

      if (practice?.email_to && SMTP.host && SMTP.user && SMTP.pass) {
        const baseUrl = process.env.BASE_URL || 'https://dynamic-health-consultancy.nl';
        const actionToken = generateActionToken(inserted.id, practice.code);

        const html = `
          <!DOCTYPE html>
          <html>
          <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
          </head>
          <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
          <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;"><tr><td align="center">
          <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
            <tr><td style="background:#1A1D21;padding:24px 40px;">
              <img src="https://dynamic-health-consultancy.nl/images/dynamic-logo-2.png" alt="Dynamic Health Consultancy" style="height:36px;width:auto;display:inline-block;vertical-align:middle;margin-right:12px;"><span style="color:white;font-size:14px;font-weight:500;vertical-align:middle;">Dynamic Health Consultancy</span>
            </td></tr>
            <tr><td style="padding:36px 40px;">
              <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>
              <p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">Er is een nieuwe lead binnengekomen voor <strong>${practice.naam}</strong>.</p>
              <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 24px;">
                <tr><td style="padding:20px 24px;">
                  <p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Leadgegevens</p>
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Naam:</strong> ${volledige_naam}</p>
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Telefoonnummer:</strong> ${telefoon || 'Niet opgegeven'}</p>
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Email:</strong> ${emailadres || 'Niet opgegeven'}</p>
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Doel:</strong> ${doel || 'Niet opgegeven'}</p>
                  <p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Bron:</strong> ${bron || 'Niet opgegeven'}</p>
                </td></tr>
              </table>
              <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 28px;"><tr>
                <td align="center" style="padding:0 6px;">
                  <a href="${baseUrl}/${practice.code === '458D05' ? 'appointment-form-kerngezond.html' : 'appointment-form.html'}?lead_id=${inserted.id}&practice_code=${practice.code}&token=${actionToken}"
                     style="display:inline-block;background:#166534;color:#e6f6ec;padding:13px 22px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;">Afspraak inplannen</a>
                </td>
                <td align="center" style="padding:0 6px;">
                  <a href="${baseUrl}/api/belpoging-registreer?lead_id=${inserted.id}&practice_code=${practice.code}&token=${generateActionToken(inserted.id + '-belpoging', practice.code)}"
                     style="display:inline-block;background:#333399;color:#ffffff;padding:13px 22px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;">Belpoging registreren</a>
                </td>
                <td align="center" style="padding:0 6px;">
                  <a href="${baseUrl}/api/geen-interesse?lead_id=${inserted.id}&practice_code=${practice.code}&token=${generateActionToken(inserted.id + '-geen-interesse', practice.code)}"
                     style="display:inline-block;background:#f4f4f6;color:#374151;padding:13px 22px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;border:1px solid #d1d5db;">Geen interesse</a>
                </td>
              </tr></table>
              <p style="margin:0;font-size:13px;color:#9090a8;">Ontvangen op ${formatAms(inserted.aangemaakt_op)}</p>
            </td></tr>
            <tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
              <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
            </td></tr>
          </table>
          </td></tr></table>
          </body>
          </html>`;

        const text = `
Nieuwe lead voor ${practice.naam}

Naam: ${volledige_naam}
Email: ${emailadres || '-'}
Tel: ${telefoon || '-'}
Bron: ${bron || '-'}
Doel: ${doel || '-'}
Toestemming: ${toestemming ? 'Ja' : 'Nee'}
Ontvangen: ${formatAms(inserted.aangemaakt_op)}

Actie: Afspraak gemaakt
${baseUrl}/lead-action?action=afspraak_gemaakt&lead_id=${inserted.id}&practice_code=${practice.code}&token=${actionToken}
        `.trim();

        (async () => {
          try {
            await sendMailResilient({
              from: `"${practice.naam}" <${SMTP.from}>`,
              to: practice.email_to,
              cc: practice.email_cc || undefined,
              subject: `✅ Er is een nieuwe lead binnengekomen!`,
              text,
              html,
            });
            console.log('MAIL sent to', practice.email_to);
          } catch (mailErr) {
            console.warn('MAIL-ERROR:', mailErr?.message);
          }
        })();
      }
    }

    // Send Meta Conversion Event (non-blocking)
    if (praktijk_code) {
      sendMetaConversionEvent(
        { emailadres, telefoon, volledige_naam, bron },
        praktijk_code,
        {
          ip: req.ip,
          userAgent: req.get('user-agent'),
          fbc: tracking.fbc || null,
          fbp: tracking.fbp || null,
          eventId: meta_event_id || null,
          eventSourceUrl: event_source_url || null
        }
      ).catch(err => {
        console.warn('Meta Conversion API failed (non-critical):', err.message);
      });
    }

    if (req.is('application/x-www-form-urlencoded')) {
      return res.redirect(302, '/form.html?ok=1');
    }
    res.status(201).json({ ok: true, lead: inserted });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Database insert error' });
  }
});

app.post('/testmail', requireAdmin, async (req, res) => {
  try {
    const to = req.body?.to;
    if (!to) return res.status(400).json({ error: 'Ontbrekende "to" in body' });

    const info = await sendMailResilient({
      from: `"Dynamic Health Consultancy" <${SMTP.from}>`,
      to,
      subject: '✅ Testmail van DynamicCRM',
      text: 'Dit is een test om te checken dat e-mail werkt.',
    });

    res.json({ ok: true, messageId: info?.messageId });
  } catch (err) {
    console.error('TESTMAIL failed:', err?.message);
    res.status(500).json({ error: 'TESTMAIL failed' });
  }
});

app.get('/lead-action', async (req, res) => {
  try {
    const { action, lead_id, practice_code, token } = req.query;
    if (!action || !lead_id || !practice_code || !token) {
      return res.status(400).send('<h2>❌ Ongeldige link</h2>');
    }
    if (!validateActionToken(token, lead_id, practice_code)) {
      return res.status(401).send('<h2>❌ Verlopen of ongeldige token</h2>');
    }
    
    res.redirect(302, `/appointment-form.html?lead_id=${lead_id}&practice_code=${practice_code}&token=${token}`);
  } catch (error) {
    console.error('Lead action error:', error);
    res.status(500).send(`<h2>❌ Er ging iets mis: ${error.message}</h2>`);
  }
});

app.get('/api/lead-info', async (req, res) => {
  try {
    const { lead_id, practice_code, token } = req.query;
    
    if (!lead_id || !practice_code || !token) {
      return res.status(400).json({ error: 'Ontbrekende parameters' });
    }

    if (!validateActionToken(token, lead_id, practice_code)) {
      return res.status(401).json({ error: 'Ongeldige token' });
    }

    const lead = await withReadConnection(async (client) => {
      const r = await client.query(
        `SELECT volledige_naam, emailadres, telefoon
         FROM public.leads 
         WHERE id = $1 AND praktijk_code = $2`,
        [lead_id, practice_code]
      );
      return r.rows[0] || null;
    });

    if (!lead) {
      return res.status(404).json({ error: 'Lead niet gevonden' });
    }

    res.json(lead);
  } catch (error) {
    console.error('Get lead info error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// Afspraaktype uit de event-log halen voor leads die hun afspraak kregen vóórdat
// de kolom appointment_type bestond. Dekt zowel de boekingsflow (metadata.type)
// als handmatige invoer (metadata.afspraak.type). Pakt het meest recente event.
const APPT_TYPE_FROM_EVENTS = `(
  SELECT COALESCE(le.metadata->>'type', le.metadata->'afspraak'->>'type')
  FROM lead_events le
  WHERE le.lead_id = l.id
    AND COALESCE(le.metadata->>'type', le.metadata->'afspraak'->>'type') IS NOT NULL
  ORDER BY le.occurred_at DESC
  LIMIT 1
)`;

// GET /api/lead-kwaliteit - leads buiten normale flow voor dashboard
app.get('/api/lead-kwaliteit', async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    const data = await withReadConnection(async (client) => {

      const buildParams = () => practice ? [practice] : [];
      const pc = (n) => practice ? `AND l.praktijk_code = $${n}` : '';

      // 1. Afspraken zonder uitkomst: intent, afspraak voorbij, geen outcome.
      // appointment_type kan vóór de migratie nog ontbreken; dan valt de query
      // terug op de vaste waarde 'vitaliteitscheck' zoals voorheen.
      const q1 = (apptExpr) => `
        SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon, l.bron,
               l.aangemaakt_op, l.appointment_date, l.appointment_time,
               l.appointment_datetime, l.funnel_stage,
               l.outcome_sent, l.lead_reminder1_sent, l.lead_reminder2_sent,
               ${apptExpr} AS appointment_type
        FROM public.leads l
        WHERE l.funnel_stage = 'intent'
          AND (l.appointment_datetime IS NOT NULL OR l.appointment_date IS NOT NULL)
          AND (l.outcome_sent IS NULL OR l.outcome_sent = FALSE)
          ${pc(1)}
        ORDER BY l.aangemaakt_op DESC
        LIMIT 100
      `;
      let r1;
      try {
        r1 = await client.query(q1(`COALESCE(NULLIF(l.appointment_type,''), ${APPT_TYPE_FROM_EVENTS}, 'vitaliteitscheck')`), buildParams());
      } catch (e) {
        if (/appointment_type/i.test(e.message) && /(column|does not exist)/i.test(e.message)) {
          r1 = await client.query(q1(`COALESCE(${APPT_TYPE_FROM_EVENTS}, 'vitaliteitscheck')`), buildParams());
        } else {
          throw e;
        }
      }

      // 2. Reminder verstuurd, awareness, geen afspraak
      const q2 = `
        SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon, l.bron,
               l.aangemaakt_op, l.funnel_stage,
               l.lead_reminder1_sent, l.lead_reminder2_sent, l.lead_reminder1_sent_at
        FROM public.leads l
        WHERE l.funnel_stage = 'awareness'
          AND l.appointment_datetime IS NULL
          AND l.appointment_date IS NULL
          AND (l.lead_reminder1_sent = TRUE OR l.lead_reminder2_sent = TRUE)
          ${pc(1)}
        ORDER BY l.aangemaakt_op DESC
        LIMIT 100
      `;
      const r2 = await client.query(q2, buildParams());

      // 3. Oud zonder afspraak: awareness, 14+ dagen, geen reminder
      const q3 = `
        SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon, l.bron,
               l.aangemaakt_op, l.funnel_stage,
               l.lead_reminder1_sent, l.lead_reminder2_sent
        FROM public.leads l
        WHERE l.funnel_stage = 'awareness'
          AND l.appointment_datetime IS NULL
          AND l.appointment_date IS NULL
          AND l.aangemaakt_op < NOW() - INTERVAL '14 days'
          AND (l.lead_reminder1_sent IS NULL OR l.lead_reminder1_sent = FALSE)
          ${pc(1)}
        ORDER BY l.aangemaakt_op ASC
        LIMIT 100
      `;
      const r3 = await client.query(q3, buildParams());

      return {
        geen_uitkomst: r1.rows,
        reminder_geen_opvolging: r2.rows,
        oud_zonder_afspraak: r3.rows
      };
    });

    res.json({ success: true, ...data });
  } catch (err) {
    console.error('Lead kwaliteit error:', err.message, err.stack);
    res.status(500).json({ error: err.message });
  }
});

// GET /api/dashboard-todo — geprioriteerde actielijst ("Vandaag te doen")
app.get('/api/dashboard-todo', async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;

    const taken = await withReadConnection(async (client) => {
      const params = practice ? [practice] : [];
      const pc = (n) => practice ? `AND l.praktijk_code = $${n}` : '';

      // A. Geen afspraak: awareness, geen afspraak, minimaal 3 dagen oud
      const qA = `
        SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon,
               FLOOR(EXTRACT(EPOCH FROM (NOW() - l.aangemaakt_op)) / 86400)::int AS dagen,
               (SELECT naam FROM praktijken WHERE code = l.praktijk_code) AS praktijk_naam
        FROM public.leads l
        WHERE l.funnel_stage = 'awareness'
          AND l.appointment_datetime IS NULL
          AND l.appointment_date IS NULL
          AND l.aangemaakt_op < NOW() - INTERVAL '3 days'
          ${pc(1)}
        ORDER BY l.aangemaakt_op ASC
        LIMIT 100`;

      // B. Geen uitkomst: intent, afspraak in het verleden, geen outcome gelogd
      const qB = `
        SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon,
               FLOOR(EXTRACT(EPOCH FROM (NOW() - COALESCE(l.appointment_datetime,
                 (l.appointment_date::date + COALESCE(l.appointment_time, '09:00')::time)))) / 86400)::int AS dagen,
               (SELECT naam FROM praktijken WHERE code = l.praktijk_code) AS praktijk_naam
        FROM public.leads l
        WHERE l.funnel_stage = 'intent'
          AND (l.appointment_datetime IS NOT NULL OR l.appointment_date IS NOT NULL)
          AND COALESCE(l.appointment_datetime,
                (l.appointment_date::date + COALESCE(l.appointment_time, '09:00')::time)) < NOW()
          AND (l.outcome_sent IS NULL OR l.outcome_sent = FALSE)
          ${pc(1)}
        ORDER BY 5 DESC
        LIMIT 100`;

      // C. Geen 2e belpoging: precies 1 belpoging gelogd, 1e minstens 2 dagen geleden, nog open
      const qC = `
        SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon,
               FLOOR(EXTRACT(EPOCH FROM (NOW() - bp.laatste)) / 86400)::int AS dagen,
               (SELECT naam FROM praktijken WHERE code = l.praktijk_code) AS praktijk_naam
        FROM public.leads l
        JOIN (
          SELECT lead_id, COUNT(*) AS cnt, MAX(aangemaakt_op) AS laatste
          FROM belpogingen GROUP BY lead_id
        ) bp ON bp.lead_id = l.id
        WHERE bp.cnt = 1
          AND bp.laatste < NOW() - INTERVAL '2 days'
          AND l.funnel_stage NOT IN ('won', 'lost')
          AND l.appointment_datetime IS NULL
          AND l.appointment_date IS NULL
          ${pc(1)}
        ORDER BY bp.laatste ASC
        LIMIT 100`;

      const [a, b, c] = await Promise.all([
        client.query(qA, params),
        client.query(qB, params),
        client.query(qC, params)
      ]);

      const mapRow = (type) => (r) => ({
        id: r.id,
        type,
        volledige_naam: r.volledige_naam,
        emailadres: r.emailadres,
        telefoon: r.telefoon,
        praktijk_naam: r.praktijk_naam || null,
        dagen: Math.max(parseInt(r.dagen) || 0, 0)
      });

      return [
        ...a.rows.map(mapRow('geen_afspraak')),
        ...b.rows.map(mapRow('geen_uitkomst')),
        ...c.rows.map(mapRow('geen_2e_belpoging'))
      ].sort((x, y) => y.dagen - x.dagen);
    });

    res.json({ success: true, totaal: taken.length, taken });
  } catch (err) {
    console.error('Dashboard-todo error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// In-memory cache voor live eClub-ledenaantallen in het admin-overzicht.
// Voorkomt dat elke overzicht-load opnieuw de (langzamere) eClub-API bevraagt.
const ECLUB_LEDEN_TTL = 15 * 60 * 1000; // 15 minuten
const eclubLedenCache = new Map();
async function eclubActieveLedenGecacht(code) {
  const nu = Date.now();
  const c = eclubLedenCache.get(code);
  if (c && (nu - c.ts) < ECLUB_LEDEN_TTL) return c.aantal;
  try {
    const aantal = await Promise.race([
      eclubService.getActieveLeden(code),
      new Promise((_, reject) => setTimeout(() => reject(new Error('eclub-timeout')), 6000))
    ]);
    eclubLedenCache.set(code, { aantal, ts: nu });
    return aantal;
  } catch (e) {
    return c ? c.aantal : null; // val terug op oude cache indien aanwezig
  }
}

// GET /api/admin/praktijk-overzicht — netwerk-overzicht per praktijk (admin-only, alles uit eigen DB)
app.get('/api/admin/praktijk-overzicht', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });

    const raw = await withReadConnection(async (client) => {
      const leadStats = (await client.query(`
        SELECT praktijk_code,
          COUNT(*)::int AS leads_totaal,
          COUNT(CASE WHEN aangemaakt_op >= date_trunc('month', NOW()) THEN 1 END)::int AS leads_maand,
          COUNT(CASE WHEN funnel_stage = 'won' THEN 1 END)::int AS lid_geworden
        FROM public.leads
        WHERE praktijk_code IS NOT NULL
        GROUP BY praktijk_code`)).rows;

      const leden = (await client.query(`
        SELECT DISTINCT ON (praktijk_code) praktijk_code, leden
        FROM leden_historie
        ORDER BY praktijk_code, jaar DESC, maand DESC`)).rows;

      const taken = (await client.query(`
        SELECT praktijk_code, COUNT(*)::int AS open_taken FROM (
          SELECT id, praktijk_code FROM public.leads
            WHERE funnel_stage = 'awareness' AND appointment_datetime IS NULL AND appointment_date IS NULL
              AND aangemaakt_op < NOW() - INTERVAL '3 days'
          UNION
          SELECT id, praktijk_code FROM public.leads
            WHERE funnel_stage = 'intent'
              AND (appointment_datetime IS NOT NULL OR appointment_date IS NOT NULL)
              AND COALESCE(appointment_datetime, (appointment_date::date + COALESCE(appointment_time, '09:00')::time)) < NOW()
              AND (outcome_sent IS NULL OR outcome_sent = FALSE)
          UNION
          SELECT l.id, l.praktijk_code FROM public.leads l
            JOIN (SELECT lead_id, COUNT(*) AS cnt, MAX(aangemaakt_op) AS laatste FROM belpogingen GROUP BY lead_id) bp ON bp.lead_id = l.id
            WHERE bp.cnt = 1 AND bp.laatste < NOW() - INTERVAL '2 days'
              AND l.funnel_stage NOT IN ('won', 'lost')
              AND l.appointment_datetime IS NULL AND l.appointment_date IS NULL
        ) t WHERE praktijk_code IS NOT NULL
        GROUP BY praktijk_code`)).rows;

      const praktijken = (await client.query(`
        SELECT code, naam, (eclub_branch_id IS NOT NULL) AS has_eclub
        FROM praktijken WHERE actief = TRUE`)).rows;

      return { leadStats, leden, taken, praktijken };
    });

    const statsMap = Object.fromEntries(raw.leadStats.map(r => [r.praktijk_code, r]));
    const ledenMap = Object.fromEntries(raw.leden.map(r => [r.praktijk_code, r.leden]));
    const takenMap = Object.fromEntries(raw.taken.map(r => [r.praktijk_code, r.open_taken]));

    const praktijken = raw.praktijken.map(p => {
      const s = statsMap[p.code] || { leads_totaal: 0, leads_maand: 0, lid_geworden: 0 };
      const open_taken = takenMap[p.code] || 0;
      const conversie = s.leads_totaal > 0 ? Math.round(s.lid_geworden / s.leads_totaal * 1000) / 10 : 0;
      const actieve_leden = ledenMap[p.code] != null ? ledenMap[p.code] : null;
      const flags = [];
      if (open_taken >= 10) flags.push(open_taken + ' openstaande taken');
      // Conversie pas als 'laag' markeren bij een betekenisvol aantal leads,
      // anders kleuren praktijken met 1-2 leads onterecht rood in de presentatie.
      if (s.leads_totaal >= 10 && conversie < 20) flags.push('Conversie laag (' + conversie + '%)');
      const status = flags.length ? 'aandacht' : 'goed';
      return {
        code: p.code, naam: p.naam, has_eclub: p.has_eclub,
        leads_maand: s.leads_maand, leads_totaal: s.leads_totaal, lid_geworden: s.lid_geworden,
        conversie, actieve_leden, open_taken, status, flags
      };
    }).sort((a, b) =>
      // Gezonde (groene) praktijken eerst, aandacht-praktijken onderaan.
      (a.status === 'aandacht' ? 1 : 0) - (b.status === 'aandacht' ? 1 : 0)
      || b.leads_maand - a.leads_maand
    );

    // Live eClub-ledenaantallen voor eClub-praktijken (gecachet, parallel, met
    // time-out). Manuele praktijken houden hun leden_historie-waarde.
    await Promise.all(praktijken.filter(p => p.has_eclub).map(async (p) => {
      const live = await eclubActieveLedenGecacht(p.code);
      if (live != null) p.actieve_leden = live;
    }));

    res.json({ success: true, praktijken, aandacht: praktijken.filter(p => p.status === 'aandacht').length });
  } catch (e) {
    console.error('Praktijk-overzicht error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// ==================== ERROR-TRIGGER ENDPOINTS ====================
// GET /api/errors — lijst voor de trigger-pagina. Lezen mag elke admin.
// ?sinceId= voor polling, ?status= om te filteren.
app.get('/api/errors', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Alleen admin' });
    const sinceId = parseInt(req.query.sinceId) || 0;
    const status = req.query.status;
    const rows = await withReadConnection(async (client) => {
      let q = `SELECT e.*, p.naam AS praktijk_naam
                 FROM error_log e LEFT JOIN praktijken p ON p.code = e.praktijk_code
                WHERE 1=1`;
      const params = []; let n = 1;
      if (sinceId) { q += ` AND e.id > $${n++}`; params.push(sinceId); }
      if (status) { q += ` AND e.status = $${n++}`; params.push(status); }
      q += ` ORDER BY e.laatste_keer DESC LIMIT 200`;
      return (await client.query(q, params)).rows;
    });
    res.json({ success: true, errors: rows, isSuperadmin: isSuperadmin(req) });
  } catch (e) { console.error('Errors list error:', e.message); res.status(500).json({ error: e.message }); }
});

// GET /api/errors/max-id — lichtgewicht poll voor het alarm (nieuwste id + aantal nieuw)
app.get('/api/errors/max-id', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Alleen admin' });
    const row = await withReadConnection(async (client) =>
      (await client.query(`SELECT COALESCE(MAX(id),0) AS max_id, COUNT(*) FILTER (WHERE status='nieuw') AS nieuw FROM error_log`)).rows[0]
    );
    res.json({ success: true, maxId: Number(row.max_id), nieuw: Number(row.nieuw) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET /api/errors/_test — logt bewust een nep-error zodat je de trigger-flow
// (alarm, praktijknaam, oplossing) een keer kunt zien. Alleen superadmin.
app.get('/api/errors/_test', requireAuth, async (req, res) => {
  try {
    if (!isSuperadmin(req)) return res.status(403).json({ error: 'Alleen superadmin' });
    const praktijk = req.query.praktijk ? String(req.query.praktijk).toUpperCase() : (req.session.practiceCode || null);
    // Unieke lettercode zodat elke aanroep een nieuwe fingerprint krijgt en de
    // AI-analyse telkens opnieuw draait (cijfers worden in de fingerprint
    // genormaliseerd, dus we gebruiken letters).
    const rnd = Array.from({ length: 5 }, () => String.fromCharCode(65 + Math.floor(Math.random() * 26))).join('');
    const msg = req.query.msg
      ? String(req.query.msg)
      : `TEST ${rnd}: nep-error via /api/errors/_test (mag genegeerd/opgelost worden)`;
    await logError(new Error(msg), {
      route: '/api/errors/_test', method: 'GET', praktijkCode: praktijk, bron: 'test'
    });
    res.json({ success: true, message: 'Test-error gelogd. Open /trigger; de AI-oplossing verschijnt na enkele seconden.' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PATCH /api/errors/:id — status bijwerken. Beheren mag alleen de superadmin.
app.patch('/api/errors/:id', requireAuth, async (req, res) => {
  try {
    if (!isSuperadmin(req)) return res.status(403).json({ error: 'Alleen superadmin mag errors beheren' });
    const id = parseInt(req.params.id);
    const { status } = req.body;
    if (!['nieuw', 'gezien', 'opgelost'].includes(status)) return res.status(400).json({ error: 'Ongeldige status' });
    await withWriteConnection(async (client) =>
      client.query(`UPDATE error_log SET status = $2 WHERE id = $1`, [id, status])
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ==================== TICKETSYSTEEM ====================
const TICKET_ADMIN_EMAIL = 'cruz@dynamic-health-consultancy.nl';
const TICKET_TYPES = ['incident', 'wens', 'andere_vraag'];
const TICKET_TYPE_LABEL = { incident: 'Incident', wens: 'Wens', andere_vraag: 'Andere vraag' };
const TICKET_STATUSSEN = ['open', 'in_behandeling', 'opgelost', 'gesloten'];
const ticketEsc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const ticketMailOk = () => !!(SMTP.host && SMTP.user && SMTP.pass);

// POST /api/tickets — nieuwe melding
app.post('/api/tickets', requireAuth, async (req, res) => {
  try {
    const { type, categorie, prioriteit, bericht, omgeving } = req.body;
    if (!type || !TICKET_TYPES.includes(type)) return res.status(400).json({ error: 'Ongeldig type' });
    if (!bericht || !String(bericht).trim()) return res.status(400).json({ error: 'Bericht is verplicht' });

    const isAdmin = req.session.role === 'admin';
    // Een admin die een ticket aanmaakt voert een beheeractie uit: alleen de superadmin mag dat.
    // Praktijk- en organisatie-accounts maken gewoon hun eigen melding aan (bestaand gedrag).
    if (isAdmin && !isSuperadmin(req)) return res.status(403).json({ error: 'Alleen superadmin mag tickets aanmaken' });

    const bronIn = ['praktijk', 'email', 'trigger'].includes(req.body.bron) ? req.body.bron : 'praktijk';
    const errorId = (isAdmin && req.body.error_id) ? (parseInt(req.body.error_id) || null) : null;
    // Admin/superadmin mag een doelpraktijk meegeven (bijv. vanuit de trigger); anders eigen praktijk.
    const praktijkCode = (isAdmin && req.body.praktijk_code)
      ? String(req.body.praktijk_code).toUpperCase()
      : (req.session.practiceCode || null);
    const melderEmail = req.session.email || null;
    const prio = (type === 'incident' && ['P1', 'P2', 'P3', 'P4'].includes(prioriteit)) ? prioriteit : null;
    const tekst = String(bericht).trim();
    const onderwerp = tekst.slice(0, 80);

    // Spam-rem: identieke melding binnen 10 minuten weigeren, en een simpele
    // snelheidslimiet per melder (max 10 tickets per uur).
    if (!isAdmin && melderEmail) {
      const guard = await withReadConnection(async (client) => {
        const dup = (await client.query(
          `SELECT id FROM tickets WHERE melder_email=$1 AND onderwerp=$2 AND type=$3 AND bijgewerkt_op > NOW() - INTERVAL '10 minutes' LIMIT 1`,
          [melderEmail, onderwerp, type]
        )).rows[0];
        const cnt = (await client.query(
          `SELECT COUNT(*)::int AS c FROM tickets WHERE melder_email=$1 AND bijgewerkt_op > NOW() - INTERVAL '1 hour'`,
          [melderEmail]
        )).rows[0].c;
        return { dup, cnt };
      });
      if (guard.dup) return res.status(429).json({ error: 'Je hebt net een identieke melding aangemaakt. Bekijk je bestaande tickets.' });
      if (guard.cnt >= 10) return res.status(429).json({ error: 'Te veel meldingen in korte tijd. Probeer het later opnieuw.' });
    }

    const ticket = await withWriteConnection(async (client) => {
      const info = praktijkCode
        ? (await client.query('SELECT naam, email_to FROM praktijken WHERE code = $1', [praktijkCode])).rows[0] || {}
        : {};
      const melderNaam = bronIn === 'trigger' ? 'Trigger' : (info.naam || melderEmail || 'Onbekend');
      const t = (await client.query(
        `INSERT INTO tickets (praktijk_code, melder_naam, melder_email, omgeving, type, categorie, prioriteit, status, onderwerp, bron, error_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'open',$8,$9,$10) RETURNING *`,
        [praktijkCode, melderNaam, melderEmail, omgeving || null, type, categorie || null, prio, onderwerp, bronIn, errorId]
      )).rows[0];
      await client.query(
        `INSERT INTO ticket_berichten (ticket_id, auteur_type, auteur_naam, bericht) VALUES ($1,'praktijk',$2,$3)`,
        [t.id, melderNaam, tekst]
      );
      return { ...t, praktijk_naam: info.naam };
    });

    if (ticketMailOk()) {
      const label = TICKET_TYPE_LABEL[ticket.type];
      const praktijk = ticket.praktijk_naam || ticket.praktijk_code || 'Onbekend';
      sendMailResilient({
        from: `"Dynamic Health Consultancy" <${SMTP.from}>`,
        to: TICKET_ADMIN_EMAIL,
        subject: `Nieuw ticket #${ticket.id}: ${label} (${praktijk})`,
        text: `Nieuw ticket #${ticket.id}\nType: ${label}\nCategorie: ${ticket.categorie || 'n.v.t.'}\nPrioriteit: ${ticket.prioriteit || 'n.v.t.'}\nPraktijk: ${praktijk}\nMelder: ${ticket.melder_email || 'n.v.t.'}\nOmgeving: ${ticket.omgeving || 'n.v.t.'}\n\nBericht:\n${tekst}`,
        html: `<p><strong>Nieuw ticket #${ticket.id}</strong></p><p>Type: ${label}<br>Categorie: ${ticketEsc(ticket.categorie) || 'n.v.t.'}<br>Prioriteit: ${ticket.prioriteit || 'n.v.t.'}<br>Praktijk: ${ticketEsc(praktijk)}<br>Melder: ${ticketEsc(ticket.melder_email) || 'n.v.t.'}<br>Omgeving: ${ticketEsc(ticket.omgeving) || 'n.v.t.'}</p><p><strong>Bericht:</strong><br>${ticketEsc(tekst).replace(/\n/g, '<br>')}</p>`
      }).catch(e => console.error('Ticket mail fout:', e.message));
    }

    res.json({ success: true, id: ticket.id });
  } catch (e) { console.error('Ticket create error:', e.message); res.status(500).json({ error: e.message }); }
});

// GET /api/tickets — lijst (admin: alles + filters; praktijk: alleen eigen)
app.get('/api/tickets', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.session.role === 'admin';
    const { type, status, practice } = req.query;
    const tickets = await withReadConnection(async (client) => {
      let q = `SELECT t.*, p.naam AS praktijk_naam,
                 (SELECT bericht FROM ticket_berichten b WHERE b.ticket_id = t.id ORDER BY b.aangemaakt_op DESC LIMIT 1) AS laatste_bericht
               FROM tickets t LEFT JOIN praktijken p ON p.code = t.praktijk_code WHERE 1=1`;
      const params = []; let n = 1;
      if (!isAdmin) { q += ` AND t.praktijk_code = $${n++}`; params.push(req.session.practiceCode); }
      else if (practice) { q += ` AND t.praktijk_code = $${n++}`; params.push(practice); }
      if (type) { q += ` AND t.type = $${n++}`; params.push(type); }
      if (status) { q += ` AND t.status = $${n++}`; params.push(status); }
      q += ` ORDER BY t.bijgewerkt_op DESC LIMIT 200`;
      return (await client.query(q, params)).rows;
    });
    res.json({ success: true, tickets, isSuperadmin: isSuperadmin(req) });
  } catch (e) { console.error('Tickets list error:', e.message); res.status(500).json({ error: e.message }); }
});

// GET /api/tickets/:id — één ticket + conversatie
app.get('/api/tickets/:id', requireAuth, async (req, res) => {
  try {
    const id = parseInt(req.params.id);
    const data = await withReadConnection(async (client) => {
      const t = (await client.query(`SELECT t.*, p.naam AS praktijk_naam FROM tickets t LEFT JOIN praktijken p ON p.code = t.praktijk_code WHERE t.id = $1`, [id])).rows[0];
      if (!t) return null;
      const berichten = (await client.query(`SELECT auteur_type, auteur_naam, bericht, aangemaakt_op FROM ticket_berichten WHERE ticket_id = $1 ORDER BY aangemaakt_op ASC`, [id])).rows;
      return { t, berichten };
    });
    if (!data) return res.status(404).json({ error: 'Ticket niet gevonden' });
    if (req.session.role !== 'admin' && data.t.praktijk_code !== req.session.practiceCode) return res.status(403).json({ error: 'Geen toegang' });
    res.json({ success: true, ticket: data.t, berichten: data.berichten });
  } catch (e) { console.error('Ticket get error:', e.message); res.status(500).json({ error: e.message }); }
});

// POST /api/tickets/:id/bericht — reactie toevoegen
app.post('/api/tickets/:id/bericht', requireAuth, async (req, res) => {
  try {
    const id = parseInt(req.params.id);
    const { bericht } = req.body;
    if (!bericht || !String(bericht).trim()) return res.status(400).json({ error: 'Bericht is verplicht' });
    const tekst = String(bericht).trim();
    const isAdmin = req.session.role === 'admin';
    // Beheerdersreacties mogen alleen van de superadmin komen. Praktijken mogen
    // wel op hun eigen ticket blijven reageren.
    if (isAdmin && !isSuperadmin(req)) return res.status(403).json({ error: 'Alleen superadmin mag als beheerder reageren' });

    const result = await withWriteConnection(async (client) => {
      const t = (await client.query('SELECT t.*, p.naam AS praktijk_naam, p.email_to FROM tickets t LEFT JOIN praktijken p ON p.code = t.praktijk_code WHERE t.id = $1', [id])).rows[0];
      if (!t) return { notFound: true };
      if (!isAdmin && t.praktijk_code !== req.session.practiceCode) return { forbidden: true };
      const auteurType = isAdmin ? 'admin' : 'praktijk';
      const auteurNaam = isAdmin ? 'Dynamic Health' : (t.praktijk_naam || req.session.email || 'Praktijk');
      await client.query(`INSERT INTO ticket_berichten (ticket_id, auteur_type, auteur_naam, bericht) VALUES ($1,$2,$3,$4)`, [id, auteurType, auteurNaam, tekst]);
      let nieuweStatus = t.status;
      if (!isAdmin && (t.status === 'opgelost' || t.status === 'gesloten')) nieuweStatus = 'open';
      await client.query(`UPDATE tickets SET bijgewerkt_op = NOW(), status = $2 WHERE id = $1`, [id, nieuweStatus]);
      return { t, auteurType };
    });
    if (result.notFound) return res.status(404).json({ error: 'Niet gevonden' });
    if (result.forbidden) return res.status(403).json({ error: 'Geen toegang' });

    if (ticketMailOk()) {
      const t = result.t;
      const body = `${ticketEsc(tekst).replace(/\n/g, '<br>')}`;
      const ontvanger = t.melder_email || t.email_to; // melder die de ticket aanmaakte, anders praktijk-adres
      if (result.auteurType === 'admin' && ontvanger) {
        sendMailResilient({ from: `"Dynamic Health Consultancy" <${SMTP.from}>`, to: ontvanger, subject: `Reactie op je ticket #${t.id}`, text: `Er is gereageerd op je ticket #${t.id}.\n\n${tekst}\n\nLog in om te reageren.`, html: `<p>Er is gereageerd op je ticket #${t.id}.</p><p>${body}</p>` }).catch(() => {});
      } else if (result.auteurType === 'praktijk') {
        sendMailResilient({ from: `"Dynamic Health Consultancy" <${SMTP.from}>`, to: TICKET_ADMIN_EMAIL, subject: `Nieuwe reactie op ticket #${t.id} (${t.praktijk_naam || t.praktijk_code || 'Onbekend'})`, text: `Reactie op ticket #${t.id}:\n\n${tekst}`, html: `<p>Reactie op ticket #${t.id}:</p><p>${body}</p>` }).catch(() => {});
      }
    }
    res.json({ success: true });
  } catch (e) { console.error('Ticket bericht error:', e.message); res.status(500).json({ error: e.message }); }
});

// PATCH /api/tickets/:id — admin: status en/of prioriteit aanpassen
app.patch('/api/tickets/:id', requireAuth, async (req, res) => {
  try {
    if (!isSuperadmin(req)) return res.status(403).json({ error: 'Alleen superadmin mag tickets beheren' });
    const id = parseInt(req.params.id);
    const { status, prioriteit, type, categorie } = req.body;
    const result = await withWriteConnection(async (client) => {
      const t = (await client.query('SELECT t.*, p.email_to FROM tickets t LEFT JOIN praktijken p ON p.code = t.praktijk_code WHERE t.id = $1', [id])).rows[0];
      if (!t) return { notFound: true };
      const sets = ['bijgewerkt_op = NOW()']; const params = []; let n = 1;
      if (status && TICKET_STATUSSEN.includes(status)) { sets.push(`status = $${n++}`); params.push(status); }
      if (type && TICKET_TYPES.includes(type)) { sets.push(`type = $${n++}`); params.push(type); }
      if (categorie !== undefined) { sets.push(`categorie = $${n++}`); params.push(categorie ? String(categorie).slice(0, 80) : null); }
      if (prioriteit && ['P1', 'P2', 'P3', 'P4'].includes(prioriteit) && t.type === 'incident') {
        sets.push(`prioriteit = $${n++}`); params.push(prioriteit);
        sets.push('prioriteit_vergrendeld = TRUE');
      }
      params.push(id);
      const upd = (await client.query(`UPDATE tickets SET ${sets.join(', ')} WHERE id = $${n} RETURNING *`, params)).rows[0];
      return { t, upd };
    });
    if (result.notFound) return res.status(404).json({ error: 'Niet gevonden' });
    const patchOntvanger = result.t.melder_email || result.t.email_to;
    if (ticketMailOk() && patchOntvanger) {
      sendMailResilient({ from: `"Dynamic Health Consultancy" <${SMTP.from}>`, to: patchOntvanger, subject: `Update op je ticket #${id}`, text: `Je ticket #${id} is bijgewerkt. Status: ${result.upd.status}${result.upd.prioriteit ? `, prioriteit: ${result.upd.prioriteit}` : ''}.`, html: `<p>Je ticket #${id} is bijgewerkt.</p><p>Status: <strong>${ticketEsc(result.upd.status)}</strong>${result.upd.prioriteit ? `<br>Prioriteit: <strong>${result.upd.prioriteit}</strong>` : ''}</p>` }).catch(() => {});
    }
    res.json({ success: true });
  } catch (e) { console.error('Ticket patch error:', e.message); res.status(500).json({ error: e.message }); }
});

// DELETE /api/tickets/:id — ticket definitief verwijderen. Alleen superadmin.
app.delete('/api/tickets/:id', requireAuth, async (req, res) => {
  try {
    if (!isSuperadmin(req)) return res.status(403).json({ error: 'Alleen superadmin mag tickets verwijderen' });
    const id = parseInt(req.params.id);
    if (!id) return res.status(400).json({ error: 'Ongeldig id' });
    const result = await withWriteConnection(async (client) => {
      const t = (await client.query('SELECT id FROM tickets WHERE id = $1', [id])).rows[0];
      if (!t) return { notFound: true };
      await client.query('DELETE FROM ticket_berichten WHERE ticket_id = $1', [id]);
      await client.query('DELETE FROM tickets WHERE id = $1', [id]);
      return { ok: true };
    });
    if (result.notFound) return res.status(404).json({ error: 'Niet gevonden' });
    res.json({ success: true });
  } catch (e) { console.error('Ticket delete error:', e.message); res.status(500).json({ error: e.message }); }
});

// GET /api/nazorg-leden — nazorg-patiënten + eClub-lidstatus (alleen eClub-praktijken)
app.get('/api/nazorg-leden', async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    const code = practice; // praktijk-rol: eigen code; admin met filter: die code; admin zonder filter: null

    const result = await withReadConnection(async (client) => {
      if (!code) return { eclub: false, patienten: [] };

      const prow = (await client.query('SELECT eclub_branch_id FROM praktijken WHERE code = $1', [code])).rows[0];
      if (!prow || !prow.eclub_branch_id) return { eclub: false, patienten: [] };

      // De kolommen is_lid/lid_sinds zijn eenmalig in Neon toegevoegd
      // (de app-rol mag nazorg_clienten niet alteren).
      const pq = await client.query(`
        SELECT id, naam, email, behandelaar, laatste_behandeling,
               COALESCE(is_lid, FALSE) AS is_lid, lid_sinds
        FROM nazorg_clienten
        WHERE praktijk_code = $1
        ORDER BY COALESCE(is_lid, FALSE) DESC, laatste_behandeling DESC NULLS LAST
      `, [code]);
      return { eclub: true, patienten: pq.rows };
    });

    const patienten = result.patienten || [];
    const leden = patienten.filter(p => p.is_lid).length;
    res.json({ success: true, eclub: result.eclub, totaal: patienten.length, leden, patienten });
  } catch (err) {
    console.error('Nazorg-leden error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/leads/handmatig, handmatige lead-invoer (walk-in) vanuit dashboard.
// Geen online-workflow: verstuurt geen nieuwe-lead-notificatie of Meta-events.
app.post('/api/leads/handmatig', requireAuth, async (req, res) => {
  try {
    const { volledige_naam, emailadres, telefoon, bron, doel, afspraak, behandelaar, status } = req.body;
    const behand = (behandelaar || '').toString().trim().slice(0, 200) || null;
    // Alleen expliciet toegestane handmatige statussen; de rest wordt genegeerd.
    const handmatigeStatus = (status === 'Bedenktijd') ? 'Bedenktijd' : null;

    let praktijkCode;
    if (req.session.role === 'admin') {
      praktijkCode = (req.body.praktijk_code || '').trim();
      if (!praktijkCode) return res.status(400).json({ error: 'Selecteer eerst een praktijk' });
    } else if (req.session.role === 'organisation') {
      // Organisatie beheert meerdere locaties: neem de gekozen locatie uit de body,
      // maar alleen als die echt bij deze organisatie hoort (anti-datalek).
      const wanted = (req.body.praktijk_code || '').trim();
      const codes = (req.session.organisationCodes || '').split(',').map((c) => c.trim()).filter(Boolean);
      if (!wanted) return res.status(400).json({ error: 'Selecteer eerst een locatie voordat je een lead toevoegt' });
      if (!codes.includes(wanted)) return res.status(403).json({ error: 'Deze locatie hoort niet bij je organisatie' });
      praktijkCode = wanted;
    } else {
      praktijkCode = req.session.practiceCode;
      if (!praktijkCode) return res.status(400).json({ error: 'Geen praktijk aan dit account gekoppeld' });
    }

    const naam = (volledige_naam || '').trim();
    const email = (emailadres || '').trim();
    const tel = process.env.LEADS_PHONE_NORMALIZE === '0' ? (telefoon || '').replace(/\s/g, '') : normalizePhoneNL(String(telefoon || ''));
    if (naam.length < 2) return res.status(400).json({ error: 'Naam is verplicht' });
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: 'Geldig e-mailadres is verplicht' });
    if (!/^[0-9]{10,}$/.test(tel)) return res.status(400).json({ error: 'Geldig telefoonnummer is verplicht (min. 10 cijfers)' });

    const heeftAfspraak = afspraak && afspraak.date && afspraak.time;

    const inserted = await withWriteConnection(async (client) => {
      // withBehand=true slaat de behandelaar mee op. Bestaat de kolom nog niet,
      // dan valt de insert terug op de variant zonder behandelaar (geen omvallen).
      const doInsert = async (withBehand) => {
        if (heeftAfspraak) {
          const cols = withBehand ? ', status, behandelaar' : ', status';
          const vals = withBehand ? `, 'Afspraak Gepland', $9` : `, 'Afspraak Gepland'`;
          const params = [naam, email, tel, bron || 'Walk-in', doel || null, praktijkCode, afspraak.date, afspraak.time];
          if (withBehand) params.push(behand);
          return (await client.query(
            `INSERT INTO public.leads
               (volledige_naam, emailadres, telefoon, bron, doel, toestemming, praktijk_code, funnel_stage,
                appointment_date, appointment_time, appointment_datetime${cols})
             VALUES ($1,$2,$3,$4,$5,TRUE,$6,'intent',$7,$8,
                timezone('Europe/Amsterdam', ($7::date + $8::time)::timestamp)${vals})
             RETURNING id`, params)).rows[0];
        }
        const params = [naam, email, tel, bron || 'Walk-in', doel || null, praktijkCode];
        if (withBehand) params.push(behand);
        return (await client.query(
          `INSERT INTO public.leads
             (volledige_naam, emailadres, telefoon, bron, doel, toestemming, praktijk_code, funnel_stage${withBehand ? ', behandelaar' : ''})
           VALUES ($1,$2,$3,$4,$5,TRUE,$6,'awareness'${withBehand ? ', $7' : ''})
           RETURNING id`, params)).rows[0];
      };
      let row;
      try {
        row = await doInsert(true);
      } catch (e) {
        if (/behandelaar/i.test(e.message) && /(column|does not exist)/i.test(e.message)) {
          row = await doInsert(false);
        } else {
          throw e;
        }
      }

      // Afspraaktype best-effort opslaan. De kolom appointment_type kan vóór de
      // migratie nog ontbreken; dan slaan we dit stilletjes over.
      if (heeftAfspraak && afspraak && afspraak.type) {
        try {
          await client.query(
            `UPDATE public.leads SET appointment_type = $1 WHERE id = $2`,
            [String(afspraak.type).slice(0, 50), row.id]
          );
        } catch (e) {
          if (!(/appointment_type/i.test(e.message) && /(column|does not exist)/i.test(e.message))) {
            console.warn('appointment_type (handmatig) niet opgeslagen:', e?.message);
          }
        }
      }

      // Handmatig gekozen status (bv. Bedenktijd) toepassen zodat de lead in het
      // juiste tabblad van het leadscherm terechtkomt.
      if (handmatigeStatus === 'Bedenktijd') {
        await client.query(
          `UPDATE public.leads SET status = 'Bedenktijd', funnel_stage = 'intent' WHERE id = $1`,
          [row.id]
        );
      }

      return row;
    });

    recordEvent({
      lead_id: inserted.id,
      practice_code: praktijkCode,
      event_type: 'lead_submitted',
      actor: 'manual',
      metadata: { bron: bron || 'Walk-in', handmatig: true, afspraak: heeftAfspraak ? afspraak : null }
    }).catch(e => console.warn('recordEvent (handmatig) failed:', e?.message));

    res.json({ success: true, id: inserted.id });
  } catch (e) { console.error('Handmatige lead error:', e.message); res.status(500).json({ error: e.message }); }
});

// GET /api/afspraken — alle leads met afspraak voor dashboard afspraken sectie
app.get('/api/afspraken', async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    const leads = await withReadConnection(async (client) => {
      // appointment_type kan vóór de migratie nog ontbreken; dan valt de query
      // terug op de vaste waarde 'vitaliteitscheck' zoals voorheen.
      const buildQuery = (apptExpr) => {
        let query = `
        SELECT
          l.id, l.volledige_naam, l.emailadres, l.telefoon, l.bron, l.behandelaar,
          l.aangemaakt_op, l.appointment_date, l.appointment_time,
          l.appointment_datetime,
          COALESCE(l.appointment_datetime,
            CASE WHEN l.appointment_date IS NOT NULL AND l.appointment_time IS NOT NULL
            THEN timezone('Europe/Amsterdam', (l.appointment_date::date + l.appointment_time::time)::timestamp)
            WHEN l.appointment_date IS NOT NULL
            THEN timezone('Europe/Amsterdam', (l.appointment_date::date + '09:00'::time)::timestamp)
            ELSE NULL END
          ) AS appt_dt,
          l.funnel_stage, l.status,
          l.outcome_sent, l.lead_reminder1_sent, l.lead_reminder2_sent,
          ${apptExpr} AS appointment_type
        FROM public.leads l
        WHERE (l.appointment_datetime IS NOT NULL OR l.appointment_date IS NOT NULL)
      `;
        if (practice) query += ` AND l.praktijk_code = $1`;
        query += ` ORDER BY COALESCE(l.appointment_datetime, l.appointment_date::timestamp) DESC LIMIT 200`;
        return query;
      };
      const params = practice ? [practice] : [];
      let result;
      try {
        result = await client.query(buildQuery(`COALESCE(NULLIF(l.appointment_type,''), ${APPT_TYPE_FROM_EVENTS}, 'vitaliteitscheck')`), params);
      } catch (e) {
        if (/appointment_type/i.test(e.message) && /(column|does not exist)/i.test(e.message)) {
          result = await client.query(buildQuery(`COALESCE(${APPT_TYPE_FROM_EVENTS}, 'vitaliteitscheck')`), params);
        } else {
          throw e;
        }
      }
      return result.rows.map(r => ({ ...r, appointment_datetime: r.appt_dt || r.appointment_datetime }));
    });
    res.json({ success: true, leads });
  } catch (err) {
    console.error('Afspraken error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// Token endpoint voor dashboard afspraak modal
app.get('/api/appointment-token', async (req, res) => {
  try {
    const { lead_id, practice_code } = req.query;
    if (!lead_id || !practice_code) return res.status(400).json({ error: 'Ontbrekende velden' });
    if (!req.session?.practiceCode && req.session?.role !== 'admin' && req.session?.role !== 'organisation') {
      return res.status(401).json({ error: 'Niet ingelogd' });
    }
    const token = generateActionToken(lead_id, practice_code);
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/confirm-appointment', async (req, res) => {
  try {
    const { lead_id, practice_code, token, date, time, type, notes, via } = req.body;

    if (!lead_id || !practice_code || !token || !date || !time || !type) {
      return res.status(400).json({ error: 'Ontbrekende velden' });
    }

    if (!validateActionToken(token, lead_id, practice_code)) {
      return res.status(401).json({ error: 'Ongeldige token' });
    }

    const updated = await withWriteConnection(async (client) => {
      const check = await client.query(
        `SELECT l.id, l.volledige_naam, l.emailadres, l.telefoon, p.naam as praktijk_naam, p.email_to as praktijk_email
         FROM public.leads l
         LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
         WHERE l.id = $1 AND l.praktijk_code = $2`,
        [lead_id, practice_code]
      );
      
      if (check.rows.length === 0) throw new Error('Lead niet gevonden');
      const lead = check.rows[0];

      // Afspraaktype meeschrijven. De kolom appointment_type kan vóór de
      // migratie nog ontbreken; dan valt de update terug op de variant zonder
      // type (geen omvallen, precies zoals bij behandelaar elders).
      const doApptUpdate = async (withType) => {
        const typeSet = withType ? `, appointment_type = $4` : '';
        const params = [date, time, lead_id];
        if (withType) params.push(String(type).slice(0, 50));
        await client.query(
          `UPDATE public.leads
           SET appointment_date = $1,
               appointment_time = $2,
               appointment_datetime = timezone('Europe/Amsterdam', ($1::date + $2::time)::timestamp),
               status = 'Afspraak Gepland'${typeSet}
           WHERE id = $3`,
          params
        );
      };
      try {
        await doApptUpdate(true);
      } catch (e) {
        if (/appointment_type/i.test(e.message) && /(column|does not exist)/i.test(e.message)) {
          await doApptUpdate(false);
        } else {
          throw e;
        }
      }

      await client.query(
        `INSERT INTO lead_events (lead_id, practice_code, event_type, actor, metadata)
         VALUES ($1, $2, 'appointment_booked', 'email_action', $3::jsonb)`,
        [lead_id, practice_code, JSON.stringify({ via: 'appointment_form', date, time, type, notes: notes || null })]
      );

      return { lead, date, time, type, notes };
    });

    const dateObj = new Date(updated.date + 'T' + updated.time);
    const formattedDate = new Intl.DateTimeFormat('nl-NL', {
      weekday: 'long',
      year: 'numeric',
      month: 'long',
      day: 'numeric'
    }).format(dateObj);
    const formattedTime = updated.time.substring(0, 5);
    
    const appointmentTypeDisplay = updated.type === 'vitaliteitscheck'
      ? 'Intake/Check-up – Ontdek in 60 minuten waar jouw verbeterpunten liggen'
      : updated.type === 'rondleiding'
      ? 'Rondleiding – Ervaar onze locatie en ontdek hoe wij werken aan gezondheid, kracht en balans (30 minuten)'
      : updated.type || 'Afspraak';

    if (updated.lead.emailadres && SMTP.host && SMTP.user && SMTP.pass && via !== 'dashboard') {
      (async () => {
        try {
          let html;
          
          // CUSTOM EMAIL FOR KERNGEZOND LELYSTAD (458D05)
          if (practice_code === '458D05') {
            html = `
            <!DOCTYPE html>
            <html>
            <head><meta charset="utf-8"></head>
            <body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f3f4f6;padding:20px">
              <table width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;margin:0 auto;background:#fff;border-radius:16px;padding:40px;box-shadow:0 4px 6px rgba(0,0,0,0.1)">
                <tr>
                  <td style="text-align:center">
                    <div style="width:80px;height:80px;background:#10b981;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;margin-bottom:20px">
                      <span style="color:#fff;font-size:40px">✓</span>
                    </div>
                    <h1 style="color:#111827;font-size:24px;margin:0 0 16px 0">Je afspraak is ingepland!</h1>
                  </td>
                </tr>
                <tr>
                  <td style="padding:20px 0">
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-bottom:16px">
                      Beste ${updated.lead.volledige_naam},
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-bottom:16px">
                      Wat leuk dat je interesse hebt in KernGezond Lelystad. Je afspraak voor een gratis fitnesscheck-up is bevestigd. In 60 minuten brengen we samen in kaart waar jouw verbeterpunten liggen en wat jij nodig hebt om gezonder en fitter te bewegen.
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-bottom:16px">
                      Tijdens je bezoek laten we je ervaren hoe wij met de slimme technologie van Technogym bewegen persoonlijk, veilig en effectief maken.
                    </p>
                    
                    <div style="background:linear-gradient(135deg, #2563eb 0%, #10b981 100%);border-radius:12px;padding:24px;margin:24px 0;color:#fff;text-align:center">
                      <div style="font-size:14px;opacity:0.9;margin-bottom:8px;text-transform:uppercase;letter-spacing:1px">AFSPRAAK DETAILS</div>
                      <div style="font-size:20px;font-weight:700;margin-bottom:8px">${formattedDate}</div>
                      <div style="font-size:28px;font-weight:700;margin-bottom:8px">${formattedTime}</div>
                      <div style="font-size:14px;opacity:0.9;margin-top:8px">KernGezond Lelystad</div>
                      <div style="font-size:14px;opacity:0.95;margin-top:12px;padding-top:12px;border-top:1px solid rgba(255,255,255,0.3);line-height:1.4">${updated.type}</div>
                    </div>

                    ${updated.notes ? `
                    <div style="background:#fef3c7;border-radius:12px;padding:16px;margin:20px 0;border-left:4px solid #f59e0b">
                      <p style="color:#92400e;font-size:14px;margin:0"><strong>📝 Extra informatie:</strong></p>
                      <p style="color:#78350f;font-size:14px;margin:8px 0 0 0;line-height:1.6">${updated.notes}</p>
                    </div>
                    ` : ''}

                    <div style="background:#f9fafb;border-radius:12px;padding:20px;margin:20px 0">
                      <p style="color:#374151;font-size:15px;margin:0 0 12px 0;font-weight:600">Onze aanpak</p>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Persoonlijke aandacht</strong>
                        <span style="color:#6b7280;font-size:14px"> Je wordt begeleid door een ervaren fitcoach die écht met je meekijkt.</span>
                      </div>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Volledige fitnesscheck-up</strong>
                        <span style="color:#6b7280;font-size:14px"> Je krijgt inzicht in kracht, balans, flexibiliteit en lichaamssamenstelling.</span>
                      </div>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Bewegingsplan op maat</strong>
                        <span style="color:#6b7280;font-size:14px"> We stellen een persoonlijk plan op, gebaseerd op jouw doelen en de resultaten van de check-up.</span>
                      </div>
                    </div>

                    <div style="background:#f9fafb;border-radius:12px;padding:20px;margin:20px 0">
                      <p style="color:#374151;font-size:15px;margin:0 0 12px 0;font-weight:600">Wat kun je verwachten?</p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:0">
                        Bij binnenkomst word je welkom geheten door een van onze fitcoaches. Samen maken jullie kennis met de slimme Technogym-toestellen en leggen we stap voor stap uit hoe de fitnesscheck-up verloopt.
                      </p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:12px 0 0 0">
                        Op basis van de metingen laten we zien hoe we jou kunnen helpen bij het behalen van jouw gezondheidsdoelen. Dit doen we met een persoonlijk en haalbaar bewegingsplan dat past bij jouw leven.
                      </p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:12px 0 0 0">
                        Na de check ontvang je jouw bewegingsplan in de Technogym-app. Hiermee train je efficiënt, houd je jouw voortgang bij en ontvang je persoonlijke tips die je helpen gemotiveerd te blijven en het beste uit jezelf te halen.
                      </p>
                    </div>

                    <p style="color:#111827;font-size:15px;line-height:1.6;margin:20px 0">
                      We kijken ernaar uit je te ontvangen.
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-top:16px">
                      Sportieve groet,<br/>
                      Team KernGezond Lelystad
                    </p>
                    
                    <p style="color:#9ca3af;font-size:12px;margin-top:24px;padding-top:20px;border-top:1px solid #e5e7eb">
                      Kun je niet op deze tijd? Neem contact met ons op via ${updated.lead.praktijk_email || 'de praktijk'}
                    </p>
                  </td>
                </tr>
              </table>
            </body>
            </html>`;
          } else {
            // STANDARD EMAIL FOR ALL OTHER PRACTICES
            html = `
            <!DOCTYPE html>
            <html>
            <head><meta charset="utf-8"></head>
            <body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f3f4f6;padding:20px">
              <table width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;margin:0 auto;background:#fff;border-radius:16px;padding:40px;box-shadow:0 4px 6px rgba(0,0,0,0.1)">
                <tr>
                  <td style="text-align:center">
                    <div style="width:80px;height:80px;background:#10b981;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;margin-bottom:20px">
                      <span style="color:#fff;font-size:40px">✓</span>
                    </div>
                    <h1 style="color:#111827;font-size:24px;margin:0 0 16px 0">Je afspraak is ingepland!</h1>
                  </td>
                </tr>
                <tr>
                  <td style="padding:20px 0">
                    <p style="color:#6b7280;font-size:14px;margin-bottom:8px"><strong>Onderwerp:</strong> Afspraakbevestiging / rondleiding</p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-bottom:16px">
                      Beste ${updated.lead.volledige_naam},
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-bottom:16px">
                      Wat leuk dat je interesse hebt getoond in <strong>${updated.lead.praktijk_naam}</strong>!<br/>
                      Je afspraak voor een <strong>${appointmentTypeDisplay}</strong> is hierbij bevestigd.
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-bottom:16px">
                      Tijdens je bezoek ontdek je hoe wij met de nieuwste technologie van Technogym bewegen persoonlijk, veilig en effectief maken.
                    </p>
                    
                    <div style="background:linear-gradient(135deg, #2563eb 0%, #10b981 100%);border-radius:12px;padding:24px;margin:24px 0;color:#fff;text-align:center">
                      <div style="font-size:14px;opacity:0.9;margin-bottom:8px;text-transform:uppercase;letter-spacing:1px">AFSPRAAK DETAILS</div>
                      <div style="font-size:20px;font-weight:700;margin-bottom:8px">${formattedDate}</div>
                      <div style="font-size:28px;font-weight:700;margin-bottom:8px">${formattedTime}</div>
                      <div style="font-size:14px;opacity:0.9;margin-top:8px">${updated.lead.praktijk_naam}</div>
                      <div style="font-size:14px;opacity:0.95;margin-top:12px;padding-top:12px;border-top:1px solid rgba(255,255,255,0.3);line-height:1.4">${appointmentTypeDisplay}</div>
                    </div>

                    ${updated.notes ? `
                    <div style="background:#fef3c7;border-radius:12px;padding:16px;margin:20px 0;border-left:4px solid #f59e0b">
                      <p style="color:#92400e;font-size:14px;margin:0"><strong>📝 Extra informatie:</strong></p>
                      <p style="color:#78350f;font-size:14px;margin:8px 0 0 0;line-height:1.6">${updated.notes}</p>
                    </div>
                    ` : ''}

                    <div style="background:#f9fafb;border-radius:12px;padding:20px;margin:20px 0">
                      <p style="color:#374151;font-size:15px;margin:0 0 12px 0;font-weight:600">Onze aanpak</p>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Persoonlijke aandacht:</strong>
                        <span style="color:#6b7280;font-size:14px"> Begeleiding door ervaren fitcoaches en fysiotherapeuten.</span>
                      </div>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Bewegingsplan op maat:</strong>
                        <span style="color:#6b7280;font-size:14px"> Op basis van jouw doelen en vitaliteitscheck-resultaten.</span>
                      </div>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Slim trainen:</strong>
                        <span style="color:#6b7280;font-size:14px"> Toestellen passen zich automatisch aan voor maximaal effect.</span>
                      </div>
                      <div style="margin:8px 0">
                        <span style="color:#10b981;font-weight:bold;margin-right:8px">✓</span>
                        <strong style="color:#374151">Volledige vitaliteitscheck:</strong>
                        <span style="color:#6b7280;font-size:14px"> Inzicht in kracht, balans, flexibiliteit en lichaamssamenstelling.</span>
                      </div>
                    </div>

                    <div style="background:#f9fafb;border-radius:12px;padding:20px;margin:20px 0">
                      <p style="color:#374151;font-size:15px;margin:0 0 12px 0;font-weight:600">Wat kun je verwachten?</p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:0">
                        Bij binnenkomst word je ontvangen door een van onze fitcoaches of fysiotherapeuten. 
                        Zij laten je kennismaken met de slimme toestellen van Technogym en geven uitleg over hoe de vitaliteitscheck werkt.
                      </p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:12px 0 0 0">
                        Aan de hand van deze meting laten we zien hoe wij jou helpen om jouw gezondheidsdoelen te bereiken – met een plan dat volledig op jou is afgestemd.
                      </p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:12px 0 0 0">
                        Na de check ontvang je een persoonlijk Technogym-polsbandje. Hierop staat jouw bewegingsplan opgeslagen. 
                        Met dit polsbandje kun je je eenvoudig aanmelden op elk toestel, waarna de instellingen, weerstand en oefeningen automatisch aan jouw niveau worden aangepast. 
                        Zo train je veilig, efficiënt en met optimaal resultaat.
                      </p>
                      <p style="color:#6b7280;font-size:14px;line-height:1.8;margin:12px 0 0 0">
                        Via de Technogym App houd je jouw voortgang bij, krijg je persoonlijke tips en blijf je gemotiveerd om het beste uit jezelf te halen – ook buiten de oefenruimte.
                      </p>
                    </div>

                    <p style="color:#111827;font-size:15px;line-height:1.6;margin:20px 0">
                      We kijken ernaar uit je te ontvangen.
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin:0">
                      Tot snel bij <strong>${updated.lead.praktijk_naam}</strong>
                    </p>
                    <p style="color:#111827;font-size:15px;line-height:1.6;margin-top:16px">
                      Met vriendelijke groet,<br/>
                      Team ${updated.lead.praktijk_naam}
                    </p>
                    
                    <p style="color:#9ca3af;font-size:12px;margin-top:24px;padding-top:20px;border-top:1px solid #e5e7eb">
                      Kun je niet op deze tijd? Neem contact met ons op via ${updated.lead.praktijk_email || 'de praktijk'}
                    </p>
                  </td>
                </tr>
              </table>
            </body>
            </html>`;
          }

          await sendMailResilient({
            from: `"${updated.lead.praktijk_naam}" <${SMTP.from}>`,
            to: updated.lead.emailadres,
            subject: `Afspraakbevestiging bij ${updated.lead.praktijk_naam} - ${formattedDate} om ${formattedTime}`,
            html,
            text: `Beste ${updated.lead.volledige_naam},\n\nWat leuk dat je interesse hebt getoond in ${updated.lead.praktijk_naam}!\nJe afspraak voor een ${appointmentTypeDisplay} is bevestigd.\n\nDatum: ${formattedDate}\nTijd: ${formattedTime}\nLocatie: ${updated.lead.praktijk_naam}\n\n${updated.notes ? 'Extra informatie: ' + updated.notes + '\n\n' : ''}We kijken ernaar uit je te ontvangen.\n\nKun je niet op deze tijd? Neem contact met ons op.\n\nMet vriendelijke groet,\n${updated.lead.praktijk_naam}`
          });
          console.log('AFSPRAAK BEVESTIGING verstuurd naar:', updated.lead.emailadres);
        } catch (mailErr) {
          console.error('AFSPRAAK BEVESTIGING ERROR:', mailErr);
        }
      })();
    }

    // 🆕 SEND CONFIRMATION EMAIL TO PRACTICE
    if (updated.lead.praktijk_email && SMTP.host && SMTP.user && SMTP.pass) {
      (async () => {
        try {
          const practiceHtml = `
            <!DOCTYPE html>
            <html lang="nl">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
            <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;"><tr><td align="center">
            <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
              <tr><td style="background:#1A1D21;padding:24px 40px;">
                <img src="https://dynamic-health-consultancy.nl/images/dynamic-logo-2.png" alt="Dynamic Health Consultancy" style="height:36px;width:auto;display:inline-block;vertical-align:middle;margin-right:12px;"><span style="color:white;font-size:14px;font-weight:500;vertical-align:middle;">Dynamic Health Consultancy</span>
              </td></tr>
              <tr><td style="padding:36px 40px;">
                <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>
                <p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">De afspraak met <strong>${updated.lead.volledige_naam}</strong> is bevestigd.</p>
                <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 28px;">
                  <tr><td style="padding:20px 24px;">
                    <p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Afspraakgegevens</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Naam:</strong> ${updated.lead.volledige_naam}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Telefoonnummer:</strong> ${updated.lead.telefoon || 'Niet opgegeven'}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Email:</strong> ${updated.lead.emailadres || 'Niet opgegeven'}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Datum:</strong> ${formattedDate}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Tijd:</strong> ${formattedTime}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Type:</strong> ${appointmentTypeDisplay}</p>
                    ${updated.notes ? `<p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Opmerkingen:</strong> ${updated.notes}</p>` : ''}
                  </td></tr>
                </table>
                <p style="margin:0;font-size:15px;color:#3A3D40;line-height:1.6;">Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong></p>
              </td></tr>
              <tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
                <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
              </td></tr>
            </table>
            </td></tr></table>
            </body></html>`;

          await sendMailResilient({
            from: `"${updated.lead.praktijk_naam}" <${SMTP.from}>`,
            to: updated.lead.praktijk_email,
            subject: `Nieuwe afspraak bevestigd - ${updated.lead.volledige_naam} op ${formattedDate}`,
            html: practiceHtml,
            text: `Beste,\n\nUw afspraak met ${updated.lead.volledige_naam} is nu bevestigd.\n\nNaam: ${updated.lead.volledige_naam}\nTelefoonnummer: ${updated.lead.telefoon || 'Niet opgegeven'}\nEmail: ${updated.lead.emailadres || 'Niet opgegeven'}\nDatum: ${formattedDate}\nTijd: ${formattedTime}\nType: ${appointmentTypeDisplay}\n${updated.notes ? 'Opmerkingen: ' + updated.notes : ''}\n\nMet vriendelijke groet,\nDynamic Health Consultancy`
          });
          console.log('PRAKTIJK BEVESTIGING verstuurd naar:', updated.lead.praktijk_email);
        } catch (mailErr) {
          console.error('PRAKTIJK BEVESTIGING ERROR:', mailErr);
        }
      })();
    }

    res.json({ 
      ok: true, 
      lead_name: updated.lead.volledige_naam,
      practice_name: updated.lead.praktijk_naam
    });

  } catch (error) {
    console.error('Confirm appointment error:', error);
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/metrics', async (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
  const { practice, from, to } = req.query;
  if (!practice || !from || !to) {
    return res.status(400).json({ error: 'practice, from, to zijn verplicht' });
  }
  const sql = `
    SELECT event_type, COUNT(*)::int AS count
    FROM lead_events
    WHERE practice_code = $1
      AND occurred_at >= $2::timestamptz
      AND occurred_at <  ($3::timestamptz + interval '1 day')
    GROUP BY event_type
  `;
  try {
    const rows = await withReadConnection(c => c.query(sql, [practice, from, to])).then(r => r.rows);
    const totals = { clicked:0, lead_submitted:0, appointment_booked:0, registered:0 };
    for (const r of rows) totals[r.event_type] = r.count;
    const pct = (a,b)=> b>0? Math.round((a/b)*100) : 0;
    const funnel = {
      click_to_lead: pct(totals.lead_submitted, totals.clicked),
      lead_to_appt:  pct(totals.appointment_booked, totals.lead_submitted),
      appt_to_reg:   pct(totals.registered, totals.appointment_booked),
      click_to_reg:  pct(totals.registered, totals.clicked),
    };
    res.json({ practice, range:{from,to}, totals, funnel });
  } catch (e) {
    console.error('GET /api/metrics error:', e);
    res.status(500).json({ error: 'Failed to compute metrics' });
  }
});

app.get('/api/series', async (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
  const { practice, from, to } = req.query;
  if (!practice || !from || !to) {
    return res.status(400).json({ error: 'practice, from, to zijn verplicht' });
  }
  const sql = `
    SELECT date_trunc('day', occurred_at)::date AS day, event_type, COUNT(*)::int AS count
    FROM lead_events
    WHERE practice_code = $1
      AND occurred_at >= $2::timestamptz
      AND occurred_at <  ($3::timestamptz + interval '1 day')
    GROUP BY day, event_type
    ORDER BY day ASC
  `;
  try {
    const rows = await withReadConnection(c => c.query(sql, [practice, from, to])).then(r => r.rows);
    res.json({ practice, from, to, rows });
  } catch (e) {
    console.error('GET /api/series error:', e);
    res.status(500).json({ error: 'Failed to compute series' });
  }
});

// ==================== TRAINING RESULTS ENDPOINTS ====================

// Schema voor training results validatie
const trainingResultSchema = Joi.object({
  date: Joi.string().required(),
  time: Joi.string().required(),
  patientName: Joi.string().min(2).max(200).required(),
  birthDate: Joi.string().required(),
  gender: Joi.string().valid('M', 'V', 'X').required(),
  measurementPhase: Joi.string().valid('week0', 'week6', 'week12').required(),
  testType: Joi.string().required(),
  notes: Joi.string().allow('', null),
  results: Joi.object().required()
});

// POST /api/training-results - Sla nieuwe testresultaten op
app.post('/api/training-results', requireAuth, async (req, res) => {
  try {
    const { value, error } = trainingResultSchema.validate(req.body, { 
      abortEarly: false, 
      stripUnknown: true 
    });
    
    if (error) {
      return res.status(400).json({ 
        error: 'Validation failed', 
        details: error.details.map(d => d.message) 
      });
    }

    const {
      date,
      time,
      patientName,
      birthDate,
      gender,
      measurementPhase,
      testType,
      notes,
      results
    } = value;

    const inserted = await withWriteConnection(async (client) => {
      // 1. Insert session
      const sessionSql = `
        INSERT INTO test_sessions 
        (patient_name, birth_date, gender, measurement_phase, test_type, test_date, test_time, notes) 
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8) 
        RETURNING id, created_at
      `;
      
      const sessionResult = await client.query(sessionSql, [
        patientName,
        birthDate,
        gender,
        measurementPhase,
        testType,
        date,
        time,
        notes || null
      ]);

      const sessionId = sessionResult.rows[0].id;
      const createdAt = sessionResult.rows[0].created_at;

      // 2. Insert all results
      const resultSql = `
        INSERT INTO test_results (session_id, field_name, field_value, field_unit) 
        VALUES ($1, $2, $3, $4)
      `;

      for (const [fieldName, fieldData] of Object.entries(results)) {
        await client.query(resultSql, [
          sessionId,
          fieldName,
          parseFloat(fieldData.value),
          fieldData.unit
        ]);
      }

      return { sessionId, createdAt };
    });

    console.log(`✅ Training result opgeslagen: Session ${inserted.sessionId} voor ${patientName}`);

    res.status(201).json({ 
      ok: true, 
      sessionId: inserted.sessionId,
      createdAt: inserted.createdAt
    });

  } catch (e) {
    console.error('POST /api/training-results error:', e);
    res.status(500).json({ 
      error: 'Database insert error', 

    });
  }
});

// GET /api/training-results - Haal alle testresultaten op (met admin key)
app.get('/api/training-results', requireAdmin, async (req, res) => {
  try {
    const { patient_name, test_type, measurement_phase, limit = 100 } = req.query;

    let sql = `
      SELECT 
        s.id,
        s.patient_name,
        s.birth_date,
        s.gender,
        s.measurement_phase,
        s.test_type,
        s.test_date,
        s.test_time,
        s.notes,
        s.created_at,
        json_agg(
          json_build_object(
            'field_name', r.field_name,
            'field_value', r.field_value,
            'field_unit', r.field_unit
          )
        ) AS results
      FROM test_sessions s
      LEFT JOIN test_results r ON r.session_id = s.id
      WHERE 1=1
    `;
    
    const params = [];
    let paramCount = 1;

    if (patient_name) {
      sql += ` AND s.patient_name ILIKE $${paramCount}`;
      params.push(`%${patient_name}%`);
      paramCount++;
    }

    if (test_type) {
      sql += ` AND s.test_type = $${paramCount}`;
      params.push(test_type);
      paramCount++;
    }

    if (measurement_phase) {
      sql += ` AND s.measurement_phase = $${paramCount}`;
      params.push(measurement_phase);
      paramCount++;
    }

    sql += `
      GROUP BY s.id
      ORDER BY s.created_at DESC
      LIMIT $${paramCount}
    `;
    params.push(parseInt(limit));

    const rows = await withReadConnection(async (client) => {
      const result = await client.query(sql, params);
      return result.rows;
    });

    res.json({ ok: true, count: rows.length, data: rows });

  } catch (e) {
    console.error('GET /api/training-results error:', e);
    res.status(500).json({ 
      error: 'Database error', 

    });
  }
});

// GET /api/training-results/:id - Haal specifieke testsessie op
app.get('/api/training-results/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const session = await withReadConnection(async (client) => {
      const sessionResult = await client.query(
        `SELECT * FROM test_sessions WHERE id = $1`,
        [id]
      );

      if (sessionResult.rows.length === 0) {
        return null;
      }

      const resultsQuery = await client.query(
        `SELECT field_name, field_value, field_unit 
         FROM test_results 
         WHERE session_id = $1`,
        [id]
      );

      return {
        ...sessionResult.rows[0],
        results: resultsQuery.rows
      };
    });

    if (!session) {
      return res.status(404).json({ error: 'Testsessie niet gevonden' });
    }

    res.json({ ok: true, data: session });

  } catch (e) {
    console.error('GET /api/training-results/:id error:', e);
    res.status(500).json({ 
      error: 'Database error', 

    });
  }
});

// ==================== CHURN ANALYTICS ENDPOINTS ====================

// GET /api/practices - Haal alle actieve praktijken op voor churn dashboard dropdown
app.get('/api/churn/practices', async (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
  try {
    const rows = await withReadConnection(async (client) => {
      const sql = `
        SELECT code, naam, actief
        FROM public.praktijken
        WHERE actief = TRUE
        ORDER BY naam ASC
      `;
      const r = await client.query(sql);
      return r.rows;
    });
    res.json({ success: true, practices: rows });
  } catch (e) {
    console.error('GET /api/churn/practices error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/practice-performance - Performance metrics per praktijk
app.get('/api/practice-performance', async (req, res) => {
  try {
    const { dateFrom, dateTo, source, status } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    let sql = `
      SELECT 
        l.praktijk_code,
        p.naam AS praktijk_naam,
        COUNT(l.id)::int AS total_leads,
        COUNT(DISTINCT DATE_TRUNC('month', l.aangemaakt_op))::int AS months_active,
        CASE 
          WHEN COUNT(DISTINCT DATE_TRUNC('month', l.aangemaakt_op)) > 0 
          THEN ROUND(COUNT(l.id)::numeric / COUNT(DISTINCT DATE_TRUNC('month', l.aangemaakt_op))::numeric, 1)
          ELSE 0
        END AS avg_leads_per_month,
        COUNT(CASE WHEN l.status = 'Lid Geworden' THEN 1 END)::int AS lid_geworden,
        COUNT(CASE WHEN l.status = 'Afspraak Gepland' THEN 1 END)::int AS afspraak_gepland,
        COUNT(CASE WHEN l.status = 'Geweest' THEN 1 END)::int AS geweest,
        COUNT(CASE WHEN l.status = 'Niet Geïnteresseerd' THEN 1 END)::int AS niet_geinteresseerd
      FROM public.leads l
      LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
      WHERE 1=1
    `;
    
    const params = [];
    let paramCount = 1;

    if (practice) {
      sql += ` AND l.praktijk_code = $${paramCount}`;
      params.push(practice);
      paramCount++;
    }

    if (dateFrom) {
      sql += ` AND l.aangemaakt_op >= $${paramCount}::date`;
      params.push(dateFrom);
      paramCount++;
    }

    if (dateTo) {
      sql += ` AND l.aangemaakt_op <= $${paramCount}::date`;
      params.push(dateTo);
      paramCount++;
    }

    if (source) {
      sql += ` AND l.bron = $${paramCount}`;
      params.push(source);
      paramCount++;
    }

    if (status) {
      sql += ` AND l.status = $${paramCount}`;
      params.push(status);
      paramCount++;
    }

    sql += `
      GROUP BY l.praktijk_code, p.naam
      ORDER BY total_leads DESC
    `;

    const rows = await withReadConnection(async (client) => {
      const result = await client.query(sql, params);
      return result.rows;
    });

    res.json({ success: true, data: rows });
  } catch (e) {
    console.error('GET /api/practice-performance error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/churn-forecast - Mock forecast data (replace with real ML model later)
app.get('/api/churn-forecast', async (req, res) => {
  try {
    if (!req.session?.userId) return res.status(401).json({ success: false, error: 'Niet ingelogd' });
    // Er is nog geen echte voorspelling. Tot die er is geven we NIETS terug in plaats van
    // de vaste voorbeeldcijfers hieronder: die kwamen als tabblad in de Excel-export terecht.
    // Voorbeeldcijfers terugzetten (alleen voor een demo): CHURN_FORECAST_DEMO=1.
    if (process.env.CHURN_FORECAST_DEMO !== '1') return res.json({ success: true, historical: [], forecast: [] });
    // Mock historical data (last 6 months)
    const historical = [
      { month: 'Jul 2024', total_members: 450, churned_members: 15, is_forecast: false },
      { month: 'Aug 2024', total_members: 468, churned_members: 12, is_forecast: false },
      { month: 'Sep 2024', total_members: 485, churned_members: 18, is_forecast: false },
      { month: 'Oct 2024', total_members: 502, churned_members: 14, is_forecast: false },
      { month: 'Nov 2024', total_members: 520, churned_members: 16, is_forecast: false },
      { month: 'Dec 2024', total_members: 538, churned_members: 13, is_forecast: false }
    ];

    // Mock forecast data (next 3 months)
    const forecast = [
      { month: 'Jan 2025', total_members: 555, churned_members: 17, is_forecast: true },
      { month: 'Feb 2025', total_members: 568, churned_members: 15, is_forecast: true },
      { month: 'Mar 2025', total_members: 582, churned_members: 14, is_forecast: true }
    ];

    res.json({ success: true, historical, forecast });
  } catch (e) {
    console.error('GET /api/churn-forecast error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/conversion-funnel - Conversie funnel data (OLD)
app.get('/api/conversion-funnel', async (req, res) => {
  try {
    const { dateFrom, dateTo, source, status } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    let sql = `
      SELECT 
        COUNT(CASE WHEN l.id IS NOT NULL THEN 1 END)::int AS total_leads,
        COUNT(CASE WHEN l.status IN ('Gebeld', 'Afspraak Gepland', 'Geweest', 'Lid Geworden') THEN 1 END)::int AS contacted,
        COUNT(CASE WHEN l.status IN ('Afspraak Gepland', 'Geweest', 'Lid Geworden') THEN 1 END)::int AS appointment_booked,
        COUNT(CASE WHEN l.status = 'Lid Geworden' THEN 1 END)::int AS converted
      FROM public.leads l
      WHERE 1=1
    `;
    
    const params = [];
    let paramCount = 1;

    if (practice) {
      sql += ` AND l.praktijk_code = $${paramCount}`;
      params.push(practice);
      paramCount++;
    }

    if (dateFrom) {
      sql += ` AND l.aangemaakt_op >= $${paramCount}::date`;
      params.push(dateFrom);
      paramCount++;
    }

    if (dateTo) {
      sql += ` AND l.aangemaakt_op <= $${paramCount}::date`;
      params.push(dateTo);
      paramCount++;
    }

    if (source) {
      sql += ` AND l.bron = $${paramCount}`;
      params.push(source);
      paramCount++;
    }

    if (status) {
      sql += ` AND l.status = $${paramCount}`;
      params.push(status);
      paramCount++;
    }

    const rows = await withReadConnection(async (client) => {
      const result = await client.query(sql, params);
      return result.rows[0];
    });

    const funnelData = [
      { stage: 'Total Leads', count: rows.total_leads },
      { stage: 'Contacted', count: rows.contacted },
      { stage: 'Appointment', count: rows.appointment_booked },
      { stage: 'Converted', count: rows.converted }
    ];

    res.json({ success: true, data: funnelData });
  } catch (e) {
    console.error('GET /api/funnel error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/sources - Lead bronnen distributie
app.get('/api/sources', async (req, res) => {
  try {
    const { dateFrom, dateTo, status } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    let sql = `
      SELECT 
        l.bron AS source,
        COUNT(l.id)::int AS count
      FROM public.leads l
      WHERE 1=1
    `;
    
    const params = [];
    let paramCount = 1;

    if (practice) {
      sql += ` AND l.praktijk_code = $${paramCount}`;
      params.push(practice);
      paramCount++;
    }

    if (dateFrom) {
      sql += ` AND l.aangemaakt_op >= $${paramCount}::date`;
      params.push(dateFrom);
      paramCount++;
    }

    if (dateTo) {
      sql += ` AND l.aangemaakt_op <= $${paramCount}::date`;
      params.push(dateTo);
      paramCount++;
    }

    if (status) {
      sql += ` AND l.status = $${paramCount}`;
      params.push(status);
      paramCount++;
    }

    sql += `
      GROUP BY l.bron
      ORDER BY count DESC
    `;

    const rows = await withReadConnection(async (client) => {
      const result = await client.query(sql, params);
      return result.rows;
    });

    res.json({ success: true, sources: rows });
  } catch (e) {
    console.error('GET /api/sources error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// 🆕 APPOINTMENT REMINDER SYSTEM

// Cron endpoint - called by EasyCron every 15 minutes
app.get('/api/check-reminders', requireCron, async (req, res) => {
  try {
    console.log('🔔 Checking for appointment reminders...');
    
    const appointments = await withReadConnection(async (client) => {
      const result = await client.query(`
        SELECT 
          l.id, 
          l.volledige_naam, 
          l.emailadres, 
          l.telefoon,
          l.appointment_datetime,
          l.reminder_sent,
          p.naam as praktijk_naam,
          p.email_to as praktijk_email,
          p.code as praktijk_code
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.appointment_datetime IS NOT NULL
          AND (l.reminder_sent IS NULL OR l.reminder_sent = FALSE)
          AND l.status = 'Afspraak Gepland'
          AND l.appointment_datetime <= NOW() + interval '1 hour'
          AND l.appointment_datetime > NOW()
      `);
      return result.rows;
    });

    console.log(`Found ${appointments.length} appointments needing reminders`);

    for (const appt of appointments) {
      try {
        // Use appointment_datetime directly (already a proper timestamp)
        const dateObj = new Date(appt.appointment_datetime);
        
        const formattedDate = new Intl.DateTimeFormat('nl-NL', {
          weekday: 'long',
          year: 'numeric',
          month: 'long',
          day: 'numeric',
          timeZone: 'Europe/Amsterdam'
        }).format(dateObj);
        
        const formattedTime = new Intl.DateTimeFormat('nl-NL', {
          hour: '2-digit',
          minute: '2-digit',
          timeZone: 'Europe/Amsterdam'
        }).format(dateObj);
        
        
        const actionToken = generateActionToken(appt.id, appt.praktijk_code);
        const attendedUrl = `https://dynamic-health-consultancy.nl/api/appointment-action?id=${appt.id}&action=attended&token=${actionToken}`;
        const missedUrl = `https://dynamic-health-consultancy.nl/api/appointment-action?id=${appt.id}&action=missed&token=${actionToken}`;

        // Send reminder email to practice
        if (appt.praktijk_email && SMTP.host) {
          const reminderHtml = `
            <!DOCTYPE html>
            <html lang="nl">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
            <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;"><tr><td align="center">
            <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
              <tr><td style="background:#1A1D21;padding:24px 40px;">
                <img src="https://dynamic-health-consultancy.nl/images/dynamic-logo-2.png" alt="Dynamic Health Consultancy" style="height:36px;width:auto;display:inline-block;vertical-align:middle;margin-right:12px;"><span style="color:white;font-size:14px;font-weight:500;vertical-align:middle;">Dynamic Health Consultancy</span>
              </td></tr>
              <tr><td style="padding:36px 40px;">
                <table width="100%" cellpadding="0" cellspacing="0" style="background:#fef3c7;border-radius:6px;border-left:4px solid #f59e0b;margin:0 0 24px;">
                  <tr><td style="padding:14px 18px;"><p style="margin:0;font-size:15px;font-weight:600;color:#92400e;">⏰ Afspraak over 1 uur</p></td></tr>
                </table>
                <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>
                <p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">Uw afspraak met <strong>${appt.volledige_naam}</strong> is over een uur. U kunt de afspraak nu voorbereiden.</p>
                <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 28px;">
                  <tr><td style="padding:20px 24px;">
                    <p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Afspraakgegevens</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Naam:</strong> ${appt.volledige_naam}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Telefoonnummer:</strong> ${appt.telefoon || 'Niet opgegeven'}</p>
                    <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Email:</strong> ${appt.emailadres || 'Niet opgegeven'}</p>
                    <p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Tijd:</strong> ${formattedTime}</p>
                  </td></tr>
                </table>
                <p style="margin:0 0 10px;font-size:15px;font-weight:600;color:#3A3D40;">Na de afspraak</p>
                <p style="margin:0 0 20px;font-size:14px;color:#6b7280;line-height:1.6;">Na afloop ontvangt u automatisch een e-mail om de uitkomst te registreren. Is de lead niet komen opdagen? Klik dan op de knop hieronder.</p>
                <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 28px;">
                  <tr><td>
                    <a href="${missedUrl}" style="display:block;background:#ef4444;color:#fff;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">✗ Afspraak gemist</a>
                  </td></tr>
                </table>
                <p style="margin:0;font-size:15px;color:#3A3D40;line-height:1.6;">Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong></p>
              </td></tr>
              <tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
                <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
              </td></tr>
            </table>
            </td></tr></table>
            </body></html>`;

          await sendMailResilient({
            from: `"${appt.praktijk_naam}" <${SMTP.from}>`,
            to: appt.praktijk_email,
            subject: `⏰ Afspraak over 1 uur - ${appt.volledige_naam} om ${formattedTime}`,
            html: reminderHtml
          });
          
          console.log(`Reminder sent for appointment ${appt.id} to ${appt.praktijk_email}`);
        }

        // Mark reminder as sent
        await withWriteConnection(async (client) => {
          await client.query('UPDATE public.leads SET reminder_sent = TRUE WHERE id = $1', [appt.id]);
        });

      } catch (err) {
        console.error(`Error sending reminder for appointment ${appt.id}:`, err);
      }
    }

    res.json({ success: true, reminders_sent: appointments.length });
  } catch (error) {
    console.error('Check reminders error:', error);
    res.status(500).json({ error: error.message });
  }
});

// Action endpoint - handles attended/missed buttons
app.get('/api/appointment-action', async (req, res) => {
  try {
    const { id, action, token } = req.query;
    
    if (!id || !action || !token) {
      return res.status(400).send('Ongeldige parameters');
    }

    const appointment = await withReadConnection(async (client) => {
      const result = await client.query(`
        SELECT l.*, p.naam as praktijk_naam, p.email_to as praktijk_email
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.id = $1
      `, [id]);
      return result.rows[0];
    });

    if (!appointment) {
      return res.status(404).send('Afspraak niet gevonden');
    }

    // Validate token with practice_code
    const expectedToken = generateActionToken(id, appointment.praktijk_code);
    if (token !== expectedToken) {
      return res.status(401).send('Ongeldige token');
    }

    if (!appointment) {
      return res.status(404).send('Afspraak niet gevonden');
    }

    if (action === 'attended') {
      // Update status to "Geweest"
      await withWriteConnection(async (client) => {
        await client.query('UPDATE public.leads SET status = $1 WHERE id = $2', ['Geweest', id]);
        await client.query(
          `INSERT INTO lead_events (lead_id, practice_code, event_type, actor, metadata)
           VALUES ($1, $2, 'attended', 'practice_action', $3::jsonb)`,
          [id, appointment.praktijk_code, JSON.stringify({ via: 'email_button' })]
        );
      });

      res.send(`
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Bevestigd</title>
          <style>
            body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f3f4f6; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }
            .card { background: white; border-radius: 16px; padding: 40px; max-width: 400px; text-align: center; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
            .icon { width: 80px; height: 80px; background: #10b981; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; margin-bottom: 20px; font-size: 40px; color: white; }
            h1 { color: #111827; font-size: 24px; margin: 0 0 12px 0; }
            p { color: #6b7280; font-size: 15px; line-height: 1.6; margin: 0; }
          </style>
        </head>
        <body>
          <div class="card">
            <div class="icon">✓</div>
            <h1>Lead Bevestigd</h1>
            <p>De lead <strong>${appointment.volledige_naam}</strong> is gemarkeerd als langsgeweest.</p>
          </div>
        </body>
        </html>
      `);

    } else if (action === 'missed') {
      // Update status to "Afspraak Gemist"
      await withWriteConnection(async (client) => {
        await client.query('UPDATE public.leads SET status = $1 WHERE id = $2', ['Afspraak Gemist', id]);
        await client.query(
          `INSERT INTO lead_events (lead_id, practice_code, event_type, actor, metadata)
           VALUES ($1, $2, 'no_show', 'practice_action', $3::jsonb)`,
          [id, appointment.praktijk_code, JSON.stringify({ via: 'email_button' })]
        );
      });

      // Send no-show email to lead
      if (appointment.emailadres && SMTP.host) {
        const rebookToken = generateActionToken(id + '-rebook', appointment.praktijk_code);
        const rebookUrl = `https://dynamic-health-consultancy.nl/api/rebook?id=${id}&practice=${appointment.praktijk_code}&token=${rebookToken}`;

        // Format appointment datetime properly
        const apptDate = new Date(appointment.appointment_datetime);
        const formattedApptDate = new Intl.DateTimeFormat('nl-NL', {
          weekday: 'long',
          year: 'numeric',
          month: 'long',
          day: 'numeric',
          timeZone: 'Europe/Amsterdam'
        }).format(apptDate);
        const formattedApptTime = new Intl.DateTimeFormat('nl-NL', {
          hour: '2-digit',
          minute: '2-digit',
          timeZone: 'Europe/Amsterdam'
        }).format(apptDate);

        const noInterestUrl = `https://dynamic-health-consultancy.nl/api/no-interest?id=${id}&practice=${appointment.praktijk_code}&token=${rebookToken}`;

        const noShowHtml = `
          <!DOCTYPE html>
          <html lang="nl">
          <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
          <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
          <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;">
          <tr><td align="center">
          <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
            <tr><td style="background:#1A1D21;padding:20px 40px;">
              <span style="color:#ffffff;font-size:15px;font-weight:600;">${appointment.praktijk_naam}</span>
            </td></tr>
            <tr><td style="padding:36px 40px;">
              <p style="margin:0 0 16px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste ${appointment.volledige_naam},</p>
              <p style="margin:0 0 16px;font-size:15px;color:#3A3D40;line-height:1.6;">Wij hadden jou verwacht op <strong>${formattedApptDate} om ${formattedApptTime}</strong> bij <strong>${appointment.praktijk_naam}</strong> voor een intake.</p>
              <p style="margin:0 0 28px;font-size:15px;color:#3A3D40;line-height:1.6;">Indien u nog interesse heeft, kunt u een nieuwe afspraak maken voor een intake.</p>
              <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 28px;">
                <tr>
                  <td width="48%" style="padding-right:8px;">
                    <a href="${rebookUrl}" style="display:block;background:#185FA5;color:#E6F1FB;text-align:center;padding:13px 16px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;">Ik heb interesse</a>
                  </td>
                  <td width="4%"></td>
                  <td width="48%" style="padding-left:8px;">
                    <a href="${noInterestUrl}" style="display:block;background:#f4f4f6;color:#5F5E5A;text-align:center;padding:13px 16px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;border:1px solid #D3D1C7;">Ik heb geen interesse</a>
                  </td>
                </tr>
              </table>
              <p style="margin:0;font-size:15px;color:#3A3D40;line-height:1.6;">Met vriendelijke groet,<br><strong>${appointment.praktijk_naam}</strong></p>
            </td></tr>
            <tr><td style="background:#f4f4f6;padding:14px 40px;border-top:1px solid #e4e4e8;">
              <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
            </td></tr>
          </table>
          </td></tr></table>
          </body></html>`;

        await sendMailResilient({
          from: `"${appointment.praktijk_naam}" <${SMTP.user}>`,
          replyTo: appointment.praktijk_email || SMTP.from,
          to: appointment.emailadres,
          subject: `Gemiste afspraak bij ${appointment.praktijk_naam}`,
          html: noShowHtml
        });
      }

      res.send(`
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Gemist</title>
          <style>
            body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f3f4f6; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }
            .card { background: white; border-radius: 16px; padding: 40px; max-width: 400px; text-align: center; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
            .icon { width: 80px; height: 80px; background: #ef4444; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; margin-bottom: 20px; font-size: 40px; color: white; }
            h1 { color: #111827; font-size: 24px; margin: 0 0 12px 0; }
            p { color: #6b7280; font-size: 15px; line-height: 1.6; margin: 0; }
          </style>
        </head>
        <body>
          <div class="card">
            <div class="icon">✗</div>
            <h1>Afspraak Gemist</h1>
            <p>De lead <strong>${appointment.volledige_naam}</strong> is gemarkeerd als niet verschenen.<br/><br/>Een follow-up email is verstuurd naar de lead.</p>
          </div>
        </body>
        </html>
      `);
    } else {
      res.status(400).send('Ongeldige actie');
    }

  } catch (error) {
    console.error('Appointment action error:', error);
    res.status(500).send('Server error');
  }
});

// Rebook endpoint - when lead clicks "I have interest" in no-show email
app.get('/api/rebook', async (req, res) => {
  try {
    const { id, practice, token } = req.query;
    
    if (!id || !practice || !token) {
      return res.status(400).send('Ongeldige parameters');
    }

    // Validate token
    const expectedToken = generateActionToken(id + '-rebook', practice);
    if (token !== expectedToken) {
      return res.status(401).send('Ongeldige token');
    }

    const originalLead = await withReadConnection(async (client) => {
      const result = await client.query('SELECT * FROM public.leads WHERE id = $1', [id]);
      return result.rows[0];
    });

    if (!originalLead) {
      return res.status(404).send('Lead niet gevonden');
    }

    // Create new lead with source "Herhaal afspraak"
    const newLead = await withWriteConnection(async (client) => {
      const result = await client.query(`
        INSERT INTO public.leads 
          (volledige_naam, emailadres, telefoon, bron, praktijk_code, status, toestemming)
        VALUES ($1, $2, $3, 'Herhaal afspraak', $4, 'nieuw', true)
        RETURNING id
      `, [originalLead.volledige_naam, originalLead.emailadres, originalLead.telefoon, practice]);
      
      await client.query(
        `INSERT INTO lead_events (lead_id, practice_code, event_type, actor, metadata)
         VALUES ($1, $2, 'lead_submitted', 'rebook_action', $3::jsonb)`,
        [result.rows[0].id, practice, JSON.stringify({ original_lead_id: id, via: 'no_show_email' })]
      );
      
      return result.rows[0];
    });

    // Send new lead notification to practice (same as original lead notification)
    const practiceInfo = await withReadConnection(async (client) => {
      const result = await client.query('SELECT * FROM public.praktijken WHERE code = $1', [practice]);
      return result.rows[0];
    });

    if (practiceInfo && practiceInfo.email_to && SMTP.host) {
      // Generate appointment link for practice (same as normal lead notifications)
      const appointmentToken = generateActionToken(newLead.id, practice);
      const appointmentUrl = `https://dynamic-health-consultancy.nl/appointment-form.html?lead_id=${newLead.id}&practice_code=${practice}&token=${appointmentToken}`;
      
      // Use existing lead notification email template
      const emailHtml = `
        <!DOCTYPE html>
        <html lang="nl">
        <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
        <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
        <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;">
        <tr><td align="center">
        <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
          <tr><td style="background:#1A1D21;padding:24px 40px;">
            <img src="https://dynamic-health-consultancy.nl/images/dynamic-logo-2.png" alt="Dynamic Health Consultancy" style="height:36px;width:auto;display:inline-block;vertical-align:middle;margin-right:12px;"><span style="color:white;font-size:14px;font-weight:500;vertical-align:middle;">Dynamic Health Consultancy</span>
          </td></tr>
          <tr><td style="padding:36px 40px;">
            <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>
            <p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">Er is een nieuwe aanvraag binnengekomen voor een afspraak.</p>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 20px;">
              <tr><td style="padding:20px 24px;">
                <p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Leadgegevens</p>
                <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Naam:</strong> ${originalLead.volledige_naam}</p>
                <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Telefoonnummer:</strong> ${originalLead.telefoon || 'Niet opgegeven'}</p>
                <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Email:</strong> ${originalLead.emailadres || 'Niet opgegeven'}</p>
                <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Doel:</strong> ${originalLead.doel || 'Niet opgegeven'}</p>
                <p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Bron:</strong> Herhaal afspraak</p>
              </td></tr>
            </table>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#EAF3DE;border-radius:6px;margin:0 0 28px;border:1px solid #3B6D11;">
              <tr><td style="padding:14px 20px;">
                <p style="margin:0;font-size:13px;color:#27500A;">Let op: deze lead had eerder een afspraak gemist en heeft opnieuw interesse aangegeven.</p>
              </td></tr>
            </table>
            <p style="margin:0;font-size:15px;color:#3A3D40;line-height:1.6;">Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong></p>
          </td></tr>
          <tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
            <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
          </td></tr>
        </table>
        </td></tr></table>
        </body></html>`;

      await sendMailResilient({
        from: `"${practiceInfo.naam}" <${SMTP.from}>`,
        to: practiceInfo.email_to,
        subject: `🔄 Herhaal Afspraak - ${originalLead.volledige_naam} wil opnieuw langskomen`,
        html: emailHtml
      });
    }

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Interesse Bevestigd</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f3f4f6; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }
          .card { background: white; border-radius: 16px; padding: 40px; max-width: 400px; text-align: center; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
          .icon { width: 80px; height: 80px; background: #10b981; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; margin-bottom: 20px; font-size: 40px; color: white; }
          h1 { color: #111827; font-size: 24px; margin: 0 0 12px 0; }
          p { color: #6b7280; font-size: 15px; line-height: 1.6; margin: 0; }
        </style>
      </head>
      <body>
        <div class="card">
          <div class="icon">✓</div>
          <h1>Bedankt voor je interesse!</h1>
          <p>Wij hebben je verzoek ontvangen. <strong>${practiceInfo.naam}</strong> neemt zo spoedig mogelijk contact met je op om een nieuwe afspraak te plannen.</p>
        </div>
      </body>
      </html>
    `);

  } catch (error) {
    console.error('Rebook error:', error);
    res.status(500).send('Server error');
  }
});

// ============================================================================
// ENHANCED DASHBOARD API ENDPOINTS
// ============================================================================

// GET /api/funnel - Pipeline funnel stages with counts and conversion rates
app.get('/api/funnel', async (req, res) => {
  try {
    const { from, to, source } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    const stages = await withReadConnection(async (client) => {
      let query = `
        SELECT 
          funnel_stage,
          COUNT(*) as count,
          ROUND(AVG(conversion_likelihood), 2) as avg_likelihood,
          SUM(expected_value) as pipeline_value
        FROM public.leads
        WHERE 1=1
      `;
      
      const params = [];
      let paramCount = 1;
      
      if (practice) {
        query += ` AND praktijk_code = $${paramCount++}`;
        params.push(practice);
      }
      
      if (from) {
        query += ` AND aangemaakt_op >= $${paramCount++}`;
        params.push(from);
      }
      
      if (to) {
        query += ` AND aangemaakt_op <= $${paramCount++}`;
        params.push(to);
      }
      
      if (source) {
        query += ` AND bron = $${paramCount++}`;
        params.push(source);
      }
      
      query += `
        GROUP BY funnel_stage
        ORDER BY 
          CASE funnel_stage
            WHEN 'awareness' THEN 1
            WHEN 'interest' THEN 2
            WHEN 'intent' THEN 3
            WHEN 'consideration' THEN 4
            WHEN 'decision' THEN 5
            WHEN 'won' THEN 6
            WHEN 'lost' THEN 7
          END
      `;
      
      const result = await client.query(query, params);
      return result.rows;
    });

    // Bucket-tellingen: exact dezelfde indeling als het leadscherm, zodat leads
    // met een afspraak (of belpoging) niet meer als "Leads/nieuw" meetellen.
    const buckets = await withReadConnection(async (client) => {
      const params = [];
      let where = ' WHERE 1=1';
      let p = 1;
      if (practice) { where += ` AND praktijk_code = $${p++}`; params.push(practice); }
      if (from)     { where += ` AND aangemaakt_op >= $${p++}`; params.push(from); }
      if (to)       { where += ` AND aangemaakt_op <= $${p++}`; params.push(to); }
      if (source)   { where += ` AND bron = $${p++}`; params.push(source); }
      const bucketQ = `
        SELECT
          SUM(CASE WHEN funnel_stage='won' THEN 1 ELSE 0 END)::int AS lid,
          SUM(CASE WHEN funnel_stage='lost' THEN 1 ELSE 0 END)::int AS geen_interesse,
          SUM(CASE WHEN funnel_stage NOT IN ('won','lost') AND status='Bedenktijd' THEN 1 ELSE 0 END)::int AS bedenktijd,
          SUM(CASE WHEN funnel_stage NOT IN ('won','lost') AND (status IS DISTINCT FROM 'Bedenktijd')
                AND (appointment_datetime IS NOT NULL OR appointment_date IS NOT NULL
                     OR EXISTS (SELECT 1 FROM belpogingen bp WHERE bp.lead_id = leads.id)) THEN 1 ELSE 0 END)::int AS benaderd,
          SUM(CASE WHEN funnel_stage NOT IN ('won','lost') AND (status IS DISTINCT FROM 'Bedenktijd')
                AND appointment_datetime IS NULL AND appointment_date IS NULL
                AND NOT EXISTS (SELECT 1 FROM belpogingen bp WHERE bp.lead_id = leads.id) THEN 1 ELSE 0 END)::int AS nieuw,
          COUNT(*)::int AS totaal
        FROM public.leads ${where}`;
      try {
        return (await client.query(bucketQ, params)).rows[0];
      } catch (e) {
        console.warn('Funnel buckets overgeslagen:', e?.message);
        return null;
      }
    });

    // Add stage names and calculate conversion rates
    const stageNames = {
      'awareness': 'Leads',
      'interest': 'Interest',
      'intent': 'Benaderd',
      'consideration': 'Consideration',
      'decision': 'Decision',
      'won': 'Lid',
      'lost': 'Lost'
    };
    
    const enrichedStages = stages.map((stage, idx) => {
      const currentCount = parseInt(stage.count) || 0;
      const prevCount = idx > 0 ? (parseInt(stages[idx - 1].count) || 0) : 0;
      
      return {
        stage: stage.funnel_stage,
        stage_name: stageNames[stage.funnel_stage] || stage.funnel_stage,
        count: currentCount,
        avg_likelihood: parseFloat(stage.avg_likelihood) || 0,
        pipeline_value: parseFloat(stage.pipeline_value) || 0,
        conversion_rate: idx > 0 && prevCount > 0
          ? ((currentCount / prevCount) * 100).toFixed(1)
          : '100.0'
      };
    });
    
    // Add Lost stage if not present
    if (!enrichedStages.find(s => s.stage === 'lost')) {
      enrichedStages.push({
        stage: 'lost',
        stage_name: 'Geen interesse',
        count: 0,
        avg_likelihood: 0,
        pipeline_value: 0,
        conversion_rate: '0.0'
      });
    }
    
    res.json({
      success: true,
      stages: enrichedStages,
      buckets
    });

  } catch (error) {
    console.error('Funnel API error:', error);
    res.status(500).json({ error: error.message });
  }
});

// GET /api/leads-by-stage - Get leads for a specific funnel stage
app.get('/api/leads-by-stage', async (req, res) => {
  try {
    const { stage } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    if (!stage) {
      return res.status(400).json({ error: 'Stage parameter required' });
    }
    
    const leads = await withReadConnection(async (client) => {
      let query = `
        SELECT 
          id,
          volledige_naam,
          emailadres,
          telefoon,
          bron,
          aangemaakt_op,
          afspraak_datum,
          appointment_date,
          appointment_time,
          is_lid,
          lid_geworden_op,
          funnel_stage,
          (SELECT (p.eclub_branch_id IS NOT NULL)
             FROM public.praktijken p
            WHERE p.code = leads.praktijk_code) AS practice_has_eclub
        FROM public.leads
        WHERE 1=1
      `;

      const params = [];
      let paramCount = 1;

      // Cumulatieve trechter-tokens (zelfde model als de Excel sales funnel):
      //   all_leads    = alle leads (top van de trechter)
      //   benaderd_cum = iedereen die ooit benaderd is (alles behalve awareness)
      // Bestaande tokens (awareness/intent/won/lost) blijven exact werken.
      if (stage === 'all_leads') {
        // geen funnel_stage filter - alle leads
      } else if (stage === 'benaderd_cum') {
        query += ` AND funnel_stage <> 'awareness'`;
      } else {
        query += ` AND funnel_stage = $${paramCount++}`;
        params.push(stage);
        // Strict: Intent (Benaderd) requires appointment_date
        if (stage === 'intent') {
          query += ` AND appointment_date IS NOT NULL`;
        }
      }

      if (practice) {
        query += ` AND praktijk_code = $${paramCount++}`;
        params.push(practice);
      }
      
      query += ` ORDER BY aangemaakt_op DESC LIMIT 100`;
      
      const result = await client.query(query, params);
      return result.rows;
    });
    
    res.json({
      success: true,
      stage: stage,
      leads: leads
    });
    
  } catch (error) {
    console.error('Leads by stage error:', error);
    res.status(500).json({ error: error.message });
  }
});

// GET /api/pipeline-metrics - Key metrics for KPI cards
app.get('/api/pipeline-metrics', async (req, res) => {
  try {
    const { from, to } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    const metrics = await withReadConnection(async (client) => {
      let whereClause = 'WHERE 1=1';
      const params = [];
      let paramCount = 1;
      
      if (practice) {
        whereClause += ` AND praktijk_code = $${paramCount++}`;
        params.push(practice);
      }
      
      if (from) {
        whereClause += ` AND aangemaakt_op >= $${paramCount++}`;
        params.push(from);
      }
      
      if (to) {
        whereClause += ` AND aangemaakt_op <= $${paramCount++}`;
        params.push(to);
      }
      
      const query = `
        SELECT 
          -- Pipeline value
          SUM(CASE WHEN funnel_stage NOT IN ('won', 'lost') THEN expected_value ELSE 0 END) as total_pipeline_value,
          
          -- Won deals
          COUNT(CASE WHEN funnel_stage = 'won' THEN 1 END) as won_deals,
          SUM(CASE WHEN funnel_stage = 'won' THEN actual_value ELSE 0 END) as won_revenue,
          
          -- Active leads (not won/lost)
          COUNT(CASE WHEN funnel_stage NOT IN ('won', 'lost') THEN 1 END) as active_leads,
          
          -- Conversion rate
          ROUND(
            (COUNT(CASE WHEN funnel_stage = 'won' THEN 1 END)::float / 
             NULLIF(COUNT(*), 0) * 100)::numeric, 
            2
          ) as conversion_rate,
          
          -- Average deal size
          ROUND(AVG(CASE WHEN funnel_stage = 'won' THEN actual_value END)::numeric, 2) as avg_deal_size,
          
          -- Lead velocity (leads this period)
          COUNT(*) as lead_velocity,
          
          -- Forecast
          COUNT(CASE WHEN conversion_likelihood >= 70 THEN 1 END) as expected_conversions,
          
          -- Practice visits
          SUM(practice_visits) as total_practice_visits,
          ROUND(AVG(practice_visits)::numeric, 2) as avg_practice_visits,
          
          -- No-show stats
          SUM(no_show_count) as total_no_shows,
          ROUND(
            (SUM(no_show_count)::float / NULLIF(COUNT(CASE WHEN appointment_datetime IS NOT NULL THEN 1 END), 0) * 100)::numeric,
            2
          ) as no_show_rate,
          
          -- Engagement
          SUM(emails_sent) as total_emails_sent,
          SUM(emails_opened) as total_emails_opened,
          ROUND(
            (SUM(emails_opened)::float / NULLIF(SUM(emails_sent), 0) * 100)::numeric,
            2
          ) as email_open_rate
          
        FROM public.leads
        ${whereClause}
      `;
      
      const result = await client.query(query, params);
      return result.rows[0];
    });
    
    // Calculate growth percentages (compare to previous period)
    // For now, return mock growth data - can be enhanced later
    const enrichedMetrics = {
      ...metrics,
      won_growth_percent: 15,
      velocity_growth_percent: 23,
      total_pipeline_value: parseFloat(metrics.total_pipeline_value) || 0,
      won_deals: parseInt(metrics.won_deals) || 0,
      active_leads: parseInt(metrics.active_leads) || 0,
      conversion_rate: parseFloat(metrics.conversion_rate) || 0,
      avg_deal_size: parseFloat(metrics.avg_deal_size) || 0,
      lead_velocity: parseInt(metrics.lead_velocity) || 0,
      expected_conversions: parseInt(metrics.expected_conversions) || 0
    };
    
    res.json({
      success: true,
      ...enrichedMetrics
    });
    
  } catch (error) {
    console.error('Pipeline metrics API error:', error);
    res.status(500).json({ error: error.message });
  }
});

// GET /api/hot-leads - Leads with high conversion likelihood
app.get('/api/hot-leads', async (req, res) => {
  try {
    const { limit = 10 } = req.query;
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    const leads = await withReadConnection(async (client) => {
      let query = `
        SELECT 
          l.id,
          l.volledige_naam,
          l.emailadres,
          l.telefoon,
          l.funnel_stage,
          l.qualification_score,
          l.conversion_likelihood,
          l.expected_value,
          l.last_interaction_at,
          p.naam as praktijk_naam,
          p.code as praktijk_code
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.conversion_likelihood >= 70
          AND l.funnel_stage NOT IN ('won', 'lost')
      `;
      
      const params = [];
      let paramCount = 1;
      
      if (practice) {
        query += ` AND l.praktijk_code = $${paramCount++}`;
        params.push(practice);
      }
      
      query += `
        ORDER BY l.conversion_likelihood DESC, l.expected_value DESC
        LIMIT $${paramCount}
      `;
      params.push(limit);
      
      const result = await client.query(query, params);
      return result.rows;
    });
    
    res.json({
      success: true,
      leads: leads
    });
    
  } catch (error) {
    console.error('Hot leads API error:', error);
    res.status(500).json({ error: error.message });
  }
});

// GET /api/growth-data - Monthly growth trends (last 6 months)
app.get('/api/growth-data', async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    
    const growth = await withReadConnection(async (client) => {
      let query = `
        SELECT 
          DATE_TRUNC('month', aangemaakt_op) as month,
          COUNT(*) as leads,
          COUNT(CASE WHEN funnel_stage = 'won' THEN 1 END) as conversions,
          SUM(CASE WHEN funnel_stage = 'won' THEN actual_value ELSE 0 END) as revenue
        FROM public.leads
        WHERE aangemaakt_op >= NOW() - INTERVAL '6 months'
      `;
      
      const params = [];
      
      if (practice) {
        query += ` AND praktijk_code = $1`;
        params.push(practice);
      }
      
      query += `
        GROUP BY DATE_TRUNC('month', aangemaakt_op)
        ORDER BY month ASC
      `;
      
      const result = await client.query(query, params);
      return result.rows;
    });
    
    // Format month names
    const monthNames = ['Jan', 'Feb', 'Mrt', 'Apr', 'Mei', 'Jun', 'Jul', 'Aug', 'Sep', 'Okt', 'Nov', 'Dec'];
    const formattedGrowth = growth.map(row => ({
      month: monthNames[new Date(row.month).getMonth()],
      leads: parseInt(row.leads),
      conversions: parseInt(row.conversions),
      revenue: parseFloat(row.revenue) || 0
    }));
    
    res.json({
      success: true,
      data: formattedGrowth
    });
    
  } catch (error) {
    console.error('Growth data API error:', error);
    res.status(500).json({ error: error.message });
  }
});

// GET /api/practices - List all practices for filter
app.get('/api/practices', async (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
  try {
    const practices = await withReadConnection(async (client) => {
      const result = await client.query(`
        SELECT code, naam
        FROM public.praktijken
        ORDER BY naam ASC
      `);
      return result.rows;
    });
    
    res.json({
      success: true,
      practices: practices
    });
    
  } catch (error) {
    console.error('Practices API error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ============================================================================
// AUTHENTICATION MIDDLEWARE
// ============================================================================

function requireCron(req, res, next) {
  const secret = process.env.CRON_SECRET;
  const provided = req.headers['x-cron-secret'] || req.query.cron_secret;
  if (!secret || !provided || provided !== secret) {
    return res.status(401).json({ error: 'Ongeautoriseerde cron aanroep' });
  }
  next();
}

// Bepaalt of het account nog een geldige licentie heeft. Admin altijd; praktijk
// via public.praktijken (actief + einddatum); organisatie via de user-licentie.
async function accountLicenseActive(user) {
  if (!user) return false;
  if (user.role === 'admin') return true;
  const todayStr = new Date().toISOString().slice(0, 10);
  const dateOk = (d) => { if (!d) return true; try { return new Date(d).toISOString().slice(0, 10) >= todayStr; } catch (_) { return true; } };
  if (user.role === 'organisation') {
    if (user.org_license_type === 'unlimited') return true;
    return dateOk(user.org_license_end_date);
  }
  const code = user.practice_code;
  if (!code) return true;
  const p = await withReadConnection(async (c) => (await c.query('SELECT actief, license_type, license_end_date FROM public.praktijken WHERE code=$1', [code])).rows[0]);
  if (!p) return false;
  if (p.actief === false) return false;
  if (p.license_type === 'unlimited') return true;
  return dateOk(p.license_end_date);
}

async function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Niet ingelogd' });
  }
  // Licentie/actief hooguit eens per 5 minuten per sessie hercontroleren, zodat een
  // verlopen of ingetrokken licentie ook een bestaande sessie afkapt.
  try {
    const now = Date.now();
    if (!req.session.licCheckedAt || (now - req.session.licCheckedAt) > 5 * 60 * 1000) {
      const user = await withReadConnection(async (c) => (await c.query(
        'SELECT id, role, practice_code, org_license_type, org_license_end_date FROM public.users WHERE id=$1 AND active = TRUE AND (banned IS NULL OR banned = FALSE)', [req.session.userId]
      )).rows[0]);
      if (!user) { req.session.destroy(() => {}); return res.status(401).json({ error: 'Sessie ongeldig' }); }
      const ok = await accountLicenseActive(user);
      if (!ok) { req.session.destroy(() => {}); return res.status(403).json({ error: 'Je licentie is verlopen. Neem contact op met Dynamic Health Consultancy.' }); }
      req.session.licCheckedAt = now;
    }
  } catch (e) { /* bij DB-fout niet iedereen buitensluiten */ }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session || req.session.role !== 'admin') {
    return res.status(403).json({ error: 'Alleen voor admins' });
  }
  next();
}

function checkPracticeAccess(req, res, next) {
  const requestedPractice = req.query.practice || req.body.practice;
  
  if (req.session.role === 'admin') {
    return next();
  }
  
  if (req.session.role === 'practice') {
    if (requestedPractice && requestedPractice !== req.session.practiceCode) {
      return res.status(403).json({ error: 'Geen toegang' });
    }
    req.query.practice = req.session.practiceCode;
    req.body.practice = req.session.practiceCode;
  }

  if (req.session.role === 'organisation') {
    const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
    if (requestedPractice && !codes.includes(requestedPractice)) {
      return res.status(403).json({ error: 'Geen toegang tot deze locatie' });
    }
    if (!requestedPractice && codes.length > 0) {
      req.query.practice = codes[0];
    }
  }
  
  next();
}

// Helper: haal geforceerde practice code op uit sessie
// Geeft null terug als admin (mag alles zien)
// Gooit 403 als organisation buiten eigen codes probeert te kijken
function enforcePracticeAccess(req, res) {
  const role = req.session?.role;
  const requested = req.query.practice || req.body.practice || null;

  if (!req.session?.userId) {
    res.status(401).json({ error: 'Niet ingelogd' });
    return false;
  }

  if (role === 'admin') {
    return requested || null; // admin mag alles, geen forcering
  }

  if (role === 'practice') {
    const allowed = req.session.practiceCode;
    if (requested && requested !== allowed) {
      res.status(403).json({ error: 'Geen toegang' });
      return false;
    }
    return allowed;
  }

  if (role === 'organisation') {
    const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
    if (requested && !codes.includes(requested)) {
      res.status(403).json({ error: 'Geen toegang tot deze locatie' });
      return false;
    }
    return requested || codes[0] || null;
  }

  res.status(403).json({ error: 'Geen toegang' });
  return false;
}

// Mag deze gebruiker leads van deze praktijk beheren (bekijken/wijzigen/
// verwijderen/notities)? Admin = alles, praktijk = eigen code, organisatie =
// elk van de gekoppelde locatiecodes (organisatie-accounts hebben geen
// session.practiceCode, maar organisationCodes).
function mayManagePractice(req, practiceCode) {
  const role = req.session?.role;
  if (role === 'admin') return true;
  if (!practiceCode) return false;
  if (role === 'practice') return practiceCode === req.session.practiceCode;
  if (role === 'organisation') {
    const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
    return codes.includes(practiceCode);
  }
  return false;
}

// De praktijkcodes die deze gebruiker mag zien in lijsten. null = alles (admin).
// Praktijk = eigen code; organisatie = ALLE gekoppelde locaties (niet enkel de eerste).
function allowedPracticeCodes(req) {
  const role = req.session?.role;
  if (role === 'admin') return null;
  if (role === 'practice') return req.session.practiceCode ? [req.session.practiceCode] : [];
  if (role === 'organisation') {
    return (req.session.organisationCodes || '').split(',').map((c) => c.trim()).filter(Boolean);
  }
  return [];
}

// ============================================================================
// AUTH ENDPOINTS
// ============================================================================

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email en wachtwoord verplicht' });
    }
    
    const user = await withReadConnection(async (client) => {
      const result = await client.query(
        'SELECT * FROM public.users WHERE email = $1 AND active = TRUE AND (banned IS NULL OR banned = FALSE)',
        [email.toLowerCase()]
      );
      return result.rows[0];
    });
    
    if (!user) {
      console.warn(`[AUTH] Mislukte login - onbekend account: ${email} IP: ${req.ip}`);
      return res.status(401).json({ error: 'Onjuiste inloggegevens' });
    }

    const validPassword = await bcrypt.compare(password, user.password_hash);

    if (!validPassword) {
      console.warn(`[AUTH] Mislukte login - verkeerd wachtwoord: ${email} IP: ${req.ip}`);
      return res.status(401).json({ error: 'Onjuiste inloggegevens' });
    }

    // Licentie-check: geen geldige/actieve licentie -> geen toegang.
    const licOk = await accountLicenseActive(user);
    if (!licOk) {
      console.warn(`[AUTH] Login geweigerd - licentie verlopen/inactief: ${email} IP: ${req.ip}`);
      return res.status(403).json({ error: 'Je licentie is verlopen of niet meer actief. Neem contact op met Dynamic Health Consultancy.' });
    }

    console.log(`[AUTH] Ingelogd: ${email} rol=${user.role} IP: ${req.ip}`);

    req.session.userId = user.id;
    req.session.licCheckedAt = Date.now();
    req.session.email = user.email;
    req.session.role = user.role;
    req.session.organisationCodes = user.organisation_codes || null;
    // Functie-rol binnen een praktijk (Eigenaar/Manager/Marketing/Medewerker).
    // null/leeg = volledige toegang (bestaande accounts en niet-praktijk rollen).
    req.session.roleLabel = user.role_label || null;

    // Voor organisatie accounts: gebruik de eerste praktijkcode als standaard
    if (user.role === 'organisation' && user.organisation_codes) {
      const firstCode = user.organisation_codes.split(',').map(c => c.trim()).filter(Boolean)[0];
      req.session.practiceCode = firstCode || null;
    } else {
      req.session.practiceCode = user.practice_code;
    }
    
    // Force session save before responding
    req.session.save((err) => {
      if (err) {
        console.error('Session save error:', err);
        return res.status(500).json({ error: 'Session opslaan mislukt' });
      }
      
      // Update last login + leg de login vast in de historie (voor maand-tellingen)
      withWriteConnection(async (client) => {
        await client.query(
          'UPDATE public.users SET last_login_at = NOW(), last_seen_at = NOW() WHERE id = $1',
          [user.id]
        );
        await client.query('INSERT INTO login_events (user_id) VALUES ($1)', [user.id]);
      }).catch(console.error);
      
      res.json({
        success: true,
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
          practiceCode: user.practice_code
        }
      });
    });
    
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Login mislukt' });
  }
});

// Logout
app.post('/api/auth/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) console.error('Logout error:', err);
    res.clearCookie('dhc.sid');
    res.json({ success: true });
  });
});

// Heartbeat to keep session alive on activity
app.post('/api/auth/heartbeat', requireAuth, (req, res) => {
  // Session middleware with rolling:true will automatically refresh
  req.session.touch(); // Explicitly update lastModified
  // Werk last_seen_at bij (hooguit 1x per minuut, niet-blokkerend)
  withWriteConnection(async (client) => {
    await client.query(
      `UPDATE public.users SET last_seen_at = NOW()
       WHERE id = $1 AND (last_seen_at IS NULL OR last_seen_at < NOW() - INTERVAL '1 minute')`,
      [req.session.userId]
    );
  }).catch(() => {});
  res.json({ success: true, expiresIn: req.session.cookie.maxAge });
});

// Change password (requires current password)
app.post('/api/auth/change-password', requireAuth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Huidige en nieuwe wachtwoord zijn verplicht' });
    }
    
    // Validate new password strength
    if (newPassword.length < 8) {
      return res.status(400).json({ error: 'Wachtwoord moet minimaal 8 tekens zijn' });
    }
    
    const hasUpper = /[A-Z]/.test(newPassword);
    const hasLower = /[a-z]/.test(newPassword);
    const hasNumber = /[0-9]/.test(newPassword);
    
    if (!hasUpper || !hasLower || !hasNumber) {
      return res.status(400).json({ 
        error: 'Wachtwoord moet een hoofdletter, kleine letter en cijfer bevatten' 
      });
    }
    
    // Get user with current password hash
    const user = await withReadConnection(async (client) => {
      const result = await client.query(
        'SELECT id, email, password_hash FROM public.users WHERE id = $1',
        [req.session.userId]
      );
      return result.rows[0];
    });
    
    if (!user) {
      return res.status(404).json({ error: 'Gebruiker niet gevonden' });
    }
    
    // Verify current password
    const isValidPassword = await bcrypt.compare(currentPassword, user.password_hash);
    
    if (!isValidPassword) {
      return res.status(401).json({ error: 'Huidig wachtwoord is onjuist' });
    }
    
    // Hash new password
    const newPasswordHash = await bcrypt.hash(newPassword, 12);
    
    // Update password
    await withWriteConnection(async (client) => {
      await client.query(
        'UPDATE public.users SET password_hash = $1 WHERE id = $2',
        [newPasswordHash, req.session.userId]
      );
    });
    
    console.log(`✅ Password changed for user: ${user.email}`);
    
    res.json({ 
      success: true, 
      message: 'Wachtwoord succesvol gewijzigd' 
    });
    
  } catch (error) {
    console.error('Change password error:', error);
    res.status(500).json({ error: 'Fout bij wijzigen wachtwoord' });
  }
});

// Request password reset (send email with token)
app.post('/api/auth/request-password-reset', async (req, res) => {
  try {
    const { email } = req.body;
    
    if (!email) {
      return res.status(400).json({ error: 'Email is verplicht' });
    }
    
    // Check if user exists
    const user = await withReadConnection(async (client) => {
      const result = await client.query(
        'SELECT id, email FROM public.users WHERE email = $1',
        [email.toLowerCase().trim()]
      );
      return result.rows[0];
    });
    
    // Always return success to prevent email enumeration
    if (!user) {
      console.log(`⚠️ Password reset requested for non-existent email: ${email}`);
      return res.json({ 
        success: true, 
        message: 'Als dit email adres bestaat, hebben we een reset link verstuurd' 
      });
    }
    
    // Generate reset token (valid for 1 hour)
    const resetToken = crypto.randomBytes(32).toString('hex');
    const resetTokenHash = crypto.createHash('sha256').update(resetToken).digest('hex');
    const resetTokenExpiry = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

    // Sla alleen de hash op — plaintext token gaat alleen per email
    await withWriteConnection(async (client) => {
      await client.query(
        'UPDATE public.users SET reset_token = $1, reset_token_expiry = $2 WHERE id = $3',
        [resetTokenHash, resetTokenExpiry, user.id]
      );
    });

    // Send reset email
    const resetUrl = `https://dynamic-health-consultancy.nl/reset-password.html?token=${resetToken}`;
    
    try {
      await sendMailResilient({
        from: `"Dynamic Health Consultancy" <${process.env.SMTP_FROM || 'noreply@dynamic-health-consultancy.nl'}>`,
        to: user.email,
        subject: 'Wachtwoord Reset - Dynamic Health Consultancy',
        html: `
          <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
            <h2 style="color: #333399;">Wachtwoord Reset</h2>
            <p>Je hebt een wachtwoord reset aangevraagd voor je Dynamic Health Consultancy account.</p>
            <p>Click op de knop hieronder om een nieuw wachtwoord in te stellen:</p>
            <div style="text-align: center; margin: 32px 0;">
              <a href="${resetUrl}" 
                 style="background: linear-gradient(135deg, #333399 0%, #3399CC 100%); 
                        color: white; 
                        padding: 14px 32px; 
                        text-decoration: none; 
                        border-radius: 8px; 
                        font-weight: 600;
                        display: inline-block;">
                Reset Wachtwoord
              </a>
            </div>
            <p style="color: #666; font-size: 14px;">Of kopieer deze link naar je browser:</p>
            <p style="color: #06c; font-size: 12px; word-break: break-all;">${resetUrl}</p>
            <hr style="border: none; border-top: 1px solid #ddd; margin: 24px 0;">
            <p style="color: #999; font-size: 12px;">
              Deze link is 1 uur geldig.<br>
              Als je geen wachtwoord reset hebt aangevraagd, kun je deze email negeren.
            </p>
          </div>
        `
      });
      
      console.log(`✅ Password reset email sent to: ${user.email}`);
      
    } catch (emailError) {
      console.error('Failed to send reset email:', emailError);
      return res.status(500).json({ error: 'Fout bij versturen reset email' });
    }
    
    res.json({ 
      success: true, 
      message: 'Reset link verstuurd naar je email' 
    });
    
  } catch (error) {
    console.error('Request password reset error:', error);
    res.status(500).json({ error: 'Fout bij aanvragen reset' });
  }
});

// Reset password with token
app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { token, newPassword } = req.body;
    
    if (!token || !newPassword) {
      return res.status(400).json({ error: 'Token en nieuw wachtwoord zijn verplicht' });
    }
    
    // Validate new password strength
    if (newPassword.length < 8) {
      return res.status(400).json({ error: 'Wachtwoord moet minimaal 8 tekens zijn' });
    }
    
    const hasUpper = /[A-Z]/.test(newPassword);
    const hasLower = /[a-z]/.test(newPassword);
    const hasNumber = /[0-9]/.test(newPassword);
    
    if (!hasUpper || !hasLower || !hasNumber) {
      return res.status(400).json({ 
        error: 'Wachtwoord moet een hoofdletter, kleine letter en cijfer bevatten' 
      });
    }
    
    // Hash de ontvangen token en zoek de hash op in de DB
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const user = await withReadConnection(async (client) => {
      const result = await client.query(
        'SELECT id, email, reset_token_expiry FROM public.users WHERE reset_token = $1',
        [tokenHash]
      );
      return result.rows[0];
    });
    
    if (!user) {
      return res.status(400).json({ error: 'Ongeldige of verlopen reset link' });
    }
    
    // Check if token expired
    if (new Date() > new Date(user.reset_token_expiry)) {
      return res.status(400).json({ error: 'Reset link is verlopen. Vraag een nieuwe aan.' });
    }
    
    // Hash new password
    const newPasswordHash = await bcrypt.hash(newPassword, 12);
    
    // Update password and clear reset token
    await withWriteConnection(async (client) => {
      await client.query(
        'UPDATE public.users SET password_hash = $1, reset_token = NULL, reset_token_expiry = NULL WHERE id = $2',
        [newPasswordHash, user.id]
      );
    });
    
    console.log(`✅ Password reset successful for user: ${user.email}`);
    
    res.json({ 
      success: true, 
      message: 'Wachtwoord succesvol ingesteld' 
    });
    
  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({ error: 'Fout bij instellen wachtwoord' });
  }
});

// Admin: Create new user
// ─────────────────────────────────────────────────────────────────────────────
// LICENTIE HELPERS
// ─────────────────────────────────────────────────────────────────────────────

function formatDateNL(date) {
  return new Date(date).toLocaleDateString('nl-NL', { day: 'numeric', month: 'long', year: 'numeric' });
}

function licenseLabel(type) {
  if (type === '3m') return '3 maanden';
  if (type === '6m') return '6 maanden';
  if (type === '12m') return '12 maanden';
  if (type === '24m') return '24 maanden';
  if (type === 'unlimited') return 'Onbeperkt';
  return type || 'Onbekend';
}

async function sendWelcomeEmail({ email, praktijkNaam, password, licenseType, licenseEndDate, nazorgEnabled }) {
  const eindDatum = licenseType === 'unlimited' ? null : formatDateNL(licenseEndDate);
  const licenseText = licenseType === 'unlimited'
    ? 'Je licentie is onbeperkt geldig.'
    : `Je licentie loopt tot en met ${eindDatum}. Je ontvangt 14 dagen van tevoren een herinnering.`;
  const html = `<!DOCTYPE html><html lang="nl"><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:40px 0;"><tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
<tr><td style="background:#1A1D21;padding:24px 40px;display:flex;align-items:center;gap:12px;">
  <img src="https://dynamic-health-consultancy.nl/images/dynamic-logo-2.png" alt="Dynamic Health Consultancy" style="height:36px;width:auto;display:inline-block;vertical-align:middle;margin-right:12px;">
  <span style="color:white;font-size:14px;font-weight:500;vertical-align:middle;">Dynamic Health Consultancy</span>
</td></tr>
<tr><td style="padding:40px;">
<p style="margin:0 0 24px;font-size:16px;color:#3A3D40;line-height:1.6;">Beste ${praktijkNaam},</p>
<p style="margin:0 0 24px;font-size:16px;color:#3A3D40;line-height:1.6;">Je account voor het Dynamic Health portaal is aangemaakt. Hieronder vind je je inloggegevens.</p>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 28px;"><tr><td style="padding:24px;">
<p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Inloggegevens</p>
<p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Website:</strong> <a href="https://www.dynamic-health-consultancy.nl" style="color:#2BB8A3;text-decoration:none;">www.dynamic-health-consultancy.nl</a></p>
<p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Gebruikersnaam:</strong> ${email}</p>
<p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Tijdelijk wachtwoord:</strong> <span style="font-family:monospace;background:#e8e8ed;padding:2px 8px;border-radius:4px;">${password}</span></p>
</td></tr></table>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 28px;"><tr><td style="padding:24px;">
<p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Licentie</p>
<p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Dashboard:</strong> ${licenseLabel(licenseType)}</p>
${nazorgEnabled ? `<p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Nazorg portaal:</strong> Inbegrepen</p>` : ''}
<p style="margin:8px 0 0;font-size:14px;color:#9090a8;">${licenseText}</p>
</td></tr></table>
<table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 28px;"><tr>
<td align="center">
  <a href="https://www.dynamic-health-consultancy.nl" style="display:inline-block;background:#333399;color:#ffffff;padding:13px 32px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;">Ga naar website</a>
</td>
</tr></table>
<p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">We raden je aan je wachtwoord na de eerste inlog te wijzigen via de accountinstellingen.</p>
<p style="margin:32px 0 0;font-size:15px;color:#3A3D40;line-height:1.6;">Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong></p>
</td></tr>
<tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
<p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Copyright &copy; Dynamic Health Consultancy</p>
</td></tr></table></td></tr></table></body></html>`;
  return sendMailResilient({
    from: `"Dynamic Health Consultancy" <${process.env.SMTP_FROM || 'info@dynamic-health-consultancy.nl'}>`,
    to: email,
    subject: 'Welkom bij Dynamic Health | je account is aangemaakt',
    html,
    text: `Beste ${praktijkNaam},\n\nJe account is aangemaakt.\n\nWebsite: https://www.dynamic-health-consultancy.nl\nGebruikersnaam: ${email}\nTijdelijk wachtwoord: ${password}\n\nMet vriendelijke groet,\nDynamic Health Consultancy`
  });
}

// POST /api/admin/create-user-licensed
app.post('/api/admin/create-user-licensed', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { email, password, role, practiceCode, licenseType, praktijkNaam, nazorgEnabled, nazorgLicenseType, calculatorEnabled, organisationCodes, orgLicenseType, roleLabel } = req.body;
    if (!email || !password || !role) return res.status(400).json({ error: 'Email, wachtwoord en rol zijn verplicht' });
    if (!['admin', 'practice', 'organisation'].includes(role)) return res.status(400).json({ error: 'Ongeldige rol' });
    const VALID_ROLE_LABELS = ['Eigenaar', 'Manager', 'Marketing', 'Medewerker'];
    // Functie-rol alleen voor praktijk-accounts; standaard Eigenaar.
    const finalRoleLabel = role === 'practice'
      ? (VALID_ROLE_LABELS.includes(roleLabel) ? roleLabel : 'Eigenaar')
      : null;
    if (role === 'practice' && !practiceCode) return res.status(400).json({ error: 'Praktijkcode is verplicht' });
    if (role === 'organisation' && !req.body.organisationCodes) return res.status(400).json({ error: 'Minimaal 1 locatie is verplicht' });
    if (password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      return res.status(400).json({ error: 'Wachtwoord voldoet niet aan de eisen' });
    }
    const existing = await withReadConnection(async (client) => {
      const r = await client.query('SELECT id FROM public.users WHERE email = $1', [email.toLowerCase().trim()]);
      return r.rows[0];
    });
    if (existing) return res.status(400).json({ error: 'Dit e-mailadres bestaat al' });
    const passwordHash = await bcrypt.hash(password, 12);
    let licenseStart = null, licenseEnd = null, finalLicenseType = null;
    if (role === 'practice') {
      finalLicenseType = licenseType || '12m';
      licenseStart = new Date();
      if (finalLicenseType !== 'unlimited') {
        licenseEnd = new Date();
        licenseEnd.setMonth(licenseEnd.getMonth() + maandenVoorLicentie(finalLicenseType));
      }
    }
    const newUser = await withWriteConnection(async (client) => {
      const r = await client.query(
        `INSERT INTO public.users (email, password_hash, role, role_label, practice_code, organisation_codes, org_license_type, org_license_end_date, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW()) RETURNING id, email, role, role_label, practice_code, organisation_codes`,
        [
          email.toLowerCase().trim(), passwordHash, role, finalRoleLabel,
          role === 'practice' ? practiceCode.toUpperCase().trim() : null,
          role === 'organisation' ? (organisationCodes || null) : null,
          role === 'organisation' ? (orgLicenseType || '12m') : null,
          role === 'organisation' && orgLicenseType && orgLicenseType !== 'unlimited'
            ? new Date(new Date().setMonth(new Date().getMonth() + maandenVoorLicentie(orgLicenseType)))
            : null
        ]
      );
      return r.rows[0];
    });
    if (role === 'practice' && practiceCode) {
      let nazorgEnd = null, finalNazorgType = null;
      if (nazorgEnabled && nazorgLicenseType) {
        finalNazorgType = nazorgLicenseType;
        if (finalNazorgType !== 'unlimited') {
          nazorgEnd = new Date();
          nazorgEnd.setMonth(nazorgEnd.getMonth() + (finalNazorgType === '12m' ? 12 : 24));
        }
      }
      await withWriteConnection(async (client) => {
        await client.query(
          `UPDATE public.praktijken SET license_type=$1, license_start_date=$2, license_end_date=$3, expiry_warning_sent=FALSE,
           nazorg_enabled=$4, nazorg_license_type=$5, nazorg_license_end_date=$6 WHERE code=$7`,
          [finalLicenseType, licenseStart, licenseEnd, !!nazorgEnabled, finalNazorgType, nazorgEnd, practiceCode.toUpperCase().trim()]
        );
      });
    }
    try {
      if (role === 'organisation') {
        // Organisatie welkomstmail met gekoppelde locaties
        const locatieLijst = (organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
        const locatieHtml = locatieLijst.map(c => `<li style="font-size:15px;color:#3A3D40;padding:4px 0;">${c}</li>`).join('');
        await sendMailResilient({
          from: `"Dynamic Health Consultancy" <${process.env.SMTP_FROM || 'info@dynamic-health-consultancy.nl'}>`,
          to: email,
          subject: 'Welkom bij Dynamic Health | je organisatie account is aangemaakt',
          html: `<!DOCTYPE html><html lang="nl"><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:40px 0;"><tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
<tr><td style="background:#1A1D21;padding:24px 40px;"><span style="color:white;font-size:15px;font-weight:600;">Dynamic Health Consultancy</span></td></tr>
<tr><td style="padding:40px;">
<p style="margin:0 0 24px;font-size:16px;color:#3A3D40;line-height:1.6;">Beste,</p>
<p style="margin:0 0 24px;font-size:16px;color:#3A3D40;line-height:1.6;">Je organisatie account voor het Dynamic Health dashboard is aangemaakt.</p>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 28px;"><tr><td style="padding:24px;">
<p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Inloggegevens</p>
<p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Dashboard:</strong> <a href="https://dynamic-health-consultancy.nl" style="color:#2BB8A3;text-decoration:none;">dynamic-health-consultancy.nl</a></p>
<p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Gebruikersnaam:</strong> ${email}</p>
<p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Tijdelijk wachtwoord:</strong> <span style="font-family:monospace;background:#e8e8ed;padding:2px 8px;border-radius:4px;">${password}</span></p>
</td></tr></table>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 28px;"><tr><td style="padding:24px;">
<p style="margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:0.5px;text-transform:uppercase;color:#9090a8;">Gekoppelde locaties</p>
<ul style="margin:0;padding-left:20px;">${locatieHtml}</ul>
</td></tr></table>
<p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">Via het dashboard kun je alle gekoppelde locaties bekijken en vergelijken.</p>
<p style="margin:32px 0 0;font-size:15px;color:#3A3D40;line-height:1.6;">Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong></p>
</td></tr>
<tr><td style="background:#f4f4f6;padding:20px 40px;border-top:1px solid #e4e4e8;">
<p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
</td></tr></table></td></tr></table></body></html>`
        });
      } else {
        await sendWelcomeEmail({ email, praktijkNaam: praktijkNaam || practiceCode || email, password, licenseType: finalLicenseType || 'unlimited', licenseEndDate: licenseEnd, nazorgEnabled: !!nazorgEnabled });
      }
    } catch (mailErr) { console.warn('Welkomstmail mislukt:', mailErr.message); }
    res.json({ success: true, user: { id: newUser.id, email: newUser.email, role: newUser.role, practice_code: newUser.practice_code, organisation_codes: newUser.organisation_codes }, license: { type: finalLicenseType || orgLicenseType, start: licenseStart, end: licenseEnd } });

    // Update licenties array voor portaal toegang
    const licentiesArr = [];
    if (role === 'practice' || role === 'organisation') {
      licentiesArr.push('dashboard');
      if (nazorgEnabled) licentiesArr.push('nazorg');
      if (calculatorEnabled) licentiesArr.push('calculator');
    }
    if (licentiesArr.length > 0) {
      await withWriteConnection(async (client) => {
        await client.query('UPDATE public.users SET licenties = $1 WHERE id = $2', [licentiesArr, newUser.id]);
      }).catch(e => console.warn('Licenties array update mislukt:', e.message));
    }
  } catch (error) { console.error('Create user licensed error:', error); res.status(500).json({ error: 'Fout bij aanmaken gebruiker' }); }
});

// Keep old endpoint for backward compat
app.post('/api/admin/create-user', requireAuth, requireCreateUserAccess, async (req, res) => {
  if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
  req.body.licenseType = req.body.licenseType || '12m';
  req.body.nazorgEnabled = false;
  // Forward to licensed endpoint logic inline
  const { email, password, role, practiceCode } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email en wachtwoord verplicht' });
  const passwordHash = await bcrypt.hash(password, 12);
  try {
    const r = await withWriteConnection(async (client) => {
      return (await client.query(`INSERT INTO public.users (email, password_hash, role, practice_code, created_at) VALUES ($1,$2,$3,$4,NOW()) RETURNING id,email,role,practice_code`,
        [email.toLowerCase().trim(), passwordHash, role, role==='practice'?practiceCode?.toUpperCase().trim():null])).rows[0];
    });
    res.json({ success: true, user: r });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET /api/admin/users
app.get('/api/admin/users', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { search } = req.query;
    const users = await withReadConnection(async (client) => {
      let q = `SELECT u.id, u.email, u.role, u.role_label, u.practice_code, u.created_at, u.last_login_at, u.last_seen_at, u.banned, u.organisation_codes, u.org_license_type, u.org_license_end_date, u.licenties,
               EXISTS (SELECT 1 FROM session s WHERE s.sess->>'userId' = u.id::text AND s.expire > NOW()) AS online,
               p.naam as praktijk_naam, p.license_type, p.license_start_date,
               p.license_end_date, p.actief as license_active,
               p.nazorg_enabled, p.nazorg_license_type, p.nazorg_license_end_date,
               p.contact_naam, p.contact_telefoon, p.locatie
        FROM public.users u LEFT JOIN public.praktijken p ON u.practice_code = p.code
        WHERE u.id != $1`;
      const params = [req.session.userId];
      if (search) { params.push(`%${search}%`); q += ` AND (u.email ILIKE $${params.length} OR u.practice_code ILIKE $${params.length} OR p.naam ILIKE $${params.length})`; }
      q += ' ORDER BY u.role ASC, u.created_at DESC';
      const rows = (await client.query(q, params)).rows;
      // Logins deze maand er los bij ophalen en mergen. Fout-tolerant: als de
      // login_events-tabel nog niet bestaat, blijft de gebruikerslijst gewoon werken.
      try {
        const counts = (await client.query(
          `SELECT user_id, COUNT(*)::int AS n FROM login_events
            WHERE ingelogd_op >= date_trunc('month', NOW()) GROUP BY user_id`
        )).rows;
        const map = Object.fromEntries(counts.map(c => [String(c.user_id), c.n]));
        rows.forEach(u => { u.logins_deze_maand = map[String(u.id)] || 0; });
      } catch (e) {
        rows.forEach(u => { u.logins_deze_maand = 0; });
      }
      // Toegang tot create-user (migratie 029). Zonder kolom: niemand behalve de superadmin.
      try {
        const acc = (await client.query("SELECT id FROM public.users WHERE role='admin' AND create_user_access=TRUE")).rows;
        const set = new Set(acc.map(a => String(a.id)));
        rows.forEach(u => { u.create_user_access = set.has(String(u.id)); });
      } catch (e) {
        rows.forEach(u => { u.create_user_access = false; });
      }
      return rows;
    });
    res.json({ success: true, users });
  } catch (error) { console.error('Get users error:', error); res.status(500).json({ error: 'Fout bij ophalen gebruikers' }); }
});

// GET /api/admin/login-report — inloggedrag per gebruiker, per maand (admin-only)
app.get('/api/admin/login-report', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    // Kolommen: de laatste 12 maanden, nieuwste eerst (YYYY-MM).
    const nu = new Date();
    const maanden = [];
    for (let i = 0; i < 12; i++) {
      const d = new Date(nu.getFullYear(), nu.getMonth() - i, 1);
      maanden.push(d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'));
    }
    const data = await withReadConnection(async (client) => {
      const users = (await client.query(
        `SELECT u.id, u.email, u.role, u.role_label, u.practice_code, p.naam AS praktijk_naam,
                u.last_login_at, u.last_seen_at
           FROM public.users u LEFT JOIN public.praktijken p ON p.code = u.practice_code
          WHERE u.id != $1 ORDER BY u.email ASC`, [req.session.userId])).rows;
      const perMaand = (await client.query(
        `SELECT user_id, to_char(date_trunc('month', ingelogd_op), 'YYYY-MM') AS maand, COUNT(*)::int AS n
           FROM login_events
          WHERE ingelogd_op >= date_trunc('month', NOW()) - INTERVAL '11 months'
          GROUP BY user_id, to_char(date_trunc('month', ingelogd_op), 'YYYY-MM')`)).rows;
      const totalen = (await client.query(
        `SELECT user_id, COUNT(*)::int AS n FROM login_events GROUP BY user_id`)).rows;
      return { users, perMaand, totalen };
    });
    const totaalMap = Object.fromEntries(data.totalen.map(r => [String(r.user_id), r.n]));
    const maandMap = {};
    data.perMaand.forEach(r => {
      const k = String(r.user_id);
      (maandMap[k] = maandMap[k] || {})[r.maand] = r.n;
    });
    const rapport = data.users.map(u => ({
      ...u,
      totaal: totaalMap[String(u.id)] || 0,
      maanden: maandMap[String(u.id)] || {}
    }));
    res.json({ success: true, maanden, rapport });
  } catch (error) { console.error('Login-report error:', error); res.status(500).json({ error: 'Login-report: ' + error.message }); }
});

// PATCH /api/admin/users/:id
app.patch('/api/admin/users/:id', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { id } = req.params;
    const { banned, licenseType, action, role_label } = req.body;
    if (typeof banned === 'boolean') {
      await withWriteConnection(async (client) => { await client.query('UPDATE public.users SET banned=$1 WHERE id=$2', [banned, id]); });
    }
    if (role_label !== undefined) {
      const VALID = ['Eigenaar', 'Manager', 'Marketing', 'Medewerker'];
      if (role_label !== null && !VALID.includes(role_label)) return res.status(400).json({ error: 'Ongeldige functie-rol' });
      await withWriteConnection(async (client) => { await client.query('UPDATE public.users SET role_label=$1 WHERE id=$2', [role_label, id]); });
    }
    if (licenseType || action) {
      const user = await withReadConnection(async (client) => { const r = await client.query('SELECT practice_code FROM public.users WHERE id=$1', [id]); return r.rows[0]; });
      if (user?.practice_code) {
        if (action === 'reactivate') {
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET actief=TRUE, expiry_warning_sent=FALSE WHERE code=$1`, [user.practice_code]); });
        } else if (action === 'stop') {
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET actief=FALSE WHERE code=$1`, [user.practice_code]); });
        } else if (licenseType === 'unlimited') {
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET license_type='unlimited', license_end_date=NULL, actief=TRUE, expiry_warning_sent=FALSE WHERE code=$1`, [user.practice_code]); });
        } else if (action === 'extend_12m' || action === 'extend_24m') {
          const newType = action === 'extend_12m' ? '12m' : '24m';
          const licenseEnd = new Date(); licenseEnd.setMonth(licenseEnd.getMonth() + (action === 'extend_12m' ? 12 : 24));
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET license_type=$1, license_end_date=$2, license_start_date=NOW(), actief=TRUE, expiry_warning_sent=FALSE WHERE code=$3`, [newType, licenseEnd, user.practice_code]); });
        } else if (action === 'nazorg_enable') {
          const nEnd = new Date(); nEnd.setMonth(nEnd.getMonth() + 12);
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET nazorg_enabled=TRUE, nazorg_license_type='12m', nazorg_license_end_date=$1 WHERE code=$2`, [nEnd, user.practice_code]); });
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.users SET licenties = array_append(licenties, 'nazorg') WHERE id=$1 AND NOT 'nazorg' = ANY(licenties)`, [id]); });
        } else if (action === 'nazorg_enable_24m') {
          const nEnd = new Date(); nEnd.setMonth(nEnd.getMonth() + 24);
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET nazorg_enabled=TRUE, nazorg_license_type='24m', nazorg_license_end_date=$1 WHERE code=$2`, [nEnd, user.practice_code]); });
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.users SET licenties = array_append(licenties, 'nazorg') WHERE id=$1 AND NOT 'nazorg' = ANY(licenties)`, [id]); });
        } else if (action === 'nazorg_unlimited') {
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET nazorg_enabled=TRUE, nazorg_license_type='unlimited', nazorg_license_end_date=NULL WHERE code=$1`, [user.practice_code]); });
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.users SET licenties = array_append(licenties, 'nazorg') WHERE id=$1 AND NOT 'nazorg' = ANY(licenties)`, [id]); });
        } else if (action === 'nazorg_disable') {
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.praktijken SET nazorg_enabled=FALSE WHERE code=$1`, [user.practice_code]); });
          await withWriteConnection(async (c) => { await c.query(`UPDATE public.users SET licenties = array_remove(licenties, 'nazorg') WHERE id=$1`, [id]); });
        }
      }
    }
    res.json({ success: true });
  } catch (error) { console.error('Update user error:', error); res.status(500).json({ error: 'Fout bij bijwerken gebruiker' }); }
});

// DELETE /api/admin/users/:id
app.delete('/api/admin/users/:id', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    await withWriteConnection(async (client) => { await client.query("DELETE FROM public.users WHERE id=$1 AND role!='admin'", [req.params.id]); });
    res.json({ success: true });
  } catch (error) { console.error('Delete user error:', error); res.status(500).json({ error: 'Fout bij verwijderen gebruiker' }); }
});

// PATCH /api/admin/users/:id/create-user-access: alleen de superadmin
app.patch('/api/admin/users/:id/create-user-access', requireAuth, async (req, res) => {
  try {
    if (!isSuperadmin(req)) return res.status(403).json({ error: 'Alleen de superadmin' });
    const enabled = req.body && req.body.enabled === true;
    const out = await withWriteConnection(async (c) => {
      const u = (await c.query('SELECT id, email, role FROM public.users WHERE id=$1', [req.params.id])).rows[0];
      if (!u) return { code: 404, error: 'Gebruiker niet gevonden' };
      if (u.role !== 'admin') return { code: 400, error: 'Alleen admins kunnen toegang tot create-user krijgen' };
      if (String(u.email || '').toLowerCase() === SUPERADMIN_EMAIL) return { code: 400, error: 'De superadmin heeft altijd toegang' };
      try { await c.query('UPDATE public.users SET create_user_access=$1 WHERE id=$2', [enabled, u.id]); }
      catch (e) { if (e && e.code === '42703') return { code: 503, error: 'Draai eerst migratie 029 in Neon' }; throw e; }
      return { ok: true };
    });
    if (out.error) return res.status(out.code).json({ error: out.error });
    res.json({ success: true, enabled });
  } catch (error) { console.error('create-user-access error:', error); res.status(500).json({ error: 'Opslaan mislukt' }); }
});

// PATCH /api/admin/users/:id/calculator — toggle calculator licentie
app.patch('/api/admin/users/:id/calculator', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { calculator } = req.body;
    const userId = req.params.id;
    await withWriteConnection(async (client) => {
      if (calculator) {
        await client.query(
          `UPDATE public.users SET licenties = array_append(licenties, 'calculator') WHERE id=$1 AND NOT 'calculator' = ANY(licenties)`,
          [userId]
        );
      } else {
        await client.query(
          `UPDATE public.users SET licenties = array_remove(licenties, 'calculator') WHERE id=$1`,
          [userId]
        );
      }
    });
    res.json({ success: true });
  } catch (error) { console.error('Calculator toggle error:', error); res.status(500).json({ error: 'Fout bij aanpassen calculator licentie' }); }
});

// GET /api/prognose/:practiceCode
app.get('/api/prognose/:practiceCode', requireAuth, async (req, res) => {
  try {
    const { practiceCode } = req.params;
    const role = req.session.role;
    if (role !== 'admin') {
      const allowed = role === 'practice' ? req.session.practiceCode :
        (req.session.organisationCodes || '').split(',').map(c => c.trim());
      const ok = role === 'practice' ? allowed === practiceCode : allowed.includes(practiceCode);
      if (!ok) return res.status(403).json({ error: 'Geen toegang' });
    }
    const rows = await withReadConnection(async (client) => {
      return (await client.query(
        `SELECT jaar, maand, doel_leden FROM prognose WHERE praktijk_code = $1 ORDER BY jaar, maand`,
        [practiceCode]
      )).rows;
    });
    res.json({ success: true, data: rows });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/admin/praktijken — lijst voor prognose tool
app.get('/api/admin/praktijken', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const rows = await withReadConnection(async (client) => {
      return (await client.query(
        `SELECT code, naam FROM praktijken WHERE actief = TRUE ORDER BY naam`
      )).rows;
    });
    res.json({ success: true, praktijken: rows });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// POST /api/prognose — opslaan of updaten van een prognose regel
app.post('/api/prognose', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { praktijk_code, jaar, maand, doel_leden } = req.body;
    if (!praktijk_code || !jaar || !maand || doel_leden === undefined) {
      return res.status(400).json({ error: 'Ontbrekende velden' });
    }
    await withWriteConnection(async (client) => {
      await client.query(
        `INSERT INTO prognose (praktijk_code, jaar, maand, doel_leden)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (praktijk_code, jaar, maand) DO UPDATE SET doel_leden = EXCLUDED.doel_leden`,
        [praktijk_code, jaar, maand, doel_leden]
      );
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/praktijk-leden/:code — ledenaantal per maand ophalen
app.get('/api/praktijk-leden/:code', requireAuth, async (req, res) => {
  try {
    const code = req.params.code;
    const role = req.session.role;
    if (role !== 'admin') {
      const allowed = role === 'practice' ? req.session.practiceCode :
        (req.session.organisationCodes || '').split(',').map(c => c.trim());
      const ok = role === 'practice' ? allowed === code : allowed.includes(code);
      if (!ok) return res.status(403).json({ error: 'Geen toegang' });
    }
    const rows = await withReadConnection(async (client) => {
      return (await client.query(
        'SELECT jaar, maand, leden FROM leden_historie WHERE praktijk_code = $1 ORDER BY jaar, maand',
        [code]
      )).rows;
    });
    res.json({ success: true, historie: rows });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// POST /api/praktijk-leden/:code — sla ledenaantal op per maand
app.post('/api/praktijk-leden/:code', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { jaar, maand, leden } = req.body;
    if (!jaar || !maand || leden === undefined) return res.status(400).json({ error: 'Ontbrekende velden' });
    await withWriteConnection(async (client) => {
      await client.query(
        `INSERT INTO leden_historie (praktijk_code, jaar, maand, leden)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (praktijk_code, jaar, maand) DO UPDATE SET leden = EXCLUDED.leden`,
        [req.params.code, jaar, maand, leden]
      );
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// POST /api/prognose/verwijder
app.post('/api/prognose/verwijder', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { praktijk_code, jaar, maand } = req.body;
    await withWriteConnection(async (client) => {
      await client.query('DELETE FROM prognose WHERE praktijk_code=$1 AND jaar=$2::int AND maand=$3::int', [praktijk_code, jaar, maand]);
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// POST /api/praktijk-leden/verwijder
app.post('/api/praktijk-leden/verwijder', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { praktijk_code, jaar, maand } = req.body;
    await withWriteConnection(async (client) => {
      await client.query('DELETE FROM leden_historie WHERE praktijk_code=$1 AND jaar=$2::int AND maand=$3::int', [praktijk_code, jaar, maand]);
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/auth/nazorg-check - Check of user nazorg licentie heeft
app.get('/api/auth/nazorg-check', requireAuth, async (req, res) => {
  try {
    if (req.session.role === 'admin') return res.json({ allowed: true });
    const praktijk = await withReadConnection(async (client) => {
      const r = await client.query(`SELECT nazorg_enabled, nazorg_license_end_date FROM public.praktijken WHERE code=$1`, [req.session.practiceCode]);
      return r.rows[0];
    });
    if (!praktijk?.nazorg_enabled) return res.json({ allowed: false, reason: 'Geen nazorg licentie' });
    if (praktijk.nazorg_license_end_date && new Date(praktijk.nazorg_license_end_date) < new Date()) {
      return res.json({ allowed: false, reason: 'Nazorg licentie verlopen' });
    }
    res.json({ allowed: true });
  } catch (e) { res.status(500).json({ allowed: false }); }
});

// Get current user
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const user = await withReadConnection(async (client) => {
      const result = await client.query(
        'SELECT id, email, role, role_label, practice_code, organisation_codes, licenties FROM public.users WHERE id = $1',
        [req.session.userId]
      );
      return result.rows[0];
    });

    if (!user) {
      return res.status(404).json({ error: 'Gebruiker niet gevonden' });
    }

    res.json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        role_label: user.role_label || null,
        practice_code: user.practice_code,
        organisation_codes: user.organisation_codes || null,
        licenties: user.licenties || [],
        is_superadmin: isSuperadmin(req),
        create_user_access: await hasCreateUserAccess(req)
      }
    });
  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({ error: 'Fout bij ophalen gebruiker' });
  }
});

// GET /api/mijn-profiel
app.get('/api/mijn-profiel', requireAuth, async (req, res) => {
  try {
    const data = await withReadConnection(async (client) => {
      const r = await client.query(`
        SELECT u.id, u.email, u.role, u.practice_code, u.created_at, u.role_label,
               u.organisation_codes,
               p.naam as praktijk_naam, p.locatie,
               p.license_type, p.license_start_date, p.license_end_date, p.actief as license_active,
               p.nazorg_enabled, p.nazorg_license_type, p.nazorg_license_end_date,
               p.contact_naam, p.contact_telefoon
        FROM public.users u
        LEFT JOIN public.praktijken p ON COALESCE(
          u.practice_code,
          CASE WHEN u.role = 'organisation' 
            THEN TRIM(SPLIT_PART(u.organisation_codes, ',', 1))
            ELSE NULL 
          END
        ) = p.code
        WHERE u.id = $1
      `, [req.session.userId]);
      return r.rows[0];
    });
    if (!data) return res.status(404).json({ error: 'Gebruiker niet gevonden' });
    res.json({ success: true, profiel: data });
  } catch (err) {
    console.error('Mijn profiel error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/mijn-profiel — profiel opslaan
app.post('/api/mijn-profiel', requireAuth, async (req, res) => {
  try {
    const { contact_naam, locatie } = req.body;
    // LET OP: role_label kan NIET via dit endpoint gewijzigd worden.
    // Een gebruiker mag zijn eigen functie-rol niet ophogen — dat gaat alleen
    // via de admin (create-user) of de eigenaar (/api/praktijk-team).
    await withWriteConnection(async (client) => {
      // Update praktijk gegevens
      if (req.session.practiceCode) {
        await client.query(
          `UPDATE public.praktijken SET contact_naam=$1, locatie=$2 WHERE code=$3`,
          [contact_naam || null, locatie || null, req.session.practiceCode]
        );
      }
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Profiel opslaan error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ============================================
// TEAMBEHEER VOOR DE EIGENAAR
// ============================================
// Een eigenaar (of manager) van een praktijk kan de aan zijn praktijk gekoppelde
// accounts inzien, hun functie-rol wijzigen en accounts verwijderen.
// Een eigenaar kan GEEN accounts aanmaken (dat doet uitsluitend de admin).

// Alleen Eigenaar/Manager van een praktijk mogen team beheren.
async function requireTeamManager(req, res) {
  if (req.session.role !== 'practice' || !req.session.practiceCode) {
    res.status(403).json({ error: 'Alleen praktijk-accounts kunnen teamleden beheren' });
    return false;
  }
  // null role_label = oorspronkelijk eigenaar-account → toegestaan.
  const rl = req.session.roleLabel || 'Eigenaar';
  if (rl !== 'Eigenaar' && rl !== 'Manager') {
    res.status(403).json({ error: 'Alleen een eigenaar of manager kan teamleden beheren' });
    return false;
  }
  return true;
}

// Bepaalt welke praktijkcodes deze gebruiker mag beheren (team/rechten).
// - practice Eigenaar/Manager -> alleen de eigen praktijkcode
// - organisation -> alle gekoppelde locaties (de organisatie is eigenaar)
// Schrijft zelf een 403 en geeft null terug bij geen toegang.
function getTeamManagerCodes(req, res) {
  const role = req.session.role;
  if (role === 'organisation') {
    const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
    if (!codes.length) { res.status(403).json({ error: 'Geen locaties gekoppeld' }); return null; }
    return codes;
  }
  if (role === 'practice' && req.session.practiceCode) {
    const rl = req.session.roleLabel || 'Eigenaar';
    if (rl !== 'Eigenaar' && rl !== 'Manager') {
      res.status(403).json({ error: 'Alleen een eigenaar of manager kan teamleden beheren' });
      return null;
    }
    return [req.session.practiceCode];
  }
  res.status(403).json({ error: 'Geen toegang' });
  return null;
}

// GET /api/praktijk-team — alle accounts gekoppeld aan de eigen praktijk
app.get('/api/praktijk-team', requireAuth, async (req, res) => {
  try {
    if (!await requireTeamManager(req, res)) return;
    const team = await withReadConnection(async (client) => {
      const r = await client.query(
        `SELECT id, email, role_label, created_at, last_login_at, banned
         FROM public.users
         WHERE role = 'practice' AND practice_code = $1
         ORDER BY created_at ASC`,
        [req.session.practiceCode]
      );
      return r.rows;
    });
    res.json({ success: true, team, currentUserId: req.session.userId });
  } catch (err) {
    console.error('Praktijk-team ophalen error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// PATCH /api/praktijk-team/:id/rol — functie-rol van een teamlid wijzigen
app.patch('/api/praktijk-team/:id/rol', requireAuth, async (req, res) => {
  try {
    const codes = getTeamManagerCodes(req, res);
    if (!codes) return;
    const { id } = req.params;
    const { role_label } = req.body;
    const VALID = ['Eigenaar', 'Manager', 'Marketing', 'Medewerker'];
    if (!VALID.includes(role_label)) return res.status(400).json({ error: 'Ongeldige functie-rol' });
    if (String(id) === String(req.session.userId)) {
      return res.status(400).json({ error: 'Je kunt je eigen rol niet wijzigen' });
    }
    // Bevestig dat het teamlid bij een van de toegestane locaties hoort.
    const target = await withReadConnection(async (client) => {
      const r = await client.query(
        `SELECT id FROM public.users WHERE id = $1 AND role = 'practice' AND practice_code = ANY($2)`,
        [id, codes]
      );
      return r.rows[0];
    });
    if (!target) return res.status(404).json({ error: 'Teamlid niet gevonden' });
    await withWriteConnection(async (client) => {
      await client.query('UPDATE public.users SET role_label=$1 WHERE id=$2', [role_label, id]);
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Teamlid rol wijzigen error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/praktijk-team/:id — een teamlid verwijderen
app.delete('/api/praktijk-team/:id', requireAuth, async (req, res) => {
  try {
    if (!await requireTeamManager(req, res)) return;
    const { id } = req.params;
    if (String(id) === String(req.session.userId)) {
      return res.status(400).json({ error: 'Je kunt je eigen account niet verwijderen' });
    }
    const target = await withReadConnection(async (client) => {
      const r = await client.query(
        `SELECT id FROM public.users WHERE id = $1 AND role = 'practice' AND practice_code = $2`,
        [id, req.session.practiceCode]
      );
      return r.rows[0];
    });
    if (!target) return res.status(404).json({ error: 'Teamlid niet gevonden' });
    await withWriteConnection(async (client) => {
      await client.query("DELETE FROM public.users WHERE id=$1 AND practice_code=$2 AND role='practice'", [id, req.session.practiceCode]);
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Teamlid verwijderen error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// GET /api/organisatie-team — accounts per gekoppelde locatie (alleen organisatie-accounts)
app.get('/api/organisatie-team', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'organisation') {
      return res.status(403).json({ error: 'Alleen organisatie-accounts' });
    }
    const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
    if (!codes.length) return res.json({ success: true, locaties: [], currentUserId: req.session.userId });

    const { praktijken, users } = await withReadConnection(async (client) => {
      const praktijken = (await client.query(
        `SELECT code, naam FROM public.praktijken WHERE code = ANY($1)`, [codes]
      )).rows;
      const users = (await client.query(
        `SELECT id, email, role_label, practice_code, last_login_at, banned
         FROM public.users
         WHERE role = 'practice' AND practice_code = ANY($1)
         ORDER BY created_at ASC`, [codes]
      )).rows;
      return { praktijken, users };
    });

    const naamMap = {};
    praktijken.forEach(p => { naamMap[p.code] = p.naam; });
    // Volgorde van de gekoppelde codes aanhouden.
    const locaties = codes.map(code => ({
      code,
      naam: naamMap[code] || code,
      accounts: users.filter(u => u.practice_code === code)
    }));

    res.json({ success: true, locaties, currentUserId: req.session.userId });
  } catch (err) {
    console.error('Organisatie-team ophalen error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/licentie-aanvraag
app.post('/api/licentie-aanvraag', requireAuth, async (req, res) => {
  try {
    const { licentie_type, bericht } = req.body;
    if (!licentie_type) return res.status(400).json({ error: 'Licentie type vereist' });

    const user = await withReadConnection(async (client) => {
      const r = await client.query(`
        SELECT u.email, u.practice_code, p.naam as praktijk_naam
        FROM public.users u LEFT JOIN public.praktijken p ON u.practice_code = p.code
        WHERE u.id = $1
      `, [req.session.userId]);
      return r.rows[0];
    });

    const licNamen = { dashboard: 'Dashboard licentie', nazorg: 'Nazorg portaal licentie', calculator: 'Calculator licentie' };
    const licNaam = licNamen[licentie_type] || licentie_type;

    await sendMailResilient({
      from: `"Dynamic Health Consultancy" <${SMTP.from}>`,
      to: 'lars@dynamic-health-consultancy.nl',
      cc: 'stephanie@dynamic-health-consultancy.nl',
      replyTo: user.email,
      subject: `Licentie aanvraag: ${licNaam} - ${user.praktijk_naam || user.practice_code}`,
      html: `<div style="font-family:system-ui,sans-serif;max-width:600px;margin:0 auto;background:#f3f4f6;padding:20px;">
        <div style="background:#111827;padding:18px 24px;border-radius:12px 12px 0 0;"><span style="color:#fff;font-size:17px;font-weight:700;">Dynamic Health Consultancy</span></div>
        <div style="background:#fff;padding:28px;border-radius:0 0 12px 12px;">
          <h2 style="color:#111827;margin:0 0 16px;">Nieuwe licentie aanvraag</h2>
          <table style="width:100%;font-size:14px;border-collapse:collapse;">
            <tr><td style="color:#6b7280;padding:6px 0;width:160px;">Praktijk</td><td style="color:#111827;font-weight:600;">${user.praktijk_naam || 'Onbekend'}</td></tr>
            <tr><td style="color:#6b7280;padding:6px 0;">Praktijkcode</td><td style="color:#111827;font-weight:600;">${user.practice_code || '—'}</td></tr>
            <tr><td style="color:#6b7280;padding:6px 0;">E-mail</td><td style="color:#111827;font-weight:600;">${user.email}</td></tr>
            <tr><td style="color:#6b7280;padding:6px 0;">Aangevraagde licentie</td><td style="color:#111827;font-weight:600;">${licNaam}</td></tr>
            ${bericht ? `<tr><td style="color:#6b7280;padding:6px 0;">Bericht</td><td style="color:#111827;">${bericht}</td></tr>` : ''}
          </table>
        </div>
      </div>`
    });

    res.json({ success: true, bericht: `Aanvraag voor ${licNaam} verstuurd.` });
  } catch (err) {
    console.error('Licentie aanvraag error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ============================================
// FUNCTIE-ROL TOEGANGSCONTROLE
// ============================================
// Blokkeert een request als de functie-rol (role_label) in de lijst staat.
// null/leeg role_label = volledige toegang (bestaande accounts, admin, organisatie).
function blockRoles(...blocked) {
  return (req, res, next) => {
    const rl = req.session?.roleLabel || null;
    if (rl && blocked.includes(rl)) {
      return res.status(403).json({ error: 'Geen toegang met je huidige rol' });
    }
    next();
  };
}

// ============================================
// META MARKETING API ENDPOINTS
// ============================================

// Get Meta summary for practice
app.get('/api/meta/summary/:practiceCode', requireAuth, blockRoles('Medewerker'), async (req, res) => {
  try {
    const { practiceCode } = req.params;
    const { dateFrom, dateTo } = req.query;

    // Auth check
    if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
    if (req.session.role === 'practice' && req.session.practiceCode !== practiceCode) {
      return res.status(403).json({ error: 'Unauthorized' });
    }
    if (req.session.role === 'organisation') {
      const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
      if (!codes.includes(practiceCode)) return res.status(403).json({ error: 'Geen toegang' });
    }

    // Check if Meta enabled for this practice
    const isEnabled = await metaService.isMetaEnabled(practiceCode);
    
    if (!isEnabled) {
      return res.json({
        total_campaigns: 0,
        total_impressions: 0,
        total_clicks: 0,
        total_spend: 0,
        total_conversions: 0,
        avg_cost_per_lead: 0,
        avg_ctr: 0,
        avg_cpc: 0,
        meta_enabled: false
      });
    }

    const summary = await metaService.getSummary(practiceCode, dateFrom, dateTo);
    res.json({ ...summary, meta_enabled: true });

  } catch (error) {
    console.error('Meta summary error:', error);
    res.status(500).json({ 
      error: error.message,
      meta_enabled: false
    });
  }
});

// Get campaign performance for practice
app.get('/api/meta/campaigns/:practiceCode', requireAuth, blockRoles('Medewerker'), async (req, res) => {
  try {
    const { practiceCode } = req.params;
    const { dateFrom, dateTo } = req.query;

    // Auth check
    if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
    if (req.session.role === 'practice' && req.session.practiceCode !== practiceCode) {
      return res.status(403).json({ error: 'Unauthorized' });
    }
    if (req.session.role === 'organisation') {
      const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
      if (!codes.includes(practiceCode)) return res.status(403).json({ error: 'Geen toegang' });
    }

    const campaigns = await metaService.getCampaignPerformance(practiceCode, dateFrom, dateTo);
    res.json(campaigns);

  } catch (error) {
    console.error('Meta campaigns error:', error);
    res.status(500).json({ error: error.message });
  }
});

// Manual sync for specific practice (admin only)
app.post('/api/meta/sync/:practiceCode', requireAuth, blockRoles('Medewerker'), async (req, res) => {
  try {
    const { practiceCode } = req.params;

    // Admin mag alles syncen, praktijkgebruiker alleen eigen praktijk
    if (req.session.role !== 'admin') {
      if (!req.session.userId) {
        return res.status(403).json({ error: 'Niet ingelogd' });
      }
      if (req.session.practiceCode !== practiceCode) {
        return res.status(403).json({ error: 'Geen toegang tot deze praktijk' });
      }
    }
    
    // Default to last 30 days
    const dateFrom = new Date();
    dateFrom.setDate(dateFrom.getDate() - 30);
    
    const result = await metaService.syncPractice(
      practiceCode,
      dateFrom.toISOString().split('T')[0],
      new Date().toISOString().split('T')[0]
    );

    res.json(result);

  } catch (error) {
    console.error('Meta sync error:', error);
    res.status(500).json({ 
      success: false,
      error: error.message 
    });
  }
});

// Sync all Meta-enabled practices (admin only)
app.post('/api/meta/sync-all', async (req, res) => {
  try {
    // Check admin auth
    if (req.session.role !== 'admin') {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const results = await metaService.syncAllPractices();
    res.json(results);
    
  } catch (error) {
    console.error('Meta sync all error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ============================================
// ECLUB API ENDPOINTS
// Member data from Eclub integration
// ============================================

// ============================================
// ECLUB API ENDPOINTS
// ============================================

// GET /api/eclub/kpis/:practiceCode - KPI's ophalen via nieuwe endpoints
app.get('/api/eclub/kpis/:practiceCode', requireAuth, blockRoles('Medewerker', 'Marketing'), async (req, res) => {
  try {
    const { practiceCode } = req.params;
    const { jaar, maand } = req.query;

    if (req.session.role !== 'admin') {
      if (req.session.role === 'organisation') {
        const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
        if (!codes.includes(practiceCode)) return res.status(403).json({ error: 'Geen toegang' });
      } else if (req.session.practiceCode !== practiceCode) {
        return res.status(403).json({ error: 'Geen toegang' });
      }
    }

    const kpis = await eclubService.getKPIs(
      practiceCode,
      jaar  ? parseInt(jaar)  : null,
      maand ? parseInt(maand) : null
    );

    res.json({ success: true, data: kpis });

  } catch (error) {
    console.error('eClub KPI error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// GET /api/eclub/summary/:practiceCode - Doorsturen naar KPI endpoint (backwards compat)
app.get('/api/eclub/summary/:practiceCode', requireAuth, blockRoles('Medewerker', 'Marketing'), async (req, res) => {
  try {
    const { practiceCode } = req.params;

    if (req.session.role !== 'admin') {
      if (req.session.role === 'organisation') {
        const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
        if (!codes.includes(practiceCode)) return res.status(403).json({ error: 'Geen toegang' });
      } else if (req.session.practiceCode !== practiceCode) {
        return res.status(403).json({ error: 'Geen toegang' });
      }
    }

    const kpis = await eclubService.getKPIs(practiceCode);

    res.json({
      success: true,
      data: {
        active_members:       kpis.leden_actief,
        new_members:          kpis.leden_gestart,
        churned_members:      kpis.leden_gestopt,
        frozen_members:       kpis.leden_bevroren,
        total_visits:         kpis.totaal_bezoeken,
        avg_visits_per_member: kpis.gem_bezoeken_lid,
        avg_membership_months: kpis.gem_duur_lidmaatschap_maanden,
        total_monthly_revenue: kpis.omzet_excl_btw,
        revenue_per_member:   kpis.omzet_per_lid,
        retention_pct:        kpis.retentie_pct,
        churn_pct:            kpis.churn_pct
      },
      eclub_enabled: true
    });

  } catch (error) {
    console.error('Eclub summary error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// GET /api/eclub/test-auth - Test authenticatie
app.get('/api/eclub/test-auth', async (req, res) => {
  try {
    if (req.session?.role !== 'admin') return res.status(403).json({ success: false, error: 'Admin toegang vereist' });
    const result = await eclubService.testAuthentication();
    res.json(result);
  } catch (error) {
    console.error('Eclub auth test error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// GET /api/eclub/history/:practiceCode - 12 maanden historische ledendata voor grafiek
app.get('/api/eclub/history/:practiceCode', requireAuth, blockRoles('Medewerker', 'Marketing'), async (req, res) => {
  try {
    const { practiceCode } = req.params;
    const maanden = req.query.maanden ? parseInt(req.query.maanden) : 11;

    if (req.session.role !== 'admin') {
      if (req.session.role === 'organisation') {
        const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
        if (!codes.includes(practiceCode)) return res.status(403).json({ error: 'Geen toegang' });
      } else if (req.session.practiceCode !== practiceCode) {
        return res.status(403).json({ error: 'Geen toegang' });
      }
    }

    const history = await eclubService.getHistoricalData(practiceCode, maanden);
    res.json({ success: true, data: history });

  } catch (error) {
    console.error('eClub history error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// POST /api/eclub/clear-cache - Cache leegmaken (admin only)
app.post('/api/eclub/clear-cache', requireAuth, async (req, res) => {
  try {
    if (req.session.role !== 'admin') {
      return res.status(403).json({ error: 'Admin access required' });
    }
    eclubService.clearCaches();
    res.json({ success: true, message: 'Eclub cache leeggemaakt' });
  } catch (error) {
    console.error('Clear cache error:', error);
    res.status(500).json({ error: error.message });
  }
});


// GET /api/geen-interesse - praktijk markeert lead als geen interesse vanuit eerste email
app.get('/api/geen-interesse', async (req, res) => {
  try {
    const { lead_id, practice_code, token } = req.query;
    if (!lead_id || !practice_code || !token) return res.status(400).send('Ongeldige parameters');

    const expectedToken = generateActionToken(lead_id + '-geen-interesse', practice_code);
    if (token !== expectedToken) return res.status(401).send('Ongeldige token');

    await withWriteConnection(async (client) => {
      await client.query(
        `UPDATE public.leads SET funnel_stage = 'lost', status = 'Geen interesse' WHERE id = $1 AND praktijk_code = $2`,
        [lead_id, practice_code]
      );
    });

    console.log(`[GEEN-INTERESSE] Lead ${lead_id} gemarkeerd als geen interesse vanuit eerste email`);

    res.send(`<!DOCTYPE html>
      <html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <style>body{font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;background:#f4f4f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;}
      .card{background:white;border-radius:12px;padding:40px;max-width:420px;text-align:center;}</style></head>
      <body><div class="card">
        <p style="font-size:32px;margin:0 0 16px;">&#10003;</p>
        <h1 style="font-size:20px;color:#1A1D21;margin:0 0 12px;">Geregistreerd</h1>
        <p style="font-size:15px;color:#5F5E5A;line-height:1.7;margin:0;">De lead is gemarkeerd als geen interesse en verplaatst naar het juiste stadium in het dashboard.</p>
      </div></body></html>`);
  } catch (error) {
    console.error('Geen interesse error:', error);
    res.status(500).send('Er is een fout opgetreden.');
  }
});

// GET /api/no-interest - lead klikt "Ik heb geen interesse"
app.get('/api/no-interest', async (req, res) => {
  try {
    const { id, practice, token } = req.query;
    if (!id || !practice || !token) return res.status(400).send('Ongeldige parameters');

    const expectedToken = generateActionToken(id + '-rebook', practice);
    if (token !== expectedToken) return res.status(401).send('Ongeldige token');

    await withWriteConnection(async (client) => {
      await client.query(
        `UPDATE public.leads SET funnel_stage = 'lost', status = 'Geen interesse' WHERE id = $1`,
        [id]
      );
    });

    console.log(`[NO-INTEREST] Lead ${id} gemarkeerd als geen interesse (lost)`);

    res.send(`<!DOCTYPE html>
      <html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <style>body{font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;background:#f4f4f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;}
      .card{background:white;border-radius:12px;padding:40px;max-width:420px;text-align:center;}</style></head>
      <body><div class="card">
        <p style="font-size:32px;margin:0 0 16px;">&#10003;</p>
        <h1 style="font-size:20px;color:#1A1D21;margin:0 0 12px;">Bedankt voor je reactie</h1>
        <p style="font-size:15px;color:#5F5E5A;line-height:1.7;margin:0;">We hebben je antwoord ontvangen. Mocht je in de toekomst toch interesse hebben, neem dan gerust contact op met de praktijk.</p>
      </div></body></html>`);
  } catch (error) {
    console.error('No-interest error:', error);
    res.status(500).send('Er is een fout opgetreden.');
  }
});


// Serve nazorg-portaal.html with license check
app.get('/nazorg-portaal.html', requireAuth, async (req, res, next) => {
  try {
    // Admins always allowed
    if (req.session.role === 'admin') return next();
    
    const praktijk = await withReadConnection(async (client) => {
      const r = await client.query(
        'SELECT nazorg_enabled, nazorg_license_end_date FROM public.praktijken WHERE code=$1',
        [req.session.practiceCode]
      );
      return r.rows[0];
    });

    if (!praktijk?.nazorg_enabled) {
      return res.status(403).send(`<!DOCTYPE html><html lang="nl"><head><meta charset="UTF-8"><title>Geen toegang</title>
      <style>body{font-family:sans-serif;background:#f4f5f7;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}
      .card{background:white;padding:40px;border-radius:12px;text-align:center;max-width:400px;box-shadow:0 4px 20px rgba(0,0,0,.08);}
      h2{color:#1a1a1a;margin-bottom:12px;}p{color:#555;font-size:14px;line-height:1.7;margin-bottom:20px;}
      a{display:inline-block;padding:10px 20px;background:#333399;color:white;border-radius:8px;text-decoration:none;font-size:14px;}</style></head>
      <body><div class="card"><h2>Geen toegang</h2><p>Uw account heeft geen actieve nazorg portaal licentie. Neem contact op met Dynamic Health Consultancy voor meer informatie.</p>
      <a href="/churn-dashboard.html">Terug naar dashboard</a></div></body></html>`);
    }

    if (praktijk.nazorg_license_end_date && new Date(praktijk.nazorg_license_end_date) < new Date()) {
      return res.status(403).send(`<!DOCTYPE html><html lang="nl"><head><meta charset="UTF-8"><title>Licentie verlopen</title>
      <style>body{font-family:sans-serif;background:#f4f5f7;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}
      .card{background:white;padding:40px;border-radius:12px;text-align:center;max-width:400px;box-shadow:0 4px 20px rgba(0,0,0,.08);}
      h2{color:#1a1a1a;margin-bottom:12px;}p{color:#555;font-size:14px;line-height:1.7;margin-bottom:20px;}
      a{display:inline-block;padding:10px 20px;background:#333399;color:white;border-radius:8px;text-decoration:none;font-size:14px;}</style></head>
      <body><div class="card"><h2>Licentie verlopen</h2><p>Uw nazorg portaal licentie is verlopen. Neem contact op met Dynamic Health Consultancy voor verlenging.</p>
      <a href="/churn-dashboard.html">Terug naar dashboard</a></div></body></html>`);
    }

    next();
  } catch (err) {
    console.error('Nazorg portaal auth error:', err);
    res.redirect('/portaal.html');
  }
});


// PATCH /api/admin/users/:id/profile
app.patch('/api/admin/users/:id/profile', requireAuth, requireCreateUserAccess, async (req, res) => {
  try {
    if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin toegang vereist' });
    const { id } = req.params;
    const { contact_naam, contact_telefoon, locatie, organisation_codes } = req.body;
    const user = await withReadConnection(async (client) => {
      const r = await client.query('SELECT practice_code, role FROM public.users WHERE id=$1', [id]);
      return r.rows[0];
    });
    if (!user) return res.status(404).json({ error: 'Gebruiker niet gevonden' });
    if (user.role === 'organisation') {
      // Update organisation_codes
      await withWriteConnection(async (client) => {
        await client.query('UPDATE public.users SET organisation_codes=$1 WHERE id=$2', [organisation_codes || null, id]);
      });
    } else if (user.practice_code) {
      await withWriteConnection(async (client) => {
        await client.query(
          `UPDATE public.praktijken SET contact_naam=$1, contact_telefoon=$2, locatie=$3 WHERE code=$4`,
          [contact_naam || null, contact_telefoon || null, locatie || null, user.practice_code]
        );
      });
    }
    res.json({ success: true });
  } catch (e) { console.error('Profile update error:', e); res.status(500).json({ error: 'Fout bij opslaan profiel' }); }
});

// ─────────────────────────────────────────────────────────────
// BEZETTINGSGRAAD CALCULATOR
// POST /api/bezetting/opslaan  → opslaan + Excel genereren + mailen
// GET  /api/bezetting/lijst    → alle opgeslagen rapporten
// ─────────────────────────────────────────────────────────────

// Helperfunctie: genereer Excel buffer met ExcelJS (commonjs-compatibel via dynamic import)
// ── Forecast berekening (uit Bezettingsgraad_Lars_Rev.xlsx - Situatie Praktijk) ──
function berekenForecast(aantalKamers, aantalMedewerkers) {
  const urenWerkweek   = 40;
  const minPerBeh      = 30;
  const aantalWeken    = 52;
  const verlofdagen    = 25;
  const ziektedagen    = 0;
  const correctieFactor = 0.15;

  const behPerWeek     = (urenWerkweek * 60) / minPerBeh;           // 80
  const wekenNietProd  = (verlofdagen + ziektedagen) / 5;           // 5
  const wekenProductief = 45;                                        // 45 productieve weken
  const behJaarbasis   = wekenProductief * behPerWeek;              // 3600
  const forecastJaar   = behJaarbasis - (behJaarbasis * correctieFactor); // 3060 per medewerker
  const forecastMaand  = forecastJaar / 12;
  const forecastWeek   = forecastMaand / 4;
  const forecastDag    = forecastWeek / 5;

  // Totaal voor de hele praktijk (kamers = medewerkers)
  const n = aantalKamers || aantalMedewerkers || 1;
  return {
    perMedewerker: {
      jaar:  Math.round(forecastJaar),
      maand: Math.round(forecastMaand),
      week:  Math.round(forecastWeek * 10) / 10,
      dag:   Math.round(forecastDag * 10) / 10
    },
    totaal: {
      jaar:  Math.round(forecastJaar * n),
      maand: Math.round(forecastMaand * n),
      week:  Math.round(forecastWeek * n * 10) / 10,
      dag:   Math.round(forecastDag * n * 10) / 10
    }
  };
}

async function genereerBezettingExcel(data) {
  const ExcelJS = (await import('exceljs')).default;
  const wb = new ExcelJS.Workbook();

  const { maand, jaar, praktijkCode, matenNummers, medewerkers, aantalFt, aantalPt, ptUrenPerMaand, aantalKamers } = data;

  const aantalFtN  = Number(aantalFt)  || 0;
  const aantalPtN  = Number(aantalPt)  || 0;
  const ptUrenN    = Number(ptUrenPerMaand) || 72;
  const n          = aantalFtN + aantalPtN || 1;
  const totAgenda  = (aantalFtN * 144) + (aantalPtN * ptUrenN);
  const gemAgenda  = Math.round(totAgenda / n * 100) / 100;

  const SALARIS    = Math.round(3950 * 1.30);
  const forecast   = berekenForecast(Number(aantalKamers) || n, n);

  // Stijlen
  const hFill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFD9EAD3' } };
  const tFill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFFFF2CC' } };
  const fFill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFE8F4FD' } };
  const gFill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFE6F4EA' } };
  const oFill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFFFF3E0' } };
  const rFill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFFCE4E4' } };
  const bold   = { bold: true };
  const center = { horizontal: 'center' };
  const right  = { horizontal: 'right' };

  // ── SHEET 1: Werkblad 1 ──
  const ws = wb.addWorksheet('Werkblad 1');
  ws.addRow([]);
  const r2 = ws.addRow([`${maand} ${jaar}`]);
  r2.getCell(1).font = bold;

  const headers = [
    'Personeel', 'Omzet', 'Salaris incl. alle kosten',
    'Effectieve vulling 85%', 'Nieuwe patiënten', 'Percentage nieuwe',
    'Behandelingen', 'Agenda uren', 'Uren patiënten',
    'Overig/overleg', 'Verlof', 'Ziekte',
    '', 'Forecast maand', 'Realisatie %'
  ];
  const r3 = ws.addRow(headers);
  r3.eachCell(cell => { cell.font = bold; cell.fill = hFill; cell.alignment = center; });

  // Totalen voor totaalblok
  var totBeh = 0, totNieuw = 0, totPtU = 0, totVerlof = 0, totZiekte = 0, totOmzet = 0;

  const mws = Array.isArray(medewerkers) ? medewerkers : [];

  for (let i = 0; i < n; i++) {
    const m      = mws[i] || {};
    const ptU    = Number(m.pturen)  || 0;
    const nieuw  = Number(m.nieuw)   || 0;
    const overig = Number(m.overig)  || 0;
    const verlof = Number(m.verlof)  || 0;
    const ziekte = Number(m.ziekte)  || 0;
    const beh    = Number(m.beh)     || Math.round(ptU * 2);
    const omzet  = Number(m.omzet)   || Math.round(beh * 35);

    const vul    = gemAgenda > 0 ? Math.round(((ptU + verlof + ziekte) / gemAgenda) * 10000) / 100 : 0;
    const pctN   = beh > 0 ? Math.round((nieuw / beh) * 10000) / 100 : 0;
    const real   = forecast.perMedewerker.maand > 0 ? Math.round((beh / forecast.perMedewerker.maand) * 10000) / 100 : 0;

    const rij = ws.addRow([
      `${i + 1}.`, omzet, SALARIS,
      vul, nieuw, pctN,
      beh, gemAgenda, ptU,
      overig, verlof, ziekte,
      '', forecast.perMedewerker.maand, real
    ]);

    rij.getCell(4).numFmt  = '0.00';
    rij.getCell(6).numFmt  = '0.00';
    rij.getCell(15).numFmt = '0.00';

    const vCel = rij.getCell(4);
    vCel.fill = vul >= 85 ? gFill : vul >= 70 ? oFill : rFill;

    const rCel = rij.getCell(15);
    rCel.fill = real >= 85 ? gFill : real >= 70 ? oFill : rFill;

    totBeh   += beh;
    totNieuw += nieuw;
    totPtU   += ptU;
    totVerlof += verlof;
    totZiekte += ziekte;
    totOmzet  += omzet;
  }

  ws.addRow([]);

  // Totaalblok
  const pctNT    = totBeh > 0    ? Math.round((totNieuw / totBeh) * 10000) / 100 : 0;
  const pctV     = totAgenda > 0 ? Math.round((totVerlof / totAgenda) * 10000) / 100 : 0;
  const pctZ     = totAgenda > 0 ? Math.round((totZiekte / totAgenda) * 10000) / 100 : 0;
  const vulMet   = totAgenda > 0 ? Math.round(((totPtU + totZiekte + totVerlof) / totAgenda) * 10000) / 100 : 0;
  const vulZonder = totAgenda > 0 ? Math.round(((totPtU + totVerlof) / totAgenda) * 10000) / 100 : 0;
  const matenNrs = (matenNummers || '').split(',').map(s => parseInt(s.trim())).filter(x => !isNaN(x) && x >= 1 && x <= n);
  const pctMaten = n > 0 && matenNrs.length > 0 ? Math.round((matenNrs.length / n) * 10000) / 100 : 0;

  const tR = 4 + n + 2;
  const tRijen = [
    [tR,      'Totaal', null],
    [tR + 2,  'Totaal omzet:', totOmzet],
    [tR + 3,  'Totaal behandelingen:', totBeh],
    [tR + 4,  'Totaal nieuwe patiënten:', totNieuw],
    [tR + 5,  'Totaal agenda uren:', totAgenda],
    [tR + 6,  'Totaal verlof uren:', totVerlof],
    [tR + 7,  'Totaal ziekte uren:', totZiekte],
    [tR + 9,  'Percentages', null],
    [tR + 11, 'Percentage nieuwe totaal:', pctNT],
    [tR + 12, 'Percentage verlof:', pctV],
    [tR + 13, 'Percentage ziek:', pctZ],
    [tR + 14, 'Effectieve agenda vulling (met ziekte):', vulMet],
    [tR + 15, 'Effectieve agenda vulling (zonder ziekte):', vulZonder],
    [tR + 16, 'Percentage Maten van de omzet:', pctMaten],
  ];

  while (ws.rowCount < tR + 17) ws.addRow([]);
  tRijen.forEach(([rowNum, label, value]) => {
    const row = ws.getRow(rowNum);
    if (label) { row.getCell(13).value = label; row.getCell(13).font = bold; row.getCell(13).fill = tFill; }
    if (value !== null && value !== undefined) { row.getCell(14).value = value; row.getCell(14).fill = tFill; row.getCell(14).alignment = right; }
    row.commit();
  });

  // ── SHEET 2: Forecast ──
  const wf = wb.addWorksheet('Forecast');
  wf.addRow([]);
  const fh = wf.addRow(['FORECAST', `${maand} ${jaar}`, '', `Praktijk: ${praktijkCode || '-'}`]);
  fh.getCell(1).font = { bold: true, size: 14 };
  wf.addRow([]);

  const fh2 = wf.addRow(['', 'Per medewerker', '', 'Totaal praktijk']);
  fh2.eachCell(cell => { cell.font = bold; cell.fill = fFill; });

  [
    ['Forecast behandelingen per jaar',  forecast.perMedewerker.jaar,  '', forecast.totaal.jaar],
    ['Forecast behandelingen per maand', forecast.perMedewerker.maand, '', forecast.totaal.maand],
    ['Forecast behandelingen per week',  forecast.perMedewerker.week,  '', forecast.totaal.week],
    ['Forecast behandelingen per dag',   forecast.perMedewerker.dag,   '', forecast.totaal.dag],
  ].forEach(r => {
    const row = wf.addRow(r);
    row.getCell(1).font = bold;
    row.getCell(2).fill = fFill;
    row.getCell(4).fill = fFill;
  });

  wf.addRow([]);
  wf.addRow(['Realisatie deze maand']).getCell(1).font = bold;
  const realPct = forecast.totaal.maand > 0 ? Math.round((totBeh / forecast.totaal.maand) * 10000) / 100 : 0;
  wf.addRow(['Werkelijk behandelingen', totBeh]);
  wf.addRow(['Forecast maand (praktijk)', forecast.totaal.maand]);
  const rRow = wf.addRow(['Realisatie %', `${realPct}%`]);
  rRow.getCell(1).font = bold;
  rRow.getCell(2).fill = realPct >= 85 ? gFill : realPct >= 70 ? oFill : rFill;

  wf.addRow([]);
  wf.addRow(['Instellingen forecast']).getCell(1).font = bold;
  [
    ['Aantal behandelkamers', Number(aantalKamers) || n],
    ['Uren werkweek', 40],
    ['Minuten per behandeling', 30],
    ['Verlofdagen per jaar', 25],
    ['Correctiefactor', '15%'],
  ].forEach(r => wf.addRow(r));

  wf.getColumn(1).width = 36; wf.getColumn(2).width = 22; wf.getColumn(4).width = 22;
  [12,14,26,20,18,18,20,16,16,26,10,10,4,18,16].forEach((w,i) => ws.getColumn(i+1).width = w);

  return await wb.xlsx.writeBuffer();
}

// POST /api/bezetting/opslaan
app.post('/api/bezetting/opslaan', async (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
  try {
    const { maand, jaar, praktijkCode, matenNummers, aantalFt, aantalPt, ptUrenPerMaand, aantalKamers, medewerkers } = req.body;

    if (!maand || !jaar || !Array.isArray(medewerkers) || medewerkers.length === 0) {
      return res.status(400).json({ error: 'Maand, jaar en medewerkerdata zijn verplicht' });
    }

    // Haal praktijk email op voor management rapportage
    let praktijkEmail = null;
    let praktijkNaam = praktijkCode || 'Praktijk';
    if (praktijkCode) {
      try {
        const pr = await withReadConnection(async (client) => {
          return (await client.query('SELECT naam, email_to FROM praktijken WHERE code=$1', [praktijkCode])).rows[0];
        });
        if (pr) { praktijkEmail = pr.email_to; praktijkNaam = pr.naam; }
      } catch(e) {}
    }

    const aantalFtN = Number(aantalFt) || 0;
    const aantalPtN = Number(aantalPt) || 0;
    const ptUrenN   = Number(ptUrenPerMaand) || 72;
    const aantalMedewerkers = aantalFtN + aantalPtN || medewerkers.length;

    const opgeslagen = await withWriteConnection(async (client) => {
      await client.query(`
        CREATE TABLE IF NOT EXISTS bezettingsgraad_rapporten (
          id SERIAL PRIMARY KEY,
          maand VARCHAR(20) NOT NULL,
          jaar INT NOT NULL,
          praktijk_code VARCHAR(20),
          maten_nummers VARCHAR(100),
          medewerkers_data JSONB NOT NULL,
          aangemaakt_op TIMESTAMPTZ DEFAULT NOW()
        )
      `);
      const result = await client.query(
        `INSERT INTO bezettingsgraad_rapporten
           (maand, jaar, praktijk_code, maten_nummers, medewerkers_data)
         VALUES ($1, $2, $3, $4, $5) RETURNING id`,
        [maand, jaar, praktijkCode || null, matenNummers || null,
         JSON.stringify({ aantalMedewerkers, aantalFt, aantalPt, ptUrenPerMaand, aantalKamers, medewerkers })]
      );
      return result.rows[0];
    });

    const excelBuffer = await genereerBezettingExcel({
      maand, jaar, praktijkCode, matenNummers,
      aantalFt, aantalPt, ptUrenPerMaand, aantalKamers,
      medewerkers
    });

    const totBeh = medewerkers.reduce((s, m) => s + (Number(m.beh) || 0), 0);
    const forecast = berekenForecast(Number(aantalKamers) || aantalMedewerkers, aantalMedewerkers);
    const realisatie = forecast.totaal.maand > 0 ? Math.round((totBeh / forecast.totaal.maand) * 10000) / 100 : 0;

    const bestandsnaam = `Bezettingsgraad_${praktijkCode || 'praktijk'}_${maand}_${jaar}.xlsx`;
    await sendMailResilient({
      from: `"${praktijkNaam}" <${SMTP.from}>`,
      to: 'lars@dynamic-health-consultancy.nl',
      subject: `Bezettingsgraad rapport ${maand} ${jaar}${praktijkCode ? ' - ' + praktijkCode : ''}`,
      html: `
        <div style="font-family:system-ui,sans-serif;max-width:600px;margin:0 auto;background:#f3f4f6;padding:20px">
          <div style="background:#111827;padding:18px 24px;border-radius:12px 12px 0 0;text-align:center">
            <span style="color:#fff;font-size:17px;font-weight:700">Dynamic Health Consultancy</span>
          </div>
          <div style="background:#fff;padding:28px;border-radius:0 0 12px 12px">
            <h2 style="color:#111827;margin:0 0 16px">Nieuw bezettingsgraad rapport ontvangen</h2>
            <table style="width:100%;font-size:14px;border-collapse:collapse">
              <tr><td style="color:#6b7280;padding:6px 0;width:160px">Maand/jaar</td><td style="color:#111827;font-weight:600">${maand} ${jaar}</td></tr>
              <tr><td style="color:#6b7280;padding:6px 0">Praktijkcode</td><td style="color:#111827;font-weight:600">${praktijkCode || 'Niet opgegeven'}</td></tr>
              <tr><td style="color:#6b7280;padding:6px 0">Medewerkers</td><td style="color:#111827;font-weight:600">${aantalMedewerkers} (${aantalFtN} FT / ${aantalPtN} PT)</td></tr>
              <tr><td style="color:#6b7280;padding:6px 0">Behandelingen</td><td style="color:#111827;font-weight:600">${totBeh} (forecast: ${forecast.totaal.maand})</td></tr>
              <tr><td style="color:#6b7280;padding:6px 0">Realisatie</td><td style="color:#111827;font-weight:600">${realisatie}%</td></tr>
              <tr><td style="color:#6b7280;padding:6px 0">Rapport ID</td><td style="color:#111827;font-weight:600">#${opgeslagen.id}</td></tr>
            </table>
            <p style="color:#6b7280;font-size:13px;margin-top:20px">Excel rapport bijgevoegd als bijlage (2 tabbladen: Werkblad 1 en Forecast).</p>
          </div>
        </div>
      `,
      attachments: [{
        filename: bestandsnaam,
        content: Buffer.from(excelBuffer),
        contentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      }]
    });

    res.json({ success: true, id: opgeslagen.id, bericht: `Rapport opgeslagen en verstuurd naar lars@dynamic-health-consultancy.nl` });

  } catch (err) {
    console.error('Bezetting opslaan error:', err);
    res.status(500).json({ error: 'Fout bij opslaan of versturen: ' + err.message });
  }
});

// GET /api/bezetting/lijst
app.get('/api/bezetting/lijst', async (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Niet ingelogd' });
  try {
    const rows = await withReadConnection(async (client) => {
      const result = await client.query(
        `SELECT id, maand, jaar, praktijk_code, maten_nummers, aangemaakt_op
         FROM bezettingsgraad_rapporten
         ORDER BY aangemaakt_op DESC
         LIMIT 100`
      );
      return result.rows;
    });
    res.json({ success: true, rapporten: rows });
  } catch (err) {
    console.error('Bezetting lijst error:', err);
    res.status(500).json({ error: 'Fout bij ophalen rapporten' });
  }
});

// GET /api/bezetting/resultaten/:praktijkCode — historische bezettingsresultaten voor praktijk
app.get('/api/bezetting/resultaten/:praktijkCode', requireAuth, async (req, res) => {
  try {
    const { praktijkCode } = req.params;
    // Zorg dat praktijk alleen eigen data ziet
    const role = req.session.role;
    const sessionCode = req.session.practiceCode;
    if (role !== 'admin' && sessionCode !== praktijkCode) {
      return res.status(403).json({ error: 'Geen toegang' });
    }
    const rows = await withReadConnection(async (client) => {
      // Per maand+jaar alleen de MEEST RECENTE rij ophalen via subquery
      // DISTINCT ON vereist dat ORDER BY begint met exact dezelfde kolommen
      return (await client.query(
        `SELECT maand, jaar, medewerkers_data, aangemaakt_op
         FROM (
           SELECT DISTINCT ON (jaar, maand) maand, jaar, medewerkers_data, aangemaakt_op
           FROM bezettingsgraad_rapporten
           WHERE praktijk_code = $1
           ORDER BY jaar ASC, maand ASC, aangemaakt_op DESC
         ) sub
         ORDER BY jaar ASC,
           CASE LOWER(maand)
             WHEN 'januari' THEN 1 WHEN 'februari' THEN 2 WHEN 'maart' THEN 3
             WHEN 'april' THEN 4 WHEN 'mei' THEN 5 WHEN 'juni' THEN 6
             WHEN 'juli' THEN 7 WHEN 'augustus' THEN 8 WHEN 'september' THEN 9
             WHEN 'oktober' THEN 10 WHEN 'november' THEN 11 WHEN 'december' THEN 12
             ELSE 0 END ASC`,
        [praktijkCode]
      )).rows;
    });

    // Filter lege rapporten zonder productiviteit data
    const geldigeRows = rows.filter(r => {
      const mws = r.medewerkers_data?.medewerkers || [];
      return mws.length > 0 && mws.some(m => Number(m.productiviteit) > 0);
    });

    const maanden = geldigeRows.map(r => {
      const mws = r.medewerkers_data?.medewerkers || [];
      const totCap = mws.reduce((s, m) => s + (Number(m.capaciteit) || 0), 0);
      const totBel = mws.reduce((s, m) => s + (Number(m.belasting) || 0), 0);
      const bezetting = totCap > 0 ? Math.round((totBel / totCap) * 1000) / 10 : 0;
      return {
        label: `${r.maand.charAt(0).toUpperCase() + r.maand.slice(1)} ${r.jaar}`,
        bezetting,
        medewerkers: mws.map(m => {
          const rawProd = Number(m.productiviteit) || 0;
          const prod = rawProd <= 1.5 ? Math.round(rawProd * 1000) / 10 : Math.round(rawProd * 10) / 10;
          return {
            naam: m.naam,
            productiviteit: prod,
            capaciteit: Number(m.capaciteit) || 0,
            belasting: Number(m.belasting) || 0
          };
        })
      };
    });

    // Medewerker prestaties: gemiddeld over ALLE maanden per unieke naam
    const mwTotalen = {};
    geldigeRows.forEach(r => {
      const mws = r.medewerkers_data?.medewerkers || [];
      mws.forEach(m => {
        if (!m.naam) return;
        const rawProd = Number(m.productiviteit) || 0;
        const prod = rawProd <= 1.5 ? Math.round(rawProd * 1000) / 10 : Math.round(rawProd * 10) / 10;
        if (prod === 0) return;
        if (!mwTotalen[m.naam]) mwTotalen[m.naam] = { som: 0, aantal: 0 };
        mwTotalen[m.naam].som += prod;
        mwTotalen[m.naam].aantal += 1;
      });
    });

    const alleMedewerkers = Object.entries(mwTotalen).map(([naam, { som, aantal }]) => ({
      naam,
      productiviteit: Math.round((som / aantal) * 10) / 10
    })).sort((a, b) => b.productiviteit - a.productiviteit);

    const topMedewerkers   = alleMedewerkers.filter(m => m.productiviteit >= 85);
    const onderMedewerkers = alleMedewerkers.filter(m => m.productiviteit < 75);

    res.json({ success: true, maanden, topMedewerkers, onderMedewerkers });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// ─── Publieke statistieken voor cap-it.eu en DHC website ───────────────────
// Geen auth vereist — geen praktijknamen, alleen geaggregeerde cijfers
app.get('/api/public/stats', cors({ origin: '*' }), async (_req, res) => {
  try {
    const result = await withReadConnection(async (client) => {
      return await client.query(`
        SELECT
          COUNT(*)::int                                                          AS total_leads,
          COUNT(CASE WHEN aangemaakt_op >= date_trunc('month', NOW()) THEN 1 END)::int
                                                                                 AS leads_deze_maand,
          COUNT(CASE WHEN aangemaakt_op >= date_trunc('month', NOW() - interval '1 month')
                      AND aangemaakt_op <  date_trunc('month', NOW()) THEN 1 END)::int
                                                                                 AS leads_vorige_maand,
          COUNT(CASE WHEN appointment_date IS NOT NULL THEN 1 END)::int          AS totaal_afspraken,
          COUNT(CASE WHEN is_lid = true THEN 1 END)::int                         AS totaal_conversies,
          ROUND(
            COUNT(CASE WHEN appointment_date IS NOT NULL THEN 1 END)::numeric
            / NULLIF(COUNT(*), 0) * 100
          )::int                                                                  AS pct_afspraak,
          ROUND(
            COUNT(CASE WHEN is_lid = true THEN 1 END)::numeric
            / NULLIF(COUNT(*), 0) * 100
          )::int                                                                  AS pct_conversie,
          COUNT(DISTINCT praktijk_code)::int                                      AS aantal_praktijken
        FROM public.leads
      `);
    });

    const row = result.rows[0];
    const leadsDezeM   = row.leads_deze_maand   || 0;
    const leadsVorigeM = row.leads_vorige_maand  || 0;

    const groei = leadsVorigeM > 0
      ? Math.round(((leadsDezeM - leadsVorigeM) / leadsVorigeM) * 100)
      : null;

    const pctBenaderd = Math.min(Math.round((row.pct_afspraak || 0) * 1.4), 99);

    res.json({
      leads_deze_maand:   leadsDezeM,
      groei_pct:          groei,
      total_leads:        row.total_leads       || 0,
      totaal_afspraken:   row.totaal_afspraken  || 0,
      totaal_conversies:  row.totaal_conversies || 0,
      pct_benaderd:       pctBenaderd,
      pct_afspraak:       row.pct_afspraak      || 0,
      pct_conversie:      row.pct_conversie     || 0,
      aantal_praktijken:  row.aantal_praktijken || 0
    });

  } catch (err) {
    console.error('Public stats error:', err);
    res.status(500).json({ error: 'Statistieken niet beschikbaar' });
  }
});

// ─── eClub leden → leads sync ────────────────────────────────────────────────
// Haalt alle leden op via /api/members en zet is_lid = true voor matches
app.post('/api/eclub/sync-leden/:practiceCode', requireAuth, async (req, res) => {
  const { practiceCode } = req.params;
  // Controleer toegang: admin mag alles, practice alleen eigen code, organisation alleen gekoppelde codes
  if (req.session.role !== 'admin') {
    if (req.session.role === 'organisation') {
      const codes = (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean);
      if (!codes.includes(practiceCode)) return res.status(403).json({ error: 'Geen toegang' });
    } else if (req.session.practiceCode !== practiceCode) {
      return res.status(403).json({ error: 'Geen toegang' });
    }
  }
  try {
    const result = await eclubService.syncLedenNaarLeads(practiceCode);
    res.json({ success: true, ...result });
  } catch (err) {
    console.error(`❌ Leden sync fout voor ${practiceCode}:`, err.message);
    res.status(500).json({ success: false, error: err.message });
  }
});


// POST /api/contact — Contactformulier DHC website
app.post('/api/contact', async (req, res) => {
  try {
    const { naam, email, bericht } = req.body;
    if (!naam || !email || !bericht) {
      return res.status(400).json({ error: 'Naam, email en bericht zijn verplicht' });
    }
    await sendMailResilient({
      from: `"Dynamic Health Consultancy" <${SMTP.from}>`,
      to: 'admin@dynamic-health-consultancy.nl',
      replyTo: email,
      subject: `Nieuw contactbericht van ${naam}`,
      html: `
        <div style="font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;background:#f4f4f6;padding:32px 0;">
        <table width="600" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);margin:0 auto;">
          <tr><td style="background:#1A1D21;padding:24px 40px;">
            <span style="color:white;font-size:15px;font-weight:600;">Dynamic Health Consultancy</span>
          </td></tr>
          <tr><td style="padding:36px 40px;">
            <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;">Nieuw bericht via het contactformulier op de website.</p>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 24px;">
              <tr><td style="padding:20px 24px;">
                <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Naam:</strong> ${naam}</p>
                <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>E-mail:</strong> <a href="mailto:${email}" style="color:#2BB8A3;">${email}</a></p>
                <p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Bericht:</strong><br>${bericht.replace(/\n/g, '<br>')}</p>
              </td></tr>
            </table>
            <p style="margin:0;font-size:13px;color:#9090a8;">Beantwoord dit bericht door direct te reageren op deze e-mail.</p>
          </td></tr>
          <tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
            <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
          </td></tr>
        </table>
        </div>`,
      text: `Naam: ${naam}\nE-mail: ${email}\nBericht:\n${bericht}`
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Contact form error:', err.message);
    res.status(500).json({ error: 'Fout bij versturen' });
  }
});

// ============================================================
// NAZORG PORTAAL — ENDPOINTS + EMAIL FLOWS
// ============================================================

// SQL om uit te voeren in Neon (eenmalig):
// CREATE TABLE IF NOT EXISTS nazorg_clienten (
//   id SERIAL PRIMARY KEY,
//   praktijk_code VARCHAR(20) NOT NULL,
//   naam VARCHAR(200) NOT NULL,
//   email VARCHAR(200) NOT NULL,
//   telefoon VARCHAR(50),
//   behandelaar VARCHAR(200),
//   laatste_behandeling DATE NOT NULL,
//   status VARCHAR(20) DEFAULT 'actief',
//   aangemaakt_op TIMESTAMPTZ DEFAULT NOW()
// );
// CREATE TABLE IF NOT EXISTS nazorg_emails (
//   id SERIAL PRIMARY KEY,
//   client_id INTEGER REFERENCES nazorg_clienten(id) ON DELETE CASCADE,
//   mail_nummer INTEGER NOT NULL,
//   gepland_op TIMESTAMPTZ NOT NULL,
//   verstuurd BOOLEAN DEFAULT FALSE,
//   verstuurd_op TIMESTAMPTZ
// );
// CREATE TABLE IF NOT EXISTS nazorg_reacties (
//   id SERIAL PRIMARY KEY,
//   client_id INTEGER REFERENCES nazorg_clienten(id) ON DELETE CASCADE,
//   mail_nummer INTEGER NOT NULL,
//   herstel_cijfer INTEGER,
//   pijn_score INTEGER,
//   opmerking TEXT,
//   ingevuld_op TIMESTAMPTZ DEFAULT NOW()
// );
// CREATE TABLE IF NOT EXISTS nazorg_taken (
//   id SERIAL PRIMARY KEY,
//   client_id INTEGER REFERENCES nazorg_clienten(id) ON DELETE CASCADE,
//   client_naam VARCHAR(200),
//   client_email VARCHAR(200),
//   client_telefoon VARCHAR(50),
//   omschrijving TEXT,
//   status VARCHAR(20) DEFAULT 'open',
//   aangemaakt_op TIMESTAMPTZ DEFAULT NOW()
// );

// Helpers
function nazorgMailSubject(nr) {
  if (nr === 1) return 'Hoe gaat het met uw herstel na de behandeling?';
  if (nr === 2) return '6 weken na uw behandeling: een korte tussencheck';
  return '12 weken na uw behandeling: laatste nazorgcheck';
}

function nazorgMailBody(nr, naam, praktijkNaam, behandelaar, token, baseUrl) {
  const voornaam = naam.split(' ')[0];
  const handtekening = `Met vriendelijke groet,<br>${behandelaar ? `<strong>${behandelaar}</strong><br>` : ''}${praktijkNaam}`;
  const reactieLink = `${baseUrl}/api/nazorg/reactie?token=${token}&nr=${nr}`;

  const intro = nr === 1
    ? `Het is inmiddels 2 weken geleden sinds uw laatste behandeling bij ${praktijkNaam}. Wij nemen op dit moment graag kort contact met u op om te volgen hoe het met uw herstel gaat.<br><br>Door uw voortgang te monitoren kunnen wij eventuele klachten tijdig signaleren en u waar nodig snel verder helpen.<br><br>Wij vragen u om via onderstaande link twee korte vragen te beantwoorden. Dit kost slechts één minuut.`
    : nr === 2
    ? `Het is inmiddels 6 weken geleden sinds uw laatste behandeling. Wij blijven uw herstel volgen om te beoordelen of uw klachten stabiel blijven of mogelijk terugkeren.<br><br>Met deze korte check krijgen wij inzicht in uw huidige situatie en kunnen wij indien nodig tijdig actie ondernemen.<br><br>Wilt u daarom onderstaande twee vragen beantwoorden?`
    : `Het is inmiddels 12 weken geleden sinds uw laatste behandeling bij ons in de praktijk. Met dit bericht ontvangt u de laatste nazorgcheck van uw behandeltraject.<br><br>Met deze evaluatie willen wij beoordelen hoe uw herstel zich op de langere termijn heeft ontwikkeld en of u nog klachten ervaart.<br><br>Wilt u nog één keer kort onderstaande vragen beantwoorden?`;

  const slot = nr === 1
    ? 'Wanneer u een score van 6 of hoger aangeeft, nemen wij contact met u op om te bespreken of een afspraak wenselijk is.'
    : nr === 2
    ? 'Bij een score van 6 of hoger ontvangen wij automatisch een melding en nemen wij contact met u op.'
    : 'Wanneer u een score van 6 of hoger aangeeft, nemen wij contact met u op om samen te kijken of een nieuwe afspraak wenselijk is.';

  const outro = nr === 3
    ? 'Dank u wel voor uw reactie en het vertrouwen in onze praktijk.'
    : 'Alvast bedankt voor uw reactie.';

  return `<!DOCTYPE html><html lang="nl"><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:40px 0;"><tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">
<tr><td style="background:#1A1D21;padding:24px 40px;"><span style="color:white;font-size:15px;font-weight:600;">${praktijkNaam}</span></td></tr>
<tr><td style="padding:36px 40px;">
<p style="margin:0 0 20px;font-size:16px;color:#3A3D40;line-height:1.6;">Beste ${voornaam},</p>
<p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.7;">${intro}</p>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 24px;border-left:4px solid #2BB8A3;"><tr><td style="padding:18px 24px;">
<p style="margin:0 0 12px;font-size:14px;color:#3A3D40;line-height:1.6;"><strong>Vraag 1:</strong> Hoe ervaart u op dit moment uw herstel en eventuele klachten?<br><span style="color:#6b7280;font-size:13px;">(1 = volledig hersteld, geen klachten / 10 = klachten zijn sterk toegenomen)</span></p>
<p style="margin:0;font-size:14px;color:#3A3D40;line-height:1.6;"><strong>Vraag 2:</strong> Hoe beoordeelt u uw huidige pijn op een schaal van 1 tot en met 10?<br><span style="color:#6b7280;font-size:13px;">(1 = geen pijn / 10 = ondraaglijke pijn)</span></p>
</td></tr></table>
<div style="text-align:center;margin:0 0 24px;">
<a href="${reactieLink}" style="display:inline-block;background:#2BB8A3;color:white;padding:14px 32px;border-radius:8px;text-decoration:none;font-size:15px;font-weight:600;">Beantwoord de vragen</a>
</div>
<p style="margin:0 0 24px;font-size:14px;color:#6b7280;line-height:1.6;">${slot}</p>
<p style="margin:0 0 32px;font-size:15px;color:#3A3D40;">${outro}</p>
<p style="margin:0;font-size:15px;color:#3A3D40;line-height:1.8;">${handtekening}</p>
</td></tr>
<tr><td style="background:#f4f4f6;padding:20px 40px;border-top:1px solid #e4e4e8;">
<p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Copyright © Dynamic Health Consultancy</p>
</td></tr>
</table></td></tr></table></body></html>`;
}

// GET /api/nazorg/clienten
app.get('/api/nazorg/clienten', requireAuth, async (req, res) => {
  try {
    const praktijkCode = req.session.practiceCode;
    const role = req.session.role;
    const organisationCodes = role === 'organisation' 
      ? (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean)
      : [];

    const rows = await withReadConnection(async (client) => {
      if (praktijkCode) {
        // Practice gebruiker — filter op eigen praktijkcode
        const q = `SELECT nc.*, 
             COUNT(DISTINCT ne.id) FILTER (WHERE ne.verstuurd) AS mails_verstuurd,
             COUNT(DISTINCT nr.id) AS reacties,
             COUNT(DISTINCT nt.id) FILTER (WHERE nt.status = 'open') AS open_taken
           FROM nazorg_clienten nc
           LEFT JOIN nazorg_emails ne ON ne.client_id = nc.id
           LEFT JOIN nazorg_reacties nr ON nr.client_id = nc.id
           LEFT JOIN nazorg_taken nt ON nt.client_id = nc.id
           WHERE nc.praktijk_code = $1
           GROUP BY nc.id ORDER BY nc.aangemaakt_op DESC`;
        return (await client.query(q, [praktijkCode])).rows;
      } else if (role === 'organisation' && organisationCodes.length > 0) {
        // Organisatie gebruiker — filter op gekoppelde praktijkcodes
        const q = `SELECT nc.*, 
             COUNT(DISTINCT ne.id) FILTER (WHERE ne.verstuurd) AS mails_verstuurd,
             COUNT(DISTINCT nr.id) AS reacties,
             COUNT(DISTINCT nt.id) FILTER (WHERE nt.status = 'open') AS open_taken
           FROM nazorg_clienten nc
           LEFT JOIN nazorg_emails ne ON ne.client_id = nc.id
           LEFT JOIN nazorg_reacties nr ON nr.client_id = nc.id
           LEFT JOIN nazorg_taken nt ON nt.client_id = nc.id
           WHERE nc.praktijk_code = ANY($1)
           GROUP BY nc.id ORDER BY nc.aangemaakt_op DESC`;
        return (await client.query(q, [organisationCodes])).rows;
      } else if (role === 'admin') {
        // Admin — alle cliënten
        const q = `SELECT nc.*,
             COUNT(DISTINCT ne.id) FILTER (WHERE ne.verstuurd) AS mails_verstuurd,
             COUNT(DISTINCT nr.id) AS reacties,
             COUNT(DISTINCT nt.id) FILTER (WHERE nt.status = 'open') AS open_taken
           FROM nazorg_clienten nc
           LEFT JOIN nazorg_emails ne ON ne.client_id = nc.id
           LEFT JOIN nazorg_reacties nr ON nr.client_id = nc.id
           LEFT JOIN nazorg_taken nt ON nt.client_id = nc.id
           GROUP BY nc.id ORDER BY nc.aangemaakt_op DESC`;
        return (await client.query(q)).rows;
      } else {
        return [];
      }
    });
    res.json({ success: true, clienten: rows });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/nazorg/client/:id
app.get('/api/nazorg/client/:id', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const praktijkCode = req.session.practiceCode;
    const role = req.session.role;
    const organisationCodes = role === 'organisation'
      ? (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean)
      : [];

    const data = await withReadConnection(async (client) => {
      const c = (await client.query('SELECT * FROM nazorg_clienten WHERE id=$1', [id])).rows[0];
      if (!c) return null;

      // Toegangscheck
      if (role !== 'admin') {
        if (praktijkCode && c.praktijk_code !== praktijkCode) return null;
        if (role === 'organisation' && !organisationCodes.includes(c.praktijk_code)) return null;
      }

      const emails = (await client.query('SELECT * FROM nazorg_emails WHERE client_id=$1 ORDER BY mail_nummer', [id])).rows;
      const reacties = (await client.query('SELECT * FROM nazorg_reacties WHERE client_id=$1 ORDER BY mail_nummer', [id])).rows;
      const taken = (await client.query('SELECT * FROM nazorg_taken WHERE client_id=$1 ORDER BY aangemaakt_op DESC', [id])).rows;
      return { client: c, emails, reacties, taken };
    });
    if (!data) return res.status(404).json({ success: false, error: 'Niet gevonden' });
    res.json({ success: true, ...data });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/nazorg/taken
app.get('/api/nazorg/taken', requireAuth, async (req, res) => {
  try {
    const praktijkCode = req.session.practiceCode;
    const role = req.session.role;
    const organisationCodes = role === 'organisation'
      ? (req.session.organisationCodes || '').split(',').map(c => c.trim()).filter(Boolean)
      : [];

    const rows = await withReadConnection(async (client) => {
      if (praktijkCode) {
        const q = `SELECT nt.*, nc.naam as client_naam, nc.email as client_email, nc.telefoon as client_telefoon
           FROM nazorg_taken nt 
           JOIN nazorg_clienten nc ON nc.id = nt.client_id
           WHERE nt.status = 'open' AND nt.praktijk_code = $1 ORDER BY nt.aangemaakt_op DESC`;
        return (await client.query(q, [praktijkCode])).rows;
      } else if (role === 'organisation' && organisationCodes.length > 0) {
        const q = `SELECT nt.*, nc.naam as client_naam, nc.email as client_email, nc.telefoon as client_telefoon
           FROM nazorg_taken nt 
           JOIN nazorg_clienten nc ON nc.id = nt.client_id
           WHERE nt.status = 'open' AND nt.praktijk_code = ANY($1) ORDER BY nt.aangemaakt_op DESC`;
        return (await client.query(q, [organisationCodes])).rows;
      } else if (role === 'admin') {
        const q = `SELECT nt.*, nc.naam as client_naam, nc.email as client_email, nc.telefoon as client_telefoon
           FROM nazorg_taken nt 
           JOIN nazorg_clienten nc ON nc.id = nt.client_id
           WHERE nt.status = 'open' ORDER BY nt.aangemaakt_op DESC`;
        return (await client.query(q)).rows;
      } else {
        return [];
      }
    });
    res.json({ success: true, taken: rows });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// PATCH /api/nazorg/taak/:id
app.patch('/api/nazorg/taak/:id', requireAuth, async (req, res) => {
  try {
    await withWriteConnection(async (client) => {
      await client.query('UPDATE nazorg_taken SET status=$1 WHERE id=$2', ['afgehandeld', req.params.id]);
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// DELETE /api/nazorg/client/:id
app.delete('/api/nazorg/client/:id', requireAuth, async (req, res) => {
  try {
    await withWriteConnection(async (client) => {
      await client.query('DELETE FROM nazorg_clienten WHERE id=$1', [req.params.id]);
    });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// POST /api/nazorg/start — start klantenreis
app.post('/api/nazorg/start', requireAuth, async (req, res) => {
  try {
    const { naam, email, telefoon, behandelaar, laatste_behandeling, praktijk_code } = req.body;
    if (!naam || !email || !laatste_behandeling) {
      return res.status(400).json({ success: false, error: 'Naam, e-mail en datum zijn verplicht' });
    }
    const praktijkCode = praktijk_code || req.session.practiceCode;
    if (!praktijkCode) return res.status(400).json({ success: false, error: 'Praktijkcode ontbreekt' });

    const baseDate = new Date(laatste_behandeling);

    const mail1 = new Date(baseDate); mail1.setDate(mail1.getDate() + 14);
    const mail2 = new Date(baseDate); mail2.setDate(mail2.getDate() + 56);  // 8 weken
    const mail3 = new Date(baseDate); mail3.setDate(mail3.getDate() + 90);  // 3 maanden

    const clientId = await withWriteConnection(async (client) => {
      const r = await client.query(
        `INSERT INTO nazorg_clienten (praktijk_code, naam, email, telefoon, behandelaar, laatste_behandeling)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
        [praktijkCode, naam, email, telefoon||null, behandelaar||null, laatste_behandeling]
      );
      const id = r.rows[0].id;
      await client.query(
        `INSERT INTO nazorg_emails (client_id, mail_nummer, gepland_op) VALUES ($1,1,$2),($1,2,$3),($1,3,$4)`,
        [id, mail1.toISOString(), mail2.toISOString(), mail3.toISOString()]
      );
      return id;
    });

    res.json({ success: true, client_id: clientId });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/nazorg/reactie?token=...&nr=... — reactieformulier
app.get('/api/nazorg/reactie', async (req, res) => {
  const { token, nr } = req.query;
  if (!token || !nr) return res.status(400).send('Ongeldige link.');
  res.send(`<!DOCTYPE html><html lang="nl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Nazorgcheck</title>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:'DM Sans',sans-serif;background:#f4f4f6;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;}
.card{background:white;border-radius:12px;padding:40px;max-width:500px;width:100%;box-shadow:0 4px 24px rgba(0,0,0,.08);}
h1{font-size:20px;color:#0f0f12;margin-bottom:8px;}
.sub{color:#6b7280;font-size:14px;margin-bottom:28px;line-height:1.5;}
.vraag{margin-bottom:28px;}
.vraag label{display:block;font-size:14px;font-weight:600;color:#0f0f12;margin-bottom:12px;}
.schaal{display:flex;gap:5px;flex-wrap:nowrap;}
.schaal input[type=radio]{display:none;}
.schaal label{flex:1;min-width:0;height:40px;display:flex;align-items:center;justify-content:center;border:1.5px solid #e4e4e8;border-radius:8px;cursor:pointer;font-size:13px;font-weight:600;color:#5a5a72;transition:all .15s;}
.schaal input:checked+label{background:#2BB8A3;color:white;border-color:#2BB8A3;}
textarea{width:100%;padding:10px 12px;border:1.5px solid #e4e4e8;border-radius:8px;font-size:14px;font-family:inherit;resize:vertical;min-height:80px;margin-top:8px;}
.btn{width:100%;padding:13px;background:#2BB8A3;color:white;border:none;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer;font-family:inherit;margin-top:8px;}
.btn:disabled{opacity:.5;}
#bedankt{display:none;text-align:center;}
.check{width:64px;height:64px;background:#e6f6ec;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 20px;font-size:30px;}
</style></head><body>
<div class="card">
  <div id="formView">
    <h1>Nazorgcheck: Mail ${nr}</h1>
    <p class="sub">Beantwoord de twee vragen hieronder. Dit duurt minder dan een minuut.</p>
    <div class="vraag">
      <label>Vraag 1: Hoe ervaart u uw herstel? (1 = volledig hersteld / 10 = klachten sterk toegenomen)</label>
      <div class="schaal">${[1,2,3,4,5,6,7,8,9,10].map(n=>`<input type="radio" name="herstel" id="h${n}" value="${n}"><label for="h${n}">${n}</label>`).join('')}</div>
    </div>
    <div class="vraag">
      <label>Vraag 2: Hoe beoordeelt u uw pijn? (1 = geen pijn / 10 = ondraaglijke pijn)</label>
      <div class="schaal">${[1,2,3,4,5,6,7,8,9,10].map(n=>`<input type="radio" name="pijn" id="p${n}" value="${n}"><label for="p${n}">${n}</label>`).join('')}</div>
    </div>
    <div class="vraag">
      <label>Opmerking (optioneel)</label>
      <textarea id="opmerking" placeholder="Eventuele toelichting..."></textarea>
    </div>
    <button class="btn" onclick="verstuur()">Verstuur antwoord</button>
    <p id="err" style="color:#e5334a;font-size:13px;margin-top:10px;"></p>
  </div>
  <div id="bedankt">
    <div class="check">✓</div>
    <h1 style="margin-bottom:10px;">Bedankt voor uw reactie!</h1>
    <p style="color:#6b7280;font-size:14px;line-height:1.6;">Uw antwoorden zijn ontvangen. Indien nodig nemen wij contact met u op.</p>
  </div>
</div>
<script>
async function verstuur() {
  const herstel = document.querySelector('input[name=herstel]:checked')?.value;
  const pijn = document.querySelector('input[name=pijn]:checked')?.value;
  const opmerking = document.getElementById('opmerking').value.trim();
  if (!herstel || !pijn) { document.getElementById('err').textContent = 'Beantwoord beide vragen.'; return; }
  const res = await fetch('/api/nazorg/reactie', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ token: '${token}', nr: ${nr}, herstel_cijfer: +herstel, pijn_score: +pijn, opmerking })
  });
  const data = await res.json();
  if (data.success) {
    document.getElementById('formView').style.display = 'none';
    document.getElementById('bedankt').style.display = 'block';
  } else {
    document.getElementById('err').textContent = data.error || 'Er is een fout opgetreden.';
  }
}
</script></body></html>`);
});

// POST /api/nazorg/reactie — sla reactie op
app.post('/api/nazorg/reactie', async (req, res) => {
  try {
    const { token, nr, herstel_cijfer, pijn_score, opmerking } = req.body;
    if (!token || !nr || herstel_cijfer == null || pijn_score == null) {
      return res.status(400).json({ success: false, error: 'Ongeldige data' });
    }

    // Verifieer token en vind client
    const client_id = await withReadConnection(async (client) => {
      // Token is HMAC van client_id+nr — zoek alle clients en verifieer
      const emails = (await client.query(
        `SELECT ne.client_id FROM nazorg_emails ne WHERE ne.mail_nummer = $1`, [nr]
      )).rows;
      for (const row of emails) {
        const expectedToken = generateActionToken(row.client_id + '-nazorg-' + nr, 'dhc-nazorg');
        if (token === expectedToken) return row.client_id;
      }
      return null;
    });

    if (!client_id) return res.status(400).json({ success: false, error: 'Ongeldige of verlopen link' });

    // Sla reactie op
    await withWriteConnection(async (client) => {
      // Verwijder bestaande reactie voor dit mail_nummer als die er al is
      await client.query('DELETE FROM nazorg_reacties WHERE client_id=$1 AND mail_nummer=$2', [client_id, nr]);
      await client.query(
        `INSERT INTO nazorg_reacties (client_id, mail_nummer, herstel_cijfer, pijn_score, opmerking, token)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [client_id, nr, herstel_cijfer, pijn_score, opmerking||null, token]
      );
    });

    // Als score >= 6 op pijn of herstel >= 6 → maak taak aan
    if (pijn_score >= 6 || herstel_cijfer >= 6) {
      const clientData = await withReadConnection(async (client) => {
        return (await client.query('SELECT * FROM nazorg_clienten WHERE id=$1', [client_id])).rows[0];
      });
      if (clientData) {
        await withWriteConnection(async (client) => {
          // Check of er al een open taak is voor dit mail_nummer
          const bestaand = (await client.query(
            `SELECT id FROM nazorg_taken WHERE client_id=$1 AND omschrijving LIKE $2 AND status='open'`,
            [client_id, `%Mail ${nr}%`]
          )).rows;
          if (!bestaand.length) {
            await client.query(
              `INSERT INTO nazorg_taken (client_id, praktijk_code, omschrijving, type, client_naam, client_email, client_telefoon)
               VALUES ($1,$2,$3,$4,$5,$6,$7)`,
              [client_id, clientData.praktijk_code,
               `Score ${pijn_score >= 6 ? 'pijn: ' + pijn_score : ''} ${herstel_cijfer >= 6 ? 'herstel: ' + herstel_cijfer : ''} - Mail ${nr} - Bel terug`.trim(),
               'terugbelverzoek',
               clientData.naam, clientData.email, clientData.telefoon||null]
            );
          }
        });
      }
    }

    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// GET /api/check-nazorg — cron: stuur geplande nazorg emails
app.get('/api/check-nazorg', requireCron, async (req, res) => {
  try {
    const now = new Date();
    const teVersturen = await withReadConnection(async (client) => {
      // Vangnet: maximaal 14 dagen achterstand versturen, oudere mails overslaan
      return (await client.query(
        `SELECT ne.id, ne.client_id, ne.mail_nummer, nc.naam, nc.email, nc.behandelaar, nc.praktijk_code,
                p.naam as praktijk_naam, p.email_to
         FROM nazorg_emails ne
         JOIN nazorg_clienten nc ON nc.id = ne.client_id
         LEFT JOIN praktijken p ON p.code = nc.praktijk_code
         WHERE ne.verstuurd = FALSE AND ne.gepland_op <= $1 AND nc.status = 'actief'
           AND ne.gepland_op >= NOW() - interval '14 days'`,
        [now.toISOString()]
      )).rows;
    });

    let verstuurd = 0;
    const baseUrl = 'https://dynamic-health-consultancy.nl';

    for (const mail of teVersturen) {
      try {
        const token = generateActionToken(mail.client_id + '-nazorg-' + mail.mail_nummer, 'dhc-nazorg');
        const praktijkNaam = mail.praktijk_naam || mail.praktijk_code || 'Uw fysiotherapiepraktijk';
        const subject = nazorgMailSubject(mail.mail_nummer);
        const html = nazorgMailBody(mail.mail_nummer, mail.naam, praktijkNaam, mail.behandelaar, token, baseUrl);

        await sendMailResilient({
          from: `"${praktijkNaam}" <${process.env.SMTP_FROM || 'info@dynamic-health-consultancy.nl'}>`,
          to: mail.email,
          subject,
          html
        });

        await withWriteConnection(async (client) => {
          await client.query(
            'UPDATE nazorg_emails SET verstuurd=TRUE, verstuurd_op=$1 WHERE id=$2',
            [now.toISOString(), mail.id]
          );
        });

        // Als mail 3 verstuurd: zet client op voltooid
        if (mail.mail_nummer === 3) {
          await withWriteConnection(async (client) => {
            await client.query('UPDATE nazorg_clienten SET status=$1 WHERE id=$2', ['voltooid', mail.client_id]);
          });
        }

        verstuurd++;
        console.log(`✅ Nazorg mail ${mail.mail_nummer} verstuurd aan ${mail.email}`);
      } catch (mailErr) {
        console.error(`❌ Nazorg mail fout voor ${mail.email}:`, mailErr.message);
      }
    }

    res.json({ success: true, verstuurd, gepland: teVersturen.length });
  } catch (e) {
    console.error('Nazorg cron fout:', e.message);
    res.status(500).json({ success: false, error: e.message });
  }
});

// PATCH /api/leads/:id — update lead status/funnel vanuit dashboard
app.patch('/api/leads/:id', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { funnel_stage, status } = req.body;
    await withWriteConnection(async (client) => {
      const lead = (await client.query('SELECT praktijk_code FROM public.leads WHERE id=$1', [id])).rows[0];
      if (!lead) return;
      if (!mayManagePractice(req, lead.praktijk_code)) throw Object.assign(new Error('Geen toegang'), { status: 403 });
      await client.query('UPDATE public.leads SET funnel_stage=$1, status=$2 WHERE id=$3', [funnel_stage, status, id]);
    });
    res.json({ success: true });
  } catch (e) {
    if (e.status === 403) return res.status(403).json({ success: false, error: 'Geen toegang' });
    res.status(500).json({ success: false, error: e.message });
  }
});

// DELETE /api/leads/:id — verwijder lead vanuit dashboard (incl. bijbehorende
// belpogingen, events en notities zodat er geen weesrijen achterblijven)
app.delete('/api/leads/:id', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    await withWriteConnection(async (client) => {
      // Eerst controleren of deze gebruiker de lead mag verwijderen.
      const lead = (await client.query('SELECT praktijk_code FROM public.leads WHERE id=$1', [id])).rows[0];
      if (!lead) return;
      if (!mayManagePractice(req, lead.praktijk_code)) throw Object.assign(new Error('Geen toegang'), { status: 403 });
      // Spoor bewaren ZONDER persoonsgegevens (migratie 035), zodat een verschil met Meta
      // achteraf te verklaren is. Best-effort: ontbreekt de tabel, dan gaat het verwijderen gewoon door.
      await client.query(
        `INSERT INTO public.leads_verwijderd (lead_id, praktijk_code, aangemaakt_op, bron, funnel_stage, meta_event_id, fbclid, utm_campaign, verwijderd_door)
         SELECT l.id, l.praktijk_code, l.aangemaakt_op, l.bron, to_jsonb(l)->>'funnel_stage', to_jsonb(l)->>'meta_event_id', to_jsonb(l)->>'fbclid', to_jsonb(l)->>'utm_campaign', $2
           FROM public.leads l WHERE l.id=$1`,
        [id, String(req.session?.email || req.session?.userId || 'onbekend').slice(0, 200)]
      ).catch(() => {});
      // Kinderen opruimen (best-effort; tabel kan ontbreken vóór migratie).
      await client.query('DELETE FROM belpogingen WHERE lead_id=$1', [id]).catch(() => {});
      await client.query('DELETE FROM lead_events WHERE lead_id=$1', [id]).catch(() => {});
      await client.query('DELETE FROM public.lead_notes WHERE lead_id=$1', [id]).catch(() => {});
      await client.query('DELETE FROM public.leads WHERE id=$1', [id]);
    });
    res.json({ success: true });
  } catch (e) {
    if (e.status === 403) return res.status(403).json({ success: false, error: 'Geen toegang' });
    res.status(500).json({ success: false, error: e.message });
  }
});

// Welke optionele lead-kolommen/tabel bestaan al? Zo blijft o.a. het
// notitie-aantal correct, ook als gezien_op of appointment_type nog ontbreken
// (dan telt de oude alles-of-niets-terugval de notities ten onrechte op 0).
let _leadSchemaCache = null;
async function leadSchemaFlags(client) {
  if (_leadSchemaCache) return _leadSchemaCache;
  const flags = { gezien: false, apptType: false, notes: false };
  try {
    const r = await client.query(`
      SELECT
        EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='leads' AND column_name='gezien_op') AS gezien,
        EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='leads' AND column_name='appointment_type') AS appt,
        EXISTS(SELECT 1 FROM information_schema.tables  WHERE table_schema='public' AND table_name='lead_notes') AS notes`);
    const row = r.rows[0] || {};
    flags.gezien = !!row.gezien; flags.apptType = !!row.appt; flags.notes = !!row.notes;
  } catch (_) { return flags; }
  // Alleen cachen als alles bestaat; anders opnieuw proberen (migratie kan later draaien).
  if (flags.gezien && flags.apptType && flags.notes) _leadSchemaCache = flags;
  return flags;
}

// GET /api/leads/overzicht — volledig leadoverzicht voor het leadscherm (tabbladen)
app.get('/api/leads/overzicht', requireAuth, async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    const q = (req.query.q || '').toString().trim().slice(0, 100);

    const rows = await withReadConnection(async (client) => {
      const flags = await leadSchemaFlags(client);
      const bucketExpr = `
        CASE
          WHEN l.funnel_stage = 'won' THEN 'lid'
          WHEN l.funnel_stage = 'lost' THEN 'geen_interesse'
          WHEN l.status = 'Bedenktijd' THEN 'bedenktijd'
          WHEN (l.appointment_datetime IS NOT NULL OR l.appointment_date IS NOT NULL) THEN 'benaderd'
          WHEN EXISTS (SELECT 1 FROM belpogingen bp WHERE bp.lead_id = l.id) THEN 'benaderd'
          ELSE 'nieuw'
        END`;

      // Elk optioneel onderdeel apart: een ontbrekende kolom mag nooit een ander
      // veld (zoals het notitie-aantal) op 0 zetten.
      const apptType = flags.apptType
        ? `COALESCE(NULLIF(l.appointment_type,''), ${APPT_TYPE_FROM_EVENTS}, 'vitaliteitscheck')`
        : `COALESCE(${APPT_TYPE_FROM_EVENTS}, 'vitaliteitscheck')`;
      const gezien = flags.gezien ? `l.gezien_op` : `NULL::timestamptz`;
      const notes = flags.notes ? `(SELECT COUNT(*) FROM public.lead_notes n WHERE n.lead_id = l.id)::int` : `0`;

      let sql = `
        SELECT l.id, l.praktijk_code, l.volledige_naam, l.emailadres, l.telefoon, l.bron, l.behandelaar,
               l.aangemaakt_op, l.appointment_date, l.appointment_time, l.appointment_datetime,
               COALESCE(l.appointment_datetime,
                 CASE WHEN l.appointment_date IS NOT NULL AND l.appointment_time IS NOT NULL
                   THEN timezone('Europe/Amsterdam', (l.appointment_date::date + l.appointment_time::time)::timestamp)
                   WHEN l.appointment_date IS NOT NULL
                   THEN timezone('Europe/Amsterdam', (l.appointment_date::date + '09:00'::time)::timestamp)
                   ELSE NULL END) AS appt_dt,
               l.funnel_stage, l.status,
               ${apptType} AS appointment_type,
               ${gezien} AS gezien_op,
               (SELECT COUNT(*) FROM belpogingen bp WHERE bp.lead_id = l.id)::int AS aantal_pogingen,
               ${notes} AS aantal_notities,
               ${bucketExpr} AS bucket
        FROM public.leads l
        WHERE 1=1`;
      const params = [];
      if (practice) { params.push(practice); sql += ` AND l.praktijk_code = $${params.length}`; }
      if (q) {
        params.push('%' + q + '%');
        const p = '$' + params.length;
        sql += ` AND (l.volledige_naam ILIKE ${p} OR l.emailadres ILIKE ${p} OR l.telefoon ILIKE ${p})`;
      }
      sql += ` ORDER BY l.aangemaakt_op DESC LIMIT 1000`;
      return (await client.query(sql, params)).rows;
    });

    const leads = rows.map(r => ({ ...r, appointment_datetime: r.appt_dt || r.appointment_datetime }));
    res.json({ success: true, leads });
  } catch (e) {
    console.error('Leads overzicht error:', e.message);
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/leads/nieuw-count — aantal nieuwe, nog niet geziene leads (sidebar-badge)
app.get('/api/leads/nieuw-count', requireAuth, async (req, res) => {
  try {
    const practice = enforcePracticeAccess(req, res);
    if (practice === false) return;
    const count = await withReadConnection(async (client) => {
      let sql = `
        SELECT COUNT(*)::int AS c
        FROM public.leads l
        WHERE l.gezien_op IS NULL
          AND l.funnel_stage NOT IN ('won','lost')
          AND (l.status IS DISTINCT FROM 'Bedenktijd')
          AND l.appointment_datetime IS NULL
          AND l.appointment_date IS NULL
          AND NOT EXISTS (SELECT 1 FROM belpogingen bp WHERE bp.lead_id = l.id)`;
      const params = [];
      if (practice) { params.push(practice); sql += ` AND l.praktijk_code = $${params.length}`; }
      try {
        return (await client.query(sql, params)).rows[0].c;
      } catch (e) {
        if (/gezien_op/i.test(e.message) && /(column|does not exist)/i.test(e.message)) return 0;
        throw e;
      }
    });
    res.json({ success: true, count });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/leads/:id/notities — notities-tijdlijn van een lead
app.get('/api/leads/:id/notities', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const notes = await withReadConnection(async (client) => {
      const lead = (await client.query('SELECT praktijk_code FROM public.leads WHERE id=$1', [id])).rows[0];
      if (!lead || !mayManagePractice(req, lead.praktijk_code)) return null;
      try {
        return (await client.query(
          `SELECT id, auteur, tekst, aangemaakt_op FROM public.lead_notes WHERE lead_id=$1 ORDER BY aangemaakt_op DESC`,
          [id]
        )).rows;
      } catch (e) {
        if (/lead_notes/i.test(e.message) && /(relation|does not exist)/i.test(e.message)) return [];
        throw e;
      }
    });
    if (notes === null) return res.status(404).json({ success: false, error: 'Lead niet gevonden' });
    res.json({ success: true, notities: notes });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// POST /api/leads/:id/notities — nieuwe notitie toevoegen (auteur = ingelogde gebruiker)
app.post('/api/leads/:id/notities', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const tekst = ((req.body && req.body.tekst) || '').toString().trim();
    if (!tekst) return res.status(400).json({ success: false, error: 'Lege notitie' });
    if (tekst.length > 4000) return res.status(400).json({ success: false, error: 'Notitie te lang' });
    const auteur = req.session.email || 'Onbekend';
    const note = await withWriteConnection(async (client) => {
      const leadRow = (await client.query('SELECT praktijk_code FROM public.leads WHERE id=$1', [id])).rows[0];
      if (!leadRow || !mayManagePractice(req, leadRow.praktijk_code)) return null;
      // Tabel desnoods hier aanmaken zodat notities altijd werken (geen handmatige
      // migratie nodig). Mislukt dit door rechten, dan vangt de 503 hieronder het op.
      await client.query(`
        CREATE TABLE IF NOT EXISTS public.lead_notes (
          id BIGSERIAL PRIMARY KEY,
          lead_id BIGINT NOT NULL,
          praktijk_code TEXT NOT NULL,
          auteur TEXT,
          tekst TEXT NOT NULL,
          aangemaakt_op TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`).catch(() => {});
      return (await client.query(
        `INSERT INTO public.lead_notes (lead_id, praktijk_code, auteur, tekst)
         VALUES ($1,$2,$3,$4) RETURNING id, auteur, tekst, aangemaakt_op`,
        [id, leadRow.praktijk_code, auteur, tekst]
      )).rows[0];
    });
    if (note === null) return res.status(404).json({ success: false, error: 'Lead niet gevonden' });
    res.json({ success: true, notitie: note });
  } catch (e) {
    if (/lead_notes/i.test(e.message) && /(relation|does not exist)/i.test(e.message)) {
      return res.status(503).json({ success: false, error: 'Notities nog niet beschikbaar (migratie vereist)' });
    }
    console.error('Notitie toevoegen error:', e.message);
    res.status(500).json({ success: false, error: e.message });
  }
});

// POST /api/leads/:id/gezien — markeer lead als gezien (nieuwe-lead-badge verdwijnt)
app.post('/api/leads/:id/gezien', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    await withWriteConnection(async (client) => {
      const lead = (await client.query('SELECT praktijk_code FROM public.leads WHERE id=$1', [id])).rows[0];
      if (!lead || !mayManagePractice(req, lead.praktijk_code)) return;
      try {
        await client.query(`UPDATE public.leads SET gezien_op = COALESCE(gezien_op, NOW()) WHERE id=$1`, [id]);
      } catch (e) {
        if (!(/gezien_op/i.test(e.message) && /(column|does not exist)/i.test(e.message))) throw e;
      }
    });
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// ==================== BELPOGINGEN ====================

// POST /api/belpoging — registreer een belpoging vanuit email link
app.get('/api/belpoging-registreer', async (req, res) => {
  try {
    const { lead_id, practice_code, token } = req.query;
    if (!lead_id || !practice_code || !token) return res.status(400).send('Ongeldige parameters');

    const expectedToken = generateActionToken(lead_id + '-belpoging', practice_code);
    if (token !== expectedToken) return res.status(401).send('Ongeldige token');

    const lead = await withReadConnection(async (client) => {
      return (await client.query('SELECT * FROM public.leads WHERE id=$1 AND praktijk_code=$2', [lead_id, practice_code])).rows[0];
    });
    if (!lead) return res.status(404).send('Lead niet gevonden');

    // Tel bestaande belpogingen
    const existing = await withReadConnection(async (client) => {
      return (await client.query('SELECT COUNT(*) as cnt FROM belpogingen WHERE lead_id=$1', [lead_id])).rows[0];
    });
    const pogingNummer = parseInt(existing.cnt) + 1;

    // Registreer belpoging
    await withWriteConnection(async (client) => {
      await client.query(
        `INSERT INTO belpogingen (lead_id, praktijk_code, poging_nummer, uitkomst, aangemaakt_op)
         VALUES ($1, $2, $3, 'geen_gehoor', NOW())`,
        [lead_id, practice_code, pogingNummer]
      );
      // Update lead funnel stage naar benaderd als nog niet
      await client.query(
        `UPDATE public.leads SET funnel_stage = 'intent', status = 'Benaderd', contacted_at = NOW()
         WHERE id = $1 AND (funnel_stage = 'awareness' OR funnel_stage IS NULL)`,
        [lead_id]
      );
    });

    console.log(`[BELPOGING] Poging ${pogingNummer} geregistreerd voor lead ${lead_id}`);

    res.send(`<!DOCTYPE html>
      <html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <style>body{font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;background:#f4f4f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;}
      .card{background:white;border-radius:12px;padding:40px;max-width:460px;text-align:center;}
      h1{font-size:20px;color:#1A1D21;margin:0 0 12px;}
      p{font-size:15px;color:#5F5E5A;line-height:1.7;margin:0 0 20px;}
      .btn{display:inline-block;background:#333399;color:white;padding:12px 28px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;}</style></head>
      <body><div class="card">
        <div style="width:48px;height:48px;background:#e8f5e9;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#166534" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
        </div>
        <h1>Belpoging geregistreerd</h1>
        <p>Poging ${pogingNummer} voor <strong>${lead.volledige_naam}</strong> is opgeslagen. U kunt de lead beheren via het dashboard.</p>
        <a href="https://dynamic-health-consultancy.nl/portaal.html" class="btn">Ga naar portaal</a>
        <p style="margin-top:16px;font-size:13px;color:#9090a8;">U wordt na 20 seconden automatisch doorgestuurd.</p>
      </div>
      <script>setTimeout(()=>window.location.href='https://dynamic-health-consultancy.nl/portaal.html',20000);</script>
      </body></html>`);
  } catch (error) {
    console.error('Belpoging registreer error:', error);
    res.status(500).send('Er is een fout opgetreden.');
  }
});

// GET /api/belpogingen — lijst voor dashboard
app.get('/api/belpogingen', requireAuth, async (req, res) => {
  try {
    const requested = req.query.practice ? String(req.query.practice) : null;
    const allowed = allowedPracticeCodes(req); // null = admin (alles)
    // Filter: één gevraagde locatie (mits toegestaan) of ALLE toegestane locaties
    // (organisatie-accounts zien zo al hun locaties, niet enkel de eerste).
    let filterCodes = null;
    if (allowed === null) {
      filterCodes = requested ? [requested] : null;
    } else {
      if (!allowed.length) return res.json({ success: true, belpogingen: [] });
      filterCodes = (requested && allowed.includes(requested)) ? [requested] : allowed;
    }

    const rows = await withReadConnection(async (client) => {
      let q = `
        SELECT
          l.id, l.volledige_naam, l.telefoon, l.emailadres, l.funnel_stage,
          l.praktijk_code,
          COUNT(b.id) as aantal_pogingen,
          MAX(b.aangemaakt_op) as laatste_poging,
          MAX(b.volgende_belpoging) as volgende_belpoging,
          (ARRAY_AGG(b.notitie ORDER BY b.aangemaakt_op DESC) FILTER (WHERE b.notitie IS NOT NULL))[1] as notitie,
          json_agg(json_build_object(
            'id', b.id,
            'poging_nummer', b.poging_nummer,
            'uitkomst', b.uitkomst,
            'notitie', b.notitie,
            'aangemaakt_op', b.aangemaakt_op,
            'volgende_belpoging', b.volgende_belpoging
          ) ORDER BY b.poging_nummer DESC) as pogingen
        FROM belpogingen b
        JOIN public.leads l ON l.id = b.lead_id
        WHERE l.funnel_stage NOT IN ('won', 'lost')
          AND l.appointment_date IS NULL`;

      const params = [];
      if (filterCodes) {
        params.push(filterCodes);
        q += ` AND l.praktijk_code = ANY($${params.length})`;
      }

      q += ` GROUP BY l.id, l.volledige_naam, l.telefoon, l.emailadres, l.funnel_stage, l.praktijk_code
             ORDER BY MAX(b.volgende_belpoging) ASC NULLS LAST, MAX(b.aangemaakt_op) DESC`;

      return (await client.query(q, params)).rows;
    });

    res.json({ success: true, belpogingen: rows });
  } catch (e) {
    console.error('Belpogingen error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// POST /api/belpoging — nieuwe poging registreren vanuit dashboard
app.post('/api/belpoging', requireAuth, async (req, res) => {
  try {
    const { lead_id, uitkomst, notitie, volgende_belpoging } = req.body;
    // Knop "Bedenktijd" in het belpogingenvenster: lead gesproken, wil nog nadenken.
    // Zet de status op Bedenktijd (geen automatische 48-uursmail; die hoort bij de mailflow).
    const bedenktijd = req.body && req.body.bedenktijd === true;
    if (!lead_id) return res.status(400).json({ error: 'lead_id ontbreekt' });

    // Alleen leads van een praktijk die deze gebruiker mag beheren.
    const lead = await withReadConnection(async (client) => (await client.query(
      'SELECT praktijk_code FROM public.leads WHERE id=$1', [lead_id]
    )).rows[0]);
    if (!lead) return res.status(404).json({ error: 'Lead niet gevonden' });
    if (!mayManagePractice(req, lead.praktijk_code)) return res.status(403).json({ error: 'Geen toegang' });

    // Nooit dubbel (december 2026: een dubbele klik op "Poging registreren" gaf twee pogingen in
    // dezelfde minuut). Per lead om de beurt (advisory lock in een transactie), de telling op de
    // schrijfverbinding, en dezelfde poging (zelfde uitkomst en notitie) binnen 15 seconden telt als
    // dezelfde: dan wordt niets opnieuw opgeslagen. Oude werking: BELPOGING_DEDUP=0.
    const dedupOn = process.env.BELPOGING_DEDUP !== '0';
    let pogingNummer = null;
    let duplicate = false;

    await withWriteConnection(async (client) => {
      if (dedupOn) {
        await client.query('BEGIN');
        try {
          await client.query("SELECT pg_advisory_xact_lock(hashtext('belpoging:' || $1::text))", [String(lead_id)]);
          const dup = (await client.query(
            `SELECT poging_nummer FROM belpogingen
              WHERE lead_id=$1 AND uitkomst=$2 AND COALESCE(notitie,'')=COALESCE($3,'')
                AND aangemaakt_op > NOW() - interval '15 seconds'
              ORDER BY aangemaakt_op DESC LIMIT 1`,
            [lead_id, uitkomst || 'geen_gehoor', notitie || null]
          )).rows[0];
          if (dup) { duplicate = true; pogingNummer = dup.poging_nummer; await client.query('COMMIT'); return; }
          const cnt = (await client.query('SELECT COUNT(*) AS cnt FROM belpogingen WHERE lead_id=$1', [lead_id])).rows[0];
          pogingNummer = parseInt(cnt.cnt, 10) + 1;
          await client.query(
            `INSERT INTO belpogingen (lead_id, praktijk_code, poging_nummer, uitkomst, notitie, volgende_belpoging, aangemaakt_op)
             VALUES ($1, (SELECT praktijk_code FROM leads WHERE id=$1), $2, $3, $4, $5, NOW())`,
            [lead_id, pogingNummer, uitkomst || 'geen_gehoor', notitie || null, volgende_belpoging || null]
          );
          await client.query('COMMIT');
        } catch (e) {
          await client.query('ROLLBACK').catch(() => {});
          throw e;
        }
      } else {
        const existing = (await client.query('SELECT COUNT(*) as cnt FROM belpogingen WHERE lead_id=$1', [lead_id])).rows[0];
        pogingNummer = parseInt(existing.cnt) + 1;
        await client.query(
          `INSERT INTO belpogingen (lead_id, praktijk_code, poging_nummer, uitkomst, notitie, volgende_belpoging, aangemaakt_op)
           VALUES ($1, (SELECT praktijk_code FROM leads WHERE id=$1), $2, $3, $4, $5, NOW())`,
          [lead_id, pogingNummer, uitkomst || 'geen_gehoor', notitie || null, volgende_belpoging || null]
        );
      }
    });
    // Ook bij een dubbele aanvraag de status bijwerken: dat is altijd hetzelfde resultaat, en zo gaat
    // "Bedenktijd" vlak na een gewone poging met dezelfde notitie niet verloren.
    await withWriteConnection(async (client) => {
      // Een lead in bedenktijd blijft in bedenktijd bij een volgende poging (tot afspraak, lid
      // of geen interesse). Oude werking (altijd terug naar Benaderd): BELPOGING_KEEP_BEDENKTIJD=0.
      const keepBedenktijd = process.env.BELPOGING_KEEP_BEDENKTIJD !== '0';
      const statusSql = bedenktijd
        ? `'Bedenktijd'`
        : (keepBedenktijd ? `CASE WHEN status = 'Bedenktijd' THEN 'Bedenktijd' ELSE 'Benaderd' END` : `'Benaderd'`);
      await client.query(
        `UPDATE public.leads SET funnel_stage = 'intent', status = ${statusSql}, contacted_at = COALESCE(contacted_at, NOW()) WHERE id = $1`,
        [lead_id]
      );
      // Blijft de lead op Bedenktijd staan, dan zou de 48-uursherinnering uit de mailflow na een
      // afspraak alsnog uitgaan, terwijl de praktijk al gebeld heeft. Vroeger ging de status hier naar
      // Benaderd en ging die mail dus niet meer uit; daarom de openstaande herinnering afvinken.
      if (bedenktijd || keepBedenktijd) {
        try {
          await client.query(
            `UPDATE public.leads SET followup_sent = TRUE
              WHERE id = $1 AND status = 'Bedenktijd' AND followup_at IS NOT NULL
                AND (followup_sent IS NULL OR followup_sent = FALSE)`,
            [lead_id]
          );
        } catch (_) { /* kolommen voor de herinnering ontbreken: niets af te vinken */ }
      }
    });

    res.json({ success: true, poging_nummer: pogingNummer, ...(duplicate ? { duplicate: true } : {}) });
  } catch (e) {
    console.error('Belpoging post error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// PATCH /api/belpoging/:leadId — reminder datum instellen + notitie opslaan
app.patch('/api/belpoging/:leadId', requireAuth, async (req, res) => {
  try {
    const { leadId } = req.params;
    const { volgende_belpoging, notitie } = req.body;

    const lead = await withReadConnection(async (client) => (await client.query(
      'SELECT praktijk_code FROM public.leads WHERE id=$1', [leadId]
    )).rows[0]);
    if (!lead) return res.status(404).json({ success: false, error: 'Lead niet gevonden' });
    if (!mayManagePractice(req, lead.praktijk_code)) return res.status(403).json({ success: false, error: 'Geen toegang' });

    await withWriteConnection(async (client) => {
      await client.query(
        `UPDATE belpogingen SET volgende_belpoging=$1, notitie=$2, reminder_verstuurd=FALSE
         WHERE lead_id=$3 AND id = (SELECT id FROM belpogingen WHERE lead_id=$3 ORDER BY aangemaakt_op DESC LIMIT 1)`,
        [volgende_belpoging || null, notitie || null, leadId]
      );
    });

    res.json({ success: true });
  } catch (e) {
    console.error('Belpoging patch error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// DELETE /api/belpoging/poging/:pogingId - verwijder een losse belpoging (met notitie).
// Zo kan een collega een foutieve poging/notitie weghalen. Praktijk-check verplicht.
app.delete('/api/belpoging/poging/:pogingId', requireAuth, async (req, res) => {
  try {
    const { pogingId } = req.params;
    await withWriteConnection(async (client) => {
      const row = (await client.query('SELECT praktijk_code FROM belpogingen WHERE id=$1', [pogingId])).rows[0];
      if (!row) return;
      if (!mayManagePractice(req, row.praktijk_code)) throw Object.assign(new Error('Geen toegang'), { status: 403 });
      await client.query('DELETE FROM belpogingen WHERE id=$1', [pogingId]);
    });
    res.json({ success: true });
  } catch (e) {
    if (e.status === 403) return res.status(403).json({ success: false, error: 'Geen toegang' });
    console.error('Belpoging delete error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET /api/check-belpogingen — EasyCron: stuur reminder email naar praktijk
app.get('/api/check-belpogingen', requireCron, async (req, res) => {
  try {
    console.log('Checking belpoging reminders...');

    const rows = await withReadConnection(async (client) => {
      return (await client.query(`
        SELECT
          b.id as belpoging_id, b.lead_id, b.notitie, b.volgende_belpoging, b.poging_nummer,
          l.volledige_naam, l.telefoon, l.emailadres,
          p.naam as praktijk_naam, p.email_to as praktijk_email
        FROM belpogingen b
        JOIN public.leads l ON l.id = b.lead_id
        JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE b.volgende_belpoging IS NOT NULL
          AND b.volgende_belpoging <= NOW()
          AND b.reminder_verstuurd = FALSE
          AND l.funnel_stage NOT IN ('won', 'lost')
        ORDER BY b.volgende_belpoging ASC
      `)).rows;
    });

    console.log(`${rows.length} belpoging reminders te versturen`);

    let sent = 0;
    for (const r of rows) {
      try {
        const formatDt = (dt) => {
          if (!dt) return 'Niet bekend';
          const d = new Date(dt);
          return d.toLocaleDateString('nl-NL', { day: 'numeric', month: 'long', year: 'numeric' }) + ' om ' + d.toLocaleTimeString('nl-NL', { hour: '2-digit', minute: '2-digit' });
        };

        const html = `<!DOCTYPE html>
          <html><head><meta charset="utf-8"></head>
          <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
          <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;"><tr><td align="center">
          <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;">
            <tr><td style="background:#1A1D21;padding:24px 40px;">
              <img src="https://dynamic-health-consultancy.nl/images/dynamic-logo-2.png" alt="Dynamic Health Consultancy" style="height:36px;width:auto;display:inline-block;vertical-align:middle;margin-right:12px;">
              <span style="color:white;font-size:14px;font-weight:500;vertical-align:middle;">Dynamic Health Consultancy</span>
            </td></tr>
            <tr><td style="padding:36px 40px;">
              <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>
              <p style="margin:0 0 24px;font-size:15px;color:#3A3D40;line-height:1.6;">Dit is een herinnering om <strong>${r.volledige_naam}</strong> te bellen. Dit was belpoging <strong>${r.poging_nummer}</strong>.</p>
              <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9f9fb;border-radius:6px;margin:0 0 24px;">
                <tr><td style="padding:20px 24px;">
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Naam:</strong> ${r.volledige_naam}</p>
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Telefoonnummer:</strong> ${r.telefoon || 'Niet opgegeven'}</p>
                  <p style="margin:0 0 8px;font-size:15px;color:#3A3D40;"><strong>Ingepland voor:</strong> ${formatDt(r.volgende_belpoging)}</p>
                  ${r.notitie ? `<p style="margin:0;font-size:15px;color:#3A3D40;"><strong>Notitie:</strong> ${r.notitie}</p>` : ''}
                </td></tr>
              </table>
              <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 28px;"><tr>
                <td align="center">
                  <a href="https://dynamic-health-consultancy.nl/portaal.html"
                     style="display:inline-block;background:#333399;color:#ffffff;padding:13px 28px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:600;">Ga naar dashboard</a>
                </td>
              </tr></table>
              <p style="margin:0;font-size:13px;color:#9090a8;">Dynamic Health Consultancy</p>
            </td></tr>
            <tr><td style="background:#f4f4f6;padding:16px 40px;border-top:1px solid #e4e4e8;">
              <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
            </td></tr>
          </table>
          </td></tr></table>
          </body></html>`;

        await sendMailResilient({
          from: `"${r.praktijk_naam}" <${SMTP.from}>`,
          to: r.praktijk_email,
          subject: `Belpoging herinnering: ${r.volledige_naam}`,
          text: `Herinnering: bel ${r.volledige_naam} (${r.telefoon || 'geen telefoon'}). Ingepland voor: ${formatDt(r.volgende_belpoging)}. ${r.notitie ? 'Notitie: ' + r.notitie : ''}`,
          html
        });

        await withWriteConnection(async (client) => {
          await client.query(
            `UPDATE belpogingen SET reminder_verstuurd = TRUE WHERE id=$1`,
            [r.belpoging_id]
          );
        });

        sent++;
        console.log(`Belpoging reminder verstuurd voor lead ${r.lead_id}`);
      } catch (mailErr) {
        console.warn('Belpoging mail error:', mailErr?.message);
      }
    }

    res.json({ success: true, processed: rows.length, sent });
  } catch (e) {
    console.error('Check belpogingen error:', e);
    res.status(500).json({ success: false, error: e.message });
  }
});



// ============================================================
// EINDE NAZORG PORTAAL
// ============================================================

// Global error-handler: vangt onafgevangen throws in routes/middleware en logt ze.
// Moet ná alle routes staan. Vier argumenten = Express error-middleware.
app.use((err, req, res, next) => {
  try {
    res.locals.__errLogged = true;
    logError(err, { route: req.originalUrl, method: req.method, praktijkCode: req.session && req.session.practiceCode, bron: 'app' });
  } catch (_) { /* nooit de respons breken */ }
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'Er ging iets mis' });
});

// Proces-brede vangnetten. unhandledRejection is veilig te loggen; bij een
// uncaughtException loggen we en sluiten daarna af zodat Render herstart
// (gelijk aan het huidige gedrag zonder handler).
process.on('unhandledRejection', (reason) => {
  console.error('UnhandledRejection:', reason);
  logError(reason instanceof Error ? reason : new Error(String(reason)), { bron: 'process' });
});
process.on('uncaughtException', (err) => {
  console.error('UncaughtException:', err);
  logError(err, { bron: 'process' });
  setTimeout(() => process.exit(1), 800);
});

app.listen(PORT, () => {
  console.log(`🚀 Server gestart op http://localhost:${PORT}`);
});

// ─── FASE 1 — UITKOMST REGISTRATIE (alleen K9X3QY testaccount) ────────────────

// Cron endpoint: 60 minuten na afspraak → email naar praktijk met uitkomst buttons
// Aanroepen via EasyCron: GET /api/check-outcome
app.get('/api/check-outcome', requireCron, async (req, res) => {
  try {
    console.log('📋 Checking for outcome emails...');

    const appointments = await withReadConnection(async (client) => {
      const result = await client.query(`
        SELECT
          l.id,
          l.volledige_naam,
          l.emailadres,
          l.telefoon,
          l.appointment_datetime,
          l.appointment_time,
          l.praktijk_code,
          p.naam  AS praktijk_naam,
          p.email_to AS praktijk_email
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.appointment_datetime IS NOT NULL
          AND l.status = 'Afspraak Gepland'
          AND (l.outcome_sent IS NULL OR l.outcome_sent = FALSE)
          AND l.appointment_datetime <= NOW() - interval '60 minutes'
          AND l.appointment_datetime >= NOW() - interval '24 hours'
          AND l.appointment_datetime >= '2026-04-13T00:00:00+02:00'
      `);
      return result.rows;
    });

    console.log(`📋 ${appointments.length} afspraken klaar voor uitkomst email`);

    for (const appt of appointments) {
      try {
        const dateObj = new Date(appt.appointment_datetime);

        const formattedDate = new Intl.DateTimeFormat('nl-NL', {
          weekday: 'long', year: 'numeric', month: 'long', day: 'numeric',
          timeZone: 'Europe/Amsterdam'
        }).format(dateObj);

        const formattedTime = new Intl.DateTimeFormat('nl-NL', {
          hour: '2-digit', minute: '2-digit',
          timeZone: 'Europe/Amsterdam'
        }).format(dateObj);

        const outcomeToken = generateActionToken(appt.id, appt.praktijk_code);
        const wonUrl      = `https://dynamic-health-consultancy.nl/api/appointment-outcome?id=${appt.id}&result=won&token=${outcomeToken}`;
        const followupUrl = `https://dynamic-health-consultancy.nl/api/appointment-outcome?id=${appt.id}&result=followup&token=${outcomeToken}`;
        const lostUrl     = `https://dynamic-health-consultancy.nl/api/appointment-outcome?id=${appt.id}&result=lost&token=${outcomeToken}`;

        if (appt.praktijk_email && SMTP.host) {
          const outcomeHtml = `
            <!DOCTYPE html>
            <html lang="nl">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
            <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;">
            <tr><td align="center">
            <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">

              <tr><td style="background:#1A1D21;padding:20px 40px;">
                <span style="color:#ffffff;font-size:15px;font-weight:600;">${appt.praktijk_naam}</span>
              </td></tr>

              <tr><td style="padding:36px 40px;">
                <p style="margin:0 0 16px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>

                <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">
                  De afspraak met <strong>${appt.volledige_naam}</strong> van vandaag om <strong>${formattedTime}</strong> is zojuist afgelopen.
                  Fijn als je even aangeeft hoe het gesprek is verlopen, zodat we het dossier up-to-date kunnen houden.
                </p>

                <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9fafb;border-radius:8px;padding:0;margin:0 0 28px;">
                  <tr><td style="padding:20px 24px;">
                    <p style="margin:0 0 8px;font-size:13px;color:#6b7280;text-transform:uppercase;letter-spacing:0.5px;font-weight:600;">Afspraakgegevens</p>
                    <p style="margin:0 0 6px;font-size:14px;color:#1A1D21;"><strong>Naam:</strong> ${appt.volledige_naam}</p>
                    <p style="margin:0 0 6px;font-size:14px;color:#1A1D21;"><strong>E-mail:</strong> ${appt.emailadres || 'niet opgegeven'}</p>
                    <p style="margin:0 0 6px;font-size:14px;color:#1A1D21;"><strong>Telefoon:</strong> ${appt.telefoon || 'niet opgegeven'}</p>
                    <p style="margin:0;font-size:14px;color:#1A1D21;"><strong>Afspraak:</strong> ${formattedDate} om ${formattedTime}</p>
                  </td></tr>
                </table>

                <p style="margin:0 0 16px;font-size:15px;color:#3A3D40;line-height:1.6;font-weight:600;">Wat was de uitkomst van dit gesprek?</p>

                <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 12px;">
                  <tr>
                    <td style="padding:0 0 10px 0;">
                      <a href="${wonUrl}" style="display:block;background:#10b981;color:#ffffff;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">
                        ✓ De lead heeft zich ingeschreven als lid
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:0 0 10px 0;">
                      <a href="${followupUrl}" style="display:block;background:#f59e0b;color:#ffffff;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">
                        ⏱ De lead heeft bedenktijd nodig
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:0 0 0 0;">
                      <a href="${lostUrl}" style="display:block;background:#f4f4f6;color:#5F5E5A;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;border:1px solid #D3D1C7;">
                        ✗ De lead heeft geen interesse
                      </a>
                    </td>
                  </tr>
                </table>

                <p style="margin:24px 0 0 0;font-size:15px;color:#3A3D40;line-height:1.6;">
                  Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong>
                </p>
              </td></tr>

              <tr><td style="background:#f4f4f6;padding:14px 40px;border-top:1px solid #e4e4e8;">
                <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
              </td></tr>

            </table>
            </td></tr></table>
            </body></html>`;

          await sendMailResilient({
            from: `"${appt.praktijk_naam}" <${SMTP.from}>`,
            to: appt.praktijk_email,
            subject: `Hoe is de afspraak verlopen met ${appt.volledige_naam}?`,
            html: outcomeHtml
          });

          console.log(`✅ Outcome email verstuurd voor lead ${appt.id}`);
        }

        await withWriteConnection(async (client) => {
          await client.query(
            'UPDATE public.leads SET outcome_sent = TRUE WHERE id = $1',
            [appt.id]
          );
        });

      } catch (err) {
        console.error(`❌ Outcome email fout voor lead ${appt.id}:`, err.message);
      }
    }

    res.json({ success: true, outcome_emails_sent: appointments.length });
  } catch (error) {
    console.error('Check outcome error:', error.message);
    res.status(500).json({ error: error.message });
  }
});

// Outcome action endpoint — verwerkt uitkomst keuze van praktijk
app.get('/api/appointment-outcome', async (req, res) => {
  try {
    const { id, result, token } = req.query;

    if (!id || !result || !token) {
      return res.status(400).send('Ongeldige parameters');
    }

    const lead = await withReadConnection(async (client) => {
      const r = await client.query(`
        SELECT l.*, p.naam as praktijk_naam, p.email_to as praktijk_email
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.id = $1
      `, [id]);
      return r.rows[0];
    });

    if (!lead) return res.status(404).send('Lead niet gevonden');

    const expectedToken = generateActionToken(id, lead.praktijk_code);
    if (token !== expectedToken) return res.status(401).send('Ongeldige token');

    // Definieer uitkomst per keuze
    let newStatus, newStage, followupAt = null;

    if (result === 'won') {
      newStatus = 'Lid Geworden';
      newStage  = 'won';
    } else if (result === 'followup') {
      newStatus  = 'Bedenktijd';
      newStage   = 'intent';
      followupAt = new Date(Date.now() + 48 * 60 * 60 * 1000);
    } else if (result === 'lost') {
      newStatus = 'Geen interesse';
      newStage  = 'lost';
    } else {
      return res.status(400).send('Ongeldige uitkomst');
    }

    await withWriteConnection(async (client) => {
      await client.query(`
        UPDATE public.leads
        SET status          = $1,
            funnel_stage    = $2,
            is_lid          = $3,
            lid_geworden_op = $4,
            followup_at     = $5
        WHERE id = $6
      `, [
        newStatus,
        newStage,
        result === 'won' ? true : false,
        result === 'won' ? new Date() : null,
        followupAt,
        id
      ]);

      await client.query(`
        INSERT INTO lead_events (lead_id, practice_code, event_type, actor, metadata)
        VALUES ($1, $2, $3, 'practice_action', $4::jsonb)
      `, [
        id,
        lead.praktijk_code,
        `outcome_${result}`,
        JSON.stringify({ via: 'outcome_email_button', result })
      ]);
    });

    // Bevestigingspagina per uitkomst
    const pages = {
      won: {
        icon: '✓', bg: '#10b981',
        title: 'Geregistreerd als lid',
        msg: `${lead.volledige_naam} is succesvol geregistreerd als lid. Het dashboard is bijgewerkt.`
      },
      followup: {
        icon: '⏱', bg: '#f59e0b',
        title: 'Bedenktijd geregistreerd',
        msg: `We sturen u over 48 uur een herinnering om de status van ${lead.volledige_naam} bij te werken.`
      },
      lost: {
        icon: '✗', bg: '#ef4444',
        title: 'Geen interesse geregistreerd',
        msg: `${lead.volledige_naam} is gemarkeerd als geen interesse. Het dossier is gesloten.`
      }
    };

    const page = pages[result];

    return res.send(`
      <!DOCTYPE html>
      <html lang="nl">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>${page.title}</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#f3f4f6; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; padding:20px; }
          .card { background:white; border-radius:16px; padding:40px; max-width:420px; width:100%; text-align:center; box-shadow:0 4px 6px rgba(0,0,0,0.1); }
          .icon { width:80px; height:80px; background:${page.bg}; border-radius:50%; display:inline-flex; align-items:center; justify-content:center; margin-bottom:20px; font-size:36px; color:white; }
          h1 { color:#111827; font-size:22px; margin:0 0 12px 0; }
          p { color:#6b7280; font-size:15px; line-height:1.6; margin:0; }
        </style>
      </head>
      <body>
        <div class="card">
          <div class="icon">${page.icon}</div>
          <h1>${page.title}</h1>
          <p>${page.msg}</p>
        </div>
      </body>
      </html>
    `);

  } catch (error) {
    console.error('Appointment outcome error:', error.message);
    res.status(500).send('Server error');
  }
});

// Cron endpoint: 48 uur na bedenktijd → follow-up herinneringsmail naar praktijk
// Aanroepen via EasyCron: GET /api/check-followup
app.get('/api/check-followup', requireCron, async (req, res) => {
  try {
    console.log('🔔 Checking for follow-up reminders...');

    const leads = await withReadConnection(async (client) => {
      const result = await client.query(`
        SELECT
          l.id,
          l.volledige_naam,
          l.emailadres,
          l.telefoon,
          l.appointment_datetime,
          l.praktijk_code,
          p.naam     AS praktijk_naam,
          p.email_to AS praktijk_email
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.status = 'Bedenktijd'
          AND l.followup_at IS NOT NULL
          AND l.followup_at <= NOW()
          AND (l.followup_sent IS NULL OR l.followup_sent = FALSE)
          AND l.followup_at >= '2026-04-13T00:00:00+02:00'
      `);
      return result.rows;
    });

    console.log(`🔔 ${leads.length} leads klaar voor follow-up herinnering`);

    for (const lead of leads) {
      try {
        const dateObj = new Date(lead.appointment_datetime);

        const formattedDate = new Intl.DateTimeFormat('nl-NL', {
          weekday: 'long', year: 'numeric', month: 'long', day: 'numeric',
          timeZone: 'Europe/Amsterdam'
        }).format(dateObj);

        const formattedTime = new Intl.DateTimeFormat('nl-NL', {
          hour: '2-digit', minute: '2-digit',
          timeZone: 'Europe/Amsterdam'
        }).format(dateObj);

        const outcomeToken = generateActionToken(lead.id, lead.praktijk_code);
        const wonUrl       = `https://dynamic-health-consultancy.nl/api/appointment-outcome?id=${lead.id}&result=won&token=${outcomeToken}`;
        const followupUrl  = `https://dynamic-health-consultancy.nl/api/appointment-outcome?id=${lead.id}&result=followup&token=${outcomeToken}`;
        const lostUrl      = `https://dynamic-health-consultancy.nl/api/appointment-outcome?id=${lead.id}&result=lost&token=${outcomeToken}`;

        if (lead.praktijk_email && SMTP.host) {
          const followupHtml = `
            <!DOCTYPE html>
            <html lang="nl">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
            <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;">
            <tr><td align="center">
            <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">

              <tr><td style="background:#1A1D21;padding:20px 40px;">
                <span style="color:#ffffff;font-size:15px;font-weight:600;">${lead.praktijk_naam}</span>
              </td></tr>

              <tr><td style="padding:36px 40px;">
                <p style="margin:0 0 16px;font-size:15px;color:#3A3D40;line-height:1.6;">Beste,</p>

                <p style="margin:0 0 20px;font-size:15px;color:#3A3D40;line-height:1.6;">
                  Twee dagen geleden had u een afspraak met <strong>${lead.volledige_naam}</strong>.
                  Na afloop gaf u aan dat deze persoon nog bedenktijd nodig had.
                  Is er al meer duidelijkheid over de situatie?
                </p>

                <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9fafb;border-radius:8px;margin:0 0 28px;">
                  <tr><td style="padding:20px 24px;">
                    <p style="margin:0 0 8px;font-size:13px;color:#6b7280;text-transform:uppercase;letter-spacing:0.5px;font-weight:600;">Gegevens lead</p>
                    <p style="margin:0 0 6px;font-size:14px;color:#1A1D21;"><strong>Naam:</strong> ${lead.volledige_naam}</p>
                    <p style="margin:0 0 6px;font-size:14px;color:#1A1D21;"><strong>E-mail:</strong> ${lead.emailadres || 'niet opgegeven'}</p>
                    <p style="margin:0 0 6px;font-size:14px;color:#1A1D21;"><strong>Telefoon:</strong> ${lead.telefoon || 'niet opgegeven'}</p>
                    <p style="margin:0;font-size:14px;color:#1A1D21;"><strong>Afspraak was op:</strong> ${formattedDate} om ${formattedTime}</p>
                  </td></tr>
                </table>

                <p style="margin:0 0 16px;font-size:15px;color:#3A3D40;line-height:1.6;font-weight:600;">Wat is de huidige stand van zaken?</p>

                <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 12px;">
                  <tr>
                    <td style="padding:0 0 10px 0;">
                      <a href="${wonUrl}" style="display:block;background:#10b981;color:#ffffff;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">
                        ✓ De lead heeft zich alsnog ingeschreven als lid
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:0 0 10px 0;">
                      <a href="${followupUrl}" style="display:block;background:#f59e0b;color:#ffffff;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">
                        ⏱ Er is nog meer bedenktijd nodig
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:0;">
                      <a href="${lostUrl}" style="display:block;background:#f4f4f6;color:#5F5E5A;text-align:center;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;border:1px solid #D3D1C7;">
                        ✗ De lead heeft geen interesse meer
                      </a>
                    </td>
                  </tr>
                </table>

                <p style="margin:24px 0 0 0;font-size:15px;color:#3A3D40;line-height:1.6;">
                  Met vriendelijke groet,<br><strong>Dynamic Health Consultancy</strong>
                </p>
              </td></tr>

              <tr><td style="background:#f4f4f6;padding:14px 40px;border-top:1px solid #e4e4e8;">
                <p style="margin:0;font-size:12px;color:#9090a8;text-align:center;">Dynamic Health Consultancy</p>
              </td></tr>

            </table>
            </td></tr></table>
            </body></html>`;

          await sendMailResilient({
            from: `"${lead.praktijk_naam}" <${SMTP.from}>`,
            to: lead.praktijk_email,
            subject: `Herinnering: hoe staat het met ${lead.volledige_naam}?`,
            html: followupHtml
          });

          console.log(`✅ Follow-up herinnering verstuurd voor lead ${lead.id}`);
        }

        await withWriteConnection(async (client) => {
          await client.query(
            'UPDATE public.leads SET followup_sent = TRUE WHERE id = $1',
            [lead.id]
          );
        });

      } catch (err) {
        console.error(`❌ Follow-up fout voor lead ${lead.id}:`, err.message);
      }
    }

    res.json({ success: true, followup_emails_sent: leads.length });
  } catch (error) {
    console.error('Check followup error:', error.message);
    res.status(500).json({ error: error.message });
  }
});

// ─── FASE 1 STAP D — LEAD REMINDER FLOW (alleen K9X3QY) ──────────────────────
// Go-live datum: alleen leads aangemaakt ná deze datum worden meegenomen
const LEAD_REMINDER_GOLIVE = new Date('2026-04-13T00:00:00+02:00');

// Aanroepen via EasyCron: GET /api/check-lead-reminders
app.get('/api/check-lead-reminders', requireCron, async (req, res) => {
  try {
    console.log('📬 Checking for lead reminders...');

    const leads = await withReadConnection(async (client) => {
      const result = await client.query(`
        SELECT
          l.id,
          l.volledige_naam,
          l.emailadres,
          l.telefoon,
          l.aangemaakt_op,
          l.lead_reminder1_sent,
          l.lead_reminder1_sent_at,
          l.lead_reminder2_sent,
          l.praktijk_code,
          p.naam     AS praktijk_naam,
          p.email_to AS praktijk_email
        FROM public.leads l
        LEFT JOIN public.praktijken p ON p.code = l.praktijk_code
        WHERE l.funnel_stage = 'awareness'
          AND l.appointment_datetime IS NULL
          AND l.appointment_date IS NULL
          AND l.aangemaakt_op >= $1
          AND (
            (l.lead_reminder1_sent IS NULL OR l.lead_reminder1_sent = FALSE)
            OR
            (l.lead_reminder1_sent = TRUE AND (l.lead_reminder2_sent IS NULL OR l.lead_reminder2_sent = FALSE))
          )
      `, [LEAD_REMINDER_GOLIVE]);
      return result.rows;
    });

    console.log(`📬 ${leads.length} leads gevonden voor reminder check`);

    let reminder1_sent = 0;
    let reminder2_sent = 0;

    for (const lead of leads) {
      try {
        const now = new Date();
        const aangemaakt = new Date(lead.aangemaakt_op);
        const uurOud = (now - aangemaakt) / (1000 * 60 * 60);

        const reminder1SentAt = lead.lead_reminder1_sent_at ? new Date(lead.lead_reminder1_sent_at) : null;
        const uurSindsReminder1 = reminder1SentAt ? (now - reminder1SentAt) / (1000 * 60 * 60) : 0;

        // Extra veiligheidscheck: lead moet aangemaakt zijn NA de GOLIVE datum
        if (aangemaakt < LEAD_REMINDER_GOLIVE) continue;

        const stuurReminder1 = !lead.lead_reminder1_sent && uurOud >= 48;
        const stuurReminder2 = lead.lead_reminder1_sent && !lead.lead_reminder2_sent && uurSindsReminder1 >= (5 * 24);

        if (!stuurReminder1 && !stuurReminder2) continue;

        const isReminder2 = stuurReminder2;
        const reminderNummer = isReminder2 ? 2 : 1;

        const aanmeldDatum = new Intl.DateTimeFormat('nl-NL', {
          weekday: 'long', year: 'numeric', month: 'long', day: 'numeric',
          timeZone: 'Europe/Amsterdam'
        }).format(aangemaakt);

        if (lead.praktijk_email && SMTP.host) {
          const reminderHtml = `
            <!DOCTYPE html>
            <html lang="nl">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
            <body style="margin:0;padding:0;background:#f4f4f6;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f6;padding:32px 0;">
            <tr><td align="center">
            <table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08);">

              <tr><td style="background:#1A1D21;padding:20px 40px;">
                <span style="color:#ffffff;font-size:15px;font-weight:600;">${lead.praktijk_naam}</span>
              </td></tr>

              <tr><td style="padding:36px 40px;">
                <h2 style="margin:0 0 8px;font-size:20px;color:#1A1D21;">
                  ${isReminder2 ? 'Laatste herinnering' : 'Opvolging nodig'}: ${lead.volledige_naam}
                </h2>
                <p style="margin:0 0 24px;font-size:14px;color:#6b7280;">
                  ${isReminder2 ? 'Dit is de tweede en laatste herinnering voor deze lead.' : 'Deze lead heeft zich aangemeld maar nog geen afspraak ingepland.'}
                </p>

                <table width="100%" cellpadding="0" cellspacing="0" style="background:#f9fafb;border-radius:6px;padding:20px;margin-bottom:28px;">
                  <tr>
                    <td style="font-size:13px;color:#6b7280;padding:4px 0;">Naam</td>
                    <td style="font-size:13px;color:#1A1D21;font-weight:600;text-align:right;">${lead.volledige_naam}</td>
                  </tr>
                  <tr>
                    <td style="font-size:13px;color:#6b7280;padding:4px 0;">Telefoon</td>
                    <td style="font-size:13px;color:#1A1D21;font-weight:600;text-align:right;">${lead.telefoon || '—'}</td>
                  </tr>
                  <tr>
                    <td style="font-size:13px;color:#6b7280;padding:4px 0;">E-mail</td>
                    <td style="font-size:13px;color:#1A1D21;font-weight:600;text-align:right;">${lead.emailadres}</td>
                  </tr>
                  <tr>
                    <td style="font-size:13px;color:#6b7280;padding:4px 0;">Aangemeld op</td>
                    <td style="font-size:13px;color:#1A1D21;font-weight:600;text-align:right;">${aanmeldDatum}</td>
                  </tr>
                  <tr>
                    <td style="font-size:13px;color:#6b7280;padding:4px 0;">Reminder</td>
                    <td style="font-size:13px;color:#1A1D21;font-weight:600;text-align:right;">${reminderNummer} van 2</td>
                  </tr>
                </table>

                <p style="margin:0 0 20px;font-size:14px;color:#374151;">
                  Neem contact op met deze lead om een afspraak in te plannen. Klik op de knop hieronder om naar het dashboard te gaan.
                </p>

                <table cellpadding="0" cellspacing="0" style="margin:0 auto 28px;">
                  <tr>
                    <td style="background:#333399;border-radius:6px;padding:14px 32px;">
                      <a href="https://dynamic-health-consultancy.nl/" style="color:#ffffff;font-size:15px;font-weight:600;text-decoration:none;">
                        Ga naar dashboard
                      </a>
                    </td>
                  </tr>
                </table>

                <p style="margin:0;font-size:12px;color:#9ca3af;text-align:center;">
                  Dit is een automatische herinnering van Dynamic Health Consultancy.
                </p>
              </td></tr>

            </table>
            </td></tr>
            </table>
            </body>
            </html>
          `;

          await sendMailResilient({
            from: `"${lead.praktijk_naam}" <${SMTP.from}>`,
            to: lead.praktijk_email,
            subject: isReminder2
              ? `Laatste herinnering: ${lead.volledige_naam} heeft nog geen afspraak`
              : `Opvolging nodig: ${lead.volledige_naam} heeft zich aangemeld`,
            html: reminderHtml,
          });

          console.log(`📬 Lead reminder ${reminderNummer} verstuurd voor lead ${lead.id} (${lead.volledige_naam})`);
        }

        // Markeer de juiste reminder als verstuurd
        const updateCol = isReminder2 ? 'lead_reminder2_sent' : 'lead_reminder1_sent';
        const extraCol = isReminder2 ? '' : ', lead_reminder1_sent_at = NOW()';
        await withWriteConnection(async (client) => {
          await client.query(
            `UPDATE public.leads SET ${updateCol} = TRUE${extraCol} WHERE id = $1`,
            [lead.id]
          );
        });

        isReminder2 ? reminder2_sent++ : reminder1_sent++;

      } catch (err) {
        console.error(`❌ Lead reminder fout voor lead ${lead.id}:`, err.message);
      }
    }

    res.json({ success: true, reminder1_sent, reminder2_sent });
  } catch (error) {
    console.error('Check lead reminders error:', error.message);
    res.status(500).json({ error: error.message });
  }
});
