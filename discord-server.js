/* ======================================================================
   UU Gacha — optional Discord OAuth backend (zero dependencies, Node 18+)
   ----------------------------------------------------------------------
   Run:  node discord-server.js        (after setting the env vars below)
   Serves this folder's game statically AND the Discord login endpoints:
     GET  /api/discord/login     -> redirects to Discord's consent screen
     GET  /api/discord/callback  -> exchanges the code (server-side only,
                                    using your CLIENT SECRET), sets a
                                    signed httpOnly session cookie, and
                                    redirects back to /#accounts
     GET  /api/discord/me        -> { user } when signed in, else 401
     POST /api/discord/logout    -> clears the session cookie
   The client secret NEVER touches the browser. See DISCORD_SETUP.md.
   ====================================================================== */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Optional: load KEY=value lines from a .env file next to this script,
// so you don't have to set PowerShell env vars every time. Real env vars win.
try {
  const envPath = path.join(__dirname, '.env');
  if (fs.existsSync(envPath)) {
    for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
      const m = line.match(/^\s*([\w.]+)\s*=\s*(.*)?\s*$/);
      if (m && process.env[m[1]] === undefined) process.env[m[1]] = (m[2] || '').replace(/^["']|["']$/g, '');
    }
    console.log('[discord] loaded .env file');
  }
} catch (e) { console.warn('[discord] could not read .env:', e.message); }

const PORT = parseInt(process.env.PORT || '3000', 10);
const CLIENT_ID = process.env.DISCORD_CLIENT_ID || '';
const CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const SESSION_SECRET = process.env.SESSION_SECRET || CLIENT_SECRET; // signs the session cookie
const ROOT = __dirname;

if (!CLIENT_ID || !CLIENT_SECRET) {
  console.warn('[discord] WARNING: DISCORD_CLIENT_ID / DISCORD_CLIENT_SECRET not set — Discord login disabled. See DISCORD_SETUP.md');
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.json': 'application/json',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.gif': 'image/gif', '.svg': 'image/svg+xml', '.ttf': 'font/ttf',
  '.ico': 'image/x-icon', '.md': 'text/plain; charset=utf-8',
};

/* ---------- Friends (keyed by Discord user ID, stored in friends.json) ----------
   Edges are mutual: friendsDB[a][b] and friendsDB[b][a] both exist, each
   holding a { username, avatar } snapshot of the other side. */
const FRIENDS_FILE = path.join(__dirname, 'friends.json');
// File shape: { edges:    { [userId]: { [friendId]: {username, avatar} } },
//               profiles: { [userId]: {username, avatar} },
//               seenUsers: { [userId]: firstLoginTimestamp },
//               invites:   { [inviteeId]: { inviterId, at } },   // one paid invite per invitee, ever
//               inviteBalances: { [inviterId]: unclaimedGems } }
// (Older shapes — bare edges, or without the invite fields — load fine;
// missing fields default to empty.)
let friendsDB = {};
let userProfiles = {};
let seenUsers = {};
let inviteClaims = {};
let inviteBalances = {};
const INVITE_REWARD = 500;
try {
  const parsed = JSON.parse(fs.readFileSync(FRIENDS_FILE, 'utf8')) || {};
  if (parsed && parsed.edges) {
    friendsDB = parsed.edges; userProfiles = parsed.profiles || {};
    seenUsers = parsed.seenUsers || {}; inviteClaims = parsed.invites || {}; inviteBalances = parsed.inviteBalances || {};
  } else {
    friendsDB = parsed; // legacy bare-edges file
  }
} catch (e) { /* first run: no file yet */ }

function saveFriendsDB() {
  try {
    fs.writeFileSync(FRIENDS_FILE, JSON.stringify(
      { edges: friendsDB, profiles: userProfiles, seenUsers, invites: inviteClaims, inviteBalances }, null, 2));
  } catch (e) { console.error('[friends] could not save friends.json:', e.message); }
}

/* ---------- Signed-edition limited stock (keyed by card id, signed_stock.json) ----------
   Shape: { [cardId]: remainingCopies }. Cards never given stock default to 0
   (no Signed copies exist until the admin sets a number). A Signed roll is
   only honoured when the signed-in player's claim decrements the stock;
   at 0 the game downgrades the card to Golden instead.
   Who may SET stock: a Discord-signed-in user whose Discord ID is listed in
   the ADMIN_DISCORD_IDS env var (comma-separated). Unset = nobody can set. */
const SIGNED_STOCK_FILE = path.join(__dirname, 'signed_stock.json');
let signedStock = {};
try { signedStock = JSON.parse(fs.readFileSync(SIGNED_STOCK_FILE, 'utf8')) || {}; } catch (e) { /* first run */ }
const ADMIN_DISCORD_IDS = (process.env.ADMIN_DISCORD_IDS || '')
  .split(',').map(s => s.trim()).filter(Boolean);

/* ---------- Server admin keys (env ADMIN_KEYS, comma-separated) ----------
   The Admin dashboard unlock is verified HERE, never in browser code: POST
   the key to /api/discord/admin/verify and a matched key earns a signed
   httpOnly `admin` cookie (30 days). Unset = admin login disabled (503).
   A listed ADMIN_DISCORD_IDS Discord session is also accepted wherever an
   admin is required (see isServerAdmin). */
const ADMIN_KEYS = (process.env.ADMIN_KEYS || '')
  .split(',').map(s => s.trim()).filter(Boolean);

function safeEq(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
function signAdmin() {
  const payload = Buffer.from(JSON.stringify({ admin: true, exp: Date.now() + 30 * 24 * 3600 * 1000 })).toString('base64url');
  return payload + '.' + crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
}
function verifyAdmin(val) {
  if (!val || typeof val !== 'string') return false;
  const i = val.lastIndexOf('.');
  if (i < 0) return false;
  const expect = crypto.createHmac('sha256', SESSION_SECRET).update(val.slice(0, i)).digest('base64url');
  if (!safeEq(val.slice(i + 1), expect)) return false;
  try {
    const d = JSON.parse(Buffer.from(val.slice(0, i), 'base64url').toString('utf8'));
    return d.admin === true && d.exp > Date.now();
  } catch (e) { return false; }
}
// Admin = valid admin-key cookie, OR a Discord session on ADMIN_DISCORD_IDS.
function isServerAdmin(req) {
  if (verifyAdmin(parseCookies(req).admin)) return { ok: true, via: 'key' };
  const user = verifySession(parseCookies(req).session);
  if (user && ADMIN_DISCORD_IDS.includes(user.id)) return { ok: true, via: 'discord', user };
  return { ok: false, user };
}

function saveSignedStock() {
  try { fs.writeFileSync(SIGNED_STOCK_FILE, JSON.stringify(signedStock, null, 2)); }
  catch (e) { console.error('[signed] could not save signed_stock.json:', e.message); }
}
function validCardId(v) {
  return typeof v === 'string' && v.length >= 1 && v.length <= 200 && !/[\x00-\x1f\x7f]/.test(v);
}

/* ---------- Leaderboard (keyed by Discord user ID, leaderboard.json) ----------
   Each signed-in player reports a snapshot of their Account Value, total
   rolls, time played and best roll; the board ranks them by Account Value.
   Values are client-reported (like the local saves themselves) — this is a
   friendly ranking board, not an anti-cheat system. */
const LEADERBOARD_FILE = path.join(__dirname, 'leaderboard.json');
let leaderboardDB = {};
try { leaderboardDB = JSON.parse(fs.readFileSync(LEADERBOARD_FILE, 'utf8')) || {}; } catch (e) { /* first run */ }
function saveLeaderboard() {
  try { fs.writeFileSync(LEADERBOARD_FILE, JSON.stringify(leaderboardDB, null, 2)); }
  catch (e) { console.error('[leaderboard] could not save leaderboard.json:', e.message); }
}

/* ---------- Trades (keyed by trade id, trades.json) ----------
   Player-posted listings (trade offers and want-to-buys). Card ownership
   lives in each player's browser (localStorage), so a trade listing records
   what cards each side offers/wants; the actual swap is applied locally when
   both sides confirm. Listings expire after 5 days. */
const TRADES_FILE = path.join(__dirname, 'trades.json');
let tradesDB = {};
try { tradesDB = JSON.parse(fs.readFileSync(TRADES_FILE, 'utf8')) || {}; } catch (e) { /* first run */ }
function saveTrades() {
  try { fs.writeFileSync(TRADES_FILE, JSON.stringify(tradesDB, null, 2)); }
  catch (e) { console.error('[trades] could not save trades.json:', e.message); }
}
const TRADE_EXPIRE_MS = 5 * 24 * 60 * 60 * 1000; // 5 days
function tradeId() { return 'trade_' + Date.now() + '_' + Math.random().toString(36).slice(2, 10); }
function cleanTradeCard(c) {
  if (!c || typeof c !== 'object') return null;
  const name = cleanStr(c.name, 80);
  if (!name) return null;
  return {
    name, rarity: LEADERBOARD_RARITIES.includes(c.rarity) ? c.rarity : 'Common',
    edition: cleanEditionJoined(c.editions || c.edition),
    type: cleanStr(c.type || '', 40),
    img: (typeof c.img === 'string' && !c.img.startsWith('data:')) ? cleanStr(c.img, 300) : '',
  };
}
function cleanTradeCards(v) {
  if (!Array.isArray(v)) return [];
  const out = [], seen = new Set();
  for (const c of v) {
    const cc = cleanTradeCard(c);
    if (!cc) continue;
    const key = cc.name + '|' + cc.edition;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cc);
    if (out.length >= 20) break;
  }
  return out;
}
function expireTrades() {
  let changed = false;
  const now = Date.now();
  for (const t of Object.values(tradesDB)) {
    if (t.status === 'open' && now > t.expiresAt) { t.status = 'expired'; changed = true; }
  }
  if (changed) saveTrades();
}
// Diagnostic note for Render free tier: friends.json / signed_stock.json /
// leaderboard.json live on the server's ephemeral disk, so they are wiped on
// every redeploy. Logging the counts at startup makes a reset visible in the
// Render log — players' spots restore automatically once they log in again.
console.log('[store] leaderboard:', Object.keys(leaderboardDB).length,
  '| friends (seen users):', Object.keys(seenUsers).length,
  '| signed stock cards:', Object.keys(signedStock).length,
  '| trades:', Object.keys(tradesDB).length);
function cleanStr(v, max) {
  return typeof v === 'string' ? v.replace(/[\x00-\x1f\x7f]/g, '').slice(0, max) : '';
}
function cleanCount(v, max) {
  const n = Math.floor(Number(v));
  return Number.isFinite(n) && n >= 0 ? Math.min(n, max) : 0;
}
const LEADERBOARD_RARITIES = ['Common', 'Uncommon', 'Rare', 'Epic', 'Legendary', 'Mythic'];
const LEADERBOARD_EDITIONS = ['Foil', 'Holo', 'FullArt', 'Golden', 'Signed'];

// Accept an edition array (['Foil', 'Golden']), a single edition name, or a
// joined key ("Foil+Golden" as the frontend sends). Return validated names.
function cleanEditionSet(v) {
  if (Array.isArray(v)) return v.filter(e => typeof e === 'string' && LEADERBOARD_EDITIONS.includes(e));
  if (typeof v !== 'string' || !v) return [];
  return v.split('+').map(s => s.trim()).filter(e => LEADERBOARD_EDITIONS.includes(e));
}
function cleanEditionJoined(v) {
  const set = [...new Set(cleanEditionSet(v))];
  return set.length ? set.slice().sort().join('+') : '';
}

function cleanBestRoll(b) {
  if (!b || typeof b !== 'object') return null;
  const name = cleanStr(b.name, 80);
  if (!name) return null;
  const rawImg = typeof b.img === 'string' ? b.img : '';
  return {
    name,
    rarity: LEADERBOARD_RARITIES.includes(b.rarity) ? b.rarity : 'Common',
    edition: cleanEditionJoined(b.editions || b.edition),
    type: cleanStr(b.type, 40),
    img: rawImg.startsWith('data:') ? '' : cleanStr(rawImg, 300), // long data-URL art isn't stored; the game falls back to type art
  };
}
// Equipped achievement tags: achievement ids only (kebab-case), max 1, deduped.
function cleanAchievements(v) {
  if (!Array.isArray(v)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of v) {
    const id = cleanStr(raw, 40);
    if (!/^[a-z0-9-]{1,40}$/.test(id) || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
    if (out.length >= 1) break;
  }
  return out;
}

// Record/refresh a user's public profile (username + avatar) at Discord login.
// Returns true the FIRST time this Discord ID is ever seen by the server —
// used to decide whether a Discord login is a genuinely new player.
function rememberUser(user) {
  if (!user || !user.id) return false;
  const isNew = !seenUsers[user.id];
  const prev = userProfiles[user.id];
  const next = { username: user.username, avatar: user.avatar || '' };
  if (isNew || !prev || prev.username !== next.username || prev.avatar !== next.avatar) {
    if (isNew) seenUsers[user.id] = Date.now();
    userProfiles[user.id] = next;
    saveFriendsDB();
  }
  return isNew;
}

function addFriendship(aUser, bUser) {
  friendsDB[aUser.id] = friendsDB[aUser.id] || {};
  friendsDB[bUser.id] = friendsDB[bUser.id] || {};
  friendsDB[aUser.id][bUser.id] = { username: bUser.username, avatar: bUser.avatar || '' };
  friendsDB[bUser.id][aUser.id] = { username: aUser.username, avatar: aUser.avatar || '' };
  saveFriendsDB();
}

function removeFriendship(aId, bId) {
  if (friendsDB[aId]) delete friendsDB[aId][bId];
  if (friendsDB[bId]) delete friendsDB[bId][aId];
  saveFriendsDB();
}

// Resolve a Discord user snapshot: profiles registry first, then existing
// friend snapshots, else via the Discord API (needs DISCORD_BOT_TOKEN).
async function findUserSnapshot(id) {
  if (userProfiles[id]) return { id, username: userProfiles[id].username, avatar: userProfiles[id].avatar || '' };
  for (const list of Object.values(friendsDB)) {
    if (list && list[id]) return { id, username: list[id].username, avatar: list[id].avatar || '' };
  }
  if (process.env.DISCORD_BOT_TOKEN) {
    try {
      const r = await fetch(`https://discord.com/api/users/${id}`, {
        headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
      });
      if (r.ok) {
        const p = await r.json();
        const snap = { id: p.id, username: p.username, avatar: avatarUrl(p) };
        rememberUser(snap);
        return snap;
      }
    } catch (e) { /* fall through to null */ }
  }
  return null;
}

function readJsonBody(req) {
  return new Promise(resolve => {
    let raw = '';
    req.on('data', c => { raw += c; if (raw.length > 10000) req.destroy(); });
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); } catch (e) { resolve({}); }
    });
  });
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/* Cross-origin support: when the game is served from a different origin
   (e.g. GitHub Pages) than this backend, fetches carry credentials and the
   session cookie must be Secure + SameSite=None. Configure the game's
   origin(s) via ALLOWED_ORIGINS (comma-separated). Empty = same-origin only. */
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
const CROSS_SITE = ALLOWED_ORIGINS.length > 0;
const COOKIE_ATTRS = CROSS_SITE ? '; Secure; SameSite=None' : '; SameSite=Lax';

function corsOrigin(req) {
  const origin = req.headers.origin || '';
  return (ALLOWED_ORIGINS.includes(origin) || (!CROSS_SITE && origin)) ? origin : '';
}

function applyCors(req, res) {
  const origin = corsOrigin(req);
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Vary', 'Origin');
  }
  return !!origin;
}

function signSession(user) {
  const payload = b64url(JSON.stringify({ user, exp: Date.now() + 30 * 24 * 3600 * 1000 }));
  const sig = b64url(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest());
  return `${payload}.${sig}`;
}

// Returns the user object when the session cookie is valid + unexpired.
function verifySession(value) {
  if (!value || !SESSION_SECRET) return null;
  const [payload, sig] = value.split('.');
  if (!payload || !sig) return null;
  const expected = b64url(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest());
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
    return data.exp > Date.now() ? data.user : null;
  } catch (e) { return null; }
}

function avatarUrl(user) {
  if (user.avatar) return `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png?size=64`;
  const fallback = user.discriminator && user.discriminator !== '0'
    ? (parseInt(user.discriminator, 10) % 5)
    : (parseInt(user.id.slice(-1), 10) % 6);
  return `https://cdn.discordapp.com/embed/avatars/${fallback}.png`;
}

function redirectUri(req) {
  if (process.env.DISCORD_REDIRECT_URI) return process.env.DISCORD_REDIRECT_URI;
  const proto = req.headers['x-forwarded-proto'] || 'http';
  return `${proto}://${req.headers.host}/api/discord/callback`;
}

// Where to send the browser after login/logout: back to the GAME origin.
// GAME_URL wins; else the Origin/Referer of the login request; else '/'.
function gameReturnUrl(req) {
  if (process.env.GAME_URL) return process.env.GAME_URL.replace(/\/+$/, '') + '/#accounts';
  const fallback = req.headers.origin || req.headers.referer || '';
  try { return new URL(fallback).origin + '/#accounts'; } catch (e) { return '/#accounts'; }
}

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(body);
}

async function handleDiscord(req, res, url) {
  applyCors(req, res);
  const route = url.pathname;

  if (route === '/api/discord/login' && req.method === 'GET') {
    if (!CLIENT_ID) return sendJson(res, 503, { error: 'Discord OAuth is not configured on the server' });
    const state = crypto.randomBytes(16).toString('hex');
    const params = new URLSearchParams({
      client_id: CLIENT_ID,
      redirect_uri: redirectUri(req),
      response_type: 'code',
      scope: 'identify',
      state,
    });
    applyCors(req, res);
    res.writeHead(302, {
      Location: `https://discord.com/oauth2/authorize?${params}`,
      'Set-Cookie': `oauth_state=${state}; HttpOnly; Path=/api/discord/; Max-Age=600${COOKIE_ATTRS}`,
    });
    return res.end();
  }

  if (route === '/api/discord/callback' && req.method === 'GET') {
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const cookies = parseCookies(req);
    const fail = (why) => {
      console.error('[discord] callback FAILED:', why,
        '| redirect_uri sent:', redirectUri(req),
        '| state matches cookie:', state === cookies.oauth_state,
        '| code present:', !!code);
      applyCors(req, res);
      const sep = gameReturnUrl(req).includes('?') ? '&' : '?';
      res.writeHead(302, { Location: gameReturnUrl(req).replace('#accounts', sep + 'discord_error=1#accounts') }); res.end();
    };
    if (!CLIENT_SECRET) return fail('DISCORD_CLIENT_SECRET is not set on the server');
    if (!code) return fail('no ?code= in the callback URL (Discord consent denied?');
    if (!state || state !== cookies.oauth_state) return fail('state mismatch — the oauth_state cookie was missing/expired (did the login happen in the same browser?)');
    try {
      const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: CLIENT_ID,
          client_secret: CLIENT_SECRET,
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri(req),
        }),
      });
      const tokens = await tokenRes.json();
      if (!tokens.access_token) return fail(`token exchange rejected (HTTP ${tokenRes.status}): ${JSON.stringify(tokens)}`);
      const meRes = await fetch('https://discord.com/api/users/@me', {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      });
      const profile = await meRes.json();
      if (!profile.id) return fail(`users/@me rejected (HTTP ${meRes.status}): ${JSON.stringify(profile)}`);
      console.log('[discord] login OK:', profile.username);
      const user = { id: profile.id, username: profile.username, avatar: avatarUrl(profile) };
      const wasNewUser = rememberUser(user); // registers profile + first-seen; true only on their first-ever login
      // Invite reward: register HERE, at the first-seen moment, if this new
      // player arrived via an invite link (pending_invite cookie). This is
      // the only place claims are created — exactly once per invitee.
      let joinedInviter = '';
      const pendingInviter = cookies.pending_invite || '';
      if (wasNewUser && /^\d{17,20}$/.test(pendingInviter) && pendingInviter !== user.id && !inviteClaims[user.id]) {
        inviteClaims[user.id] = { inviterId: pendingInviter, at: Date.now() };
        inviteBalances[pendingInviter] = (inviteBalances[pendingInviter] || 0) + INVITE_REWARD;
        joinedInviter = pendingInviter;
        saveFriendsDB();
        const inviter = userProfiles[pendingInviter];
        console.log(`[invites] NEW player ${user.username} joined via invite from ${inviter ? inviter.username : pendingInviter} (+${INVITE_REWARD} pending)`);
      }
      const cookieJar = [
        `oauth_state=; HttpOnly; Path=/api/discord/; Max-Age=0${COOKIE_ATTRS}`,
        `pending_invite=; HttpOnly; Path=/api/discord/; Max-Age=0${COOKIE_ATTRS}`,
        `session=${signSession(user)}; HttpOnly; Path=/; Max-Age=${30 * 24 * 3600}${COOKIE_ATTRS}`,
      ];
      // Readable (non-HttpOnly) marker so the game can toast "You joined via
      // X's invite!" — the inviter id only, no secrets.
      if (joinedInviter) cookieJar.push(`invite_joined=${joinedInviter}; Path=/; Max-Age=300; SameSite=Lax`);
      applyCors(req, res);
      // Cross-origin (hosted backend): the game origin can't read cookies set
      // on the backend domain, so ALSO pass the inviter id as a query param
      // the frontend checks on load (checkInviteJoinedToast). Same-origin
      // local play keeps using the readable cookie above.
      const returnUrl = joinedInviter
        ? gameReturnUrl(req).replace('#accounts', `?invite_joined=${joinedInviter}#accounts`)
        : gameReturnUrl(req);
      res.writeHead(302, { Location: returnUrl, 'Set-Cookie': cookieJar });
      return res.end();
    } catch (e) { return fail('exception: ' + (e && e.message)); }
  }

  if (route === '/api/discord/me' && req.method === 'GET') {
    const user = verifySession(parseCookies(req).session);
    if (user) rememberUser(user); // keep the profiles registry fresh
    return user ? sendJson(res, 200, { user }) : sendJson(res, 401, { user: null });
  }

  if (route === '/api/discord/logout' && req.method === 'POST') {
    applyCors(req, res);
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Set-Cookie': `session=; HttpOnly; Path=/; Max-Age=0${COOKIE_ATTRS}`,
    });
    return res.end(JSON.stringify({ ok: true }));
  }

  /* Friends — every route requires a verified Discord session. */
  if (route === '/api/discord/friends' && req.method === 'GET') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in', friends: [] });
    rememberUser(user);
    const friends = Object.entries(friendsDB[user.id] || {})
      .map(([id, f]) => ({ id, username: f.username, avatar: f.avatar || '' }))
      .sort((a, b) => a.username.localeCompare(b.username));
    return sendJson(res, 200, { friends });
  }

  if (route === '/api/discord/friends/add' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    rememberUser(user);
    const { friendId } = await readJsonBody(req);
    if (!/^\d{17,20}$/.test(String(friendId || ''))) return sendJson(res, 400, { error: 'invalid_id' });
    if (friendId === user.id) return sendJson(res, 400, { error: 'self' });
    const target = await findUserSnapshot(friendId);
    if (!target) return sendJson(res, 404, { error: 'unknown_user' });
    const already = !!(friendsDB[user.id] && friendsDB[user.id][friendId]);
    addFriendship(user, target);
    console.log(`[friends] ${user.username} ${already ? 're-added' : 'added'} ${target.username}`);
    return sendJson(res, 200, { ok: true, already, friend: target });
  }

  if (route === '/api/discord/friends/remove' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    rememberUser(user);
    const { friendId } = await readJsonBody(req);
    if (!/^\d{17,20}$/.test(String(friendId || ''))) return sendJson(res, 400, { error: 'invalid_id' });
    removeFriendship(user.id, friendId);
    return sendJson(res, 200, { ok: true });
  }

  /* Invites — a new player who arrives via an invite link and links Discord
     earns their inviter INVITE_REWARD gems (collectible via the claim
     endpoint). Each invitee pays out exactly once, ever: the claim is
     recorded server-side the moment a brand-new Discord user completes an
     invite, so clearing browser data can't farm it. */
  if (route === '/api/discord/invite/pending' && req.method === 'GET') {
    const inviterId = url.searchParams.get('inviter');
    if (!/^\d{17,20}$/.test(inviterId || '')) return sendJson(res, 400, { error: 'invalid_id' });
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'Set-Cookie': `pending_invite=${inviterId}; HttpOnly; Path=/api/discord/; Max-Age=${30 * 60}${COOKIE_ATTRS}`,
    });
    return res.end(JSON.stringify({ ok: true }));
  }

  // Confirmation only — claims are registered in the OAuth callback at the
  // user's first-ever login (see above). This endpoint just reports whether
  // the pending invite cookie matches an already-registered claim, then
  // consumes the cookie.
  if (route === '/api/discord/invite/complete' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    const inviterId = parseCookies(req).pending_invite || '';
    res.setHeader('Set-Cookie', `pending_invite=; HttpOnly; Path=/api/discord/; Max-Age=0${COOKIE_ATTRS}`);
    if (!/^\d{17,20}$/.test(inviterId)) return sendJson(res, 200, { ok: false, reason: 'none' });
    if (inviterId === user.id) return sendJson(res, 200, { ok: false, reason: 'self' });
    const claim = inviteClaims[user.id];
    if (claim && claim.inviterId === inviterId) return sendJson(res, 200, { ok: true, already: true, reward: INVITE_REWARD });
    return sendJson(res, 200, { ok: false, reason: claim ? 'already_claimed' : 'not_new' });
  }

  // Public profile lookup (registered users only) — lets the game show
  // "You joined via @X's invite!". Signed-in session required.
  if (route.startsWith('/api/discord/user/') && req.method === 'GET') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    const id = decodeURIComponent(route.slice('/api/discord/user/'.length));
    if (!/^\d{17,20}$/.test(id)) return sendJson(res, 400, { error: 'invalid_id' });
    const snap = await findUserSnapshot(id);
    return snap ? sendJson(res, 200, { user: snap }) : sendJson(res, 404, { error: 'unknown_user' });
  }

  // Public player profile (clicking a leaderboard row / friend in the game):
  // identity + leaderboard snapshot (value/rolls/time/best/achievement tag).
  // Public like the leaderboard itself — same data the board already shows.
  if (route.startsWith('/api/discord/profile/') && req.method === 'GET') {
    const id = decodeURIComponent(route.slice('/api/discord/profile/'.length));
    if (!/^\d{17,20}$/.test(id)) return sendJson(res, 400, { error: 'invalid_id' });
    const snap = await findUserSnapshot(id);
    if (!snap) return sendJson(res, 404, { error: 'unknown_user' });
    const e = leaderboardDB[id] || {};
    return sendJson(res, 200, {
      profile: {
        id,
        username: e.username || snap.username,
        avatar: e.avatar || snap.avatar || '',
        value: e.value || 0,
        rolls: e.rolls || 0,
        timeMs: e.timeMs || 0,
        best: e.best || null,
        achievements: Array.isArray(e.achievements) ? e.achievements : [],
      },
    });
  }

  if (route === '/api/discord/invite/balance' && req.method === 'GET') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in', balance: 0 });
    return sendJson(res, 200, { balance: inviteBalances[user.id] || 0 });
  }

  if (route === '/api/discord/invite/claim' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in', claimed: 0 });
    const amount = inviteBalances[user.id] || 0;
    if (amount > 0) {
      inviteBalances[user.id] = 0;
      saveFriendsDB();
      console.log(`[invites] ${user.username} claimed +${amount} invite gems`);
    }
    return sendJson(res, 200, { claimed: amount, balance: 0 });
  }

  /* Admin-key login (server-side; keys live only in the ADMIN_KEYS env var). */
  if (route === '/api/discord/admin/verify' && req.method === 'POST') {
    if (!ADMIN_KEYS.length) return sendJson(res, 503, { error: 'admin_not_configured' });
    const body = await readJsonBody(req);
    const key = typeof body.key === 'string' ? body.key : '';
    if (!ADMIN_KEYS.some(k => safeEq(k, key))) {
      console.log('[admin] failed key attempt');
      return sendJson(res, 401, { error: 'invalid_key' });
    }
    console.log('[admin] key accepted — admin cookie issued');
    res.setHeader('Set-Cookie', `admin=${signAdmin()}; HttpOnly; Path=/; Max-Age=${30 * 24 * 3600}${COOKIE_ATTRS}`);
    return sendJson(res, 200, { ok: true });
  }

  if (route === '/api/discord/admin/me' && req.method === 'GET') {
    return sendJson(res, 200, { admin: verifyAdmin(parseCookies(req).admin) });
  }

  if (route === '/api/discord/admin/logout' && req.method === 'POST') {
    res.setHeader('Set-Cookie', `admin=; HttpOnly; Path=/; Max-Age=0${COOKIE_ATTRS}`);
    return sendJson(res, 200, { ok: true });
  }

  /* Signed-edition limited stock (see the signedStock block near the top). */
  if (route === '/api/discord/signed/stock' && req.method === 'GET') {
    const ids = (url.searchParams.get('ids') || '').split(',').filter(Boolean).slice(0, 500);
    const stock = {};
    ids.forEach(id => { if (validCardId(id)) stock[id] = signedStock[id] || 0; });
    return sendJson(res, 200, { stock });
  }

  if (route === '/api/discord/signed/claim' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in', ok: false });
    const body = await readJsonBody(req);
    const cardId = body.cardId;
    if (!validCardId(cardId)) return sendJson(res, 400, { error: 'invalid_card', ok: false });
    const remaining = signedStock[cardId] || 0;
    if (remaining > 0) {
      signedStock[cardId] = remaining - 1;
      saveSignedStock();
      console.log(`[signed] ${user.username} claimed a Signed "${cardId}" — ${signedStock[cardId]} left`);
      return sendJson(res, 200, { ok: true, remaining: signedStock[cardId] });
    }
    return sendJson(res, 200, { ok: false, remaining: 0 });
  }

  if (route === '/api/discord/signed/admin-set' && req.method === 'POST') {
    const adminCheck = isServerAdmin(req);
    if (!adminCheck.ok) {
      if (!ADMIN_KEYS.length && !ADMIN_DISCORD_IDS.length) return sendJson(res, 403, { error: 'admin_not_configured' });
      if (!adminCheck.user) return sendJson(res, 401, { error: 'not_signed_in' });
      return sendJson(res, 403, { error: 'not_admin' });
    }
    const user = adminCheck.user || { username: 'admin-key' };
    const body = await readJsonBody(req);
    if (!validCardId(body.cardId)) return sendJson(res, 400, { error: 'invalid_card' });
    const count = Number(body.count);
    if (!Number.isInteger(count) || count < 0 || count > 1000000) {
      return sendJson(res, 400, { error: 'invalid_count' });
    }
    signedStock[body.cardId] = count;
    saveSignedStock();
    console.log(`[signed] admin ${user.username} set Signed stock of "${body.cardId}" to ${count}`);
    return sendJson(res, 200, { ok: true, remaining: count });
  }

  /* Leaderboard — ranked by Account Value (see the leaderboardDB block). */
  if (route === '/api/discord/leaderboard' && req.method === 'GET') {
    const entries = Object.entries(leaderboardDB)
      .map(([id, e]) => ({
        id, username: e.username || 'player', avatar: e.avatar || '',
        value: e.value || 0, rolls: e.rolls || 0, timeMs: e.timeMs || 0, best: e.best || null,
        achievements: Array.isArray(e.achievements) ? e.achievements : [],
      }))
      .sort((a, b) => (b.value - a.value) || (b.rolls - a.rolls)
        || (a.username || '').localeCompare(b.username || ''))
      .slice(0, 100);
    return sendJson(res, 200, { leaderboard: entries });
  }

  if (route === '/api/discord/leaderboard/report' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    rememberUser(user);
    const body = await readJsonBody(req);
    leaderboardDB[user.id] = {
      username: user.username,
      avatar: user.avatar || '',
      value: cleanCount(body.value, 1000000000),
      rolls: cleanCount(body.rolls, 1000000000),
      timeMs: cleanCount(body.timeMs, 100 * 365 * 24 * 3600 * 1000),
      best: cleanBestRoll(body.best),
      achievements: cleanAchievements(body.achievements),
      updatedAt: Date.now(),
    };
    saveLeaderboard();
    return sendJson(res, 200, { ok: true });
  }

  /* Trades — session required for mutation; GET lists open listings. */
  if (route === '/api/discord/trades' && req.method === 'GET') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    expireTrades();
    const mine = /[?&]mine=1/.test(req.url);
    const pending = /[?&]pending=1/.test(req.url);
    let list = Object.entries(tradesDB).map(([id, t]) => ({ id, ...t }));
    list = list.filter(t => t.status === 'open' || t.posterId === user.id || t.responderId === user.id);
    if (mine) list = list.filter(t => t.posterId === user.id || t.responderId === user.id);
    if (pending) list = list.filter(t => t.status === 'pending' && t.posterId === user.id);
    list.sort((a, b) => b.createdAt - a.createdAt);
    return sendJson(res, 200, { trades: list });
  }

  if (route === '/api/discord/trades/create' && req.method === 'POST') {
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    rememberUser(user);
    const body = await readJsonBody(req);
    const offering = cleanTradeCards(body.offering);
    const wanting = cleanTradeCards(body.wanting);
    if (!offering.length && !wanting.length) return sendJson(res, 400, { error: 'empty_trade' });
    const t = {
      id: tradeId(), posterId: user.id, posterName: user.username, posterAvatar: user.avatar || '',
      kind: body.kind === 'want' ? 'want' : 'offer',
      offering, wanting,
      createdAt: Date.now(), expiresAt: Date.now() + TRADE_EXPIRE_MS,
      status: 'open',
      responderId: '', responderName: '', responderAvatar: '', responderOffer: [],
    };
    tradesDB[t.id] = t;
    saveTrades();
    console.log(`[trades] ${user.username} posted ${t.kind} ${t.id}`);
    return sendJson(res, 200, { ok: true, trade: t });
  }

  if (route.startsWith('/api/discord/trades/') && req.method === 'POST') {
    const parts = route.split('/'); // ['', 'api', 'discord', 'trades', id, action]
    const id = parts[4], action = parts[5];
    if (id === 'create') return sendJson(res, 404, { error: 'not found' });
    const user = verifySession(parseCookies(req).session);
    if (!user) return sendJson(res, 401, { error: 'not_signed_in' });
    const t = tradesDB[id];
    if (!t) return sendJson(res, 404, { error: 'not_found' });
    if (action === 'respond') {
      if (t.status !== 'open') return sendJson(res, 400, { error: 'not_open' });
      if (t.posterId === user.id) return sendJson(res, 400, { error: 'self_respond' });
      const body = await readJsonBody(req);
      const responderOffer = cleanTradeCards(body.offering);
      if (!responderOffer.length) return sendJson(res, 400, { error: 'empty_offer' });
      // The responder's offer must include every card the poster wants.
      if ((t.wanting || []).length) {
        const offerCounts = {};
        for (const c of responderOffer) { const k = c.name + '|' + (c.edition || ''); offerCounts[k] = (offerCounts[k] || 0) + 1; }
        const needCounts = {};
        for (const c of t.wanting) { const k = c.name + '|' + (c.edition || ''); needCounts[k] = (needCounts[k] || 0) + 1; }
        const missing = Object.entries(needCounts).filter(([k, n]) => (offerCounts[k] || 0) < n);
        if (missing.length) return sendJson(res, 400, { error: 'offer must include the cards the poster wants' });
      }
      t.responderId = user.id; t.responderName = user.username; t.responderAvatar = user.avatar || '';
      t.responderOffer = responderOffer; t.status = 'pending';
      saveTrades();
      console.log(`[trades] ${user.username} responded to ${t.id} (pending poster confirm)`);
      return sendJson(res, 200, { ok: true, trade: t });
    }
    if (action === 'confirm') {
      if (t.status !== 'pending') return sendJson(res, 400, { error: 'not_pending' });
      if (t.posterId !== user.id) return sendJson(res, 403, { error: 'not_poster' });
      t.status = 'completed';
      saveTrades();
      console.log(`[trades] ${user.username} completed ${t.id}`);
      return sendJson(res, 200, { ok: true, trade: t });
    }
    if (action === 'decline' || action === 'cancel') {
      if (t.posterId !== user.id && t.responderId !== user.id) return sendJson(res, 403, { error: 'not_party' });
      if (t.status === 'completed' || t.status === 'expired') return sendJson(res, 400, { error: 'final' });
      t.status = 'cancelled';
      saveTrades();
      console.log(`[trades] ${user.username} cancelled ${t.id}`);
      return sendJson(res, 200, { ok: true, trade: t });
    }
    return sendJson(res, 400, { error: 'bad_action' });
  }

  return false; // not a discord route
}

function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname);
  // Never serve server-side/private files
  if (/(^|\/)(discord-server\.js|\.env[^/]*|DISCORD_SETUP\.md|friends\.json|signed_stock\.json|leaderboard\.json|trades\.json)$/.test(rel)) {
    res.writeHead(404); return res.end('Not found');
  }
  const file = path.join(ROOT, path.normalize(rel));
  if (!file.startsWith(ROOT)) { res.writeHead(403); return res.end('Forbidden'); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream' });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  // CORS preflight (cross-origin hosted backend only matters then).
  if (req.method === 'OPTIONS' && url.pathname.startsWith('/api/discord/')) {
    applyCors(req, res);
    res.writeHead(204); return res.end();
  }
  try {
    if (url.pathname.startsWith('/api/discord/')) {
      if (await handleDiscord(req, res, url) === false) sendJson(res, 404, { error: 'not found' });
      return;
    }
    serveStatic(req, res, url);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) sendJson(res, 500, { error: 'server error' });
  }
});

server.listen(PORT, () => {
  console.log(`UU Gacha running at http://localhost:${PORT}  (Discord login ${CLIENT_ID ? 'enabled' : 'DISABLED — set DISCORD_CLIENT_ID/SECRET'})`);
});
