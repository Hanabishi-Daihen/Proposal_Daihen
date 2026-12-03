/**
 * Code.gs — Multi-User OT System v3.0
 * ─ Security: session token (CacheService) + server-side role check on every call
 *             (v2 accepted empId from the browser → anyone could read/edit anyone's data)
 * ─ Security: fetchEmployees no longer leaks passwordHash; salted + peppered hashes,
 *             legacy SHA-256 hashes are upgraded on next successful login
 * ─ Security: login lockout after 5 wrong passwords (10 min)
 * ─ Fix: setPassword could overwrite ANY account's password → setInitialPassword only
 *        works while the account has no password
 * ─ Fix: number format '@' is applied BEFORE writing (v2 applied it after → dates coerced)
 * ─ Fix: update/delete verify a row signature + LockService (no more wrong-row edits)
 * ─ Fix: editing an employee from the admin form failed ("รหัสนี้มีอยู่แล้ว")
 * ─ Fix: holiday OT lost the 23:59–00:00 minute; leave balance counted sick leave too
 * ─ New: pay-period navigation, OT preview, overlap checks, audit log, payslip breakdown,
 *        configurable weekend days / holiday rates / period start day
 *
 * ตั้งค่าโปรเจกต์: Project Settings → Time zone = (GMT+07:00) Bangkok
 * และ Spreadsheet → File → Settings → Time zone = Bangkok ด้วย
 */

const TZ = 'Asia/Bangkok';
const SESSION_TTL = 21600;      // 6 ชม. (สูงสุดของ CacheService) — ต่ออายุทุกครั้งที่ใช้งาน
const MAX_LOGIN_FAIL = 5;
const LOGIN_LOCK_SEC = 600;
const PW_ROUNDS = 100;
const LEAVE_TYPES = ['ลาป่วย', 'พักผ่อน', 'ลากิจ', 'ลาคลอด', 'ลาบวช', 'ลาไม่รับค่าจ้าง'];

// เวลาทำงานปกติ 07:45–16:45 พักเที่ยง 12:00–13:00 (= 8 ชม.) · พัก 16:45–17:05 · OT เริ่ม 17:05
// วันทำงาน: นับ OT เฉพาะนอกเวลาปกติ (ก่อน 07:45 / ตั้งแต่ 17:05) × otRate
// วันหยุด:  เวลาปกติ (ไม่รวมพักเที่ยง) × holidayNormalRate, นอกเวลา × holidayOTRate
const WORK_START  = 7 * 60 + 45;
const WORK_END    = 16 * 60 + 45;
const LUNCH_START = 12 * 60;
const LUNCH_END   = 13 * 60;
const OT_START    = 17 * 60 + 5;

// ───────────────────────────────────────────────
// Utility
// ───────────────────────────────────────────────
function pad2_(n) { return ('0' + n).slice(-2); }
function ymd_(d) { return d.getFullYear() + '-' + pad2_(d.getMonth() + 1) + '-' + pad2_(d.getDate()); }
function round2_(n) { return Math.round((+n || 0) * 100) / 100; }
function csv_(s) { return String(s === null || s === undefined ? '' : s).split(',').map(x => x.trim()).filter(Boolean); }
function nowStr_() { return Utilities.formatDate(new Date(), TZ, 'yyyy-MM-dd HH:mm:ss'); }
function rate_(v, def) { return (v === '' || v === null || v === undefined || isNaN(+v)) ? def : +v; }

/** Always return a string – handles Date objects that Sheets returns for date-formatted cells */
function safeStr_(v) {
  if (v === null || v === undefined) return '';
  if (v instanceof Date) {
    try { return Utilities.formatDate(v, TZ, 'yyyy-MM-dd HH:mm:ss'); } catch (e) { return String(v); }
  }
  return String(v);
}

/** Normalise any sheet value (Date, 'yyyy-MM-dd', leftover serial number) to 'yyyy-MM-dd' or '' */
function dstr_(v) {
  if (v === null || v === undefined || v === '') return '';
  if (v instanceof Date) return Utilities.formatDate(v, TZ, 'yyyy-MM-dd');
  const s = String(v).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  if (/^\d{5}(\.\d+)?$/.test(s)) {   // serial date left behind by the v2 text-format bug
    return Utilities.formatDate(new Date(Math.round((+s - 25569) * 86400000)), 'UTC', 'yyyy-MM-dd');
  }
  const p = new Date(s);
  return isNaN(p) ? '' : Utilities.formatDate(p, TZ, 'yyyy-MM-dd');
}

function parseYMD_(v) {
  const m = dstr_(v).match(/^(\d{4})-(\d{2})-(\d{2})$/);
  return m ? new Date(+m[1], +m[2] - 1, +m[3]) : null;
}

let SS_TZ_ = null;
function ssTz_() { return SS_TZ_ || (SS_TZ_ = ss_().getSpreadsheetTimeZone()); }

/** Normalise a time value (text, Date, day fraction) to 'HH:mm' or '' */
function hm_(v) {
  if (v === null || v === undefined || v === '') return '';
  if (v instanceof Date) return Utilities.formatDate(v, ssTz_(), 'HH:mm');
  const s = String(v).trim();
  const m = s.match(/^(\d{1,2}):(\d{2})/);
  if (m) return (+m[1] < 24 && +m[2] < 60) ? pad2_(+m[1]) + ':' + m[2] : '';
  if (/^0?\.\d+$/.test(s)) {
    const mins = Math.round(+s * 1440) % 1440;
    return pad2_(Math.floor(mins / 60)) + ':' + pad2_(mins % 60);
  }
  return '';
}
function toMin_(t) { const p = String(t).split(':'); return +p[0] * 60 + +p[1]; }

function clampOverlapMs_(a1, a2, b1, b2) {
  const s = Math.max(a1.getTime(), b1.getTime());
  const e = Math.min(a2.getTime(), b2.getTime());
  return Math.max(0, e - s);
}

// ───────────────────────────────────────────────
// API wrapper / errors / lock
// ───────────────────────────────────────────────
function authError_() { const e = new Error('AUTH'); e.authError = true; return e; }

function api_(fn) {
  try {
    const r = fn();
    if (WROTE_) SpreadsheetApp.flush();   // pending writes fail here, inside the catch — reads skip the round trip
    return r;
  }
  catch (e) {
    if (e && e.authError) return { success: false, authError: true, message: 'เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่' };
    if (e && e.retry) return { success: false, retry: true, message: e.message };   // busy: safe to send again
    const msg = (e && e.message) || String(e);
    // Our validation errors are plain Error; Google service failures (Sheets, Cache…) are "Exception"
    // → log them and append where they happened so they can be traced in Executions
    if (e && e.name !== 'Error') {
      console.error(e.stack || msg);
      const at = String(e.stack || '').match(/at (\w+) \(Code:(\d+)/);
      return { success: false, message: msg + (at ? ' [' + at[1] + ':' + at[2] + ']' : '') };
    }
    return { success: false, message: msg };
  }
}

function withLock_(fn) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(15000)) { const e = new Error('ระบบกำลังบันทึกข้อมูลอื่นอยู่ กรุณาลองใหม่อีกครั้ง'); e.retry = true; throw e; }
  IN_LOCK_ = true;
  try {
    const r = fn();
    SpreadsheetApp.flush();   // apply writes before releasing the lock and surface their errors here
    WROTE_ = false;           // already flushed — api_ needn't flush again
    return r;
  } finally {
    try { commitDirty_(); } catch (e) { console.error(e); }
    IN_LOCK_ = false;
    lock.releaseLock();
  }
}

/**
 * Short lock for the login-failure and reset-code counters. Uses the document lock, not the script lock,
 * so a login never waits behind a long write (attendance upload, migration) — and a counter can no
 * longer be read by several parallel requests before any of them stores the increment.
 * Never call withLock_ from inside it.
 */
function withAuthLock_(fn) {
  const lock = LockService.getDocumentLock() || LockService.getScriptLock();
  if (!lock.tryLock(10000)) throw new Error('ระบบไม่ว่าง กรุณาลองใหม่อีกครั้ง');
  try { return fn(); } finally { lock.releaseLock(); }
}

// ───────────────────────────────────────────────
// Read cache — per-sheet versions + write-through
//  · Every cached read is keyed by its own sheet's version ("sv_<sheet>"). A write marks only that sheet
//    dirty, so saving OT in OT_2026 no longer throws away everyone's employees/settings/LEAVE/ATT cache.
//  · Inside the lock a dirty sheet is read straight from the sheet; for year sheets the fresh per-person
//    slices are then put in the cache under the new version (write-through), so the next reader is warm.
//  · Small sheets that admins edit by hand expire after 10 min; app-only year sheets after 6 h.
//    Settings → "รีเฟรชข้อมูลจากชีต" drops everything at once.
// ───────────────────────────────────────────────
let IN_LOCK_ = false;
let WROTE_ = false;
const ROW_CACHE_TTL = 600;
const YEAR_CACHE_TTL = 21600;
const VERS_ = {};     // sheet name → version, memo for this execution
let DIRTY_ = {};      // sheets written during the current lock
let FRESH_ = {};      // dirty year sheet → { empId|code: rows } grouped after its last write
let PRE_ = {};        // values fetched in one getAll at the start of the request

function isYearSheet_(name) { return /^(OT|LEAVE|ATT)_\d{4}$/.test(name); }
function verTtl_(name) { return isYearSheet_(name) ? YEAR_CACHE_TTL : ROW_CACHE_TTL; }
function cget_(key) { return key in PRE_ ? PRE_[key] : cache_().get(key); }

/** One CacheService round trip for the session, sheet list and every common sheet version */
function prefetch_(keys) {
  try { Object.assign(PRE_, cache_().getAll(keys)); keys.forEach(k => { if (!(k in PRE_)) PRE_[k] = null; }); } catch (e) {}
}
function commonVerKeys_() {
  const y = new Date().getFullYear(), names = ['employees', 'settings', 'holidays', MASTER_SHEET, SAL_SHEET];
  for (let i = y - RETENTION_YEARS + 1; i <= y + 1; i++) names.push('OT_' + i, 'LEAVE_' + i, 'ATT_' + i);
  return names.map(n => 'sv_' + n).concat(['sheet_names', 'purge_checked']);
}

function sheetVers_(names) {
  const miss = names.filter(n => !VERS_[n]);
  if (miss.length) {
    const keys = miss.map(n => 'sv_' + n).filter(k => !(k in PRE_));
    const got = keys.length ? cache_().getAll(keys) : {};
    const put = {};
    miss.forEach(n => {
      const v = cget_('sv_' + n) || got['sv_' + n];
      VERS_[n] = v || (put[n] = Utilities.getUuid().slice(0, 8));
    });
    Object.keys(put).forEach(n => cache_().put('sv_' + n, put[n], verTtl_(n)));
  }
  return names.map(n => VERS_[n]);
}
function sheetVer_(name) { return sheetVers_([name])[0]; }

function markDirty_(name) { DIRTY_[name] = true; delete FRESH_[name]; WROTE_ = true; }
function isDirty_(name) { return !!DIRTY_[name]; }

/**
 * Lock released.
 *  1. Sheets changed structurally: new sheet version (drops all their slices), then write-through of the
 *     groups read in this lock (FRESH_), so the next reader is warm.
 *  2. Person-level saves: each writer slice under a NEW person version — slice first, version second.
 */
function commitDirty_() {
  const names = Object.keys(DIRTY_);
  const put = {}, pvPut = {};
  names.forEach(n => {
    VERS_[n] = Utilities.getUuid().slice(0, 8);
    cache_().put('sv_' + n, VERS_[n], verTtl_(n));
  });
  names.forEach(n => {
    const fresh = FRESH_[n];
    if (!fresh) return;
    const keys = Object.keys(fresh);
    if (isPersonSheet_(n)) personVers_(keys.map(k => [n, k]));
    keys.forEach(k => { const s = JSON.stringify(fresh[k]); if (s.length < 90000) put[sliceKey_(n, k)] = s; });
  });
  Object.keys(PDIRTY_).forEach(n => {
    if (DIRTY_[n]) return;   // handled above (patches were applied to FRESH_)
    sheetVer_(n);
    Object.keys(PDIRTY_[n]).forEach(k => {
      PV_[n + '|' + k] = Utilities.getUuid().slice(0, 8);
      pvPut[pvKey_(n, k)] = PV_[n + '|' + k];
      const s = JSON.stringify(PDIRTY_[n][k]), sk = sliceKey_(n, k);
      SLICE_MEMO_[sk] = s;
      if (s.length < 90000) put[sk] = s;
    });
  });
  putChunks_(put, YEAR_CACHE_TTL);
  putChunks_(pvPut, YEAR_CACHE_TTL);
  DIRTY_ = {}; FRESH_ = {}; PDIRTY_ = {};
}

/** Admin: drop every cached sheet (after editing the spreadsheet by hand) */
function refreshCache(token) {
  return api_(() => {
    requireAdmin_(token);
    names_().forEach(n => cache_().remove('sv_' + n));
    cache_().remove('sheet_names');
    props_().deleteProperty('att_last_date');
    return { success: true, message: 'รีเฟรชข้อมูลจากชีตแล้ว' };
  });
}

// ───────────────────────────────────────────────
// Sheet helpers
// ───────────────────────────────────────────────
function ss_() { return SpreadsheetApp.getActiveSpreadsheet(); }

/**
 * Force plain-text format. Sheets "Tables" reject format changes that span several columns
 * ("โปรดเลือกภายในคอลัมน์เดียว…"), so fall back to one column at a time; a typed table
 * column that still refuses keeps its own format (dstr_/hm_ read Date values fine).
 * Sheets queues writes and only raises the error when they are flushed, so flush inside
 * each try — otherwise the error escapes after the function has already returned.
 */
function setTextFormat_(rg) {
  // Year sheets are created by this script with every row already text-formatted (and new rows are
  // formatted in ensureRows_), so they skip this — it costs a flush, i.e. a full round trip, per write.
  if (isYearSheet_(rg.getSheet().getName())) return;
  try { rg.setNumberFormat('@'); SpreadsheetApp.flush(); return; } catch (e) {}
  for (let c = 0; c < rg.getNumColumns(); c++) {
    try { rg.offset(0, c, rg.getNumRows(), 1).setNumberFormat('@'); SpreadsheetApp.flush(); } catch (e) {}
  }
}

function getSheet_(name, header) {
  const ss = ss_();
  let sh = ss.getSheetByName(name);
  if (!sh) {
    sh = ss.insertSheet(name);
    namesChanged_();
    markDirty_(name);
    if (header) {
      // Full-column text format for new sheets (no flush needed: a fresh sheet is never a Table)
      if (isYearSheet_(name)) sh.getRange(1, 1, sh.getMaxRows(), header.length).setNumberFormat('@');
      else setTextFormat_(sh.getRange(1, 1, sh.getMaxRows(), header.length));
      sh.getRange(1, 1, 1, header.length).setValues([header]).setFontWeight('bold');
      sh.setFrozenRows(1);
    }
  }
  return sh;
}

/** Direct read of all data rows (no cache) */
function sheetRows_(sh) {
  const last = sh.getLastRow();
  return last < 2 ? [] : sh.getRange(2, 1, last - 1, sh.getLastColumn()).getValues();
}

/**
 * Cached read of a small sheet (employees, settings, holidays, Employee master).
 * The sheet itself is only opened on a miss. header = null → never create a missing sheet.
 */
function cachedRows_(name, header) {
  if (!header && !sheetNames_().has(name)) return [];
  const key = isDirty_(name) ? '' : 'r_' + sheetVer_(name) + '_' + name;
  if (key) {
    const hit = cget_(key);
    if (hit) return JSON.parse(hit).map(r => r.map(v => (v && typeof v === 'object' && '$d' in v) ? new Date(v.$d) : v));
  }
  const rows = sheetRows_(header ? getSheet_(name, header) : ss_().getSheetByName(name));
  if (key) {
    try {   // Dates survive the round trip as {$d: ms}; CacheService values are capped at 100 KB
      const s = JSON.stringify(rows.map(r => r.map(v => v instanceof Date ? { $d: v.getTime() } : v)));
      if (s.length < 30000 || Utilities.newBlob(s).getBytes().length < 100000) cache_().put(key, s, ROW_CACHE_TTL);
    } catch (e) {}
  }
  return rows;
}

/** Year sheets outgrow the default 1,000 rows — add room in blocks of 500 (text-formatted up front) */
function ensureRows_(sh, lastNeeded) {
  const max = sh.getMaxRows();
  if (lastNeeded <= max) return;
  const add = Math.max(500, lastNeeded - max);
  sh.insertRowsAfter(max, add);
  if (isYearSheet_(sh.getName())) sh.getRange(max + 1, 1, add, sh.getMaxColumns()).setNumberFormat('@');
}

/** Write a row as plain text. Format is set BEFORE the values so Sheets never coerces them. */
function writeRowText_(sh, rowIndex, values) {
  markDirty_(sh.getName());
  ensureRows_(sh, rowIndex);
  const rg = sh.getRange(rowIndex, 1, 1, values.length);
  setTextFormat_(rg);
  rg.setValues([values.map(v => (v === null || v === undefined) ? '' : String(v))]);
}
function appendRowText_(sh, values) { writeRowText_(sh, sh.getLastRow() + 1, values); }

/** Make sure rowIndex still holds the row the client saw (rows shift after deletes) */
function assertRow_(sh, rowIndex, expectedSig, sigFn) {
  rowIndex = +rowIndex;
  const ok = rowIndex >= 2 && rowIndex <= sh.getLastRow() &&
    sigFn(sh.getRange(rowIndex, 1, 1, sh.getLastColumn()).getValues()[0]) === String(expectedSig || '');
  if (!ok) throw new Error('ข้อมูลถูกแก้ไขจากที่อื่นแล้ว กรุณารีเฟรชแล้วลองใหม่');
  return rowIndex;
}

// ───────────────────────────────────────────────
// doGet
// ───────────────────────────────────────────────
function doGet() {
  return HtmlService.createHtmlOutputFromFile('index')
    .setTitle('ระบบบันทึก OT — DAIHEN')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1, viewport-fit=cover')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}
function ping() { return true; }

// ───────────────────────────────────────────────
// Audit log
// ───────────────────────────────────────────────
const AUDIT_HEADER = ['time', 'actor', 'action', 'detail'];
function audit_(actor, action, detail) {
  try { getSheet_('audit_log', AUDIT_HEADER).appendRow([nowStr_(), actor || '-', action, detail || '']); } catch (e) {}
}

// ───────────────────────────────────────────────
// Settings
// ───────────────────────────────────────────────
const SETTINGS_DEFAULTS = {
  salaryDaysPerMonth: 30,
  hoursPerDay: 8,
  otRate: 1.5,
  holidayNormalRate: 1,
  holidayOTRate: 3,
  weekendDays: '0,6',
  periodStartDay: 15,
  attendanceBonusLevels: '200,400,600,800',   // ladder steps (เบี้ยขยันขั้นบันได)
  attendanceBonusCap: 800,
  attendanceKeepTypes: 'พักผ่อน',             // leave types that do NOT reset the ladder; every other type does
  bonusRule: 'ladder',
  annualLeaveTypes: 'พักผ่อน'
};
const SETTINGS_NUMERIC = ['salaryDaysPerMonth', 'hoursPerDay', 'otRate', 'holidayNormalRate',
  'holidayOTRate', 'periodStartDay', 'attendanceBonusCap'];

let SETTINGS_MEMO_ = null;
function readSettings_() {
  if (SETTINGS_MEMO_) return SETTINGS_MEMO_;
  const m = Object.assign({}, SETTINGS_DEFAULTS);
  let ladderSaved = false;
  cachedRows_('settings', ['key', 'value']).forEach(r => {
    if (!r[0]) return;
    m[safeStr_(r[0])] = safeStr_(r[1]);
    if (safeStr_(r[0]) === 'bonusRule') ladderSaved = true;
  });
  // Settings saved before the ladder rule still hold the old default levels → upgrade them once
  if (!ladderSaved && m.attendanceBonusLevels === '200,400,800') m.attendanceBonusLevels = SETTINGS_DEFAULTS.attendanceBonusLevels;
  delete m.attendanceExcludeTypes;   // replaced by attendanceKeepTypes (opposite meaning)
  return (SETTINGS_MEMO_ = m);
}

function writeSettings_(payload) {
  const m = Object.assign({}, readSettings_());
  Object.keys(SETTINGS_DEFAULTS).forEach(k => {
    if (!payload || payload[k] === undefined || payload[k] === null) return;
    let v = String(payload[k]).trim();
    if (SETTINGS_NUMERIC.indexOf(k) >= 0) {
      if (v === '' || isNaN(+v) || +v < 0) throw new Error('ค่า "' + k + '" ต้องเป็นตัวเลขที่ไม่ติดลบ');
      v = String(+v);
    }
    m[k] = v;
  });
  const sd = +m.periodStartDay;
  if (sd < 1 || sd > 28 || sd % 1) throw new Error('วันเริ่มรอบเงินเดือนต้องเป็น 1–28');
  if (!(+m.salaryDaysPerMonth > 0) || !(+m.hoursPerDay > 0)) throw new Error('จำนวนวัน/ชั่วโมงทำงานต้องมากกว่า 0');
  if (csv_(m.attendanceBonusLevels).some(x => isNaN(+x))) throw new Error('ระดับเบี้ยขยันต้องเป็นตัวเลขคั่นด้วยจุลภาค');
  m.attendanceBonusLevels = bonusLevels_(m).join(',');   // saved without the 0 step (see bonusLevels_)
  if (!m.attendanceBonusLevels) throw new Error('กรุณาใส่ระดับเบี้ยขยันอย่างน้อย 1 ขั้นที่มากกว่า 0');
  m.weekendDays = csv_(m.weekendDays).filter(x => /^[0-6]$/.test(x)).join(',');

  const sh = getSheet_('settings', ['key', 'value']);
  markDirty_('settings');
  sh.clearContents();
  const out = [['key', 'value']].concat(Object.keys(m).map(k => [k, String(m[k])]));
  const rg = sh.getRange(1, 1, out.length, 2);
  setTextFormat_(rg);
  rg.setValues(out);
  SETTINGS_MEMO_ = null;
  return readSettings_();
}

// ───────────────────────────────────────────────
// Password hashing  v2$<salt>$<hex>  (salt + server pepper + rounds)
// ───────────────────────────────────────────────
function sha256hex_(s) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, s, Utilities.Charset.UTF_8)
    .map(b => ('0' + (b & 0xff).toString(16)).slice(-2)).join('');
}
function pepper_() {
  const props = PropertiesService.getScriptProperties();
  let p = props.getProperty('PW_PEPPER');
  if (!p) { p = Utilities.getUuid() + Utilities.getUuid(); props.setProperty('PW_PEPPER', p); }
  return p;
}
function derive_(plain, salt) {
  let h = sha256hex_(salt + ':' + plain + ':' + pepper_());
  for (let i = 0; i < PW_ROUNDS; i++) h = sha256hex_(h + salt);
  return h;
}
function hashPassword_(plain) {
  const salt = Utilities.getUuid().replace(/-/g, '').slice(0, 16);
  return 'v2$' + salt + '$' + derive_(plain, salt);
}
function isLegacyHash_(stored) { return !!stored && stored.indexOf('v2$') !== 0; }
function verifyPassword_(plain, stored) {
  if (!plain || !stored) return false;
  if (!isLegacyHash_(stored)) {
    const p = stored.split('$');
    return derive_(plain, p[1]) === p[2];
  }
  return sha256hex_(plain) === stored;   // v2 legacy: unsalted SHA-256
}
function checkNewPassword_(pw) {
  if (!pw || String(pw).length < 6) throw new Error('รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร');
  if (String(pw).length > 100) throw new Error('รหัสผ่านยาวเกินไป');
}

// ───────────────────────────────────────────────
// Employees  (col 14 = passwordHash)
// ───────────────────────────────────────────────
const EMP_HEADER = ['empId', 'name', 'role', 'baseSalary', 'skillValue', 'allowance',
  'foodAllowance', 'socialSecurity', 'providentFund', 'annualLeave', 'active', 'createdAt', 'status', 'passwordHash', 'email'];

let EMP_MEMO_ = null;
function readEmployees_() {
  if (EMP_MEMO_) return EMP_MEMO_;
  EMP_MEMO_ = cachedRows_('employees', EMP_HEADER).map((r, i) => ({
    empId:          safeStr_(r[0]).trim(),
    name:           safeStr_(r[1]),
    role:           safeStr_(r[2]).trim().toLowerCase() === 'admin' ? 'admin' : 'user',
    baseSalary:     +r[3] || 0,
    skillValue:     +r[4] || 0,
    allowance:      +r[5] || 0,
    foodAllowance:  +r[6] || 0,
    socialSecurity: +r[7] || 0,
    providentFund:  +r[8] || 0,
    annualLeave:    +r[9] || 0,
    active:         !(r[10] === false || /^(false|0|)$/i.test(safeStr_(r[10]).trim())),
    createdAt:      safeStr_(r[11]),
    status:         safeStr_(r[12]) || 'active',
    passwordHash:   safeStr_(r[13]),
    email:          safeStr_(r[14]).trim().toLowerCase(),
    rowIndex:       i + 2
  })).filter(e => e.empId);
  return EMP_MEMO_;
}
function invalidateEmp_() { EMP_MEMO_ = null; }
function findEmployee_(empId) { return readEmployees_().find(e => e.empId === empId) || null; }
function freshEmp_(empId) { invalidateEmp_(); return findEmployee_(empId); }

function publicEmp_(e) {
  return {
    empId: e.empId, name: e.name, role: e.role, baseSalary: e.baseSalary, skillValue: e.skillValue,
    allowance: e.allowance, foodAllowance: e.foodAllowance, socialSecurity: e.socialSecurity,
    providentFund: e.providentFund, annualLeave: e.annualLeave, active: e.active,
    createdAt: e.createdAt, status: e.status, hasPassword: !!e.passwordHash, email: e.email
  };
}

function writeEmp_(e) {
  const sh = getSheet_('employees', EMP_HEADER);
  const row = [e.empId, e.name, e.role, e.baseSalary, e.skillValue, e.allowance, e.foodAllowance,
    e.socialSecurity, e.providentFund, e.annualLeave, e.active ? 'true' : 'false', e.createdAt, e.status, e.passwordHash, e.email || ''];
  ensureEmailHeader_(sh);
  if (e.rowIndex) writeRowText_(sh, e.rowIndex, row); else appendRowText_(sh, row);
  invalidateEmp_();
}

/** Sheets created before v3.3 have no "email" header in column O */
function ensureEmailHeader_(sh) {
  const col = EMP_HEADER.indexOf('email') + 1;
  if (sh.getMaxColumns() < col) sh.insertColumnsAfter(sh.getMaxColumns(), col - sh.getMaxColumns());
  const cell = sh.getRange(1, col);
  if (!safeStr_(cell.getValue())) { markDirty_('employees'); cell.setValue('email'); }
}

function cleanEmail_(v) {
  const email = safeStr_(v).trim().toLowerCase();
  if (email && (email.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))) throw new Error('รูปแบบอีเมลไม่ถูกต้อง');
  return email;
}

function maskEmail_(email) {
  const p = email.split('@');
  return p[0].slice(0, 2) + '•••@' + p[1];
}

function isValidEmpId_(id) { return /^\d{4}-\d{4}$/.test(safeStr_(id)); }

function num_(v, label, max) {
  const n = (v === '' || v === null || v === undefined) ? 0 : +v;
  if (isNaN(n) || n < 0) throw new Error(label + ' ต้องเป็นตัวเลขที่ไม่ติดลบ');
  if (max !== undefined && n > max) throw new Error(label + ' ต้องไม่เกิน ' + max);
  return n;
}

function empFields_(p) {
  const name = safeStr_(p && p.name).trim();
  if (!name) throw new Error('กรุณากรอกชื่อ-สกุล');
  if (name.length > 100) throw new Error('ชื่อยาวเกินไป');
  return {
    name,
    baseSalary:     num_(p.baseSalary, 'เงินเดือน'),
    skillValue:     num_(p.skillValue, 'ค่า Skill'),
    allowance:      num_(p.allowance, 'เบี้ยเลี้ยง'),
    foodAllowance:  num_(p.foodAllowance, 'ค่าอาหาร'),
    socialSecurity: num_(p.socialSecurity, 'ประกันสังคม'),
    providentFund:  num_(p.providentFund, 'กองทุนสำรองเลี้ยงชีพ (%)', 100),
    annualLeave:    num_(p.annualLeave, 'สิทธิ์ลา', 365),
    email:          cleanEmail_(p.email)
  };
}

function setPasswordHash_(empId, plain) {
  const e = freshEmp_(empId);
  if (!e) throw new Error('ไม่พบพนักงาน');
  // Touch only the password cell so typed table columns elsewhere in the row are left alone
  const cell = getSheet_('employees', EMP_HEADER).getRange(e.rowIndex, 14);
  setTextFormat_(cell);
  markDirty_('employees');
  cell.setValue(hashPassword_(plain));
  invalidateEmp_();
}

// ───────────────────────────────────────────────
// Salary history (sheet "salary_history") — base salary with an effective date
// OT is paid at the hourly rate of the salary in force ON THE OT DATE, and a pay period's fixed pay uses
// the salary on the period's END date, so a yearly raise no longer rewrites past periods.
// An employee with no history rows simply uses employees.baseSalary for every date (same as before).
// The first raise also stores the old salary as a baseline from SAL_BEGIN, so earlier dates keep it.
// employees.baseSalary always mirrors the entry with the latest effective date.
// ───────────────────────────────────────────────
const SAL_SHEET = 'salary_history';
const SAL_HEADER = ['empId', 'effectiveDate', 'baseSalary', 'note', 'createdAt', 'by'];
const SAL_BEGIN = '1900-01-01';

function salSig_(r) { return [safeStr_(r[0]).trim(), dstr_(r[1]), String(+r[2] || 0)].join('|'); }

let SAL_MEMO_ = null;
/** { empId: [entries sorted by effectiveDate] } */
function salaryHistAll_() {
  if (SAL_MEMO_) return SAL_MEMO_;
  const by = {};
  cachedRows_(SAL_SHEET, null).forEach((r, i) => {
    const empId = safeStr_(r[0]).trim(), effectiveDate = dstr_(r[1]);
    if (!empId || !effectiveDate) return;
    (by[empId] = by[empId] || []).push({ empId, effectiveDate, baseSalary: +r[2] || 0, note: safeStr_(r[3]),
      createdAt: safeStr_(r[4]), by: safeStr_(r[5]), rowIndex: i + 2, sig: salSig_(r) });
  });
  Object.keys(by).forEach(k => by[k].sort((a, b) => a.effectiveDate.localeCompare(b.effectiveDate) || a.createdAt.localeCompare(b.createdAt)));
  return (SAL_MEMO_ = by);
}
function salaryHist_(empId) { return salaryHistAll_()[empId] || []; }

/** Base salary in force on date ds ('yyyy-MM-dd'); before the first entry the earliest entry applies */
function salaryOn_(emp, ds) {
  const h = salaryHist_(emp.empId);
  if (!h.length || !ds) return emp.baseSalary;
  let v = h[0].baseSalary;
  for (let i = 0; i < h.length && h[i].effectiveDate <= ds; i++) v = h[i].baseSalary;
  return v;
}

/** Fixed monthly pay for the period that ends on ds */
function fixedPay_(emp, ds) {
  const base = salaryOn_(emp, ds);
  const provident = base * ((emp.providentFund || 0) / 100);
  return { base, provident, income: base + emp.skillValue + emp.allowance + emp.foodAllowance, deduct: emp.socialSecurity + provident };
}

/** For the browser: own history (offline OT estimate) and the admin's history list */
function publicSalHist_(empId) { return salaryHist_(empId).map(x => ({ date: x.effectiveDate, baseSalary: x.baseSalary, note: x.note,
  createdAt: x.createdAt, by: x.by, rowIndex: x.rowIndex, sig: x.sig })); }

/**
 * Must run inside withLock_. Records `salary` from `effectiveDate` (an entry on the same date is replaced)
 * and returns the salary of the latest entry, which the caller stores in employees.baseSalary.
 */
function addSalaryEntry_(emp, oldSalary, salary, effectiveDate, actor, note) {
  const sh = getSheet_(SAL_SHEET, SAL_HEADER);
  markDirty_(SAL_SHEET);   // read the sheet itself from here on, not a cached copy
  SAL_MEMO_ = null;
  if (!salaryHist_(emp.empId).length) {
    appendRowText_(sh, [emp.empId, SAL_BEGIN, oldSalary, 'เงินเดือนเดิม (ก่อนเริ่มเก็บประวัติ)', nowStr_(), actor]);
    SAL_MEMO_ = null;
  }
  const same = salaryHist_(emp.empId).find(x => x.effectiveDate === effectiveDate);
  const row = [emp.empId, effectiveDate, salary, safeStr_(note).trim().slice(0, 100), nowStr_(), actor];
  if (same) writeRowText_(sh, same.rowIndex, row); else appendRowText_(sh, row);
  SAL_MEMO_ = null;
  const h = salaryHist_(emp.empId);
  return h[h.length - 1].baseSalary;
}

/** Remove every salary-history row of one employee (employee deletion). Must run inside withLock_. */
function salaryRemoveEmp_(empId) {
  if (!sheetNames_().has(SAL_SHEET)) return;
  const sh = ss_().getSheetByName(SAL_SHEET);
  markDirty_(SAL_SHEET);
  SAL_MEMO_ = null;
  salaryHist_(empId).map(x => x.rowIndex).sort((a, b) => b - a).forEach(r => sh.deleteRow(r));
  SAL_MEMO_ = null;
}

// ───────────────────────────────────────────────
// Sessions
// ───────────────────────────────────────────────
function cache_() { return CacheService.getScriptCache(); }

const SESSION_REFRESH_MS = 15 * 60 * 1000;   // extend the sliding expiry at most every 15 min, not on every call

/**
 * Password fingerprint stored with each session (server-side only). Every new hash has a new salt, so
 * changing or resetting a password changes it — and every session created before that stops working.
 */
function pwFp_(emp) { return safeStr_(emp.passwordHash).slice(-16); }

function sessionVal_(emp) { return emp.empId + '|' + Date.now() + '|' + pwFp_(emp); }

function createSession_(emp) {
  const token = Utilities.getUuid().replace(/-/g, '') + Utilities.getUuid().replace(/-/g, '');
  cache_().put('sess_' + token, sessionVal_(emp), SESSION_TTL);
  return token;
}

/**
 * Resolve the caller from the session token. Role and active status are re-read every call.
 * The session, sheet list and common sheet versions come back in ONE CacheService call.
 */
function requireUser_(token) {
  if (!token || typeof token !== 'string' || token.length > 100) throw authError_();
  const key = 'sess_' + token;
  prefetch_([key].concat(commonVerKeys_()));
  const raw = cget_(key);
  if (!raw) throw authError_();
  // second (and last) batched call: the cached rows of the small sheets every request needs
  const small = ['employees', 'settings', 'holidays', MASTER_SHEET, SAL_SHEET];
  const vers = sheetVers_(small);
  const parts = raw.split('|'), empId = parts[0];
  const y = new Date().getFullYear(), pv = [];
  for (let i = y - RETENTION_YEARS + 1; i <= y + 1; i++) pv.push(pvKey_('OT_' + i, empId), pvKey_('LEAVE_' + i, empId));
  prefetch_(small.map((n, i) => 'r_' + vers[i] + '_' + n).concat(pv));
  const emp = findEmployee_(empId);
  // parts[2] is missing on sessions made before the fingerprint existed → those log in again once
  if (!emp || !emp.active || emp.status !== 'active' || parts[2] !== pwFp_(emp)) { cache_().remove(key); throw authError_(); }
  if (!(Date.now() - (+parts[1] || 0) < SESSION_REFRESH_MS)) cache_().put(key, sessionVal_(emp), SESSION_TTL);
  return emp;
}

function requireAdmin_(token) {
  const emp = requireUser_(token);
  if (emp.role !== 'admin') throw new Error('เฉพาะผู้ดูแลระบบเท่านั้น');
  return emp;
}

// ───────────────────────────────────────────────
// Public: login / session / register / first password
// ───────────────────────────────────────────────
function login(empId, password) {
  return api_(() => {
    empId = safeStr_(empId).trim();
    if (!isValidEmpId_(empId)) throw new Error('รูปแบบรหัสพนักงานไม่ถูกต้อง (XXXX-XXXX)');
    const emp = findEmployee_(empId);
    if (!emp)                      throw new Error('ไม่พบรหัสพนักงาน กรุณาลงทะเบียนก่อน');
    if (emp.status === 'pending')  throw new Error('บัญชีของคุณยังรอผู้ดูแลระบบอนุมัติ');
    if (emp.status === 'rejected') throw new Error('คำขอลงทะเบียนถูกปฏิเสธ กรุณาติดต่อผู้ดูแลระบบ');
    if (!emp.active)               throw new Error('บัญชีถูกระงับ กรุณาติดต่อผู้ดูแลระบบ');
    if (!emp.passwordHash) return { success: false, needSetPassword: true, empId: emp.empId, message: 'บัญชีนี้ยังไม่มีรหัสผ่าน กรุณาใช้รหัส 6 หลักจากผู้ดูแลระบบเพื่อตั้งรหัสผ่าน' };
    if (!password) throw new Error('กรุณากรอกรหัสผ่าน');

    // Check + count under a lock: parallel wrong guesses can no longer all read the same counter
    withAuthLock_(() => {
      const failKey = 'fail_' + empId;
      const fails = +(cache_().get(failKey) || 0);
      if (fails >= MAX_LOGIN_FAIL) throw new Error('ใส่รหัสผ่านผิดหลายครั้ง กรุณารอ 10 นาทีแล้วลองใหม่');
      if (!verifyPassword_(password, emp.passwordHash)) {
        cache_().put(failKey, String(fails + 1), LOGIN_LOCK_SEC);
        const left = MAX_LOGIN_FAIL - fails - 1;
        throw new Error(left > 0 ? 'รหัสผ่านไม่ถูกต้อง (ลองได้อีก ' + left + ' ครั้ง)' : 'ใส่รหัสผ่านผิดหลายครั้ง กรุณารอ 10 นาทีแล้วลองใหม่');
      }
      cache_().remove(failKey);
    });
    let me = emp;
    if (isLegacyHash_(emp.passwordHash)) {
      withLock_(() => setPasswordHash_(emp.empId, password));
      me = freshEmp_(emp.empId);   // the session must carry the fingerprint of the NEW hash
    }
    return { success: true, token: createSession_(me), emp: publicEmp_(me) };
  });
}

function resumeSession(token) {
  return api_(() => ({ success: true, emp: publicEmp_(requireUser_(token)) }));
}

function logout(token) {
  try { if (token) cache_().remove('sess_' + token); } catch (e) {}
  return { success: true };
}

/**
 * First-time password (admin created the account without one, or after an admin clear).
 * Needs the one-time 6-digit code the admin got when creating the account (or from "รีเซ็ตรหัสผ่าน") —
 * knowing the employee ID alone is no longer enough to claim an account.
 */
function setInitialPassword(empId, code, newPassword) {
  return api_(() => {
    empId = safeStr_(empId).trim();
    checkNewPassword_(newPassword);
    const emp = freshEmp_(empId);
    if (!emp) throw new Error('ไม่พบพนักงาน');
    if (emp.passwordHash) throw new Error('บัญชีนี้ตั้งรหัสผ่านแล้ว กรุณาเข้าสู่ระบบ หรือใช้ "ลืมรหัสผ่าน"');
    if (!emp.active || emp.status !== 'active') throw new Error('บัญชีนี้ยังใช้งานไม่ได้');
    consumeResetCode_(empId, code);
    return withLock_(() => {
      const e = freshEmp_(empId);
      if (!e || e.passwordHash) throw new Error('บัญชีนี้ตั้งรหัสผ่านแล้ว กรุณาเข้าสู่ระบบ');
      setPasswordHash_(empId, newPassword);
      cache_().remove('fail_' + empId);
      audit_(empId, 'set-initial-password', '');
      return { success: true, message: 'ตั้งรหัสผ่านแล้ว' };
    });
  });
}

function registerEmployee(payload) {
  return api_(() => {
    const empId = safeStr_(payload && payload.empId).trim();
    if (!isValidEmpId_(empId)) throw new Error('รูปแบบรหัสพนักงานไม่ถูกต้อง (XXXX-XXXX)');
    checkNewPassword_(payload.password);
    const f = empFields_(payload);
    return withLock_(() => {
      const existing = freshEmp_(empId);
      if (existing) throw new Error(existing.status === 'pending' ? 'รหัสนี้ส่งคำขอแล้ว กำลังรออนุมัติ' : 'รหัสพนักงานนี้มีอยู่ในระบบแล้ว');
      writeEmp_(Object.assign({ empId, role: 'user', active: false, createdAt: nowStr_(), status: 'pending',
        passwordHash: hashPassword_(payload.password) }, f, { skillValue: 0, allowance: 0, foodAllowance: 0 }));
      audit_(empId, 'register', f.name);
      return { success: true, message: 'ส่งคำขอแล้ว รอผู้ดูแลระบบอนุมัติ' };
    });
  });
}

function changePassword(token, oldPassword, newPassword) {
  return api_(() => {
    const emp = requireUser_(token);
    checkNewPassword_(newPassword);
    if (!verifyPassword_(oldPassword, emp.passwordHash)) throw new Error('รหัสผ่านเดิมไม่ถูกต้อง');
    withLock_(() => setPasswordHash_(emp.empId, newPassword));
    audit_(emp.empId, 'change-password', '');
    // Every other session (other devices, a stolen token) is now invalid; this device gets a fresh one
    cache_().remove('sess_' + token);
    return { success: true, message: 'เปลี่ยนรหัสผ่านแล้ว — อุปกรณ์อื่นที่เข้าสู่ระบบไว้จะถูกออกจากระบบ', token: createSession_(freshEmp_(emp.empId)) };
  });
}

// ───────────────────────────────────────────────
// Forgot password — two ways to get a one-time 6-digit code (5 tries):
//  1) by email to the registered address (15 min)  2) from the admin, for users without email (24 h)
// The user then sets a new password with it. Nobody else learns the new password.
// ───────────────────────────────────────────────
const RESET_CODE_TTL_MS = 24 * 3600 * 1000;
const RESET_MAX_TRIES = 5;
function props_() { return PropertiesService.getScriptProperties(); }
function resetCodeHash_(empId, code) { return sha256hex_(empId + ':' + code + ':' + pepper_()); }

function resetRequests_() {
  const all = props_().getProperties();
  return Object.keys(all).filter(k => k.indexOf('pwreq_') === 0).map(k => {
    const v = JSON.parse(all[k]);
    return { empId: k.slice(6), name: v.name, at: v.at };
  }).sort((a, b) => a.at.localeCompare(b.at));
}

function requestPasswordReset(empId, name) {
  return api_(() => {
    empId = safeStr_(empId).trim();
    if (!isValidEmpId_(empId)) throw new Error('รูปแบบรหัสพนักงานไม่ถูกต้อง (XXXX-XXXX)');
    const rateKey = 'pwreq_rate_' + empId;
    if (cache_().get(rateKey)) throw new Error('ส่งคำขอไปแล้ว กรุณารอผู้ดูแลระบบแจ้งรหัสรีเซ็ต');
    const norm = s => safeStr_(s).replace(/\s+/g, '').toLowerCase();
    const emp = findEmployee_(empId);
    if (!emp || norm(emp.name) !== norm(name)) throw new Error('รหัสพนักงานหรือชื่อ-สกุลไม่ตรงกับในระบบ');
    if (!emp.active || emp.status !== 'active') throw new Error('บัญชีนี้ยังใช้งานไม่ได้ กรุณาติดต่อผู้ดูแลระบบ');
    cache_().put(rateKey, '1', 600);
    props_().setProperty('pwreq_' + empId, JSON.stringify({ name: emp.name, at: nowStr_() }));
    audit_(empId, 'password-reset-request', '');
    return { success: true, message: 'ส่งคำขอแล้ว รอผู้ดูแลระบบแจ้งรหัสรีเซ็ต 6 หลัก' };
  });
}

/** Store a fresh one-time code (replaces any earlier one) and return it */
function newResetCode_(empId, ttlMs) {
  const code = ('000000' + (parseInt(Utilities.getUuid().replace(/-/g, '').slice(0, 12), 16) % 1000000)).slice(-6);
  props_().setProperty('pwcode_' + empId, JSON.stringify({ hash: resetCodeHash_(empId, code), exp: Date.now() + ttlMs, tries: 0 }));
  return code;
}

// ── Self-service reset by email ──
// The address must match the one registered for that employee ID; otherwise anyone knowing
// a colleague's ID could have the code sent to their own mailbox.
const EMAIL_CODE_TTL_MS = 15 * 60 * 1000;
const EMAIL_RESEND_SEC = 120;
const EMAIL_MAX_PER_DAY = 5;

function requestPasswordResetEmail(empId, email) {
  return api_(() => {
    empId = safeStr_(empId).trim();
    if (!isValidEmpId_(empId)) throw new Error('รูปแบบรหัสพนักงานไม่ถูกต้อง (XXXX-XXXX)');
    email = cleanEmail_(email);
    if (!email) throw new Error('กรุณากรอกอีเมล');

    const waitKey = 'pwmail_wait_' + empId, dayKey = 'pwmail_day_' + empId;
    if (cache_().get(waitKey)) throw new Error('เพิ่งส่งรหัสไปแล้ว กรุณาตรวจกล่องจดหมาย (รวมถึงโฟลเดอร์สแปม) หรือรอ 2 นาทีแล้วขอใหม่');
    const sentToday = +(cache_().get(dayKey) || 0);
    if (sentToday >= EMAIL_MAX_PER_DAY) throw new Error('ขอรหัสครบ ' + EMAIL_MAX_PER_DAY + ' ครั้งแล้ววันนี้ กรุณาติดต่อผู้ดูแลระบบ');

    const emp = findEmployee_(empId);
    if (!emp) throw new Error('ไม่พบรหัสพนักงานนี้');
    if (!emp.active || emp.status !== 'active') throw new Error('บัญชีนี้ยังใช้งานไม่ได้ กรุณาติดต่อผู้ดูแลระบบ');
    if (!emp.email) return { success: false, noEmail: true, message: 'บัญชีนี้ยังไม่ได้ลงทะเบียนอีเมล — ขอรหัสจากผู้ดูแลระบบแทน' };
    if (emp.email !== email) {
      cache_().put(dayKey, String(sentToday + 1), 86400);   // wrong guesses count toward the daily limit
      throw new Error('อีเมลไม่ตรงกับที่ลงทะเบียนไว้สำหรับรหัสพนักงานนี้');
    }
    if (MailApp.getRemainingDailyQuota() < 1) throw new Error('ระบบส่งอีเมลครบโควตาวันนี้แล้ว กรุณาขอรหัสจากผู้ดูแลระบบ');

    const code = newResetCode_(empId, EMAIL_CODE_TTL_MS);
    sendResetEmail_(emp, code);
    cache_().put(waitKey, '1', EMAIL_RESEND_SEC);
    cache_().put(dayKey, String(sentToday + 1), 86400);
    audit_(empId, 'password-reset-email', maskEmail_(email));
    return { success: true, message: 'ส่งรหัส 6 หลักไปที่ ' + maskEmail_(email) + ' แล้ว (ใช้ได้ 15 นาที)' };
  });
}

function sendResetEmail_(emp, code) {
  const url = ScriptApp.getService().getUrl() + '?reset=1&emp=' + encodeURIComponent(emp.empId);
  const font = "-apple-system,BlinkMacSystemFont,'SF Pro Text','Helvetica Neue','Noto Sans Thai',Tahoma,sans-serif";
  const html =
    '<div style="background:#f5f5f7;padding:40px 16px;font-family:' + font + ';color:#1d1d1f">' +
    '<div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:18px;padding:40px 32px;text-align:center">' +
    '<p style="margin:0;font-size:14px;font-weight:600;color:#7a7a7a">DAIHEN OT</p>' +
    '<h1 style="margin:12px 0 8px;font-size:28px;font-weight:600;line-height:1.2">รหัสรีเซ็ตรหัสผ่าน</h1>' +
    '<p style="margin:0 0 28px;font-size:17px;line-height:1.47;color:#333333">สวัสดีคุณ' + emp.name.replace(/[<>&]/g, '') + ' (' + emp.empId + ')<br>ใช้รหัสนี้เพื่อตั้งรหัสผ่านใหม่</p>' +
    '<div style="background:#f5f5f7;border-radius:11px;padding:20px 0;font-size:40px;font-weight:600;letter-spacing:12px;font-family:Menlo,Consolas,monospace">' + code + '</div>' +
    '<p style="margin:12px 0 28px;font-size:14px;color:#7a7a7a">ใช้ได้ภายใน 15 นาที และใช้ได้ครั้งเดียว</p>' +
    '<a href="' + url + '" style="display:inline-block;background:#0066cc;color:#ffffff;text-decoration:none;font-size:17px;padding:12px 28px;border-radius:9999px">ตั้งรหัสผ่านใหม่</a>' +
    '<p style="margin:32px 0 0;font-size:12px;line-height:1.5;color:#7a7a7a">ถ้าคุณไม่ได้ขอรีเซ็ตรหัสผ่าน ไม่ต้องทำอะไร รหัสผ่านเดิมยังใช้งานได้ตามปกติ<br>อีเมลนี้ส่งอัตโนมัติ กรุณาอย่าตอบกลับ</p>' +
    '</div></div>';
  MailApp.sendEmail({
    to: emp.email,
    subject: 'รหัสรีเซ็ตรหัสผ่าน DAIHEN OT: ' + code,
    name: 'DAIHEN OT',
    htmlBody: html,
    body: 'รหัสรีเซ็ตรหัสผ่านของคุณคือ ' + code + ' (ใช้ได้ 15 นาที)\nตั้งรหัสผ่านใหม่: ' + url + '\n\nถ้าคุณไม่ได้ขอ ไม่ต้องทำอะไร'
  });
}

/** User sets/changes their own email — current password required */
function updateMyEmail(token, email, password) {
  return api_(() => {
    const emp = requireUser_(token);
    if (!verifyPassword_(password, emp.passwordHash)) throw new Error('รหัสผ่านไม่ถูกต้อง');
    const clean = cleanEmail_(email);
    if (!clean) throw new Error('กรุณากรอกอีเมล');
    withLock_(() => { const e = freshEmp_(emp.empId); e.email = clean; writeEmp_(e); });
    audit_(emp.empId, 'email-change', maskEmail_(clean));
    return { success: true, message: 'บันทึกอีเมลแล้ว', emp: publicEmp_(findEmployee_(emp.empId)) };
  });
}

/**
 * Employee edits their own pay data: salary, skill, allowances, social security, provident fund, leave days.
 * Takes effect at once. A new salary needs its effective date (salary history, same as the admin form)
 * and every change is written to the audit log with the old and new values.
 */
const SELF_FIELDS = ['baseSalary', 'skillValue', 'allowance', 'foodAllowance', 'socialSecurity', 'providentFund', 'annualLeave'];
function updateMyProfile(token, payload) {
  return api_(() => {
    const me = requireUser_(token);
    const f = empFields_(Object.assign({}, payload, { name: me.name, email: me.email }));   // number checks only
    return withLock_(() => {
      const emp = freshEmp_(me.empId);
      const changes = SELF_FIELDS.filter(k => f[k] !== emp[k]).map(k => k + ' ' + emp[k] + ' → ' + f[k]);
      if (!changes.length) return { success: true, message: 'ไม่มีการเปลี่ยนแปลง', emp: publicEmp_(emp) };
      let message = 'บันทึกข้อมูลรายได้แล้ว';
      if (f.baseSalary !== emp.baseSalary) {
        const eff = dstr_(payload && payload.salaryEffective);
        if (!eff || eff <= SAL_BEGIN) throw new Error('กรุณาระบุวันที่เงินเดือนใหม่มีผล');
        const latest = addSalaryEntry_(emp, emp.baseSalary, f.baseSalary, eff, emp.empId, payload.salaryNote);
        message += ' · เงินเดือน ' + f.baseSalary.toLocaleString() + ' มีผลตั้งแต่ ' + thDate_(eff);
        if (latest !== f.baseSalary) message += ' (เงินเดือนล่าสุดยังเป็น ' + latest.toLocaleString() + ' ตามรายการที่มีผลทีหลัง)';
        f.baseSalary = latest;
      }
      SELF_FIELDS.forEach(k => emp[k] = f[k]);
      writeEmp_(emp);
      audit_(emp.empId, 'profile-self-edit', changes.join(', '));
      const fresh = freshEmp_(emp.empId);
      return { success: true, message, emp: publicEmp_(fresh), ot: otList_(fresh),
        salaryHistory: salaryHist_(fresh.empId).map(x => ({ date: x.effectiveDate, baseSalary: x.baseSalary })) };
    });
  });
}

/** Admin: issue a reset code (works with or without a pending request) */
function issueResetCode(token, empId) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const emp = findEmployee_(safeStr_(empId));
    if (!emp) throw new Error('ไม่พบพนักงาน');
    const code = newResetCode_(emp.empId, RESET_CODE_TTL_MS);
    props_().deleteProperty('pwreq_' + emp.empId);
    audit_(admin.empId, 'password-reset-code', emp.empId);
    return Object.assign(pendingPayload_(), { code, name: emp.name, empId: emp.empId });
  });
}

function dismissResetRequest(token, empId) {
  return api_(() => {
    const admin = requireAdmin_(token);
    props_().deleteProperty('pwreq_' + safeStr_(empId));
    audit_(admin.empId, 'password-reset-dismiss', safeStr_(empId));
    return Object.assign(pendingPayload_(), { message: 'ยกเลิกคำขอแล้ว' });
  });
}

/**
 * Check a one-time code and use it up. Runs under the auth lock, so parallel guesses each see the
 * previous guess's try count (the 5-try limit can't be raced) and a correct code can be used only once.
 */
function consumeResetCode_(empId, code) {
  withAuthLock_(() => {
    const key = 'pwcode_' + empId;
    const raw = props_().getProperty(key);
    if (!raw) throw new Error('ไม่พบรหัส 6 หลักของบัญชีนี้ กรุณาขอใหม่จากผู้ดูแลระบบ');
    const c = JSON.parse(raw);
    if (Date.now() > c.exp) { props_().deleteProperty(key); throw new Error('รหัสหมดอายุแล้ว กรุณาขอใหม่'); }
    if (resetCodeHash_(empId, safeStr_(code).trim()) !== c.hash) {
      c.tries = (c.tries || 0) + 1;
      if (c.tries >= RESET_MAX_TRIES) { props_().deleteProperty(key); throw new Error('ใส่รหัสผิดเกิน ' + RESET_MAX_TRIES + ' ครั้ง รหัสถูกยกเลิก กรุณาขอใหม่'); }
      props_().setProperty(key, JSON.stringify(c));
      throw new Error('รหัสไม่ถูกต้อง (ลองได้อีก ' + (RESET_MAX_TRIES - c.tries) + ' ครั้ง)');
    }
    props_().deleteProperty(key);
  });
}

function resetPasswordWithCode(empId, code, newPassword) {
  return api_(() => {
    empId = safeStr_(empId).trim();
    checkNewPassword_(newPassword);
    const pre = findEmployee_(empId);
    if (!pre || !pre.active || pre.status !== 'active') throw new Error('บัญชีนี้ใช้งานไม่ได้ กรุณาติดต่อผู้ดูแลระบบ');
    consumeResetCode_(empId, code);
    return withLock_(() => {
      const emp = freshEmp_(empId);
      if (!emp || !emp.active || emp.status !== 'active') throw new Error('บัญชีนี้ใช้งานไม่ได้ กรุณาติดต่อผู้ดูแลระบบ');
      setPasswordHash_(empId, newPassword);
      cache_().remove('fail_' + empId);
      audit_(empId, 'password-reset-done', '');
      return { success: true, message: 'ตั้งรหัสผ่านใหม่แล้ว' };
    });
  });
}

// ───────────────────────────────────────────────
// Holidays (shared)
// ───────────────────────────────────────────────
// Company calendar overrides (sheet "holidays", column D = type):
//   holiday → a day off on what would be a working day (company / special holiday)
//   workday → a working day on what would be a weekend (special working day, e.g. a swapped Saturday)
// Rows created before this column existed have an empty type and count as holidays.
const HOL_HEADER = ['date', 'description', 'createdAt', 'type'];
const TH_MONTH_ = ['ม.ค.', 'ก.พ.', 'มี.ค.', 'เม.ย.', 'พ.ค.', 'มิ.ย.', 'ก.ค.', 'ส.ค.', 'ก.ย.', 'ต.ค.', 'พ.ย.', 'ธ.ค.'];
function getHolidaySheet_() { return getSheet_('holidays', HOL_HEADER); }
function holSig_(r) { return [dstr_(r[0]), safeStr_(r[1]), safeStr_(r[2])].join('|'); }
function thDate_(ds) { const d = parseYMD_(ds); return d.getDate() + ' ' + TH_MONTH_[d.getMonth()] + ' ' + (d.getFullYear() + 543); }

let HOL_MEMO_ = null;
function readHolidays_() {
  if (HOL_MEMO_) return HOL_MEMO_;
  HOL_MEMO_ = cachedRows_('holidays', HOL_HEADER).map((r, i) => ({
    date: dstr_(r[0]), description: safeStr_(r[1]), createdAt: safeStr_(r[2]),
    type: safeStr_(r[3]).trim() === 'workday' ? 'workday' : 'holiday', rowIndex: i + 2, sig: holSig_(r)
  })).filter(h => h.date);
  return HOL_MEMO_;
}
/** Dates that are days off (company holidays) — special working days are NOT in here */
function getHolidaySet_() { return new Set(readHolidays_().filter(h => h.type === 'holiday').map(h => h.date)); }

let WD_SRC_ = null, WD_SET_ = null;
/** Weekend dates turned into working days */
function getWorkdaySet_() {
  const src = readHolidays_();
  if (WD_SRC_ !== src) { WD_SRC_ = src; WD_SET_ = new Set(src.filter(h => h.type === 'workday').map(h => h.date)); }
  return WD_SET_;
}

function isWeekendDate_(ds) { return csv_(readSettings_().weekendDays).indexOf(String(parseYMD_(ds).getDay())) >= 0; }

function cleanHoliday_(p) {
  const date = dstr_(p && p.date), description = safeStr_(p && p.description).trim().slice(0, 100);
  if (!date || !description) throw new Error('กรุณากรอกวันที่และรายละเอียด');
  const type = p.type === 'workday' ? 'workday' : 'holiday';
  if (type === 'workday' && !isWeekendDate_(date)) throw new Error(thDate_(date) + ' เป็นวันทำงานปกติอยู่แล้ว — วันทำงานพิเศษใช้กับวันหยุดประจำสัปดาห์');
  return { date, description, type };
}

/** Sheets created before the type column existed get the "type" header in D1 */
function ensureHolTypeHeader_(sh) {
  const cell = sh.getRange(1, 4);
  if (!safeStr_(cell.getValue())) { markDirty_('holidays'); cell.setValue('type'); }
}

/**
 * Swap: an ordinary working day becomes a day off and a weekend day becomes a working day in its place.
 * Both rows are written in one lock, so it is all-or-nothing.
 */
function saveHolidaySwap(token, payload) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const off = dstr_(payload && payload.offDate), work = dstr_(payload && payload.workDate);
    const reason = safeStr_(payload && payload.reason).trim().slice(0, 60);
    if (!off || !work) throw new Error('กรุณาเลือกทั้งวันที่หยุดและวันที่มาทำงานแทน');
    if (off === work) throw new Error('วันที่หยุดกับวันที่มาทำงานแทนต้องเป็นคนละวัน');
    if (isWeekendDate_(off)) throw new Error(thDate_(off) + ' เป็นวันหยุดประจำสัปดาห์อยู่แล้ว — เลือกวันทำงานปกติเป็นวันที่หยุด');
    if (!isWeekendDate_(work)) throw new Error(thDate_(work) + ' เป็นวันทำงานปกติอยู่แล้ว — เลือกวันหยุดประจำสัปดาห์เป็นวันที่มาทำงานแทน');
    const tail = reason ? ' · ' + reason : '';
    return withLock_(() => {
      HOL_MEMO_ = null;
      const taken = readHolidays_().find(x => x.date === off || x.date === work);
      if (taken) throw new Error(thDate_(taken.date) + ' มีรายการอยู่แล้ว (' + taken.description + ')');
      const sh = getHolidaySheet_();
      ensureHolTypeHeader_(sh);
      appendRowText_(sh, [off, ('หยุด (สลับไปทำงาน ' + thDate_(work) + ')' + tail).slice(0, 100), nowStr_(), 'holiday']);
      appendRowText_(sh, [work, ('ทำงานแทน ' + thDate_(off) + tail).slice(0, 100), nowStr_(), 'workday']);
      HOL_MEMO_ = null;
      audit_(admin.empId, 'holiday-swap', off + ' ⇄ ' + work + tail);
      return { success: true, message: 'สลับวันแล้ว: หยุด ' + thDate_(off) + ' · ทำงาน ' + thDate_(work), data: readHolidays_() };
    });
  });
}

function fetchHolidays(token) {
  return api_(() => { requireUser_(token); return { success: true, data: readHolidays_() }; });
}

function saveHoliday(token, payload) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const h = cleanHoliday_(payload);
    return withLock_(() => {
      HOL_MEMO_ = null;
      const taken = readHolidays_().find(x => x.date === h.date);
      if (taken) throw new Error(thDate_(h.date) + ' มีรายการอยู่แล้ว (' + taken.description + ')');
      const sh = getHolidaySheet_();
      ensureHolTypeHeader_(sh);
      appendRowText_(sh, [h.date, h.description, nowStr_(), h.type]);
      HOL_MEMO_ = null;
      audit_(admin.empId, h.type === 'workday' ? 'workday-add' : 'holiday-add', h.date + ' ' + h.description);
      return { success: true, message: h.type === 'workday' ? 'เพิ่มวันทำงานพิเศษแล้ว' : 'เพิ่มวันหยุดแล้ว', data: readHolidays_() };
    });
  });
}

function updateHoliday(token, rowIndex, sig, payload) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const h = cleanHoliday_(payload);
    return withLock_(() => {
      const sh = getHolidaySheet_();
      rowIndex = assertRow_(sh, rowIndex, sig, holSig_);
      HOL_MEMO_ = null;
      if (readHolidays_().some(x => x.date === h.date && x.rowIndex !== rowIndex)) throw new Error(thDate_(h.date) + ' มีรายการอยู่แล้ว');
      ensureHolTypeHeader_(sh);
      writeRowText_(sh, rowIndex, [h.date, h.description, nowStr_(), h.type]);
      HOL_MEMO_ = null;
      audit_(admin.empId, 'holiday-edit', h.date + ' ' + h.description);
      return { success: true, message: 'แก้ไขวันหยุดแล้ว', data: readHolidays_() };
    });
  });
}

function deleteHoliday(token, rowIndex, sig) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const sh = getHolidaySheet_();
      rowIndex = assertRow_(sh, rowIndex, sig, holSig_);
      markDirty_('holidays');
      sh.deleteRow(rowIndex);
      HOL_MEMO_ = null;
      audit_(admin.empId, 'holiday-delete', String(sig).split('|').slice(0, 2).join(' '));
      return { success: true, message: 'ลบวันหยุดแล้ว', data: readHolidays_() };
    });
  });
}

// ───────────────────────────────────────────────
// OT calculation
// ───────────────────────────────────────────────
/** Hourly rate from the base salary in force on ds (see salaryOn_) */
function computeHourly_(emp, s, ds) {
  const h = (+salaryOn_(emp, ds) || 0) / (+s.salaryDaysPerMonth || 30) / (+s.hoursPerDay || 8);
  return h > 0 ? h : 0;
}

/** Day type after the company overrides: holiday wins, then a special working day cancels the weekend */
function dayInfo_(d, s, holSet) {
  const ds = ymd_(d);
  const isHoliday = holSet.has(ds);
  const isSpecialWork = !isHoliday && getWorkdaySet_().has(ds);
  const isWeekend = !isSpecialWork && csv_(s.weekendDays).indexOf(String(d.getDay())) >= 0;
  return { isWeekend, isHoliday, isSpecialWork, dayType: isHoliday ? 'holiday' : isWeekend ? 'weekend' : 'work' };
}

function computeOTForRow_(row, emp, s, holSet) {
  const d = parseYMD_(row.date), st = hm_(row.startTime), et = hm_(row.endTime);
  if (!d || !st || !et) return { hours: 0, otValue: 0, dayType: '' };
  const Y = d.getFullYear(), M = d.getMonth(), D = d.getDate();
  const at = (min, plusDay) => new Date(Y, M, D + (plusDay || 0), 0, min);

  const t1 = at(toMin_(st));
  let t2 = at(toMin_(et));
  if (t2 <= t1) t2 = at(toMin_(et), 1);   // crosses midnight

  const hourly = computeHourly_(emp, s, ymd_(d));   // salary on the OT date, not today's
  const info = dayInfo_(d, s, holSet);
  const h = (a, b) => clampOverlapMs_(t1, t2, a, b) / 3600000;
  // Hours inside normal working time, lunch excluded (max 8)
  const normal = h(at(WORK_START), at(WORK_END)) - h(at(LUNCH_START), at(LUNCH_END));
  // Hours outside working time: 00:00–07:45, 17:05–24:00, next day 00:00–07:45 (16:45–17:05 is a break)
  const ot = h(at(0), at(WORK_START)) + h(at(OT_START), at(0, 1)) + h(at(0, 1), at(WORK_START, 1));

  if (info.dayType === 'work') {
    // Normal working time is paid by salary, never as OT — reported back so the UI can warn
    return { hours: round2_(ot), otValue: round2_(ot * hourly * rate_(s.otRate, 1.5)), dayType: 'work',
      otHours: round2_(ot), normalHours: 0, inWorkHours: round2_(normal) };
  }
  return {
    hours: round2_(normal + ot),
    otValue: round2_((normal * rate_(s.holidayNormalRate, 1) + ot * rate_(s.holidayOTRate, 3)) * hourly),
    dayType: info.dayType,
    normalHours: round2_(normal),
    otHours: round2_(ot),
    inWorkHours: 0
  };
}

const WORK_HOURS_MSG = 'ช่วงเวลานี้เป็นเวลาทำงานปกติ (07:45–16:45) ไม่ใช่เวลา OT — OT คือเวลานอกเหนือเวลาทำงานปกติ เช่น ก่อน 07:45 หรือตั้งแต่ 17:05';

// ───────────────────────────────────────────────
// Central storage — one sheet per year for everyone: OT_2026, LEAVE_2026 …
// Every row carries empId + a unique id ("2026-ab12cd34ef"; the prefix is the sheet's year).
// Why per year instead of one sheet forever: ~30 users × 3 years ≈ 20k+ rows would make every
// read slow; per year stays ≈ 7k rows and the 3-year retention is just "drop the oldest sheet".
// ───────────────────────────────────────────────
const RETENTION_YEARS = 3;
const STORE = {
  OT:    { prefix: 'OT_',    header: ['id', 'empId', 'date', 'startTime', 'endTime', 'hours', 'otValue', 'note', 'createdAt', 'updatedAt'] },
  LEAVE: { prefix: 'LEAVE_', header: ['id', 'empId', 'startDate', 'endDate', 'days', 'type', 'note', 'createdAt', 'updatedAt'] }
};
const STORE_PARSE = {
  OT: r => ({ id: safeStr_(r[0]), empId: safeStr_(r[1]), date: dstr_(r[2]), startTime: hm_(r[3]), endTime: hm_(r[4]),
    note: safeStr_(r[7]), createdAt: safeStr_(r[8]) }),
  LEAVE: r => ({ id: safeStr_(r[0]), empId: safeStr_(r[1]), startDate: dstr_(r[2]), endDate: dstr_(r[3]) || dstr_(r[2]),
    days: +r[4] || 0, type: safeStr_(r[5]), note: safeStr_(r[6]), createdAt: safeStr_(r[7]) })
};

function firstKeptYear_() { return new Date().getFullYear() - RETENTION_YEARS + 1; }

let NAMES_MEMO_ = null;
/** Sheet names, cached 10 min (getSheets() is a round trip); our own add/rename/delete clears it at once */
function sheetNames_() {
  if (NAMES_MEMO_) return NAMES_MEMO_;
  const hit = cget_('sheet_names');
  if (hit) return (NAMES_MEMO_ = new Set(JSON.parse(hit)));
  const list = ss_().getSheets().map(s => s.getName());
  try { cache_().put('sheet_names', JSON.stringify(list), ROW_CACHE_TTL); } catch (e) {}
  return (NAMES_MEMO_ = new Set(list));
}
function names_() { return Array.from(sheetNames_()); }
function namesChanged_() { NAMES_MEMO_ = null; PRE_.sheet_names = null; try { cache_().remove('sheet_names'); } catch (e) {} }

/** Years that have a sheet of this kind and are still inside the retention window (ascending) */
function storeYears_(kind) {
  const re = new RegExp('^' + STORE[kind].prefix + '(\\d{4})$'), first = firstKeptYear_();
  return Array.from(sheetNames_()).map(n => (n.match(re) || [])[1]).filter(y => y && +y >= first).map(Number).sort();
}

function storeSheet_(kind, year) {
  const name = STORE[kind].prefix + year;
  const isNew = !sheetNames_().has(name);
  const sh = getSheet_(name, STORE[kind].header);
  if (isNew) {
    const extra = sh.getMaxColumns() - STORE[kind].header.length;   // keep the 10M-cell budget for data
    if (extra > 0) sh.deleteColumns(STORE[kind].header.length + 1, extra);
  }
  return sh;
}

function rawRows_(sh) {
  const last = sh.getLastRow();
  return last < 2 ? [] : sh.getRange(2, 1, last - 1, sh.getLastColumn()).getValues();
}

function newId_(year) { return year + '-' + Utilities.getUuid().replace(/-/g, '').slice(0, 10); }

// ── Per-person versions (OT_/LEAVE_ sheets) ─────────────────────────────────────────────────────────────
// Scaling: a save changes ONE person's rows, so it bumps only that person's version ("pv_<sheet>_<empId>")
// and caches their new slice under it. Everyone else's cached slices stay valid, so with many people saving
// all day the cache no longer collapses into full-sheet reads (before: every save invalidated the whole
// year for everybody). The sheet version still exists for structural changes — migration, employee
// deletion, a hand edit + "รีเฟรชข้อมูลจากชีต" — which drop every slice of that sheet at once.
// ATT_ sheets keep the sheet-level version only (an upload touches everybody anyway).
// Slice key: u_<sheetVer>_<sheet>_<key>[_<personVer>]
// Race note: a reader takes the person versions BEFORE it reads the sheet, and a writer stores the new
// slice before the new version, so a stale read can only ever be cached under an outdated version.
// ─────────────────────────────────────────────────────────────────────────────────────────────────────
let PV_ = {};          // 'sheet|key' → person version (memo for this execution)
let PDIRTY_ = {};      // sheet → { key: rows } — the writer's own slices patched in the current lock
let SLICE_MEMO_ = {};  // slice cache key → JSON (one execution reads the same slice several times)

function isPersonSheet_(n) { return /^(OT|LEAVE)_\d{4}$/.test(n); }
function pvKey_(n, k) { return 'pv_' + n + '_' + k; }
function sliceKey_(n, k) { return 'u_' + VERS_[n] + '_' + n + '_' + k + (isPersonSheet_(n) ? '_' + PV_[n + '|' + k] : ''); }
function pDirty_(n, k) { return !!(PDIRTY_[n] && Object.prototype.hasOwnProperty.call(PDIRTY_[n], k)); }

/** CacheService putAll in pieces (≤100 keys, ≤1.5 MB each) — large write-throughs never fail as one block */
function putChunks_(obj, ttl) {
  let part = {}, n = 0, size = 0;
  const flush = () => { if (n) { try { cache_().putAll(part, ttl); } catch (e) { console.error(e); } } part = {}; n = 0; size = 0; };
  Object.keys(obj).forEach(k => {
    if (n >= 100 || size + obj[k].length > 1500000) flush();
    part[k] = obj[k]; n++; size += obj[k].length;
  });
  flush();
}

/** Person versions for [sheet, key] pairs — one getAll per 100 (prefetched ones cost nothing); missing → new */
function personVers_(pairs) {
  const miss = pairs.filter(p => !PV_[p[0] + '|' + p[1]]), put = {};
  for (let i = 0; i < miss.length; i += 100) {
    const part = miss.slice(i, i + 100);
    const want = part.map(p => pvKey_(p[0], p[1])).filter(k => !(k in PRE_));
    const got = want.length ? cache_().getAll(want) : {};
    part.forEach(p => {
      const k = pvKey_(p[0], p[1]), v = (k in PRE_) ? PRE_[k] : got[k];
      PV_[p[0] + '|' + p[1]] = v || (put[k] = Utilities.getUuid().slice(0, 8));
    });
  }
  putChunks_(put, YEAR_CACHE_TTL);
}

/** Inside the lock: re-read this person's versions so two tabs saving one after the other can't race */
function forgetPerson_(key) {
  Object.keys(PV_).forEach(k => { if (k.slice(k.indexOf('|') + 1) === key) delete PV_[k]; });
  Object.keys(PRE_).forEach(k => { if (k.indexOf('pv_') === 0 && k.slice(-key.length - 1) === '_' + key) delete PRE_[k]; });
}

/**
 * One person's slice of several year sheets (OT_/LEAVE_/ATT_).
 *  · All years come back from ONE CacheService getAll (person versions are prefetched with the session).
 *  · A miss reads that year sheet once and caches EVERY person's slice, so 100 people cost one read, not 100.
 *  · Inside a lock: the writer's patched slice (PDIRTY_), or for a structurally changed sheet the sheet itself.
 * group(sheet) → { key: rows }; knownKeys() → everyone who should get a (possibly empty) slice.
 */
function yearSlices_(names, key, group, knownKeys) {
  const out = {};
  const live = names.filter(n => sheetNames_().has(n));
  const clean = live.filter(n => !isDirty_(n) && !pDirty_(n, key));
  sheetVers_(clean);
  personVers_(clean.filter(isPersonSheet_).map(n => [n, key]));
  const want = clean.map(n => sliceKey_(n, key)).filter(k => !(k in SLICE_MEMO_));
  const got = want.length ? cache_().getAll(want) : {};
  live.forEach(n => {
    if (isDirty_(n)) { out[n] = (FRESH_[n] || loadGroups_(n, group, knownKeys))[key] || []; return; }
    if (pDirty_(n, key)) { out[n] = JSON.parse(JSON.stringify(PDIRTY_[n][key])); return; }
    const sk = sliceKey_(n, key), hit = (sk in SLICE_MEMO_) ? SLICE_MEMO_[sk] : got[sk];
    if (hit != null) { SLICE_MEMO_[sk] = hit; out[n] = JSON.parse(hit); }
    else out[n] = loadGroups_(n, group, knownKeys)[key] || [];
  });
  return out;
}

/** Full read of one year sheet; every known person's slice goes to the cache (or to FRESH_ if changed in this lock) */
function loadGroups_(n, group, knownKeys) {
  const known = knownKeys();
  if (isDirty_(n)) {
    const g = group(ss_().getSheetByName(n));
    known.forEach(k => { if (!g[k]) g[k] = []; });
    return (FRESH_[n] = g);
  }
  sheetVer_(n);
  if (isPersonSheet_(n)) personVers_(known.map(k => [n, k]));   // versions BEFORE the read (race note above)
  const groups = group(ss_().getSheetByName(n));
  known.forEach(k => { if (!groups[k]) groups[k] = []; });
  const put = {};
  Object.keys(groups).forEach(k => {
    if (pDirty_(n, k)) return;                                     // cached under its new version at commit
    if (isPersonSheet_(n) && !PV_[n + '|' + k]) return;           // not a current employee: nobody reads it
    const s = JSON.stringify(groups[k]);
    if (s.length < 90000) { const sk = sliceKey_(n, k); put[sk] = s; SLICE_MEMO_[sk] = s; }
  });
  putChunks_(put, YEAR_CACHE_TTL);
  return groups;
}

/** Many people's slices of one year sheet (admin reports): getAll in batches, one full read only on a miss */
function slicesFor_(n, keys, group, knownKeys) {
  if (!sheetNames_().has(n)) return {};
  if (isDirty_(n)) return FRESH_[n] || loadGroups_(n, group, knownKeys);
  sheetVer_(n);
  if (isPersonSheet_(n)) personVers_(keys.map(k => [n, k]));
  const out = {};
  for (let i = 0; i < keys.length; i += 100) {
    const part = keys.slice(i, i + 100).filter(k => !pDirty_(n, k));
    const want = part.map(k => sliceKey_(n, k)).filter(sk => !(sk in SLICE_MEMO_));
    const got = want.length ? cache_().getAll(want) : {};
    for (const k of part) {
      const sk = sliceKey_(n, k), hit = (sk in SLICE_MEMO_) ? SLICE_MEMO_[sk] : got[sk];
      if (hit == null) return loadGroups_(n, group, knownKeys);   // the read includes this lock's own writes
      SLICE_MEMO_[sk] = hit;
      out[k] = JSON.parse(hit);
    }
  }
  if (PDIRTY_[n]) Object.keys(PDIRTY_[n]).forEach(k => { out[k] = PDIRTY_[n][k]; });
  return out;
}

function groupStore_(kind, sh) {
  const g = {};
  rawRows_(sh).forEach(r => { const o = STORE_PARSE[kind](r); if (o.id && o.empId) (g[o.empId] = g[o.empId] || []).push(o); });
  return g;
}

function storeRowsFor_(kind, empId, years) {
  const names = (years || storeYears_(kind)).map(y => STORE[kind].prefix + y);
  const res = yearSlices_(names, empId, sh => groupStore_(kind, sh), () => readEmployees_().map(e => e.empId));
  const out = [];
  names.forEach(n => { if (res[n]) Array.prototype.push.apply(out, res[n]); });
  return out;
}

/** Every registered employee's rows for the given years (admin summaries) — served from the slice cache */
function storeRowsAll_(kind, years) {
  const ids = () => readEmployees_().map(e => e.empId), out = [];
  years.forEach(y => {
    const g = slicesFor_(STORE[kind].prefix + y, ids(), sh => groupStore_(kind, sh), ids);
    Object.keys(g).forEach(k => Array.prototype.push.apply(out, g[k]));
  });
  return out;
}

function findRowById_(sh, id) {
  const last = sh.getLastRow();
  if (last < 2) return 0;
  const ids = sh.getRange(2, 1, last - 1, 1).getValues();
  for (let i = 0; i < ids.length; i++) if (String(ids[i][0]) === id) return i + 2;
  return 0;
}

function storeLocate_(kind, empId, id) {
  id = safeStr_(id);
  const m = id.match(/^(\d{4})-/);
  const sh = m && ss_().getSheetByName(STORE[kind].prefix + m[1]);
  const row = sh ? findRowById_(sh, id) : 0;
  const vals = row ? sh.getRange(row, 1, 1, STORE[kind].header.length).getValues()[0] : [];   // one read for owner + createdAt
  if (!row || safeStr_(vals[1]) !== empId) throw new Error('ไม่พบรายการนี้ (อาจถูกลบหรือแก้ไขจากที่อื่นแล้ว) กรุณารีเฟรช');
  return { sh, row, year: m[1], createdAt: safeStr_(vals[STORE[kind].header.indexOf('createdAt')]) };
}

/** Write one row as text WITHOUT marking the whole sheet changed (person-level saves; see patchPerson_) */
function putRowText_(sh, rowIndex, values) {
  WROTE_ = true;
  ensureRows_(sh, rowIndex);
  const rg = sh.getRange(rowIndex, 1, 1, values.length);
  setTextFormat_(rg);
  rg.setValues([values.map(v => (v === null || v === undefined) ? '' : String(v))]);
}

/**
 * Fast save: the writer's slice is patched in memory (no re-read of the whole OT_/LEAVE_ sheet) and, when
 * the lock is released, cached under a new PERSON version — nobody else's cache is touched.
 * row = the values just written (null = deleted). Same parse as a sheet read, so the slice is identical.
 */
function patchPerson_(kind, n, empId, id, row) {
  const list = pDirty_(n, empId) ? PDIRTY_[n][empId]
    : (yearSlices_([n], empId, sh => groupStore_(kind, sh), () => readEmployees_().map(e => e.empId))[n] || []);
  const i = list.findIndex(o => o.id === id);
  const obj = row ? STORE_PARSE[kind](row.map(v => (v === null || v === undefined) ? '' : String(v))) : null;
  if (i >= 0) { if (obj) list[i] = obj; else list.splice(i, 1); }
  else if (obj) list.push(obj);
  (PDIRTY_[n] = PDIRTY_[n] || {})[empId] = list;
  if (FRESH_[n]) FRESH_[n][empId] = list;   // the sheet also changed structurally in this lock
}

/** Insert (no id) or update. A date moved to another year moves the row to that year's sheet. */
function storeWrite_(kind, empId, id, year, build) {
  const name = STORE[kind].prefix + year;
  if (!id) {
    const sh = storeSheet_(kind, year), nid = newId_(year), row = build(nid, nowStr_());
    patchPerson_(kind, name, empId, '', null);                     // load the current slice before the write
    putRowText_(sh, sh.getLastRow() + 1, row);
    patchPerson_(kind, name, empId, nid, row);
    return nid;
  }
  const loc = storeLocate_(kind, empId, id);
  const created = loc.createdAt || nowStr_();
  if (loc.year === String(year)) {
    const row = build(id, created);
    patchPerson_(kind, name, empId, '', null);
    putRowText_(loc.sh, loc.row, row);
    patchPerson_(kind, name, empId, id, row);
    return id;
  }
  const oldName = loc.sh.getName();
  patchPerson_(kind, oldName, empId, '', null);
  WROTE_ = true; loc.sh.deleteRow(loc.row);
  patchPerson_(kind, oldName, empId, id, null);
  const sh = storeSheet_(kind, year), nid = newId_(year), row = build(nid, created);
  patchPerson_(kind, name, empId, '', null);
  putRowText_(sh, sh.getLastRow() + 1, row);
  patchPerson_(kind, name, empId, nid, row);
  return nid;
}

/** Append several rows of ONE person to one year sheet in a single setValues (bulk OT). Must run inside withLock_. */
function storeAppendMany_(kind, empId, year, builders) {
  const name = STORE[kind].prefix + year, sh = storeSheet_(kind, year), created = nowStr_();
  patchPerson_(kind, name, empId, '', null);                       // load the current slice before the write
  const rows = builders.map(b => b(newId_(year), created));
  const start = sh.getLastRow() + 1;
  WROTE_ = true;
  ensureRows_(sh, start + rows.length - 1);
  const rg = sh.getRange(start, 1, rows.length, rows[0].length);
  setTextFormat_(rg);
  rg.setValues(rows.map(r => r.map(v => (v === null || v === undefined) ? '' : String(v))));
  rows.forEach(r => patchPerson_(kind, name, empId, r[0], r));
  return rows.map(r => r[0]);
}

function storeDelete_(kind, empId, id) {
  const loc = storeLocate_(kind, empId, id), name = loc.sh.getName();
  patchPerson_(kind, name, empId, '', null);
  WROTE_ = true; loc.sh.deleteRow(loc.row);
  patchPerson_(kind, name, empId, safeStr_(id), null);
}

function checkRetention_(dateStr) {
  if (+dateStr.slice(0, 4) < firstKeptYear_()) throw new Error('ระบบเก็บข้อมูลย้อนหลัง ' + RETENTION_YEARS + ' ปี (ตั้งแต่ปี ' + (firstKeptYear_() + 543) + ') บันทึกวันที่ก่อนหน้านั้นไม่ได้');
}

// ───────────────────────────────────────────────
// OT
// ───────────────────────────────────────────────
function readOTRows_(empId, years) { return storeRowsFor_('OT', empId, years); }

/** Values are always recomputed so dashboard, table and summary agree (e.g. after a holiday is added). */
function otList_(emp) {
  const s = readSettings_(), hol = getHolidaySet_();
  const rows = readOTRows_(emp.empId).map(r => Object.assign(r, computeOTForRow_(r, emp, s, hol)));
  const ctx = attContext_(emp, rows.map(r => +r.date.slice(0, 4)));
  rows.forEach(r => Object.assign(r, attCheckOT_(r, ctx)));
  return rows;
}

function cleanOT_(p) {
  const date = dstr_(p && p.date), startTime = hm_(p && p.startTime), endTime = hm_(p && p.endTime);
  if (!date) throw new Error('กรุณาเลือกวันที่');
  if (!startTime || !endTime) throw new Error('กรุณากรอกเวลาเริ่มและเวลาสิ้นสุด');
  if (startTime === endTime) throw new Error('เวลาเริ่มและเวลาสิ้นสุดต้องไม่เท่ากัน');
  return { date, startTime, endTime, note: safeStr_(p.note).trim().slice(0, 200) };
}

function otOverlap_(rows, row, exceptId) {
  const span = r => { const a = toMin_(r.startTime); let b = toMin_(r.endTime); if (b <= a) b += 1440; return [a, b]; };
  const a = span(row);
  return rows.find(r => {
    if (r.id === exceptId || r.date !== row.date) return false;
    const b = span(r);
    return a[0] < b[1] && b[0] < a[1];
  }) || null;
}

function checkOT_(emp, row, exceptId) {
  checkRetention_(row.date);
  const comp = computeOTForRow_(row, emp, readSettings_(), getHolidaySet_());
  if (!(comp.hours > 0)) throw new Error(comp.inWorkHours > 0 ? WORK_HOURS_MSG : 'ช่วงเวลานี้ไม่มีชั่วโมง OT (เช่น ช่วงพัก 12:00–13:00 หรือ 16:45–17:05)');
  const dup = otOverlap_(readOTRows_(emp.empId, [+row.date.slice(0, 4)]), row, exceptId);
  if (dup) throw new Error('เวลาซ้อนกับรายการ ' + dup.startTime + '–' + dup.endTime + ' ของวันเดียวกัน');
  return comp;
}

function fetchOT(token) {
  return api_(() => ({ success: true, data: otList_(requireUser_(token)) }));
}

function previewOT(token, payload, exceptId) {
  return api_(() => {
    const emp = requireUser_(token);
    const row = cleanOT_(payload);
    const comp = computeOTForRow_(row, emp, readSettings_(), getHolidaySet_());
    const dup = otOverlap_(readOTRows_(emp.empId, [+row.date.slice(0, 4)]), row, safeStr_(exceptId));
    const att = attCheckOT_(row, attContext_(emp, [+row.date.slice(0, 4)]));
    return Object.assign({ success: true, comp, overlap: dup ? dup.startTime + '–' + dup.endTime : '' }, att);
  });
}

/**
 * reqId (offline queue): the browser may resend a save whose answer it never got. The id is checked and
 * stored inside the lock, so a resend — even one that races the original — is answered without a second row.
 */
function writeOT_(emp, id, payload, reqId) {
  const row = cleanOT_(payload);
  const reqKey = reqId ? 'otreq_' + emp.empId + '_' + reqId : '';
  const res = withLock_(() => {
    if (reqKey && cache_().get(reqKey)) return { success: true, duplicate: true, message: 'รายการนี้บันทึกไว้แล้ว' };
    forgetPerson_(emp.empId);
    const comp = checkOT_(emp, row, safeStr_(id));
    storeWrite_('OT', emp.empId, id, row.date.slice(0, 4), (nid, created) =>
      [nid, emp.empId, row.date, row.startTime, row.endTime, comp.hours, comp.otValue, row.note, created, nowStr_()]);
    if (reqKey) cache_().put(reqKey, '1', 21600);
    const note = comp.inWorkHours > 0 ? ' (ไม่นับเวลาทำงานปกติ ' + comp.inWorkHours + ' ชม.)' : '';
    return { success: true, message: (id ? 'แก้ไข OT แล้ว' : 'บันทึก OT แล้ว') + note, comp };
  });
  res.data = otList_(emp);   // outside the lock: other people's saves don't wait for this (served from the new cache)
  return res;
}

/**
 * Several OT entries at once (catching up on days the user forgot to record).
 * Every row is checked first — retention, OT hours, overlap with saved OT AND with the other rows of the
 * batch. If any row fails NOTHING is written and the reply lists each failing row (index + reason), so the
 * user fixes those and sends again — never half a batch. Rows are appended in one block per year.
 * reqId: a resend of the same batch (double click, network retry) is answered without writing twice.
 */
const OT_BATCH_MAX = 31;
function saveOTBatch(token, rows, reqId) {
  return api_(() => {
    const emp = requireUser_(token);
    if (!Array.isArray(rows) || !rows.length) throw new Error('ไม่มีรายการที่จะบันทึก');
    if (rows.length > OT_BATCH_MAX) throw new Error('บันทึกได้ครั้งละไม่เกิน ' + OT_BATCH_MAX + ' รายการ');
    const clean = rows.map(p => { try { return cleanOT_(p); } catch (e) { return { err: e.message }; } });
    const reqKey = reqId ? 'otreq_' + emp.empId + '_' + safeStr_(reqId).slice(0, 40) : '';
    const res = withLock_(() => {
      if (reqKey && cache_().get(reqKey)) return { success: true, duplicate: true, count: 0, message: 'รายการชุดนี้บันทึกไว้แล้ว' };
      forgetPerson_(emp.empId);
      const s = readSettings_(), hol = getHolidaySet_(), saved = {}, accepted = [], errors = [];
      clean.forEach((row, i) => {
        try {
          if (row.err) throw new Error(row.err);
          checkRetention_(row.date);
          const comp = computeOTForRow_(row, emp, s, hol);
          if (!(comp.hours > 0)) throw new Error(comp.inWorkHours > 0 ? WORK_HOURS_MSG : 'ช่วงเวลานี้ไม่มีชั่วโมง OT (เช่น ช่วงพัก 12:00–13:00 หรือ 16:45–17:05)');
          const y = +row.date.slice(0, 4);
          const dup = otOverlap_(saved[y] || (saved[y] = readOTRows_(emp.empId, [y])), row, '');
          if (dup) throw new Error('เวลาซ้อนกับรายการที่บันทึกไว้แล้ว ' + dup.startTime + '–' + dup.endTime);
          const twin = otOverlap_(accepted.map(a => Object.assign({ id: 'b' + a.index }, a.row)), row, '');
          if (twin) throw new Error('เวลาซ้อนกับอีกแถวในชุดนี้ (' + twin.startTime + '–' + twin.endTime + ')');
          accepted.push({ index: i, row, comp });
        } catch (e) { errors.push({ index: i, message: e.message }); }
      });
      if (errors.length) return { success: false, errors,
        message: 'มี ' + errors.length + ' รายการที่บันทึกไม่ได้ ยังไม่ได้บันทึกรายการใดเลย — แก้แถวที่แจ้งแล้วกดบันทึกอีกครั้ง' };
      const byYear = {};
      accepted.forEach(a => (byYear[a.row.date.slice(0, 4)] = byYear[a.row.date.slice(0, 4)] || []).push(a));
      Object.keys(byYear).forEach(y => storeAppendMany_('OT', emp.empId, y, byYear[y].map(a => (nid, created) =>
        [nid, emp.empId, a.row.date, a.row.startTime, a.row.endTime, a.comp.hours, a.comp.otValue, a.row.note, created, nowStr_()])));
      if (reqKey) cache_().put(reqKey, '1', 21600);
      const hours = round2_(accepted.reduce((t, a) => t + a.comp.hours, 0)), value = round2_(accepted.reduce((t, a) => t + a.comp.otValue, 0));
      return { success: true, count: accepted.length, hours, value,
        message: 'บันทึก OT ' + accepted.length + ' รายการแล้ว · รวม ' + hours + ' ชม. ≈ ' + value.toLocaleString() + ' บาท' };
    });
    if (res.success) res.data = otList_(emp);   // outside the lock
    return res;
  });
}

function saveOT(token, payload) {
  return api_(() => writeOT_(requireUser_(token), '', payload, safeStr_(payload && payload.reqId).slice(0, 40)));
}

function updateOT(token, id, payload) {
  return api_(() => writeOT_(requireUser_(token), safeStr_(id), payload));
}

function deleteOT(token, id) {
  return api_(() => {
    const emp = requireUser_(token);
    withLock_(() => { forgetPerson_(emp.empId); storeDelete_('OT', emp.empId, id); });
    return { success: true, message: 'ลบรายการ OT แล้ว', data: otList_(emp) };
  });
}

// ───────────────────────────────────────────────
// Leave  (stored in the sheet of its start year)
// ───────────────────────────────────────────────
function readLeaveRows_(empId, years) { return storeRowsFor_('LEAVE', empId, years); }

function cleanLeave_(p) {
  const startDate = dstr_(p && p.startDate), endDate = dstr_(p && p.endDate);
  if (!startDate || !endDate) throw new Error('กรุณาเลือกวันที่เริ่มและวันที่สิ้นสุด');
  if (endDate < startDate) throw new Error('วันที่สิ้นสุดต้องไม่ก่อนวันที่เริ่ม');
  checkRetention_(startDate);
  const days = +p.days;
  const span = Math.round((parseYMD_(endDate) - parseYMD_(startDate)) / 86400000) + 1;
  if (!(days > 0) || (days * 2) % 1) throw new Error('จำนวนวันต้องมากกว่า 0 และเป็นทีละครึ่งวัน');
  if (days > span) throw new Error('จำนวนวันลามากกว่าช่วงวันที่เลือก (' + span + ' วัน)');
  const type = safeStr_(p.type);
  if (LEAVE_TYPES.indexOf(type) < 0) throw new Error('ประเภทการลาไม่ถูกต้อง');
  return { startDate, endDate, days, type, note: safeStr_(p.note).trim().slice(0, 200) };
}

function leaveOverlap_(rows, row, exceptId) {
  const half = r => r.startDate === r.endDate && r.days === 0.5;
  return rows.find(r => r.id !== exceptId &&
    !(r.endDate < row.startDate || r.startDate > row.endDate) &&
    !(half(r) && half(row))) || null;   // two half-days on the same date are allowed
}

function fetchLeave(token) {
  return api_(() => ({ success: true, data: readLeaveRows_(requireUser_(token).empId) }));
}

function writeLeave_(emp, id, payload) {
  const row = cleanLeave_(payload);
  withLock_(() => {
    forgetPerson_(emp.empId);
    const dup = leaveOverlap_(readLeaveRows_(emp.empId), row, safeStr_(id));
    if (dup) throw new Error('ช่วงวันที่ซ้อนกับการลา ' + dup.type + ' (' + dup.startDate + ')');
    storeWrite_('LEAVE', emp.empId, id, row.startDate.slice(0, 4), (nid, created) =>
      [nid, emp.empId, row.startDate, row.endDate, row.days, row.type, row.note, created, nowStr_()]);
  });
  return { success: true, message: id ? 'แก้ไขวันลาแล้ว' : 'บันทึกวันลาแล้ว', data: readLeaveRows_(emp.empId) };
}

function saveLeave(token, payload) {
  return api_(() => writeLeave_(requireUser_(token), '', payload));
}

function updateLeave(token, id, payload) {
  return api_(() => writeLeave_(requireUser_(token), safeStr_(id), payload));
}

function deleteLeave(token, id) {
  return api_(() => {
    const emp = requireUser_(token);
    withLock_(() => { forgetPerson_(emp.empId); storeDelete_('LEAVE', emp.empId, id); });
    return { success: true, message: 'ลบรายการวันลาแล้ว', data: readLeaveRows_(emp.empId) };
  });
}

// ───────────────────────────────────────────────
// Migration from the v2 per-employee sheets (ot_XXXX-XXXX / leave_XXXX-XXXX)
// Old sheets are renamed bak_… and hidden — nothing is deleted until the admin says so.
// ───────────────────────────────────────────────
function legacyEmpIds_() {
  const ids = new Set();
  sheetNames_().forEach(n => { const m = n.match(/^(?:ot|leave)_(\d{4}-\d{4})$/); if (m) ids.add(m[1]); });
  return Array.from(ids);
}

function appendRowsText_(sh, rows) {
  if (!rows.length) return;
  markDirty_(sh.getName());
  const start = sh.getLastRow() + 1;
  ensureRows_(sh, start + rows.length - 1);
  const rg = sh.getRange(start, 1, rows.length, rows[0].length);
  setTextFormat_(rg);
  rg.setValues(rows.map(r => r.map(v => (v === null || v === undefined) ? '' : String(v))));
}

function backupName_(base) {
  let name = 'bak_' + base, i = 2;
  while (sheetNames_().has(name)) name = 'bak_' + base + '_' + (i++);
  return name;
}

/** Must run inside withLock_ */
function migrateEmp_(empId) {
  const ss = ss_(), first = firstKeptYear_(), res = { ot: 0, leave: 0, skipped: 0 };
  const move = (legacyName, kind, toRow, dateOf) => {
    const sh = ss.getSheetByName(legacyName);
    if (!sh) return;
    const byYear = {};
    rawRows_(sh).forEach(r => {
      const row = toRow(r);
      if (!row) return;
      const y = +dateOf(row).slice(0, 4);
      if (y < first) { res.skipped++; return; }
      row[0] = newId_(y);
      (byYear[y] = byYear[y] || []).push(row);
      res[kind === 'OT' ? 'ot' : 'leave']++;
    });
    Object.keys(byYear).forEach(y => appendRowsText_(storeSheet_(kind, y), byYear[y]));
    sh.setName(backupName_(legacyName));
    sh.hideSheet();
    namesChanged_();
  };
  move('ot_' + empId, 'OT', r => {
    const date = dstr_(r[0]);
    return date ? ['', empId, date, hm_(r[1]), hm_(r[2]), safeStr_(r[3]), safeStr_(r[4]), safeStr_(r[5]), safeStr_(r[6]) || nowStr_(), nowStr_()] : null;
  }, row => row[2]);
  move('leave_' + empId, 'LEAVE', r => {
    const s = dstr_(r[0]);
    return s ? ['', empId, s, dstr_(r[1]) || s, +r[2] || 0, safeStr_(r[3]), safeStr_(r[4]), safeStr_(r[5]) || nowStr_(), nowStr_()] : null;
  }, row => row[2]);
  return res;
}

/** Remove every row of one employee from all year sheets (employee deletion) */
function storeRemoveEmp_(empId) {
  ['OT', 'LEAVE'].forEach(kind => {
    const re = new RegExp('^' + STORE[kind].prefix + '\\d{4}$');
    ss_().getSheets().filter(sh => re.test(sh.getName())).forEach(sh => {
      const rows = rawRows_(sh);
      const keep = rows.filter(r => safeStr_(r[1]) !== empId);
      if (keep.length === rows.length) return;
      markDirty_(sh.getName());
      // Overwrite with the rows to keep FIRST, then clear only the leftover tail. If the run dies in
      // between, the worst case is a few duplicated rows at the end — never a sheet wiped for everybody.
      const width = rows[0].length;
      if (keep.length) sh.getRange(2, 1, keep.length, width).setValues(keep);
      sh.getRange(2 + keep.length, 1, rows.length - keep.length, width).clearContent();
    });
  });
}

// ───────────────────────────────────────────────
// Retention: keep the current year + (RETENTION_YEARS − 1) previous years.
// Checked at most twice a day by normal traffic — no trigger to install.
// ───────────────────────────────────────────────
function purgeOld_() {
  const first = firstKeptYear_(), ss = ss_(), dropped = [];
  ss.getSheets().forEach(sh => {
    const m = sh.getName().match(/^(?:OT|LEAVE|ATT)_(\d{4})$/);
    if (m && +m[1] < first) { dropped.push(sh.getName()); ss.deleteSheet(sh); }
  });
  const a = ss.getSheetByName('audit_log');
  if (a && a.getLastRow() > 5001) a.deleteRows(2, a.getLastRow() - 5001);   // keep the latest 5,000 log lines
  namesChanged_();
  if (dropped.length) audit_('system', 'retention-purge', dropped.join(', '));
  return dropped;
}

function maybePurge_() {
  if (cget_('purge_checked')) return;
  cache_().put('purge_checked', '1', 43200);
  try { withLock_(purgeOld_); } catch (e) { console.error(e); }
}

function storageStatus_() {
  namesChanged_();
  const ss = ss_(), years = [];
  ss.getSheets().forEach(sh => {
    const m = sh.getName().match(/^(OT|LEAVE|ATT)_(\d{4})$/);
    if (m) years.push({ name: sh.getName(), kind: m[1], year: +m[2], rows: Math.max(0, sh.getLastRow() - 1) });
  });
  return {
    success: true,
    retentionYears: RETENTION_YEARS,
    keptFrom: firstKeptYear_(),
    sheets: years.sort((a, b) => b.year - a.year || a.kind.localeCompare(b.kind)),
    legacy: legacyEmpIds_(),
    backups: Array.from(sheetNames_()).filter(n => n.indexOf('bak_') === 0).sort(),
    cells: ss.getSheets().reduce((a, sh) => a + sh.getMaxRows() * sh.getMaxColumns(), 0),
    cellLimit: CELL_LIMIT
  };
}
const CELL_LIMIT = 10000000;   // Google Sheets: cells per spreadsheet (all sheets, empty cells included)

function fetchStorageStatus(token) {
  return api_(() => { requireAdmin_(token); return storageStatus_(); });
}

function migrateAllLegacy(token) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const total = { ot: 0, leave: 0, skipped: 0, people: 0 };
    withLock_(() => legacyEmpIds_().forEach(id => {
      const r = migrateEmp_(id);
      total.ot += r.ot; total.leave += r.leave; total.skipped += r.skipped; total.people++;
    }));
    audit_(admin.empId, 'migrate-legacy', JSON.stringify(total));
    return Object.assign(storageStatus_(), {
      message: 'ย้ายข้อมูล ' + total.people + ' คนแล้ว: OT ' + total.ot + ' รายการ, วันลา ' + total.leave + ' รายการ' +
        (total.skipped ? ' (ข้ามข้อมูลเก่ากว่า ' + RETENTION_YEARS + ' ปี ' + total.skipped + ' รายการ)' : '')
    });
  });
}

function deleteLegacyBackups(token) {
  return api_(() => {
    const admin = requireAdmin_(token);
    let n = 0;
    withLock_(() => {
      const ss = ss_();
      ss.getSheets().forEach(sh => { if (sh.getName().indexOf('bak_') === 0) { ss.deleteSheet(sh); n++; } });
      namesChanged_();
    });
    audit_(admin.empId, 'delete-backups', String(n));
    return Object.assign(storageStatus_(), { message: 'ลบชีตสำรอง ' + n + ' ชีตแล้ว' });
  });
}

function runRetentionNow(token) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const dropped = withLock_(purgeOld_);
    audit_(admin.empId, 'retention-run', dropped.join(', '));
    return Object.assign(storageStatus_(), { message: dropped.length ? 'ลบ ' + dropped.join(', ') + ' แล้ว' : 'ไม่มีข้อมูลเก่ากว่า ' + RETENTION_YEARS + ' ปี' });
  });
}

// ───────────────────────────────────────────────
// Pay period  (default 15 → 14, offset 0 = period that contains today)
// ───────────────────────────────────────────────
function periodRange_(s, offset) {
  const sd = Math.min(28, Math.max(1, Math.floor(+s.periodStartDay || 15)));
  const t = new Date();
  let m = t.getMonth() - (t.getDate() < sd ? 1 : 0) + (Math.floor(+offset) || 0);
  const start = new Date(t.getFullYear(), m, sd);
  const end = new Date(t.getFullYear(), m + 1, sd - 1);
  return { start, end, startStr: ymd_(start), endStr: ymd_(end) };
}

/**
 * Ladder amounts for clean months 1, 2, 3 … (ascending, no duplicates). 0 is NOT a level: the month after a
 * leave always pays 0 by itself, so a list like "0,200,400,600" would push every step one month late.
 */
function bonusLevels_(s) {
  return csv_(s.attendanceBonusLevels).map(Number).filter(n => !isNaN(n) && n > 0)
    .sort((a, b) => a - b).filter((n, i, a) => a.indexOf(n) === i);
}

/** Start of the pay period that contains ds */
function periodStartOf_(s, ds) {
  const sd = Math.min(28, Math.max(1, Math.floor(+s.periodStartDay || 15))), d = parseYMD_(ds);
  return new Date(d.getFullYear(), d.getMonth() - (d.getDate() < sd ? 1 : 0), sd);
}

/**
 * Attendance bonus ladder (เบี้ยขยันขั้นบันได) for the pay period starting on startStr.
 * The bonus in the salary of month M depends on the leave taken in CALENDAR month M−1 (1st – last day):
 * ลากิจ 21 ก.ย. → the October salary's bonus is 0; ลาป่วย 6 เม.ย. → May is 0.
 * Walks every period from the start of the retention window up to that one:
 *  · previous calendar month has any leave whose type is NOT in attendanceKeepTypes (default: only
 *    ลาพักร้อน is kept), half days included → 0 and the ladder restarts;
 *  · otherwise one level up: with 200,400,600,800 the first clean month after a reset pays 200,
 *    then 400, 600, 800, and stays at 800;
 *  · before any recorded leave everyone counts as clean, i.e. already at the top level.
 * Returns { bonus, disq, step (0 = reset), max, nextBonus (next salary if this month stays clean),
 *           evalStart, evalEnd (the calendar month whose leave decided this bonus) }.
 */
function bonusFor_(leaves, s, startStr) {
  const sd = Math.min(28, Math.max(1, Math.floor(+s.periodStartDay || 15)));
  const levels = bonusLevels_(s);
  const cap = +s.attendanceBonusCap || 0;
  const amt = i => { const v = i > 0 ? (levels[i - 1] || 0) : 0; return cap > 0 ? Math.min(cap, v) : v; };
  const keep = csv_(s.attendanceKeepTypes);
  const breaks = leaves.filter(l => keep.indexOf(l.type) < 0);
  let step = levels.length;
  let st = periodStartOf_(s, firstKeptYear_() + '-01-01');
  for (let guard = 0; guard < 1200; guard++) {
    const a = ymd_(st), end = new Date(st.getFullYear(), st.getMonth() + 1, sd - 1);
    // the calendar month before the salary month (the month this period ends in)
    const wa = ymd_(new Date(end.getFullYear(), end.getMonth() - 1, 1)), wb = ymd_(new Date(end.getFullYear(), end.getMonth(), 0));
    const disq = breaks.some(l => !(l.endDate < wa || l.startDate > wb));
    step = disq ? 0 : Math.min(levels.length, step + 1);
    if (a >= startStr) return { bonus: amt(step), disq, step, max: levels.length, nextBonus: amt(Math.min(levels.length, step + 1)),
      evalStart: wa, evalEnd: wb };
    st = new Date(st.getFullYear(), st.getMonth() + 1, sd);
  }
  return { bonus: 0, disq: false, step: 0, max: levels.length, nextBonus: 0 };
}

/** The 12 pay periods whose END falls in `year` (start day 15 → Jan period = 15 Dec – 14 Jan) */
function yearPeriods_(s, year) {
  const sd = Math.min(28, Math.max(1, Math.floor(+s.periodStartDay || 15)));
  const out = [];
  for (let m = 0; m < 12; m++) {
    const start = new Date(year, m - (sd > 1 ? 1 : 0), sd);
    const end = new Date(start.getFullYear(), start.getMonth() + 1, sd - 1);
    out.push({ month: m + 1, start: ymd_(start), end: ymd_(end) });
  }
  return out;
}

function summary_(emp, s, hol, offset) {
  const pr = periodRange_(s, offset);
  let otSum = 0, otHours = 0, otCount = 0;
  readOTRows_(emp.empId).forEach(r => {
    if (r.date < pr.startStr || r.date > pr.endStr) return;
    const c = computeOTForRow_(r, emp, s, hol);
    otSum += c.otValue; otHours += c.hours; otCount++;
  });

  const leaves = readLeaveRows_(emp.empId);
  const year = String(pr.end.getFullYear());
  const annualTypes = csv_(s.annualLeaveTypes);
  const byType = {};
  LEAVE_TYPES.forEach(t => byType[t] = 0);
  let leaveUsed = 0;
  leaves.forEach(l => {
    if (l.startDate.slice(0, 4) !== year) return;
    byType[l.type] = (byType[l.type] || 0) + l.days;
    if (annualTypes.indexOf(l.type) >= 0) leaveUsed += l.days;
  });

  const bl = bonusFor_(leaves, s, pr.startStr), bonus = bl.bonus, disq = bl.disq;

  // Fixed pay from the salary in force at the end of this period (a raise shows up from its period on)
  const fp = fixedPay_(emp, pr.endStr);
  const provident = fp.provident, income = fp.income, deduct = fp.deduct;

  return {
    periodStart: pr.startStr, periodEnd: pr.endStr, offset: Math.floor(+offset) || 0,
    salaryFixed: round2_(income - deduct),
    otSum: round2_(otSum), otHours: round2_(otHours), otCount,
    attendanceBonus: bonus, bonusDisqualified: disq, bonusStep: bl.step, bonusMax: bl.max, bonusNext: bl.nextBonus, bonusFrom: bl.evalStart,
    totalIncome: round2_(income - deduct + bonus + otSum),
    hourlyRate: round2_(computeHourly_(emp, s, pr.endStr)),
    leaveYear: +year, leaveUsed, leaveEntitled: emp.annualLeave,
    leaveBalance: Math.max(0, emp.annualLeave - leaveUsed), leaveByType: byType,
    breakdown: {
      baseSalary: fp.base, skillValue: emp.skillValue, allowance: emp.allowance,
      foodAllowance: emp.foodAllowance, attendanceBonus: bonus, otSum: round2_(otSum),
      socialSecurity: emp.socialSecurity, providentFund: round2_(provident), providentPct: emp.providentFund,
      income: round2_(income + bonus + otSum), deduct: round2_(deduct)
    }
  };
}

function history_(emp, s, hol, n) {
  const buckets = [];
  for (let i = n - 1; i >= 0; i--) {
    const pr = periodRange_(s, -i);
    buckets.push({ start: pr.startStr, end: pr.endStr, hours: 0, amount: 0 });
  }
  readOTRows_(emp.empId).forEach(r => {
    const b = buckets.find(x => r.date >= x.start && r.date <= x.end);
    if (!b) return;
    const c = computeOTForRow_(r, emp, s, hol);
    b.hours += c.hours; b.amount += c.otValue;
  });
  buckets.forEach(b => { b.hours = round2_(b.hours); b.amount = round2_(b.amount); });
  return buckets;
}

/** One round trip for the whole dashboard */
function getDashboard(token, offset) {
  return api_(() => {
    const emp = requireUser_(token);
    const s = readSettings_(), hol = getHolidaySet_();
    return { success: true, summary: summary_(emp, s, hol, offset), history: history_(emp, s, hol, 6) };
  });
}

/**
 * Yearly overview: 12 pay periods ending in `year`, OT by day type, leave of the calendar year,
 * and the previous year's OT for comparison. Periods that have not started yet are flagged `future`.
 */
function getYearSummary(token, year) {
  return api_(() => {
    const emp = requireUser_(token);
    const s = readSettings_(), hol = getHolidaySet_();
    const now = new Date(), first = firstKeptYear_();
    year = Math.floor(+year) || now.getFullYear();
    if (year < first || year > now.getFullYear()) throw new Error('ดูข้อมูลได้ตั้งแต่ปี ' + (first + 543) + ' ถึง ' + (now.getFullYear() + 543));

    const years = [year - 2, year - 1, year].filter(y => y >= first);
    const ot = readOTRows_(emp.empId, years).map(r => Object.assign(r, computeOTForRow_(r, emp, s, hol)));
    const leaves = readLeaveRows_(emp.empId, years);
    const today = ymd_(now);

    const fixedOn = ds => { const fp = fixedPay_(emp, ds); return fp.income - fp.deduct; };   // salary history aware

    const byType = { work: { hours: 0, amount: 0, count: 0 }, weekend: { hours: 0, amount: 0, count: 0 }, holiday: { hours: 0, amount: 0, count: 0 } };
    const periods = yearPeriods_(s, year).map(p => {
      const rows = ot.filter(r => r.date >= p.start && r.date <= p.end);
      const future = p.start > today;
      const otSum = rows.reduce((a, r) => a + r.otValue, 0), otHours = rows.reduce((a, r) => a + r.hours, 0);
      rows.forEach(r => { const b = byType[r.dayType]; if (b) { b.hours += r.hours; b.amount += r.otValue; b.count++; } });
      const bonus = future ? 0 : bonusFor_(leaves, s, p.start).bonus;
      return {
        month: p.month, start: p.start, end: p.end, future, current: p.start <= today && today <= p.end,
        otCount: rows.length, otHours: round2_(otHours), otSum: round2_(otSum), bonus,
        income: future ? 0 : round2_(fixedOn(p.end) + bonus + otSum)
      };
    });
    const prevOt = year - 1 >= first
      ? yearPeriods_(s, year - 1).reduce((a, p) => a + ot.filter(r => r.date >= p.start && r.date <= p.end).reduce((x, r) => x + r.otValue, 0), 0)
      : null;

    const annualTypes = csv_(s.annualLeaveTypes), leaveByType = {};
    LEAVE_TYPES.forEach(t => leaveByType[t] = 0);
    let leaveUsed = 0;
    leaves.filter(l => l.startDate.slice(0, 4) === String(year)).forEach(l => {
      leaveByType[l.type] = (leaveByType[l.type] || 0) + l.days;
      if (annualTypes.indexOf(l.type) >= 0) leaveUsed += l.days;
    });

    const done = periods.filter(p => !p.future);
    const sum = k => round2_(periods.reduce((a, p) => a + p[k], 0));
    Object.keys(byType).forEach(k => { byType[k].hours = round2_(byType[k].hours); byType[k].amount = round2_(byType[k].amount); });
    return {
      success: true, year, keptFrom: first, isCurrent: year === now.getFullYear(),
      periods, byType,
      totals: {
        otSum: sum('otSum'), otHours: sum('otHours'), otCount: sum('otCount'), bonus: sum('bonus'), income: sum('income'),
        periodsDone: done.length,
        avgOtPerPeriod: done.length ? round2_(sum('otSum') / done.length) : 0
      },
      prevOtSum: prevOt === null ? null : round2_(prevOt),
      leaveByType, leaveUsed, leaveEntitled: emp.annualLeave, leaveBalance: Math.max(0, emp.annualLeave - leaveUsed)
    };
  });
}

// ───────────────────────────────────────────────
// Income tax estimator (ภ.ง.ด.91) — the server supplies the year's pay-period income from the system
// plus the user's saved deductions; the tax itself is computed in the browser so it updates while typing.
// Tax year = calendar year in which pay is received → the 12 pay periods ENDING in that year.
// ───────────────────────────────────────────────
const TAX_HEADER = ['empId', 'year', 'data', 'updatedAt'];
const TAX_FIELDS = ['spouse', 'childA', 'childB', 'parents', 'disabled', 'lifeIns', 'healthIns', 'parentHealthIns',
  'pensionIns', 'homeLoan', 'ssf', 'rmf', 'esg', 'donateEdu', 'donate', 'otherDeduct', 'bonusExtra', 'otherIncome',
  'withheld', 'ssoOverride', 'pfOverride', 'otMode', 'incomeMode', 'mSalary', 'mOt', 'mBonus'];

function taxProfile_(empId, year) {
  const r = cachedRows_('tax_profiles', TAX_HEADER).find(x => safeStr_(x[0]) === empId && +x[1] === +year);
  try { return r ? JSON.parse(safeStr_(r[2])) : null; } catch (e) { return null; }
}

function getTaxData(token, year) {
  return api_(() => {
    const emp = requireUser_(token);
    const s = readSettings_(), hol = getHolidaySet_(), now = new Date();
    year = Math.floor(+year) || now.getFullYear();
    const first = firstKeptYear_();
    if (year < first || year > now.getFullYear()) throw new Error('คำนวณได้ตั้งแต่ปี ' + (first + 543) + ' ถึงปีปัจจุบัน');
    const years = [year - 1, year].filter(y => y >= first);
    const ot = readOTRows_(emp.empId, years).map(r => Object.assign(r, computeOTForRow_(r, emp, s, hol)));
    const leaves = readLeaveRows_(emp.empId);   // the bonus ladder looks back over every kept year
    const today = ymd_(now);
    const periods = yearPeriods_(s, year).map(p => {
      const future = p.start > today;
      const bl = bonusFor_(leaves, s, p.start);
      const otSum = ot.filter(r => r.date >= p.start && r.date <= p.end).reduce((a, r) => a + r.otValue, 0);
      return { month: p.month, start: p.start, end: p.end, future, current: p.start <= today && today <= p.end,
        ot: round2_(otSum), bonus: future ? 0 : bl.bonus,
        projBonus: bl.bonus,   // future periods: the ladder continues as if no further leave is taken
        base: salaryOn_(emp, p.end) };   // base salary of this period (a raise entered in advance shows up in its periods)
    });
    const levels = bonusLevels_(s);
    return {
      success: true, year, keptFrom: first, isCurrent: year === now.getFullYear(),
      pay: {   // monthly, gross — all of it is 40(1) income; SSO/PF are deductions, not reductions of income
        baseSalary: salaryOn_(emp, today), skillValue: emp.skillValue, allowance: emp.allowance, foodAllowance: emp.foodAllowance,
        socialSecurity: emp.socialSecurity, providentPct: emp.providentFund,
        fullBonus: Math.min(+s.attendanceBonusCap || Infinity, levels.length ? Math.max.apply(null, levels) : 0)
      },
      periods, profile: taxProfile_(emp.empId, year)
    };
  });
}

function saveTaxProfile(token, year, data) {
  return api_(() => {
    const emp = requireUser_(token);
    year = Math.floor(+year);
    if (!(year >= firstKeptYear_() && year <= new Date().getFullYear() + 1)) throw new Error('ปีภาษีไม่ถูกต้อง');
    const clean = {};
    TAX_FIELDS.forEach(k => {
      const v = data ? data[k] : undefined;
      if (k === 'otMode') clean[k] = v === 'none' ? 'none' : 'avg';
      else if (k === 'incomeMode') clean[k] = v === 'manual' ? 'manual' : 'auto';
      else if (k === 'spouse') clean[k] = !!v;
      else if (k === 'ssoOverride' || k === 'pfOverride') clean[k] = (v === '' || v === null || v === undefined) ? '' : num_(v, k, 10000000);
      else clean[k] = num_(v, k, 100000000);
    });
    ['childA', 'childB', 'parents', 'disabled'].forEach(k => { if (clean[k] % 1 || clean[k] > 20) throw new Error('จำนวนคนไม่ถูกต้อง'); });
    if (clean.parents > 4) throw new Error('ลดหย่อนบิดามารดาได้ไม่เกิน 4 คน');
    withLock_(() => {
      const sh = getSheet_('tax_profiles', TAX_HEADER);
      const rows = sheetRows_(sh);
      const i = rows.findIndex(x => safeStr_(x[0]) === emp.empId && +x[1] === year);
      const row = [emp.empId, year, JSON.stringify(clean), nowStr_()];
      if (i >= 0) writeRowText_(sh, i + 2, row); else appendRowText_(sh, row);
    });
    return { success: true, message: 'บันทึกข้อมูลลดหย่อนแล้ว', profile: clean };
  });
}

/** One round trip after login */
function fetchBootstrap(token) {
  return api_(() => {
    const emp = requireUser_(token);
    maybePurge_();
    // First login after the upgrade: move this person's old ot_/leave_ sheets into the year sheets
    if (sheetNames_().has('ot_' + emp.empId) || sheetNames_().has('leave_' + emp.empId)) {
      withLock_(() => migrateEmp_(emp.empId));
    }
    return {
      success: true,
      emp: publicEmp_(emp),
      keptFrom: firstKeptYear_(),
      settings: readSettings_(),
      ot: otList_(emp),
      leave: readLeaveRows_(emp.empId),
      salaryHistory: salaryHist_(emp.empId).map(x => ({ date: x.effectiveDate, baseSalary: x.baseSalary })),
      holidays: readHolidays_(),
      pendingCount: emp.role === 'admin' ? pendingList_().length + resetRequests_().length : 0,
      legacyCount: emp.role === 'admin' ? legacyEmpIds_().length : 0
    };
  });
}

// ───────────────────────────────────────────────
// Admin: summary of every employee for a pay period
// ───────────────────────────────────────────────
function getAdminSummary(token, offset) {
  return api_(() => {
    requireAdmin_(token);
    const s = readSettings_(), hol = getHolidaySet_();
    const pr = periodRange_(s, offset);
    // A period touches at most two years → read those 1–2 sheets once for everybody
    const years = [pr.start.getFullYear(), pr.end.getFullYear()].filter((y, i, a) => a.indexOf(y) === i);
    const otBy = {}, lvBy = {};
    storeRowsAll_('OT', years).forEach(r => { if (r.date >= pr.startStr && r.date <= pr.endStr) (otBy[r.empId] = otBy[r.empId] || []).push(r); });
    storeRowsAll_('LEAVE', years).forEach(l => { if (l.startDate >= pr.startStr && l.startDate <= pr.endStr) lvBy[l.empId] = (lvBy[l.empId] || 0) + l.days; });
    const data = readEmployees_().filter(e => e.active && e.status === 'active').map(emp => {
      let otSum = 0, otHours = 0;
      const rows = otBy[emp.empId] || [];
      rows.forEach(r => { const c = computeOTForRow_(r, emp, s, hol); otSum += c.otValue; otHours += c.hours; });
      return { empId: emp.empId, name: emp.name, otHours: round2_(otHours), otSum: round2_(otSum), otCount: rows.length, leaveDays: lvBy[emp.empId] || 0 };
    });
    return { success: true, data, periodStart: pr.startStr, periodEnd: pr.endStr, offset: Math.floor(+offset) || 0, legacyCount: legacyEmpIds_().length };
  });
}

// ───────────────────────────────────────────────
// Admin: employee management (all keyed by empId, never rowIndex)
// ───────────────────────────────────────────────
function empList_() { return readEmployees_().map(publicEmp_); }

function fetchEmployees(token) {
  return api_(() => { requireAdmin_(token); return { success: true, data: empList_() }; });
}

function saveEmployee(token, payload) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const empId = safeStr_(payload && payload.empId).trim();
    if (!isValidEmpId_(empId)) throw new Error('รูปแบบรหัสพนักงานไม่ถูกต้อง (XXXX-XXXX)');
    const f = empFields_(payload);
    if (payload.password) checkNewPassword_(payload.password);
    return withLock_(() => {
      if (freshEmp_(empId)) throw new Error('รหัสพนักงานนี้มีอยู่แล้ว');
      writeEmp_(Object.assign({ empId, role: payload.role === 'admin' ? 'admin' : 'user', active: true,
        createdAt: nowStr_(), status: 'active', passwordHash: payload.password ? hashPassword_(payload.password) : '' }, f));
      audit_(admin.empId, 'employee-add', empId + ' ' + f.name);
      // No password → a one-time code the admin hands over; the employee needs it to set the first password
      const setupCode = payload.password ? '' : newResetCode_(empId, RESET_CODE_TTL_MS);
      if (setupCode) audit_(admin.empId, 'password-setup-code', empId);
      return { success: true, message: 'เพิ่มพนักงานแล้ว', data: empList_(), setupCode, empId, name: f.name };
    });
  });
}

/** empId, createdAt, status and passwordHash are never taken from the client */
function updateEmployee(token, empId, payload) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const f = empFields_(payload);
    const role = payload.role === 'admin' ? 'admin' : 'user';
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp) throw new Error('ไม่พบพนักงาน');
      if (emp.empId === admin.empId && role !== 'admin') throw new Error('ไม่สามารถลดสิทธิ์ผู้ดูแลของตัวเองได้');
      let message = 'บันทึกข้อมูลพนักงานแล้ว';
      const oldSalary = emp.baseSalary;
      if (f.baseSalary !== oldSalary) {
        // A new salary needs the date it takes effect — OT/pay before that date keep the old salary
        const eff = dstr_(payload.salaryEffective);
        if (!eff || eff <= SAL_BEGIN) throw new Error('กรุณาระบุวันที่เงินเดือนใหม่มีผล');
        const latest = addSalaryEntry_(emp, oldSalary, f.baseSalary, eff, admin.empId, payload.salaryNote);
        audit_(admin.empId, 'salary-change', emp.empId + ' ' + oldSalary + ' → ' + f.baseSalary + ' มีผล ' + eff);
        message += ' · เงินเดือน ' + f.baseSalary.toLocaleString() + ' มีผลตั้งแต่ ' + thDate_(eff);
        if (latest !== f.baseSalary) message += ' (เงินเดือนล่าสุดยังเป็น ' + latest.toLocaleString() + ' ตามรายการที่มีผลทีหลัง)';
        f.baseSalary = latest;
      }
      writeEmp_(Object.assign(emp, f, { role }));
      audit_(admin.empId, 'employee-edit', emp.empId);
      return { success: true, message, data: empList_(), salaryHistory: publicSalHist_(emp.empId) };
    });
  });
}

function setEmployeeActive(token, empId, active) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp) throw new Error('ไม่พบพนักงาน');
      if (emp.empId === admin.empId && !active) throw new Error('ไม่สามารถระงับบัญชีของตัวเองได้');
      emp.active = !!active;
      writeEmp_(emp);
      audit_(admin.empId, active ? 'employee-enable' : 'employee-disable', emp.empId);
      return { success: true, message: active ? 'เปิดใช้งานแล้ว' : 'ระงับบัญชีแล้ว', data: empList_() };
    });
  });
}

/** Admin: one employee's salary history (newest first in the UI) */
function fetchSalaryHistory(token, empId) {
  return api_(() => {
    requireAdmin_(token);
    const emp = findEmployee_(safeStr_(empId));
    if (!emp) throw new Error('ไม่พบพนักงาน');
    return { success: true, data: publicSalHist_(emp.empId) };
  });
}

/** Admin: remove one wrong history entry; employees.baseSalary follows the latest remaining entry */
function deleteSalaryEntry(token, empId, rowIndex, sig) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp) throw new Error('ไม่พบพนักงาน');
      if (!sheetNames_().has(SAL_SHEET)) throw new Error('ไม่พบรายการนี้');
      const sh = ss_().getSheetByName(SAL_SHEET);
      rowIndex = assertRow_(sh, rowIndex, sig, salSig_);
      if (String(sig).split('|')[0] !== emp.empId) throw new Error('ไม่พบรายการนี้');
      markDirty_(SAL_SHEET);
      sh.deleteRow(rowIndex);
      SAL_MEMO_ = null;
      const h = salaryHist_(emp.empId);
      if (h.length && h[h.length - 1].baseSalary !== emp.baseSalary) { emp.baseSalary = h[h.length - 1].baseSalary; writeEmp_(emp); }
      audit_(admin.empId, 'salary-delete', String(sig));
      return { success: true, message: 'ลบรายการเงินเดือนแล้ว', data: publicSalHist_(emp.empId), employees: empList_() };
    });
  });
}

/** Delete employee row + their ot_ and leave_ sheets */
function deleteEmployee(token, empId) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp) throw new Error('ไม่พบพนักงาน');
      if (emp.empId === admin.empId) throw new Error('ไม่สามารถลบบัญชีของตัวเองได้');
      const ss = ss_();
      storeRemoveEmp_(emp.empId);
      salaryRemoveEmp_(emp.empId);
      ss.getSheets().forEach(sh => { if (new RegExp('^(bak_)?(ot|leave)_' + emp.empId + '(_\\d+)?$').test(sh.getName())) ss.deleteSheet(sh); });
      namesChanged_();
      markDirty_('employees'); getSheet_('employees', EMP_HEADER).deleteRow(emp.rowIndex);
      invalidateEmp_();
      audit_(admin.empId, 'employee-delete', emp.empId + ' ' + emp.name);
      return { success: true, message: 'ลบพนักงานและข้อมูลทั้งหมดแล้ว', data: empList_() };
    });
  });
}

function pendingList_() { return readEmployees_().filter(e => e.status === 'pending').map(publicEmp_); }
function pendingPayload_() { return { success: true, data: pendingList_(), resets: resetRequests_() }; }

function fetchPendingEmployees(token) {
  return api_(() => { requireAdmin_(token); return pendingPayload_(); });
}

function approveEmployee(token, empId) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp || emp.status !== 'pending') throw new Error('ไม่พบคำขอนี้ (อาจถูกจัดการไปแล้ว)');
      emp.status = 'active'; emp.active = true;
      writeEmp_(emp);
      audit_(admin.empId, 'employee-approve', emp.empId);
      return Object.assign(pendingPayload_(), { message: 'อนุมัติ ' + emp.name + ' แล้ว' });
    });
  });
}

function rejectEmployee(token, empId) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp || emp.status !== 'pending') throw new Error('ไม่พบคำขอนี้ (อาจถูกจัดการไปแล้ว)');
      markDirty_('employees'); getSheet_('employees', EMP_HEADER).deleteRow(emp.rowIndex);
      invalidateEmp_();
      audit_(admin.empId, 'employee-reject', emp.empId + ' ' + emp.name);
      return Object.assign(pendingPayload_(), { message: 'ปฏิเสธคำขอแล้ว' });
    });
  });
}

function adminResetPassword(token, empId, newPassword) {
  return api_(() => {
    const admin = requireAdmin_(token);
    checkNewPassword_(newPassword);
    return withLock_(() => {
      const emp = freshEmp_(safeStr_(empId));
      if (!emp) throw new Error('ไม่พบพนักงาน');
      setPasswordHash_(emp.empId, newPassword);
      audit_(admin.empId, 'password-reset', emp.empId);
      return { success: true, message: 'รีเซ็ตรหัสผ่านของ ' + emp.name + ' แล้ว' };
    });
  });
}

// ───────────────────────────────────────────────
// Settings / audit (admin)
// ───────────────────────────────────────────────
function fetchSettings(token) {
  return api_(() => { requireUser_(token); return { success: true, data: readSettings_() }; });
}

function saveSettings(token, payload) {
  return api_(() => {
    const admin = requireAdmin_(token);
    return withLock_(() => {
      const data = writeSettings_(payload);
      audit_(admin.empId, 'settings-save', '');
      return { success: true, message: 'บันทึกการตั้งค่าแล้ว', data };
    });
  });
}

function fetchAuditLog(token, limit) {
  return api_(() => {
    requireAdmin_(token);
    const n = Math.min(200, Math.max(1, +limit || 50));
    const rows = sheetRows_(getSheet_('audit_log', AUDIT_HEADER));
    return {
      success: true,
      data: rows.slice(-n).reverse().map(r => ({ time: safeStr_(r[0]), actor: safeStr_(r[1]), action: safeStr_(r[2]), detail: safeStr_(r[3]) }))
    };
  });
}

// ───────────────────────────────────────────────
// Attendance (ตอกบัตร) — merged from the time-clock project
// .TAF files from the clock → ATT_<year> sheets (same 3-year retention as OT/LEAVE).
// The old "Data" sheet is migrated once by the admin. Names come from the "Employee" master sheet.
// Card codes are the last 6 digits of the employee ID (2019-0030 → 190030) unless the
// master sheet's EmpCode column says otherwise; contractors keep codes like 25CT01.
// ───────────────────────────────────────────────
const ATT_PREFIX = 'ATT_';
const ATT_HEADER = ['code', 'date', 'time', 'status', 'door'];
const OT_SWIPE_GRACE_MIN = 15;    // OT may end up to 15 min after the exit swipe without a warning
const MASTER_SHEET = 'Employee';
const LEGACY_ATT_SHEET = 'Data';

function attCode_(v) {
  let s = safeStr_(v).trim().toUpperCase();
  if (/^\d+(\.0+)?$/.test(s)) s = String(parseInt(s, 10)).padStart(6, '0');
  return s;
}
function codeOfEmpId_(empId) {
  const d = safeStr_(empId).replace(/\D/g, '');
  return d.length >= 6 ? d.slice(-6) : d.padStart(6, '0');
}

/** dd/mm/yyyy (legacy Data sheet), yyyy-mm-dd or Date → yyyy-mm-dd */
function dmyToYmd_(v) {
  if (v instanceof Date) return dstr_(v);
  const s = safeStr_(v).trim();
  const m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  return m ? m[3] + '-' + pad2_(+m[2]) + '-' + pad2_(+m[1]) : dstr_(s);
}

// ── Employee master (sheet "Employee": A id · B EmpCode · C prefix · D first · E last · F English) ──
let MASTER_MEMO_ = null;
function readMaster_() {
  if (MASTER_MEMO_) return MASTER_MEMO_;
  const map = {};
  cachedRows_(MASTER_SHEET, null).forEach(r => {
    const empId = safeStr_(r[0]).trim();
    if (!isValidEmpId_(empId)) return;
    const th = (safeStr_(r[2]).trim() + safeStr_(r[3]).trim() + ' ' + safeStr_(r[4]).trim()).trim();
    map[empId] = { empId, code: safeStr_(r[1]).trim() ? attCode_(r[1]) : codeOfEmpId_(empId), name: th || safeStr_(r[5]).trim(), nameEn: safeStr_(r[5]).trim() };
  });
  return (MASTER_MEMO_ = map);
}
function codeFor_(empId) { const m = readMaster_()[empId]; return m ? m.code : codeOfEmpId_(empId); }

/** Public: registration fills the name in from the master sheet */
function lookupEmployeeName(empId) {
  return api_(() => {
    const m = readMaster_()[safeStr_(empId).trim()];
    return { success: true, found: !!m, name: m ? m.name : '' };
  });
}

// ── Storage ──
function attYears_() {
  const first = firstKeptYear_();
  return Array.from(sheetNames_()).map(n => (n.match(/^ATT_(\d{4})$/) || [])[1]).filter(y => y && +y >= first).map(Number).sort();
}

function attSheet_(year) {
  const name = ATT_PREFIX + year;
  const isNew = !sheetNames_().has(name);
  const sh = getSheet_(name, ATT_HEADER);
  if (isNew) { const extra = sh.getMaxColumns() - ATT_HEADER.length; if (extra > 0) sh.deleteColumns(ATT_HEADER.length + 1, extra); }
  return sh;
}

function parseAttRow_(r) {
  return { code: attCode_(r[0]), date: dmyToYmd_(r[1]), time: hm_(r[2]), status: safeStr_(r[3]), door: safeStr_(r[4]) };
}

/** Whole year sheet grouped by card code: { code: [[date, time, door], …] } */
function attGroupSheet_(sh) {
  const groups = {};
  rawRows_(sh).forEach(r => {
    const a = parseAttRow_(r);
    if (a.code && a.date && a.time) (groups[a.code] = groups[a.code] || []).push([a.date, a.time, a.door]);
  });
  return groups;
}
function attGroups_(year) {
  const sh = ss_().getSheetByName(ATT_PREFIX + year);
  return sh ? attGroupSheet_(sh) : {};
}

/** One person's swipes — same per-sheet slice cache as OT/LEAVE (an upload invalidates only its year) */
function attRowsFor_(code, years) {
  const names = years.map(y => ATT_PREFIX + y);
  const res = yearSlices_(names, code, attGroupSheet_, () => Object.values(readMaster_()).map(m => m.code));
  const out = [];
  names.forEach(n => (res[n] || []).forEach(x => out.push({ date: x[0], time: x[1], door: x[2] })));
  return out;
}

/** Last date the clock data covers — days after it are "no data yet", not absences */
function attLastDate_() {
  let d = props_().getProperty('att_last_date');
  if (d) return d;
  d = '';
  attYears_().forEach(y => Object.values(attGroups_(y)).forEach(list => list.forEach(x => { if (x[0] > d) d = x[0]; })));
  if (d) props_().setProperty('att_last_date', d);
  return d;
}

function bySwipeDate_(swipes) {
  const m = {};
  swipes.forEach(x => (m[x.date] = m[x.date] || []).push(x.time));
  Object.keys(m).forEach(k => m[k].sort());
  return m;
}

// ── Day rules (same times as the OT rules: 07:45–16:45, lunch 12:00–13:00) ──
/**
 * kinds: normal · late · early · half-am · half-pm · single · holiday-work · leave · absent
 * Days with no swipe count as absent only on work days, up to the last uploaded date,
 * and not before the person's first swipe ever (new hires).
 */
function attDays_(byDate, leaves, startStr, endStr, firstEver, lastDate, s, hol) {
  const days = [], today = ymd_(new Date());
  const leaveOn = ds => leaves.filter(l => l.startDate <= ds && ds <= l.endDate);
  const d = parseYMD_(startStr), end = parseYMD_(endStr);
  for (; d <= end; d.setDate(d.getDate() + 1)) {
    const ds = ymd_(d);
    if (ds > today) break;
    const info = dayInfo_(d, s, hol), times = byDate[ds] || [], lv = leaveOn(ds);
    const leaveText = lv.map(l => (l.type === 'พักผ่อน' ? 'ลาพักผ่อน' : l.type) + (l.days === 0.5 ? ' (ครึ่งวัน)' : '')).join(', ');
    const day = { date: ds, dayType: info.dayType, in: times[0] || '', out: times.length > 1 ? times[times.length - 1] : '', swipes: times, leave: leaveText, lateMin: 0 };

    if (!times.length) {
      if (info.dayType !== 'work' || !lastDate || ds > lastDate || ds === today || (firstEver && ds < firstEver)) continue;
      day.kind = lv.length ? 'leave' : 'absent';
      day.status = lv.length ? leaveText : 'ไม่พบการตอกบัตร';
      days.push(day);
      continue;
    }
    if (info.dayType !== 'work') { day.kind = 'holiday-work'; day.status = 'ทำงานวันหยุด'; days.push(day); continue; }

    const fi = toMin_(day.in), lo = day.out ? toMin_(day.out) : null;
    if (lo === null) {
      day.kind = 'single';
      day.status = fi < LUNCH_START ? 'ไม่มีบันทึกออก' : 'ไม่มีบันทึกเข้า';
      if (fi > WORK_START && fi < LUNCH_START) day.lateMin = fi - WORK_START;
    } else if (fi <= WORK_START && lo >= LUNCH_START && lo < LUNCH_END) {
      // Morning half = out during the lunch hour. Leaving at e.g. 16:30 is "early", not a half day.
      day.kind = 'half-am'; day.status = 'ครึ่งวันเช้า';
    } else if (fi >= LUNCH_START && lo >= WORK_END) {
      day.kind = 'half-pm'; day.status = 'ครึ่งวันบ่าย';
    } else if (fi > WORK_START) {
      day.kind = 'late'; day.lateMin = fi - WORK_START; day.status = 'เข้าสาย ' + day.lateMin + ' นาที';
    } else if (lo < WORK_END) {
      day.kind = 'early'; day.status = 'ออกก่อนเวลา';
    } else {
      day.kind = 'normal'; day.status = 'ปกติ';
    }
    days.push(day);
  }
  return days;
}

function attStats_(days) {
  const st = { workDays: 0, late: 0, lateMin: 0, halfDay: 0, absent: 0, leave: 0, early: 0, single: 0, holidayWork: 0 };
  days.forEach(d => {
    if (d.swipes.length && d.kind !== 'holiday-work') st.workDays++;
    if (d.kind === 'late' || (d.kind === 'single' && d.lateMin)) { st.late++; st.lateMin += d.lateMin; }
    if (d.kind === 'half-am' || d.kind === 'half-pm') st.halfDay++;
    if (d.kind === 'absent') st.absent++;
    if (d.kind === 'leave') st.leave++;
    if (d.kind === 'early') st.early++;
    if (d.kind === 'single') st.single++;
    if (d.kind === 'holiday-work') st.holidayWork++;
  });
  return st;
}

function attRange_(year, month) {
  year = Math.floor(+year) || new Date().getFullYear();
  const first = firstKeptYear_();
  if (year < first || year > new Date().getFullYear()) throw new Error('ดูข้อมูลได้ตั้งแต่ปี ' + (first + 543) + ' ถึงปีปัจจุบัน');
  const m = month === 'all' || !month ? 0 : Math.floor(+month);
  if (m < 0 || m > 12) throw new Error('เดือนไม่ถูกต้อง');
  return m ? { year, month: m, start: ymd_(new Date(year, m - 1, 1)), end: ymd_(new Date(year, m, 0)) }
           : { year, month: 'all', start: year + '-01-01', end: year + '-12-31' };
}

/** Full attendance report for one person over a calendar range */
function attReport_(empId, rg) {
  const s = readSettings_(), hol = getHolidaySet_();
  const code = codeFor_(empId), master = readMaster_()[empId], user = findEmployee_(empId);
  const all = attRowsFor_(code, attYears_());
  const firstEver = all.reduce((a, x) => (!a || x.date < a ? x.date : a), '');
  const leaves = user ? readLeaveRows_(empId) : [];
  const days = attDays_(bySwipeDate_(all.filter(x => x.date >= rg.start && x.date <= rg.end)), leaves, rg.start, rg.end, firstEver, attLastDate_(), s, hol);
  const monthly = {};
  days.forEach(d => (monthly[d.date.slice(0, 7)] = monthly[d.date.slice(0, 7)] || []).push(d));
  return {
    success: true, empId, code, name: (master && master.name) || (user && user.name) || '',
    year: rg.year, month: rg.month, start: rg.start, end: rg.end,
    lastDate: attLastDate_(), keptFrom: firstKeptYear_(), hasData: all.length > 0,
    pendingMigration: !all.length && sheetNames_().has(LEGACY_ATT_SHEET),
    days: days.reverse(), stats: attStats_(days),
    monthly: Object.keys(monthly).sort().map(k => Object.assign({ month: k }, attStats_(monthly[k])))
  };
}

function getMyAttendance(token, year, month) {
  return api_(() => attReport_(requireUser_(token).empId, attRange_(year, month)));
}

function adminGetAttendance(token, empId, year, month) {
  return api_(() => {
    requireAdmin_(token);
    empId = safeStr_(empId).trim();
    if (!isValidEmpId_(empId)) throw new Error('รูปแบบรหัสพนักงานไม่ถูกต้อง (XXXX-XXXX)');
    return attReport_(empId, attRange_(year, month));
  });
}

/** Company-wide month report: everyone in the master sheet (plus app users) who swiped in the month */
function adminAttendanceReport(token, year, month) {
  return api_(() => {
    requireAdmin_(token);
    const rg = attRange_(year, month);
    const s = readSettings_(), hol = getHolidaySet_(), lastDate = attLastDate_();
    const people = Object.assign({}, readMaster_());
    readEmployees_().forEach(e => { if (!people[e.empId]) people[e.empId] = { empId: e.empId, code: codeOfEmpId_(e.empId), name: e.name }; });
    // Everyone's slice from the cache (batched getAll) instead of re-reading ~150k rows per report
    const codes = Object.keys(people).map(id => people[id].code);
    const groups = slicesFor_(ATT_PREFIX + rg.year, codes, attGroupSheet_, () => codes);
    const users = {};
    readEmployees_().forEach(e => users[e.empId] = e);
    const leavesBy = {};
    if (sheetNames_().has('LEAVE_' + rg.year)) storeRowsAll_('LEAVE', [rg.year]).forEach(l => (leavesBy[l.empId] = leavesBy[l.empId] || []).push(l));

    const rows = [];
    let noData = 0;
    Object.keys(people).forEach(id => {
      const p = people[id], list = (groups[p.code] || []).map(x => ({ date: x[0], time: x[1] }));
      const inRange = list.filter(x => x.date >= rg.start && x.date <= rg.end);
      if (!inRange.length) { noData++; return; }
      const firstEver = list.reduce((a, x) => (!a || x.date < a ? x.date : a), '');
      const st = attStats_(attDays_(bySwipeDate_(inRange), leavesBy[id] || [], rg.start, rg.end, firstEver, lastDate, s, hol));
      rows.push(Object.assign({ empId: id, code: p.code, name: p.name, isUser: !!users[id] }, st));
    });
    rows.sort((a, b) => b.late - a.late || b.absent - a.absent || a.empId.localeCompare(b.empId));
    return { success: true, year: rg.year, month: rg.month, start: rg.start, end: rg.end, lastDate, rows, noData };
  });
}

// ── OT cross-check against the card swipes ──
function attContext_(emp, years) {
  const ys = {};
  years.forEach(y => { ys[y] = 1; ys[y + 1] = 1; });   // OT past midnight on 31 Dec reads next year's swipes
  const avail = attYears_().filter(y => ys[y]);
  return { byDate: bySwipeDate_(attRowsFor_(codeFor_(emp.empId), avail)), lastDate: attLastDate_() };
}

function nextDay_(ds) { const d = parseYMD_(ds); d.setDate(d.getDate() + 1); return ymd_(d); }

/** Adds att {in,out} and attWarn to an OT row when its times don't match the card swipes */
function attCheckOT_(row, ctx) {
  if (!ctx.lastDate || row.date > ctx.lastDate) return { att: null, attWarn: '' };
  const times = ctx.byDate[row.date] || [];
  if (!times.length) return { att: { in: '', out: '' }, attWarn: 'ไม่พบการตอกบัตรในวันนี้' };
  const a = toMin_(row.startTime);
  let b = toMin_(row.endTime);
  if (b <= a) b += 1440;
  // OT past midnight: an exit swipe before 06:00 the next day belongs to this shift (later ones are next-day arrivals)
  const early = b > 1440 ? (ctx.byDate[nextDay_(row.date)] || []).filter(t => toMin_(t) < 6 * 60) : [];
  const inMin = toMin_(times[0]);
  const outMin = early.length ? toMin_(early[early.length - 1]) + 1440 : (times.length > 1 ? toMin_(times[times.length - 1]) : null);
  const att = { in: times[0], out: early.length ? early[early.length - 1] + ' (+1)' : (times.length > 1 ? times[times.length - 1] : '') };
  if (outMin === null) return { att, attWarn: 'มีบันทึกบัตรครั้งเดียว ตรวจสอบเวลาออกไม่ได้' };
  if (b > outMin + OT_SWIPE_GRACE_MIN) return { att, attWarn: 'เวลาสิ้นสุด OT หลังเวลาตอกบัตรออก (' + att.out + ')' };
  if (a < inMin - OT_SWIPE_GRACE_MIN) return { att, attWarn: 'เวลาเริ่ม OT ก่อนเวลาตอกบัตรเข้า (' + att.in + ')' };
  return { att, attWarn: '' };
}

// ── Upload .TAF files (admin) ──
function parseTaf_(content) {
  const rows = [];
  let first = null;
  const re = /^([a-zA-Z0-9]+)\s+([a-zA-Z])\s+(\d{6})\s+(\d{4})\s+(\d{2})/;
  String(content || '').replace(/^﻿/, '').split(/\r?\n/).forEach(line => {
    line = line.trim();
    if (!line) return;
    if (!first) first = line;
    const m = line.match(re);
    if (!m) return;
    const date = '20' + m[3].slice(0, 2) + '-' + m[3].slice(2, 4) + '-' + m[3].slice(4, 6);
    const time = m[4].slice(0, 2) + ':' + m[4].slice(2, 4);
    if (!parseYMD_(date) || !hm_(time)) return;
    rows.push([attCode_(m[1]), date, time, m[2].toUpperCase() === 'O' ? 'เข้า (O)' : m[2], m[5]]);
  });
  return { rows, first };
}

/**
 * Append rows (code,date,time,status,door) to their year sheets, skipping duplicates and >3-year-old rows.
 * `baseRows` (migration only): compare against just the first N rows of each year sheet — the rows that
 * existed before the migration started — instead of re-reading the whole, growing sheet for every chunk.
 */
function attAppend_(rows, baseRows) {
  const first = firstKeptYear_(), res = { added: 0, duplicate: 0, tooOld: 0 };
  const byYear = {};
  rows.forEach(r => {
    const y = +r[1].slice(0, 4);
    if (y < first) { res.tooOld++; return; }
    (byYear[y] = byYear[y] || []).push(r);
  });
  let last = props_().getProperty('att_last_date') || '';
  Object.keys(byYear).forEach(y => {
    const seen = new Set();
    let g = null;
    if (!baseRows) {
      g = attGroups_(y);
      Object.keys(g).forEach(c => g[c].forEach(x => seen.add(c + '|' + x[0] + '|' + x[1])));
    } else if (baseRows[y] > 0) {
      ss_().getSheetByName(ATT_PREFIX + y).getRange(2, 1, baseRows[y], 3).getValues()
        .forEach(r => seen.add(attCode_(r[0]) + '|' + dmyToYmd_(r[1]) + '|' + hm_(r[2])));
    }
    const fresh = byYear[y].filter(r => {
      const k = r[0] + '|' + r[1] + '|' + r[2];
      if (seen.has(k)) { res.duplicate++; return false; }
      seen.add(k);
      return true;
    });
    for (let i = 0; i < fresh.length; i += 20000) appendRowsText_(attSheet_(y), fresh.slice(i, i + 20000));
    res.added += fresh.length;
    if (g && fresh.length) {
      // Upload pays for the cache refill (admin waits anyway) instead of the first employee who opens a page:
      // the groups were read above for duplicate checks — add the new swipes and hand them to commitDirty_
      fresh.forEach(r => (g[r[0]] = g[r[0]] || []).push([r[1], r[2], r[4]]));
      Object.values(readMaster_()).forEach(m => { if (!g[m.code]) g[m.code] = []; });
      readEmployees_().forEach(e => { const c = codeFor_(e.empId); if (!g[c]) g[c] = []; });
      FRESH_[ATT_PREFIX + y] = g;
    }
    fresh.forEach(r => { if (r[1] > last) last = r[1]; });
  });
  if (last) props_().setProperty('att_last_date', last);
  return res;
}

function uploadAttendanceFiles(token, files) {
  return api_(() => {
    const admin = requireAdmin_(token);
    if (!files || !files.length) throw new Error('ไม่พบไฟล์');
    const rows = [], errors = [];
    files.forEach(f => {
      const r = parseTaf_(f.content);
      if (r.rows.length) Array.prototype.push.apply(rows, r.rows);
      else errors.push(safeStr_(f.fileName) + ': ไม่พบข้อมูลที่ใช้ได้' + (r.first ? ' (บรรทัดแรก: "' + r.first.slice(0, 40) + '")' : ''));
    });
    const res = withLock_(() => attAppend_(rows));
    audit_(admin.empId, 'attendance-upload', files.length + ' ไฟล์, เพิ่ม ' + res.added);
    return Object.assign({ success: true, files: files.length, errors, lastDate: attLastDate_() }, res);
  });
}

/**
 * Move the old project's "Data" sheet into ATT_<year>, ATT_MIGRATE_CHUNK rows per call so each call stays far
 * below Apps Script's 6-minute limit. The client calls again until `done`; progress lives in Script Properties,
 * so an interrupted migration resumes where it stopped. At the end the sheet is kept (hidden) as bak_Data.
 */
const ATT_MIGRATE_CHUNK = 50000;

function migrateAttendanceData(token) {
  return api_(() => {
    const admin = requireAdmin_(token);
    const res = withLock_(() => {
      const sh = ss_().getSheetByName(LEGACY_ATT_SHEET);
      if (!sh) throw new Error('ไม่พบชีต "' + LEGACY_ATT_SHEET + '"');
      const P = props_();
      // Unused columns F…Z of a 340k-row sheet are ~7M cells; free them first or the copy would push the
      // workbook past Google Sheets' 10-million-cell limit.
      if (sh.getMaxColumns() > ATT_HEADER.length && sh.getLastColumn() <= ATT_HEADER.length) {
        sh.deleteColumns(ATT_HEADER.length + 1, sh.getMaxColumns() - ATT_HEADER.length);
      }
      const total = Math.max(0, sh.getLastRow() - 1);
      let state = JSON.parse(P.getProperty('att_mig') || 'null');
      if (!state) {   // first chunk: remember how many rows each ATT sheet already had (from .TAF uploads)
        const base = {};
        attYears_().forEach(y => base[y] = Math.max(0, ss_().getSheetByName(ATT_PREFIX + y).getLastRow() - 1));
        state = { pos: 0, base, added: 0, duplicate: 0, tooOld: 0, invalid: 0 };
      }
      const n = Math.min(ATT_MIGRATE_CHUNK, total - state.pos);
      if (n > 0) {
        const rows = [];
        sh.getRange(2 + state.pos, 1, n, ATT_HEADER.length).getValues().forEach(r => {
          const a = parseAttRow_(r);
          if (a.code && a.date && a.time) rows.push([a.code, a.date, a.time, a.status, a.door]); else state.invalid++;
        });
        const out = attAppend_(rows, state.base);
        state.added += out.added; state.duplicate += out.duplicate; state.tooOld += out.tooOld;
        state.pos += n;
      }
      const done = state.pos >= total;
      if (done) {
        sh.setName(backupName_(LEGACY_ATT_SHEET));
        sh.hideSheet();
        namesChanged_();
        P.deleteProperty('att_mig');
      } else {
        P.setProperty('att_mig', JSON.stringify(state));
      }
      return Object.assign({ done, processed: state.pos, total }, state);
    });
    if (!res.done) return { success: true, done: false, processed: res.processed, total: res.total, added: res.added };
    audit_(admin.empId, 'attendance-migrate', JSON.stringify({ added: res.added, duplicate: res.duplicate, tooOld: res.tooOld, invalid: res.invalid }));
    return Object.assign(attAdminStatus_(), {
      done: true, processed: res.processed, total: res.total,
      message: 'ย้ายข้อมูลตอกบัตร ' + res.added.toLocaleString() + ' รายการแล้ว' +
        (res.duplicate ? ' · ซ้ำ ' + res.duplicate.toLocaleString() : '') +
        (res.tooOld ? ' · เก่ากว่า 3 ปี (ไม่ย้าย) ' + res.tooOld.toLocaleString() : '') +
        (res.invalid ? ' · อ่านไม่ได้ ' + res.invalid.toLocaleString() : '')
    });
  });
}

function attAdminStatus_() {
  namesChanged_();
  const legacy = ss_().getSheetByName(LEGACY_ATT_SHEET);
  return {
    success: true,
    lastDate: attLastDate_(),
    years: attYears_().map(y => ({ year: y, rows: Math.max(0, ss_().getSheetByName(ATT_PREFIX + y).getLastRow() - 1) })),
    legacyRows: legacy ? Math.max(0, legacy.getLastRow() - 1) : 0,
    migratedRows: (JSON.parse(props_().getProperty('att_mig') || 'null') || { pos: 0 }).pos,   // >0 = an interrupted migration
    masterCount: Object.keys(readMaster_()).length
  };
}

function fetchAttendanceStatus(token) {
  return api_(() => { requireAdmin_(token); return attAdminStatus_(); });
}
