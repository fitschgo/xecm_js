/*
 * Copyright (c) 2025-2026 Philipp Egger. All rights reserved.
 * xECM Human-Use License 1.1 - see the file LICENSE or https://www.xecm-successfactors.com/xecm-license.html
 * Free of charge for natural persons. No AI training and no use by AI systems. Violations will be prosecuted.
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { Readable, Writable } = require('stream');

const LoginType = {
  OTCS_TICKET: 'OTCS_TICKET',
  OTDS_TICKET: 'OTDS_TICKET',
  OTDS_BEARER: 'OTDS_BEARER',
  APIM_OTCS_TICKET: 'APIM_OTCS_TICKET',
  OTDS_CLIENT_TICKET: 'OTDS_CLIENT_TICKET'
};

const LogType = {
  ERROR: 'ERROR',
  INFO:  'INFO',
  DEBUG: 'DEBUG'
};

// what is written instead of a secret in any log output
const LOG_MASK = '***';
// headers and fields whose values never reach a log
const SENSITIVE_HEADERS = ['otcsticket', 'otdsticket', 'authorization', 'proxy-authorization', 'cookie', 'set-cookie'];
const SENSITIVE_FIELDS = 'password|client_secret|ticket|otcsticket|otdsticket|access_token|refresh_token|id_token|llcookie|authorization|cookie|set-cookie';
const MASK_HEADER_LINE = new RegExp('^([ \\t]*(?:otcsticket|otdsticket|authorization|proxy-authorization|cookie|set-cookie)[ \\t]*:[ \\t]*)[^\\r\\n]*', 'gim');
const MASK_FIELD_QUOTED = new RegExp('((["\'])(?:' + SENSITIVE_FIELDS + ')\\2\\s*:\\s*)(["\'])(?:\\\\.|(?!\\3)[^\\\\])*\\3', 'gi');
const MASK_FIELD_ESCAPED = new RegExp('(\\\\"(?:' + SENSITIVE_FIELDS + ')\\\\"\\s*:\\s*\\\\")(?:[^"\\\\]|\\\\(?!"))*(\\\\")', 'gi');
const MASK_FIELD_FORM = new RegExp('\\b(password|client_secret|ticket|otcsticket|otdsticket|access_token|refresh_token|id_token)=[^&\\s"\'<>]*', 'gi');
const MASK_AUTH_SCHEME = new RegExp('\\b(Bearer|Basic)[ \\t]+[A-Za-z0-9._~+/=-]+', 'g');
const MASK_INLINE = new RegExp('\\b(otcsticket|otdsticket|llcookie)(\\s*[:=]\\s*)(["\']?)[^\\s"\',;&}]+\\3', 'gi');

// named HTML entities which are decoded in the text of a LiveReport page - Content Server writes its pages in UTF-8 and escapes < > & " '
const HTML_ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', euro: '€',
  auml: 'ä', ouml: 'ö', uuml: 'ü', Auml: 'Ä', Ouml: 'Ö', Uuml: 'Ü', szlig: 'ß',
  eacute: 'é', egrave: 'è', agrave: 'à', ccedil: 'ç', ndash: '–', mdash: '—', hellip: '…'
};

/**
 * Decode the HTML entities of a text.
 *
 * @param {string} text the text with entities
 * @returns {string} the decoded text
 */
function htmlUnescape(text) {
  return text.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z][a-z0-9]*);/gi, (all, name) => {
    if (name[0] === '#') {
      const code = (name[1] === 'x' || name[1] === 'X') ? parseInt(name.substring(2), 16) : parseInt(name.substring(1), 10);
      if (Number.isNaN(code) || code > 0x10ffff) {
        return all;
      }
      return String.fromCodePoint(code);
    }
    if (Object.prototype.hasOwnProperty.call(HTML_ENTITIES, name)) {
      return HTML_ENTITIES[name];
    }
    const lower = name.toLowerCase();
    return ['amp', 'lt', 'gt', 'quot', 'apos', 'nbsp'].includes(lower) ? HTML_ENTITIES[lower] : all;
  });
}

/**
 * Get the text of a table cell of the LiveReport page: without tags, without the padding (&nbsp;) and with decoded entities.
 *
 * @param {string} fragment the HTML between <TD ...> and </TD>
 * @returns {string} the text of the cell
 */
function livereportCellText(fragment) {
  let text = fragment.replace(/<br\s*\/?>/gi, '\n').replace(/<[^>]+>/g, '').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
  // Content Server pads every value with one &nbsp; on both sides
  if (text.substring(0, 6).toLowerCase() === '&nbsp;') {
    text = text.substring(6);
  }
  if (text.length >= 6 && text.substring(text.length - 6).toLowerCase() === '&nbsp;') {
    text = text.substring(0, text.length - 6);
  }
  return htmlUnescape(text);
}

/**
 * Get the readable text of an HTML fragment of the LiveReport page - on one line.
 *
 * @param {string} fragment the HTML fragment
 * @returns {string} the text
 */
function livereportPlainText(fragment) {
  return htmlUnescape(fragment.replace(/<[^>]+>/g, ' ')).replace(/ /g, ' ').replace(/\s+/g, ' ').trim();
}

/**
 * Read the result page of a LiveReport (classic UI, display type 'Auto LiveReport').
 *
 * @param {string} page the HTML page returned by <cs>?func=ll&objId=<id>&objAction=RunReport
 * @returns {object} { kind: 'result', title, columns, data, count, truncated, message } or
 *                   { kind: 'error', message } - Content Server answered with its error page or
 *                   { kind: 'inputs', inputs: [{ name, prompt }] } - the LiveReport asks for input values or
 *                   { kind: 'login' } - the login page or
 *                   { kind: 'unknown', title } - no result table, i.e. another display type than 'Auto LiveReport'
 */
function livereportParse(page) {
  const body = page.replace(/<(script|style)\b[\s\S]*?<\/\1\s*>/gi, '');
  let m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(page);
  const title = m ? livereportPlainText(m[1]) : '';

  // error page of Content Server: HTTP 200, the message is in the element with the id errMsg
  m = /<div[^>]*\bid="errMsg"[^>]*>([\s\S]*?)<\/div>/i.exec(body);
  if (m) {
    const parts = Array.from(m[1].matchAll(/<p[^>]*>([\s\S]*?)<\/p>/gi), (x) => livereportPlainText(x[1])).filter((x) => x);
    return { kind: 'error', message: parts.length > 0 ? parts.join(' ') : livereportPlainText(m[1]) };
  }

  const header = /<tr[^>]*\bclass="reportColumnHeader"[^>]*>([\s\S]*?)<\/tr>/i.exec(body);
  if (header) {
    // header cells are <TH> since 26.2 and <TD> before
    const columns = Array.from(header[1].matchAll(/<t[hd]\b[^>]*>([\s\S]*?)<\/t[hd]\s*>/gi), (x) => livereportCellText(x[1]));

    // unique keys for the rows: a second column with the same name gets the suffix _2
    const keys = [];
    for (const column of columns) {
      let key = column;
      let n = 1;
      while (keys.includes(key)) {
        n++;
        key = `${column}_${n}`;
      }
      keys.push(key);
    }

    const headerEnd = header.index + header[0].length;
    const end = /<\/table\s*>/i.exec(body.substring(headerEnd));
    const rowsHtml = end ? body.substring(headerEnd, headerEnd + end.index) : body.substring(headerEnd);

    const data = [];
    for (const row of rowsHtml.matchAll(/<tr\b[^>]*\bbgcolor=[^>]*>([\s\S]*?)<\/tr\s*>/gi)) {
      const values = [];
      for (const cell of row[1].matchAll(/<td\b([^>]*)>([\s\S]*?)<\/td\s*>/gi)) {
        let value = livereportCellText(cell[2]);
        const alignMatch = /\balign="?([a-z]+)/i.exec(cell[1]);
        const align = alignMatch ? alignMatch[1].toUpperCase() : '';
        if (align === 'RIGHT' && /^-?\d+$/.test(value) && Number.isSafeInteger(Number(value))) {
          // Content Server aligns integer values to the right - a number which is too big for a Number stays a string
          value = Number(value);
        } else if (align === 'CENTER' && value === '?') {
          // a value which is not defined (NULL) is shown as ? and centered - a string is aligned to the left
          value = null;
        }
        values.push(value);
      }
      const record = {};
      keys.forEach((key, i) => {
        record[key] = i < values.length ? values[i] : null;
      });
      data.push(record);
    }

    // the notice in front of the header - i.e. 'Record limit of 100 was reached: results truncated.'
    let message = '';
    const tableStart = Math.max(body.toLowerCase().lastIndexOf('<table', header.index), 0);
    for (const cell of body.substring(tableStart, header.index).matchAll(/<td\b[^>]*\bclass="tabForeground"[^>]*>([\s\S]*?)<\/td\s*>/gi)) {
      const text = livereportPlainText(cell[1]);
      if (text) {
        message = text;
      }
    }
    return { kind: 'result', title: title, columns: keys, data: data, count: data.length, truncated: message !== '', message: message };
  }

  // the LiveReport asks for its input values
  m = /<form[^>]*\bname="ReportPrompts"[^>]*>([\s\S]*?)<\/form\s*>/i.exec(body);
  if (m) {
    const inputs = [];
    for (const row of m[1].matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr\s*>/gi)) {
      const name = /<(?:input|select|textarea)\b[^>]*\bname="([^"]+)"/i.exec(row[1]);
      if (!name) {
        continue;
      }
      const prompt = /<td[^>]*\bclass="label[^"]*"[^>]*>([\s\S]*?)<\/td\s*>/i.exec(row[1]);
      inputs.push({ name: name[1], prompt: prompt ? livereportPlainText(prompt[1]) : '' });
    }
    if (inputs.length === 0) {
      for (const field of m[1].matchAll(/<input\b(?![^>]*\btype="hidden")[^>]*\bname="([^"]+)"/gi)) {
        inputs.push({ name: field[1], prompt: '' });
      }
    }
    return { kind: 'inputs', inputs: inputs };
  }

  // no rows: the button 'Return' followed by the notice - i.e. 'No results found'
  for (const cell of body.matchAll(/<td\b[^>]*\bclass="tabForeground"[^>]*>([\s\S]*?)<\/td\s*>/gi)) {
    if (cell[1].toLowerCase().includes('goreturn')) {
      return { kind: 'result', title: title, columns: [], data: [], count: 0, truncated: false, message: livereportPlainText(cell[1]) };
    }
  }

  if (/name="?LoginForm|otdsws\/login|func=ll\.login|name="?otds_username/i.test(body)) {
    return { kind: 'login' };
  }

  return { kind: 'unknown', title: title };
}

/**
 * Error of a REST API call.
 *
 * statusCode is the HTTP status of the response - null if there was no response (i.e. connection refused, timeout).
 * responseText is the body of the response and url the called URL.
 */
class CSRestAPIException extends Error {
  /**
   * @param {string} message The error message
   * @param {number} statusCode The HTTP status of the response or null
   * @param {string} responseText The body of the response or null
   * @param {string} url The called URL or null
   */
  constructor(message, statusCode = null, responseText = null, url = null) {
    super(message);
    this.name = 'CSRestAPIException';
    this.statusCode = statusCode;
    this.responseText = responseText;
    this.url = url;
  }
}

/**
 * The ticket has been invalidated since the last login (HTTP status 401) - do a re-login.
 */
class LoginTimeoutException extends CSRestAPIException {
  /**
   * @param {string} message The error message
   * @param {number} statusCode The HTTP status of the response - default 401
   * @param {string} responseText The body of the response or null
   * @param {string} url The called URL or null
   */
  constructor(message, statusCode = 401, responseText = null, url = null) {
    super(message, statusCode, responseText, url);
    this.name = 'LoginTimeoutException';
  }
}

/**
 * Content Server Rest API class - do Login and get OTCSTicket, OTDSTicket or Bearer Token and do calls
 */
class CSRestAPI {
  _logger;
  _userAgent = 'Chrome xECM';
  _baseUrl = '';
  _ticket = '';
  _ticketProvided = false;
  _timeout = 0;
  _usr = '';
  _pwd = '';
  _apimEnabled = false;
  _apimLoginUrl = '';
  _apimGrantType = '';
  _apimClientId = '';
  _apimClientSecret = '';
  _apimScope = '';
  _apimBearerToken = '';
  _verifySSL = true;
  _loginType;
  _volumesHash = {};
  _categoryHash = {};

  /**
   * Constructor
   *
   * @param {LoginType} loginType The type of login OTCSTicket, OTDSTicket, OTDSBearerToken or the OTDSTicket of an oAuth2 client (LoginType.OTDS_CLIENT_TICKET)
   * @param {string} loginUrl The base URL of the OTCS or OTDS Server.
   * @param {string} userOrClientId The username of the user or client ID of the oAuth2 client (depending on the login_type).
   * @param {string} pwOrClientSecret The password of the user or client secret of the oAuth2 client (depending on the login_type).
   * @param {boolean} verifySSL Should the SSL Certificate be verified
   * @param {LogType|object} logger LogType.ERROR, LogType.INFO or LogType.DEBUG to write to the console - or an object with the functions info(), debug() and error() (i.e. console or your own logger). Secrets (tickets, tokens, passwords) are masked in every log output.
   * @param {string} apimLoginUrl The Azure Login URL i.e. https://login.microsoftonline.com/<uid>/v2.0/token
   * @param {string} apimGrantType The grant_type used - i.e. client_credentials.
   * @param {string} apimClientId The client_id - corresponds to a uid
   * @param {string} apimClientSecret The client_secret
   * @param {string} apimScope The scope - i.e. api://<uid>/.default
   * @param {object} options Optional settings: { timeout: 30000, userAgent: 'my agent', ticket: '<existing ticket or token>' }. timeout: milliseconds a call may wait for the server (not set = no limit). userAgent: the User-Agent header (default 'Chrome xECM'). ticket: use this ticket or token of the given loginType instead of doing a login.
   */
  constructor(loginType, loginUrl, userOrClientId, pwOrClientSecret, verifySSL, logger, apimLoginUrl='', apimGrantType='', apimClientId='', apimClientSecret='', apimScope='', options={}) {
    try {
        this._logger = logger || null;
        this._verifySSL = verifySSL;
        this._loginType = loginType;
        this._baseUrlDict = this._checkUrl(loginUrl);
        this._usr = userOrClientId;
        this._pwd = pwOrClientSecret;
        if (apimLoginUrl && apimGrantType && apimClientId && apimClientSecret && apimScope) {
          this._apimEnabled = true;
          this._apimLoginUrl = apimLoginUrl;
          this._apimGrantType = apimGrantType;
          this._apimClientId = apimClientId;
          this._apimClientSecret = apimClientSecret;
          this._apimScope = apimScope;
        } else {
          this._apimEnabled = false;
          this._apimLoginUrl = '';
          this._apimGrantType = '';
          this._apimClientId = '';
          this._apimClientSecret = '';
          this._apimScope = '';
        }

        options = options || {};
        if (options['timeout'] !== undefined && options['timeout'] !== null) {
          this.timeout = options['timeout'];
        }
        if (options['userAgent']) {
          this.userAgent = options['userAgent'];
        }
        if (options['ticket']) {
          this._ticket = String(options['ticket']);
          this._ticketProvided = true;
        }
    } catch (err) {
        const errorMessage = `XECMLogin Error during init: ${err.message}`;
        this._log('error', errorMessage);
        throw this._wrapError(errorMessage, err);
    }
  }

  /**
   * The ticket or token of the login: OTCSTicket, OTDSTicket or Bearer Token (depending on the loginType).
   * It can be set, i.e. to continue with a ticket of another session.
   */
  get ticket() {
    return this._ticket;
  }

  set ticket(value) {
    this._ticket = value ? String(value) : '';
  }

  /**
   * The type of login (LoginType) - read only.
   */
  get loginType() {
    return this._loginType;
  }

  /**
   * The time in milliseconds a call may wait for the server (connect and wait for data). 0 = no limit.
   */
  get timeout() {
    return this._timeout;
  }

  set timeout(value) {
    if (value === undefined || value === null) {
      this._timeout = 0;
      return;
    }
    const ms = Number(value);
    if (!Number.isFinite(ms) || ms < 0) {
      throw new Error(`timeout must be a number of milliseconds: ${value}`);
    }
    this._timeout = ms;
  }

  /**
   * The User-Agent header sent with every call - default 'Chrome xECM'.
   */
  get userAgent() {
    return this._userAgent;
  }

  set userAgent(value) {
    this._userAgent = value ? String(value) : 'Chrome xECM';
  }

  /**
   * Is the info log on?
   *
   * @returns {boolean} true if info messages are written
   */
  _isInfo() {
    const logger = this._logger;
    if (logger && typeof logger === 'object') {
      return typeof logger.info === 'function';
    }
    return logger === LogType.INFO || logger === LogType.DEBUG;
  }

  /**
   * Is the debug log on?
   *
   * @returns {boolean} true if debug messages are written
   */
  _isDebug() {
    const logger = this._logger;
    if (logger && typeof logger === 'object') {
      return typeof logger.debug === 'function';
    }
    return logger === LogType.DEBUG;
  }

  /**
   * The secrets of this instance in the forms they can appear in a log.
   *
   * @returns {Array} list of strings - longest first
   */
  _secretValues() {
    const out = new Set();
    for (const value of [this._ticket, this._pwd, this._apimBearerToken, this._apimClientSecret]) {
      if (typeof value === 'string' && value.length >= 4) {
        out.add(value);
        out.add(encodeURIComponent(value));
        out.add(JSON.stringify(value).slice(1, -1));
      }
    }
    if (typeof this._usr === 'string' && typeof this._pwd === 'string' && this._pwd.length >= 4) {
      out.add(Buffer.from(this._usr + ':' + this._pwd, 'utf-8').toString('base64'));
    }
    return Array.from(out).sort((a, b) => b.length - a.length);
  }

  /**
   * Mask all secrets in a text: tickets, tokens, passwords and client secrets never reach a log.
   *
   * @param {string} text the text to be logged
   * @returns {string} the text without secrets
   */
  _mask(text) {
    let out = typeof text === 'string' ? text : String(text);
    for (const secret of this._secretValues()) {
      if (out.includes(secret)) {
        out = out.split(secret).join(LOG_MASK);
      }
    }
    out = out.replace(MASK_HEADER_LINE, `$1${LOG_MASK}`);
    out = out.replace(MASK_FIELD_QUOTED, `$1$3${LOG_MASK}$3`);
    out = out.replace(MASK_FIELD_ESCAPED, `$1${LOG_MASK}$2`);
    out = out.replace(MASK_FIELD_FORM, `$1=${LOG_MASK}`);
    out = out.replace(MASK_AUTH_SCHEME, `$1 ${LOG_MASK}`);
    out = out.replace(MASK_INLINE, `$1$2$3${LOG_MASK}$3`);
    return out;
  }

  /**
   * Write a log message - the only place which writes log output. Secrets are masked.
   *
   * @param {string} level error, warn, info or debug
   * @param {string} message the message
   */
  _log(level, message) {
    const text = this._mask(message);
    const logger = this._logger;
    if (logger && typeof logger === 'object') {
      const fn = typeof logger[level] === 'function' ? logger[level] : (level === 'warn' && typeof logger.error === 'function' ? logger.error : null);
      if (fn) {
        fn.call(logger, text);
      } else if (level === 'error') {
        console.error(text);
      } else if (level === 'warn') {
        console.warn(text);
      }
      return;
    }
    if (level === 'error') {
      console.error(text);
    } else if (level === 'warn') {
      console.warn(text);
    } else if (level === 'info') {
      if (logger === LogType.INFO || logger === LogType.DEBUG) {
        console.info(text);
      }
    } else if (logger === LogType.DEBUG) {
      console.debug(text);
    }
  }

  /**
   * Build the exception of a response with an error status.
   *
   * @param {object} res result of a call with structure { 'statusCode': 404, 'body': Buffer, 'url': '' }
   * @param {boolean} loginTimeout true: the ticket is not valid anymore (status 401)
   * @returns {CSRestAPIException} the exception - with statusCode, responseText and url
   */
  _httpError(res, loginTimeout = false) {
    const text = (res && res['body'] !== undefined && res['body'] !== null) ? res['body'].toString('utf8') : '';
    const status = res ? res['statusCode'] : null;
    const url = (res && res['url']) ? res['url'] : null;
    const message = `statusCode: ${status}: ${text}`;
    if (loginTimeout) {
      return new LoginTimeoutException(message, status, text, url);
    }
    return new CSRestAPIException(message, status, text, url);
  }

  /**
   * Build the error thrown by a function: the message of the function and - if the server answered - its status.
   *
   * A CSRestAPIException is thrown if the server answered with an error status, and by the login and the downloads
   * also if there was no response (statusCode is null then). Every other failure stays an Error, like before:
   * i.e. a refused connection or a timeout of a call, with the code of the network error (ECONNREFUSED, ETIMEDOUT).
   *
   * @param {string} message the error message
   * @param {Error} innerErr the caught error
   * @param {boolean} always true: throw a CSRestAPIException also without a response (login)
   * @returns {Error} the error to throw
   */
  _wrapError(message, innerErr, always = false) {
    let ex;
    if (innerErr instanceof CSRestAPIException || always) {
      ex = new CSRestAPIException(
        message,
        (innerErr && typeof innerErr.statusCode === 'number') ? innerErr.statusCode : null,
        (innerErr && typeof innerErr.responseText === 'string') ? innerErr.responseText : null,
        (innerErr && innerErr.url) ? innerErr.url : null
      );
    } else {
      ex = new Error(message);
    }
    if (innerErr && innerErr.code) {
      ex.code = innerErr.code;
    }
    if (innerErr) {
      ex.cause = innerErr;
    }
    return ex;
  }

  /**
   * Give the error of a request a message: Node reports a refused connection to several addresses without one.
   *
   * @param {Error} err the error of the request
   * @returns {Error} the same error
   */
  _networkError(err) {
    if (err && !err.message) {
      let message = '';
      if (Array.isArray(err.errors)) {
        message = err.errors.map(e => e.message).filter(m => m).join('; ');
      }
      err.message = message || (err.code ? String(err.code) : 'The request failed');
    }
    return err;
  }

  /**
   * Build the exception of a download without response: connection refused, connection reset, timeout.
   *
   * @param {Error} err the error of the request
   * @param {string} url the called URL
   * @returns {CSRestAPIException} the exception - statusCode is null
   */
  _connectionError(err, url) {
    if (err instanceof CSRestAPIException) {
      if (!err.url) {
        err.url = url;
      }
      return err;
    }
    const message = this._networkError(err).message;
    const ex = new CSRestAPIException(message, null, null, url);
    if (err && err.code) {
      ex.code = err.code;
    }
    ex.cause = err;
    return ex;
  }

  /**
   * Prepare the options of a request: SSL certificate check and timeout.
   *
   * @param {object} options object containing the request information
   * @param {boolean} isHttps true for https
   * @returns {string} the URL of the request
   */
  _prepareRequest(options, isHttps) {
    // switch off SSL certificate check
    if (isHttps && !this._verifySSL) {
      options['rejectUnauthorized'] = false;
      options['requestCert'] = true;
      options['agent'] = false;
    }
    // stop waiting for a server which does not answer
    if (this._timeout > 0 && options['timeout'] === undefined) {
      options['timeout'] = this._timeout;
    }
    const host = options['hostname'] || options['host'] || '';
    const port = options['port'] ? `:${options['port']}` : '';
    return `${isHttps ? 'https' : 'http'}://${host}${port}${options['path'] || ''}`;
  }

  /**
   * Reject the call if the connection fails or the server does not answer in time.
   *
   * @param {object} req the request
   * @param {object} options object containing the request information
   * @param {string} url the called URL
   * @param {function} fail called with the error: the one of Node, or an Error with the code ETIMEDOUT
   */
  _guardRequest(req, options, url, fail) {
    req.on('timeout', () => {
      const ex = new Error(`Request timed out after ${options['timeout']} ms`);
      ex.code = 'ETIMEDOUT';
      fail(ex);
      req.destroy();
    });
    req.on('error', (err) => {
      fail(this._networkError(err));
    });
  }

  /**
   * Write the request to the debug log - without secrets.
   *
   * @param {object} options object containing the request information
   * @param {string} url the called URL
   * @param {string|Buffer} postData the request body
   * @param {string} note describes a body which is not logged (i.e. a file)
   */
  _logRequest(options, url, postData, note) {
    if (!this._isDebug()) {
      return;
    }
    const lines = ['========', 'Request', '========', `${options['method'] || 'GET'} ${url}`];
    for (const [name, value] of Object.entries(options['headers'] || {})) {
      lines.push(`${name}: ${SENSITIVE_HEADERS.includes(name.toLowerCase()) ? LOG_MASK : value}`);
    }
    if (typeof postData === 'string' && postData) {
      lines.push('', postData);
    } else if (Buffer.isBuffer(postData)) {
      lines.push('', `<${postData.length} bytes>`);
    } else if (note) {
      lines.push('', note);
    }
    this._log('debug', lines.join('\n'));
  }

  /**
   * Write the response to the debug log - without secrets.
   *
   * @param {object} res the response
   * @param {Buffer} body the response body - null if it is not logged (i.e. a download)
   */
  _logResponse(res, body) {
    if (!this._isDebug()) {
      return;
    }
    const lines = ['========', 'Response', '========', `HTTP ${res.statusCode}`];
    for (const [name, value] of Object.entries(res.headers || {})) {
      lines.push(`${name}: ${SENSITIVE_HEADERS.includes(name.toLowerCase()) ? LOG_MASK : value}`);
    }
    if (body) {
      const contentType = String((res.headers || {})['content-type'] || '').toLowerCase();
      if (!contentType || /json|text|xml|html|x-www-form-urlencoded/.test(contentType)) {
        lines.push('', body.toString('utf8'));
      } else {
        lines.push('', `<${body.length} bytes>`);
      }
    }
    this._log('debug', lines.join('\n'));
  }

  /**
   * Do a call and read the whole response.
   *
   * @param {boolean} isHttps true for https
   * @param {string} postData the request body
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  _doCall(isHttps, postData, options) {
    // a body without Content-Length is sent chunked - Content Server behind Tomcat rejects such a PUT with status 400
    this._setContentLength(postData, options);
    const url = this._prepareRequest(options, isHttps);

    return new Promise((resolve, reject) => {
      const req = (isHttps ? https : http).request(options, (res) => {
        const chunks = [];
        res.on("data", (chunk) => {
          chunks.push(Buffer.from(chunk));
        });
        res.on("error", (err) => {
          reject(this._networkError(err));
        });
        res.on("close", () => {
          if (!res.complete) {
            const ex = new Error('The connection was closed before the response was complete');
            ex.code = 'ECONNRESET';
            reject(ex);
          }
        });
        res.on("end", () => {
          const body = Buffer.concat(chunks);
          this._logResponse(res, body);
          resolve({
            statusCode: res.statusCode,
            body: body,
            url: url,
            headers: res.headers
          });
        });
      });

      this._guardRequest(req, options, url, reject);
      this._logRequest(options, url, postData);

      if (postData) {
          req.write(postData);
      }
      req.end();
    });
  }

  /**
   * Do HTTPS Call
   *
   * @param {string} postData
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  doCallHttps = (postData, options) => {
    return this._doCall(true, postData, options);
  }

  /**
   * Do HTTP Call
   *
   * @param {string} postData
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  doCallHttp = (postData, options) => {
    return this._doCall(false, postData, options);
  }

  /**
   * Close the target of a failed download and delete the file: no empty or partial file is left behind.
   *
   * @param {Stream} fileStream file stream (write) of the download
   * @param {string} target the path of the file
   * @returns {Promise} resolved when the file is gone
   */
  _removePartialFile(fileStream, target) {
    return new Promise((resolve) => {
      const remove = () => {
        try {
          fs.rmSync(target, { force: true });
        } catch (removeErr) {
          // the file stays - the error of the download is the one to report
        }
        resolve();
      };
      if (!fileStream || fileStream.closed) {
        remove();
      } else {
        fileStream.once('close', remove);
        fileStream.destroy();
      }
    });
  }

  /**
   * Download the response of a call into a stream.
   *
   * @param {boolean} isHttps true for https
   * @param {Stream} fileStream file stream (write)
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': 'file successfully downloaded', 'url': '' }
   */
  _doDownload(isHttps, fileStream, options) {
    const url = this._prepareRequest(options, isHttps);

    return new Promise((resolve, reject) => {
      let settled = false;
      let req = null;
      const fail = (err) => {
        if (!settled) {
          settled = true;
          if (req) {
            req.destroy();
          }
          // close the target - nothing more will be written
          if (typeof fileStream.destroy === 'function') {
            fileStream.destroy();
          }
          reject(this._connectionError(err, url));
        }
      };

      // i.e. the local folder does not exist
      fileStream.once('error', fail);

      req = (isHttps ? https : http).request(options, (res) => {
        this._logResponse(res, null);
        res.on('error', fail);
        if (res.statusCode === 200) {
          res.on('close', () => {
            if (!res.complete) {
              fail(new Error('The connection was closed before the download was complete'));
            }
          });
          fileStream.once('close', () => {
            if (!settled) {
              if (res.complete) {
                settled = true;
                resolve({
                  statusCode: res.statusCode,
                  body: 'file successfully downloaded',
                  url: url
                });
              } else {
                fail(new Error('The connection was closed before the download was complete'));
              }
            }
          });
          res.pipe(fileStream);
        } else {
          // read the error message of the server
          const chunks = [];
          res.on('data', (chunk) => {
            chunks.push(Buffer.from(chunk));
          });
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            if (res.statusCode === 401) {
              fail(new LoginTimeoutException(`statusCode: ${res.statusCode}: ${text}`, res.statusCode, text, url));
            } else {
              fail(new CSRestAPIException(`Request Failed With a Status Code: ${res.statusCode}`, res.statusCode, text, url));
            }
          });
        }
      });

      this._guardRequest(req, options, url, fail);
      this._logRequest(options, url, null);

      req.end();
    });
  }

  /**
   * Download File to Stream
   *
   * @param {Stream} fileStream file stream (write)
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': 'file successfully downloaded', 'url': '' }
   */
  doDownloadHttps = (fileStream, options) => {
    return this._doDownload(true, fileStream, options);
  }

  /**
   * Download File to Stream
   *
   * @param {Stream} fileStream file stream (write)
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': 'file successfully downloaded', 'url': '' }
   */
  doDownloadHttp = (fileStream, options) => {
    return this._doDownload(false, fileStream, options);
  }

  /**
   * Upload a file from a stream as multipart/form-data.
   *
   * @param {boolean} isHttps true for https
   * @param {Stream} fileStream file stream (read)
   * @param {number} fileLength length of file
   * @param {string} fileParamName parameter name of file
   * @param {string} remoteFileName file name in target system
   * @param {string} mimeType mime type of the file i.e. application/octet-stream
   * @param {string} boundary boundary string for multipart upload i.e. --1752596654665
   * @param {Buffer} additionalFormData additional formdata
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  _doUpload(isHttps, fileStream, fileLength, fileParamName, remoteFileName, mimeType, boundary, additionalFormData, options) {
    const url = this._prepareRequest(options, isHttps);

    return new Promise((resolve, reject) => {
      const crlf = Buffer.from(`\r\n`);
      const preamble = Buffer.from(
        `--${boundary}${crlf}` +
        `Content-Disposition: form-data; name="${fileParamName}"; filename="${remoteFileName}"${crlf}` +
        `Content-Type: ${mimeType}${crlf}${crlf}`
      );
      const postamble = Buffer.from(`${crlf}--${boundary}--${crlf}`);

      if (additionalFormData.length > 0) {
        options['headers']['Content-Length'] = preamble.length + fileLength + crlf.length + additionalFormData.length;
      } else {
        options['headers']['Content-Length'] = preamble.length + fileLength + postamble.length;
      }

      const req = (isHttps ? https : http).request(options, (res) => {
        const chunks = [];
        res.on("data", (chunk) => {
          chunks.push(Buffer.from(chunk));
        });
        res.on("error", (err) => {
          reject(this._networkError(err));
        });
        res.on("close", () => {
          if (!res.complete) {
            const ex = new Error('The connection was closed before the response was complete');
            ex.code = 'ECONNRESET';
            reject(ex);
          }
        });
        res.on("end", () => {
          const body = Buffer.concat(chunks);
          this._logResponse(res, body);
          resolve({
            statusCode: res.statusCode,
            body: body,
            url: url,
            headers: res.headers
          });
        });
      });

      this._guardRequest(req, options, url, reject);
      this._logRequest(options, url, null, `<multipart/form-data: file "${remoteFileName}" with ${fileLength} bytes>`);

      // i.e. the local file cannot be read
      fileStream.on('error', (err) => {
        req.destroy(err);
      });

      // Write preamble
      req.write(preamble);

      // Pipe file stream
      fileStream.pipe(req, { end: false });

      fileStream.on('end', () => {
        // Write postamble and end request
        if (additionalFormData.length > 0) {
          req.end(crlf + additionalFormData);
        } else {
          req.end(postamble);
        }
      });
    });
  }

  /**
   * Upload File from Stream
   *
   * @param {Stream} fileStream file stream (read)
   * @param {number} fileLength length of file
   * @param {string} fileParamName parameter name of file
   * @param {string} remoteFileName file name in target system
   * @param {string} mimeType mime type of the file i.e. application/octet-stream
   * @param {string} boundary boundary string for multipart upload i.e. --1752596654665
   * @param {Buffer} additionalFormData
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  doUploadHttps = (fileStream, fileLength, fileParamName, remoteFileName, mimeType, boundary, additionalFormData, options) => {
    return this._doUpload(true, fileStream, fileLength, fileParamName, remoteFileName, mimeType, boundary, additionalFormData, options);
  }

  /**
   * Upload File directly from Stream
   *
   * @param {Stream} fileStream file stream (read)
   * @param {number} fileLength length of file
   * @param {string} fileParamName parameter name of file
   * @param {string} remoteFileName file name in target system
   * @param {string} mimeType mime type of the file i.e. application/octet-stream
   * @param {string} boundary boundary string for multipart upload i.e. --1752596654665
   * @param {Buffer} additionalFormData addtional formdata
   * @param {object} options object containing the request information
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  doUploadHttp = (fileStream, fileLength, fileParamName, remoteFileName, mimeType, boundary, additionalFormData, options) => {
    return this._doUpload(false, fileStream, fileLength, fileParamName, remoteFileName, mimeType, boundary, additionalFormData, options);
  }

  /**
   * Do Login - set this._ticket
   *
   * If a ticket has been passed with options.ticket no login is done (with LoginType.APIM_OTCS_TICKET the token of the gateway is still fetched).
   */
  doLogin = async() => {
    try {
      if (!Object.values(LoginType).includes(this._loginType)) {
        throw(new Error('LoginType not supported.'));
      }

      if (this._loginType === LoginType.APIM_OTCS_TICKET) {
        if(this._apimEnabled) {
          this._log('info', 'Create Azure APIM Token clientId and clientSecret.');
          this._apimBearerToken = await this._apimToken(this._apimClientId, this._apimClientSecret);
          this._log('info', 'APIM Bearer Token created.');
        } else {
          throw new Error('Please provide all apim* parameters');
        }
      }

      if (this._ticketProvided) {
        this._log('info', 'Ticket provided - no login.');
      } else if (this._loginType === LoginType.OTCS_TICKET || this._loginType === LoginType.APIM_OTCS_TICKET) {
        this._log('info', 'Create OTCSTicket with username and password.');
        this._ticket = await this._otcsLogin(this._usr, this._pwd);
        this._log('info', 'OTCSTicket created.');
      } else if (this._loginType === LoginType.OTDS_TICKET) {
        this._log('info', 'Create OTDSTicket with username and password.');
        this._ticket = await this._otdsLogin(this._usr, this._pwd);
        this._log('info', 'OTDSTicket created.');
      } else if (this._loginType === LoginType.OTDS_BEARER) {
        this._log('info', 'Create Bearer Token in OTDS with client_id and client_secret.');
        this._ticket = await this._otdsToken(this._usr, this._pwd);
        this._log('info', 'Bearer Token created.');
      } else if (this._loginType === LoginType.OTDS_CLIENT_TICKET) {
        this._log('info', 'Create OTDSTicket in OTDS with client_id and client_secret.');
        this._ticket = await this._otdsToken(this._usr, this._pwd, 'otdsssoticket');
        this._log('info', 'OTDSTicket created.');
      }

      this._log('info', 'XECMLogin successful.');
    } catch (err) {
        const errorMessage = `XECMLogin Error during init: ${err.message}`;
        this._log('error', errorMessage);
        throw this._wrapError(errorMessage, err, true);
    }

  }

  /**
   * Get OTCSTicket
   *
   * @param {string} username credential username
   * @param {string} password credential password
   * @returns {string} OTCSTicket
   */
  _otcsLogin = async(username, password) => {
    let error_message = "";
    let otcsticket = "";
    let apiendpoint = "api/v1/auth";
    if (this._apimEnabled) {
      apiendpoint = "v1/auth";
    }
    try {
      let params = { "username": username, "password": password };
      let post_data = this._getUrlEncodedData(params);
      let reqHeaders = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': Buffer.byteLength(post_data)
      };
      if(this._apimEnabled) {
        reqHeaders['Authorization'] = `Bearer ${this._apimBearerToken}`;
      }
      let options = {
          hostname: this._baseUrlDict['host'],
          port: this._baseUrlDict['port'],
          path: this._baseUrlDict['path'] + apiendpoint,
          method: 'POST',
          headers: reqHeaders
      };

      let res = "";
      if (this._baseUrlDict['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const resObj = JSON.parse(res['body'].toString("utf8"));
        otcsticket = resObj['ticket'];
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      error_message = `Login Error on ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
      this._log('error', error_message);
      throw this._wrapError(error_message, innerErr, true);
    }
    return otcsticket;
  }


  /**
   * Get OTDSTicket
   *
   * @param {string} username credential username
   * @param {string} password credential password
   * @returns {string} OTCSTicket
   */
  _otdsLogin = async(username, password) => {
    let error_message = "";
    let otdsticket = "";
    let apiendpoint = "otdsws/v1/authentication/credentials";
    if (this._apimEnabled) {
      apiendpoint = "v1/authentication/credentials";
    }
    try {
      let params = { "user_name": username, "password": password };
      let post_data = this._getJsonRawData(params);
      let reqHeaders = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json;charset=utf-8',
            'Content-Length': Buffer.byteLength(post_data)
      };
      if(this._apimEnabled) {
        reqHeaders['Authorization'] = `Bearer ${this._apimBearerToken}`;
      }
      let options = {
          hostname: this._baseUrlDict['host'],
          port: this._baseUrlDict['port'],
          path: this._baseUrlDict['path'] + apiendpoint,
          method: 'POST',
          headers: reqHeaders
      };

      let res = "";
      if (this._baseUrlDict['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const resObj = JSON.parse(res['body'].toString("utf8"));
        otdsticket = resObj['ticket'];
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      error_message = `Login Error on ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
      this._log('error', error_message);
      throw this._wrapError(error_message, innerErr, true);
    }
    return otdsticket;
  }

  /**
   * Get Bearer Token from OTDS - or with scope 'otdsssoticket' the OTDSTicket of the oAuth2 client
   *
   * @param {string} clientId client id of the OTDS oAuth2 client
   * @param {string} clientSecret client secret of the OTDS oAuth2 client
   * @param {string} scope optional scope of the token: 'otdsssoticket' returns an OTDSTicket instead of a Bearer Token
   * @returns {string} Bearer Token or OTDSTicket
   */
  _otdsToken = async(clientId, clientSecret, scope = '') => {
    let error_message = "";
    let bearertoken = "";
    let apiendpoint = "otdsws/oauth2/token";
    try {
      let params = { "grant_type": "client_credentials", "requested_token_type": "urn:ietf:params:oauth:token-type:access_token" };
      if (scope) {
        params['scope'] = scope;
      }
      let post_data = this._getUrlEncodedData(params);
      let reqHeaders = {
            'Authorization': 'Basic ' + Buffer.from(clientId + ':' + clientSecret, "utf-8").toString('base64'),
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': Buffer.byteLength(post_data)
      };
      let options = {
          hostname: this._baseUrlDict['host'],
          port: this._baseUrlDict['port'],
          path: this._baseUrlDict['path'] + apiendpoint,
          method: 'POST',
          headers: reqHeaders
      };

      let res = "";
      if (this._baseUrlDict['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const resObj = JSON.parse(res['body'].toString("utf8"));
        bearertoken = resObj['access_token'];
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      error_message = `Login Error on ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
      this._log('error', error_message);
      throw this._wrapError(error_message, innerErr, true);
    }
    return bearertoken;
  }

  /**
   * Get Bearer Token from Azure APIM
   *
   * @param {string} clientId client id of the APIM oAuth2 client
   * @param {string} clientSecret client secret of the APIM oAuth2 client
   * @returns {string} Bearer Token
   */
  _apimToken = async(clientId, clientSecret) => {
    let error_message = "";
    let bearertoken = "";
    let loginPath = this._apimLoginUrl;

    try {
      let urlParts = this._checkUrl(this._apimLoginUrl);
      loginPath = urlParts['path'];
      let params = { "grant_type": this._apimGrantType, "client_id": this._apimClientId, "client_secret": this._apimClientSecret, "scope": this._apimScope };
      let post_data = this._getUrlEncodedData(params);
      let options = {
          hostname: urlParts['host'],
          port: urlParts['port'],
          path: urlParts['path'],
          method: 'POST',
          headers: {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': Buffer.byteLength(post_data)
          }
      };

      let res = "";
      if (urlParts['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const resObj = JSON.parse(res['body'].toString("utf8"));
        bearertoken = resObj['access_token'];
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      error_message = `Login Error on ${loginPath}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
      this._log('error', error_message);
      throw this._wrapError(error_message, innerErr, true);
    }
    return bearertoken;
  }

  /**
   *
   * @param {object} req_header header object
   * @returns {object} return changed header object
   */
  _addAuthHeader = (req_header) => {
    let auth_header = ''
    let auth_ticket = ''
    if (this._loginType === LoginType.OTCS_TICKET) {
      auth_header = 'OTCSTicket';
      auth_ticket = this._ticket;
      if (this._apimEnabled) {
        req_header['Authorization'] = `Bearer ${this._apimBearerToken}`;
      }
    } else if(this._loginType === LoginType.OTDS_TICKET || this._loginType === LoginType.OTDS_CLIENT_TICKET) {
      auth_header = 'OTDSTicket';
      auth_ticket = this._ticket;
      if (this._apimEnabled) {
        req_header['Authorization'] = `Bearer ${this._apimBearerToken}`;
      }
    } else if(this._loginType === LoginType.OTDS_BEARER) {
      auth_header = 'Authorization';
      auth_ticket = 'Bearer ' + this._ticket;
    } else if(this._loginType === LoginType.APIM_OTCS_TICKET) {
      auth_header = 'OTCSTicket';
      auth_ticket = this._ticket;
      if (this._apimEnabled) {
        req_header['Authorization'] = `Bearer ${this._apimBearerToken}`;
      }
    } else {
      throw new Error('LoginType not supported.');
    }

    req_header[auth_header] = auth_ticket;
    return req_header;
  }

  /**
   * Check if an object has at least one entry - an empty object {} is handled like a missing parameter
   *
   * @param {object} obj the object to be checked
   * @returns {boolean} true if the object has entries
   */
  _hasEntries(obj) {
    return !!obj && typeof obj === 'object' && Object.keys(obj).length > 0;
  }

  /**
   * Set the Content-Length header for a request body if it is missing
   *
   * @param {string|Buffer} postData the request body
   * @param {object} options object containing the request information
   */
  _setContentLength(postData, options) {
    if (postData && (typeof postData === 'string' || Buffer.isBuffer(postData)) && options && options['headers']) {
      if (!Object.keys(options['headers']).some(header => header.toLowerCase() === 'content-length')) {
        options['headers']['Content-Length'] = Buffer.byteLength(postData);
      }
    }
  }

  /**
   * Flag the usage of a function whose REST API endpoint is obsolete. The function is kept for older Content Server versions.
   *
   * @param {string} functionName The name of the called function.
   * @param {string} hint What to use instead.
   */
  _obsolete(functionName, hint) {
    const message = `${functionName}() uses an obsolete REST API endpoint. ${hint}`;
    if (typeof process !== 'undefined' && typeof process.emitWarning === 'function') {
      process.emitWarning(message, 'DeprecationWarning');
    } else {
      this._log('warn', message);
    }
  }

  /**
   * Build the Referer header for a call. CS 26.2 and later read it to build the form of the Smart Document Type bot 'createdocument'.
   *
   * @param {object} baseUrl URL parts from _checkUrl(): { protocol, host, port, path }
   * @returns {string} the Referer. I.e. http://content-server/otcs/cs.exe/app
   */
  _refererUrl(baseUrl) {
    let port = '';
    if (!((baseUrl['protocol'] === 'http' && baseUrl['port'] === 80) || (baseUrl['protocol'] === 'https' && baseUrl['port'] === 443))) {
      port = `:${baseUrl['port']}`;
    }
    return `${baseUrl['protocol']}://${baseUrl['host']}${port}${baseUrl['path']}app`;
  }

  /**
   * Check URL to ensure it ends with "/" and return an URL object
   *
   * @param {string} url URL to be checked
   * @returns {object} Object with structure { protocol: "", host: "", port: 0, path: "" }
   */
  _checkUrl(url) {
    let ret_val = { protocol: "", host: "", port: 0, path: "" };
    let checked_url = url.endsWith('/') ? url : url + '/';
    let part_hostname = "";

    if (checked_url.startsWith("http://")) {
      ret_val['protocol'] = "http";
      ret_val['port'] = 80;
      part_hostname = checked_url.substring(7);
    } else if(checked_url.startsWith("https://")) {
      ret_val['protocol'] = "https";
      ret_val['port'] = 443;
      part_hostname = checked_url.substring(8);
    } else {
      throw new Error(`Protocol used in URL is not supported. Must be http or https: ${url}`)
    }

    let parts = part_hostname.split("/");
    if (parts.length < 1 || !parts[0]) {
      throw new Error(`Malformed URL. Hostname not found: ${url}`)
    }

    let hostname = parts[0];
    if (hostname.includes(":")) {
      ret_val['host'] = hostname.substring(0, hostname.indexOf(":"));
      let port = parseInt(hostname.substring(hostname.indexOf(":")+1));
      if (!port) {
        throw new Error(`Malformed Port. It must be a number: ${url}`);
      }
      ret_val['port'] = parseInt(hostname.substring(hostname.indexOf(":")+1));
    } else {
      ret_val['host'] = hostname;
    }

    let path = "/";
    if (parts.length > 1) {
      for(let i=1; i<parts.length; i++) {
        if (parts[i]) {
          path += parts[i] + "/";
        }
      }
    }

    ret_val['path'] = path;

    return ret_val;
  }

  /**
   * Get URL encoded data string for application/x-www-form-urlencoded post
   *
   * @param {object} params object containing URL parameters { 'param': 'val' }
   * @returns {string} URL encoded data string
   */
  _getUrlEncodedData(params) {
    let ret_val = "";
    let cnt = 0;

    for (const [key, value] of Object.entries(params)) {
      if (typeof value === "object") {
        value.forEach(element => {
          if (cnt > 0) {
            ret_val += "&";
          }
          ret_val += `${key}=${encodeURIComponent(element)}`;
          cnt ++;
        });
      } else {
        if (cnt > 0) {
          ret_val += "&";
        }
        ret_val += `${key}=${encodeURIComponent(value)}`;
      }
      cnt++;
    }
    return ret_val;
  }

  /**
   * Get multipart/form-data object
   * 
   * @param {object} params object containing parameters { 'param': 'val' }
   * @param {Array} files list containing files [{ 'param': 'file1', 'filename': 'test.jpg', 'mimetype': 'image/jpeg', 'data': fs.readFileSync(...) }, ...]
   * @returns {object} Form-Data object with structure { 'boundary': '1344552345', 'formdata': Buffer} - print out with obj['formdata'].toString('utf8')
   */
  _getFormData(params, files) {
    let crlf = "\r\n";
    let boundaryKey = new Date().getTime(); //Math.random().toString(16);
    let boundary = `--${boundaryKey}`;
    let startDelimiter = `--${boundary}`;
    let delimiter = `${crlf}--${boundary}`;
    let closeDelimiter = `${delimiter}--`;

    let ret_val = { 'boundary': boundary, 'formdata': '' };
    let cnt = 0;

    let buf = Buffer.from("", "utf8");

    // data = fs.readFileSync("./test.jpg");
    // 'Content-Disposition: form-data; name="fileToUpload"; filename="test.jpg"' + crlf
    // 'Content-Type: image/jpeg' + crlf + crlf
    // application/octet-stream
    // data

    if (files && files.length > 0) {
      for (let i=0; i<files.length; i++) {
        if (files[i]['mimetype']) {
          if (cnt === 0) {
            buf = Buffer.concat([buf, Buffer.from(`${startDelimiter}${crlf}Content-Disposition: form-data; name="${files[i]['param']}"; filename="${files[i]['filename']}"${crlf}Content-Type: ${files[i]['mimetype']}${crlf}${crlf}`, "utf8"), files[i]['data']]);
          } else {
            buf = Buffer.concat([buf, Buffer.from(`${delimiter}${crlf}Content-Disposition: form-data; name="${files[i]['param']}"; filename="${files[i]['filename']}"${crlf}Content-Type: ${files[i]['mimetype']}${crlf}${crlf}`, "utf8"), files[i]['data']]);
          }
        } else {
          if (cnt === 0) {
            buf = Buffer.concat([buf, Buffer.from(`${startDelimiter}${crlf}Content-Disposition: form-data; name="${files[i]['param']}"; filename="${files[i]['filename']}"${crlf}Content-Type: application/octet-stream${crlf}${crlf}`, "utf8"), files[i]['data']]);
          } else {
            buf = Buffer.concat([buf, Buffer.from(`${delimiter}${crlf}Content-Disposition: form-data; name="${files[i]['param']}"; filename="${files[i]['filename']}"${crlf}Content-Type: application/octet-stream${crlf}${crlf}`, "utf8"), files[i]['data']]);
          }
        }
        cnt++;
      }
    }

    for (const [key, value] of Object.entries(params)) {
      if (typeof value === "object") {
        value.forEach(element => {
          if (cnt === 0) {
            buf = Buffer.concat([buf, Buffer.from(`${startDelimiter}${crlf}Content-Disposition: form-data; name="${key}"${crlf}${crlf}${element}`, "utf8")]);
          } else {
            buf = Buffer.concat([buf, Buffer.from(`${delimiter}${crlf}Content-Disposition: form-data; name="${key}"${crlf}${crlf}${element}`, "utf8")]);
          }
          cnt++;
        });
      } else {
        if (cnt === 0) {
          buf = Buffer.concat([buf, Buffer.from(`${startDelimiter}${crlf}Content-Disposition: form-data; name="${key}"${crlf}${crlf}${value}`, "utf8")]);
        } else {
          buf = Buffer.concat([buf, Buffer.from(`${delimiter}${crlf}Content-Disposition: form-data; name="${key}"${crlf}${crlf}${value}`, "utf8")]);
        }
      }
      cnt++;
    }

    if (cnt > 0) {
      buf = Buffer.concat([buf, Buffer.from(closeDelimiter, "utf8")]);
      ret_val['formdata'] = buf;
    }

    return ret_val;
  }

  /**
   * Get JSON data string for application/json post
   *
   * @param {object} params object containing raw data
   * @returns {string} JSON data string
   */
  _getJsonRawData(params) {
    return JSON.stringify(params);
  }

  /**
   * Ping Content Server API with GET method.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @returns {object} Result of API call. I.e. {'rest_api': [{'build': 2, 'href': 'api/v1', 'version': 1}]}
   */
  ping = async(baseUrlCS) => {
    let error_message = "";
    let retval = {};
    let apiendpoint = "api/v1/ping";
    if (this._apimEnabled) {
      apiendpoint = "v1/ping";
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let reqHeaders = {
            'User-Agent': this._userAgent
      };
      if (this._apimEnabled) {
        reqHeaders['Authorization'] = `Bearer ${this._apimBearerToken}`;
      }

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'GET',
          headers: reqHeaders
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        retval = JSON.parse(res['body'].toString("utf8"));
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      error_message = `Error in ping() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
      this._log('error', error_message);
      throw this._wrapError(error_message, innerErr);
    }
    return retval;
  }

  /**
   * Get Node Information - optionally include property filter, load category information, load permissions, load classifications.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @param {Array} filterProperties The List to fetch only certain properties. I.e. ['id', 'name'] or ['id', 'name', 'type', 'type_name', 'name_multilingual', 'description_multilingual'] or [] for all properties
   * @param {boolean} loadCategories Optionally load categories of node.
   * @param {boolean} loadPermissions Optionally load permissions of node.
   * @param {boolean} loadClassifications Optionally load classifications of node.
   * @returns {object} node information with structure: { 'properties': {}, 'categories': [], 'permissions': [], 'classifications': []}
   */
  node_get = async(baseUrlCS, nodeId, filterProperties, loadCategories, loadPermissions, loadClassifications) => {
    if (this._isDebug()) {
      this._log('debug', `node_get() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, filterProperties=${filterProperties}, loadCategories=${loadCategories}, loadPermissions=${loadPermissions}, loadClassifications=${loadClassifications}`);
    }

    let retval = { 'properties': {}, 'categories': [], 'permissions': { 'owner': {}, 'group': {}, 'public': {}, 'custom': [] }, 'classifications': []};
    let apiendpoint = `api/v2/nodes/${nodeId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {};
      if (filterProperties && filterProperties.length > 0) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'properties{' + filterProperties.join(',') + '}';
        params['fields'].push(param);
      }

      if (loadCategories) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'categories';
        params['fields'].push(param);
      }

      if (loadPermissions) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'permissions';
        params['fields'].push(param);

        if (!params.hasOwnProperty('expand')) {
          params['expand'] = [];
        }
        params['expand'].push('permissions{right_id}');
      }

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const item = jres['results'];
          if(item['data'] && item['data']['properties']) {
            retval['properties'] = item['data']['properties'];

            if (loadCategories) {
              retval['categories'] = item['data']['categories'];
            }

            if (loadPermissions && item['data']['permissions'] && item['data']['permissions'].length > 0) {
              for(let i=0; i<item['data']['permissions'].length; i++) {
                const perms = item['data']['permissions'][i];
                if (perms['type'] === 'owner') {
                  retval['permissions']['owner'] = perms;
                } else if(perms['type'] === 'group') {
                  retval['permissions']['group'] = perms;
                } else if(perms['type'] === 'public') {
                  retval['permissions']['public'] = perms;
                } else if(perms['type'] === 'custom') {
                  retval['permissions']['custom'].push(perms);
                } else {
                  throw new Error(`Error in node_get() - permission type ${perms['type']} is not supported.`);
                }
              }
            }

            if (loadClassifications) {
              try {
                retval['classifications'] = await this.node_classifications_get(baseUrlCS, nodeId, ['data']);
              } catch(itemError) {
                let error_message = `Error in node_get() while getting classifications -> ${itemError}`;
                this._log('error', error_message);
              }
            }
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Create a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The parent id of container in which the node is created.
   * @param {number} typeId The type id of the new node. I.e. 0 for a folder
   * @param {string} nodeName The name of the new node.
   * @param {string} nodeDescription The description of the new node.
   * @param {object} multiNames The names in different languages of the new node. I.e. { 'en': 'name en', 'de': 'name de' }
   * @param {object} multiDescriptions The descriptions in different languages of the new node. I.e. { 'en': 'desc en', 'de': 'desc de' }
   * @returns {number} the new node id of the uploaded document
   */
  node_create = async(baseUrlCS, parentId, typeId, nodeName, nodeDescription, multiNames, multiDescriptions) => {
    if (this._isDebug()) {
      this._log('debug', `node_create() start: baseUrlCS=${baseUrlCS}, parentId=${parentId}, typeId=${typeId}, nodeName=${nodeName}, nodeDescription=${nodeDescription}, multiNames=${JSON.stringify(multiNames)}, multiDescriptions=${JSON.stringify(multiDescriptions)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/nodes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'type': typeId, 'parent_id': parentId, 'name': nodeName};

      if (nodeDescription) {
        data['description'] = nodeDescription;
      }
      if (this._hasEntries(multiNames)) {
        data['name_multilingual'] = multiNames;
      }
      if (this._hasEntries(multiDescriptions)) {
        data['description_multilingual'] = multiDescriptions;
      }

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          const item = jres['results']['data'];
          if(item['properties']) {
            retval = item['properties']['id'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_create() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_create() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Generic update of a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The node which is updated.
   * @param {number} newParentId Optional: if set then the node is moved to this new target.
   * @param {string} newName Optional: if set then the name of the node is renamed.
   * @param {string} newDescription Optional: if set then the description of the node is changed.
   * @param {object} newMultiNames Optional: if set then the names in different languages of the node are renamed. I.e. { 'en': 'name en', 'de': 'name de' }
   * @param {object} newMultiDescriptions Optional: if set then the descriptions in different languages of the node are changed. I.e. { 'en': 'desc en', 'de': 'desc de' }
   * @param {object} newCategoriesWhenMoved Optional: if set then the categories of the node are changed when the node is moved to a new location. I.e. {"6228_2":"hello"} or {"inheritance":0} (selecting ORIGINAL categories inheritance when moved) or {"inheritance":1, "6228_2":"hello"} (selecting DESTINATION categories inheritance and applying a custom value to 6228_2 when moved) or {"inheritance":2, "9830_1":{}, "6228_1":{}} (selecting MERGED categories inheritance and applying default values to 9830_1 and 6228_1)
   * @returns {number} the node id of the updated node
   */
  node_update = async(baseUrlCS, nodeId, newParentId, newName, newDescription, newMultiNames, newMultiDescriptions, newCategoriesWhenMoved) => {
    if (this._isDebug()) {
      this._log('debug', `node_update() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newParentId=${newParentId}, newName=${newName}, newDescription=${newDescription}, newMultiNames=${JSON.stringify(newMultiNames)}, newMultiDescriptions=${JSON.stringify(newMultiDescriptions)}, newCategoriesWhenMoved=${JSON.stringify(newCategoriesWhenMoved)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/nodes/${nodeId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {};

      if (newParentId && newParentId > 0) {
        data['parent_id'] = newParentId;
      }

      if (newName) {
        data['name'] = newName;
      }

      if (newDescription) {
        data['description'] = newDescription;
      }

      if (this._hasEntries(newMultiNames)) {
        data['name_multilingual'] = newMultiNames;
      }

      if (this._hasEntries(newMultiDescriptions)) {
        data['description_multilingual'] = newMultiDescriptions;
      }

      if (this._hasEntries(newCategoriesWhenMoved)) {
        if (!newParentId || newParentId <= 0) {
          throw new Error(`Error in node_update(): provide a new parent_id (${newParentId}) when applying categories.`);
        }
        data['roles'] = { 'categories': newCategoriesWhenMoved };
      }


      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          const item = jres['results']['data'];
          if(item['properties']) {
            retval = item['properties']['id'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_update() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_update() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Update the names and descriptions of a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The node which is updated.
   * @param {string} newName Optional: if set then the name of the node is renamed.
   * @param {string} newDescription Optional: if set then the description of the node is changed.
   * @param {object} newMultiNames Optional: if set then the names in different languages of the node are renamed. I.e. { 'en': 'name en', 'de': 'name de' }
   * @param {object} newMultiDescriptions Optional: if set then the descriptions in different languages of the node are changed. I.e. { 'en': 'desc en', 'de': 'desc de' }
   * @returns {number} the node id of the updated node
   */
  node_update_name = async(baseUrlCS, nodeId, newName, newDescription, newMultiNames, newMultiDescriptions) => {
    if (this._isDebug()) {
      this._log('debug', `node_update_name() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newName=${newName}, newDescription=${newDescription}, newMultiNames=${JSON.stringify(newMultiNames)}, newMultiDescriptions=${JSON.stringify(newMultiDescriptions)}`);
    }

    let retval = this.node_update(baseUrlCS, nodeId, 0, newName, newDescription, newMultiNames, newMultiDescriptions, null);

    if (this._isDebug()) {
      this._log('debug', `node_update_name() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Move a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The node which is updated.
   * @param {number} newParentId Optional: if set then the node is moved to this new target.
   * @returns {number} the node id of the updated node
   */
  node_move = async(baseUrlCS, nodeId, newParentId) => {
    if (this._isDebug()) {
      this._log('debug', `node_move() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newParentId=${newParentId}`)
    }

    let retval = this.node_update(baseUrlCS, nodeId, newParentId, null, null, null, null, null);

    if (this._isDebug()) {
      this._log('debug', `node_move() finished: ${retval}`)
    }
    return retval;
  }

  /**
   * Move a Node and apply a Category.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The node which is updated.
   * @param {number} newParentId Optional: if set then the node is moved to this new target.
   * @returns {number} the node id of the updated node
   */

  node_move_and_apply_category = async(baseUrlCS, nodeId, newParentId, newCategoriesWhenMoved) => {
    if (this._isDebug()) {
      this._log('debug', `node_move_and_apply_category() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newParentId=${newParentId}, newCategoriesWhenMoved=${JSON.stringify(newCategoriesWhenMoved)}`);
    }

    let retval = this.node_update(baseUrlCS, nodeId, newParentId, null, null, null, null, newCategoriesWhenMoved);

    if (this._isDebug()) {
      this._log('debug', `node_move_and_apply_category() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Delete a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The node id to be deleted.
   * @returns {object} the result of the deleted node
   */
  node_delete = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `node_delete() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Download Node Content into a Local File.
   * 
   * @param {string} baseUrlCS  The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @param {string} nodeVersion Optionally the version of the node
   * @param {string} localFoler The local path to store the file.
   * @param {string} localFileName The file name of the document.
   * @returns {object} result of download with structure {'message', 'location'}
   */
  node_download_file = async(baseUrlCS, nodeId, nodeVersion, localFoler, localFileName) => {
    if (this._isDebug()) {
      this._log('debug', `node_download_file() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, nodeVersion=${nodeVersion}, localFoler=${localFoler}, localFileName=${localFileName}`);
    }

    let retval = { 'message': 'ok', 'location': ''};
    let apiendpoint = `api/v2/nodes/${nodeId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}`;
    }
    if (nodeVersion) {
      apiendpoint += `/versions/${nodeVersion}`;
    }
    apiendpoint += `/content`;

    let target = '';
    let fileStream = null;
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'GET',
          headers: req_headers
      };

      target = path.join(localFoler, localFileName);
      fileStream = fs.createWriteStream(target);

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doDownloadHttps(fileStream, options);
      } else {
        res = await this.doDownloadHttp(fileStream, options);
      }
      if (res['statusCode'] === 200) {
        // fs.writeFileSync(path.join(localFoler, localFileName), res['body']);
        //retval['file_size'] = res['body'].length;
        retval['location'] = path.join(localFoler, localFileName);
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      // a failed download leaves no empty or partial file behind
      if (fileStream) {
        await this._removePartialFile(fileStream, target);
      }
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_download_file() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_download_file() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Download Node Content as Byte Array.
   * 
   * @param {string} baseUrlCS  The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @param {string} nodeVersion Optionally the version of the node
   * @returns {object} result of download with structure {'message', 'file_size', 'base64' }
   */
  node_download_bytes = async(baseUrlCS, nodeId, nodeVersion) => {
    if (this._isDebug()) {
      this._log('debug', `node_download_bytes() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, nodeVersion=${nodeVersion}`);
    }

    let retval = { 'message': 'ok', 'file_size': 0, 'base64': ''};
    let apiendpoint = `api/v2/nodes/${nodeId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}`;
    }
    if (nodeVersion) {
      apiendpoint += `/versions/${nodeVersion}`;
    }
    apiendpoint += `/content`;

    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'GET',
          headers: req_headers
      };

      let chunks = [];

      const contentStream = new Writable({
        write(chunk, encoding, callback) {
          chunks.push(chunk);
          callback();
        }
      });

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doDownloadHttps(contentStream, options);
      } else {
        res = await this.doDownloadHttp(contentStream, options);
      }

      let buf = Buffer.concat(chunks);

      /*
      if (baseUrl['protocol'] === "https") {
        res = await this.doDownloadHttps(fs.createWriteStream(path.join(localFoler, localFileName)), options);
      } else {
        res = await this.doDownloadHttp(fs.createWriteStream(path.join(localFoler, localFileName)), options);
      }
      */

      if (res['statusCode'] === 200) {
        retval['file_size'] = buf.length;
        retval['base64'] = buf.toString('base64');
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_download_bytes() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_download_bytes() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Upload Document into Content Server from a Local File.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The parent id of container to which the document is uploaded.
   * @param {string} localFolder The local path to store the file.
   * @param {string} localFileName The local file name of the document.
   * @param {string} remoteFileName The remote file name of the document.
   * @param {object} categories Optional categories of the document. I.e. { "30724_2": "2023-03-20" }
   * @returns {number} the new node id of the uploaded document
   */
  node_upload_file = async(baseUrlCS, parentId, localFolder, localFileName, remoteFileName, categories) => {
    if (this._isDebug()) {
      this._log('debug', `node_upload_file() start: baseUrlCS=${baseUrlCS}, parentId=${parentId}, localFolder=${localFolder}, localFileName=${localFileName}, remoteFileName=${remoteFileName}, categories=${JSON.stringify(categories)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/nodes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes`;
    }
    try {
      let filePath = path.join(localFolder, localFileName);
      let contentLength = fs.statSync(filePath).size;
      let contentStream = fs.createReadStream(filePath);

      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'type': 144, 'parent_id': parentId, 'name': remoteFileName};
      if (this._hasEntries(categories)) {
        data['roles'] = { 'categories': categories };
      }

      let params = { 'body': JSON.stringify(data) };

      //let files = [{ 'param': 'file', 'filename': remoteFileName, 'mimetype': 'application/octet-stream', 'data': fs.readFileSync(path.join(localFolder, localFileName)) }];
      let files = [];

      let post_data = this._getFormData(params, files);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary']
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        // res = await this.doCallHttps(post_data['formdata'], options);
        res = await this.doUploadHttps(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      } else {
        // res = await this.doCallHttp(post_data['formdata'], options);
        res = await this.doUploadHttp(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          const item = jres['results']['data'];
          if(item['properties']) {
            retval = item['properties']['id'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_upload_file() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_upload_file() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Upload Document into Content Server as Byte Array.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The parent id of container to which the document is uploaded.
   * @param {Buffer} contentBuffer The bytearray containing the file's content.
   * @param {string} remoteFileName The remote file name of the document.
   * @param {object} categories Optional categories of the document. I.e. { "30724_2": "2023-03-20" }
   * @returns {number} the new node id of the uploaded document
   */
  node_upload_bytes = async(baseUrlCS, parentId, contentBuffer, remoteFileName, categories) => {
    if (this._isDebug()) {
      this._log('debug', `node_upload_bytes() start: baseUrlCS=${baseUrlCS}, parentId=${parentId}, contentBuffer=${contentBuffer}, remoteFileName=${remoteFileName}, categories=${JSON.stringify(categories)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/nodes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes`;
    }
    try {
      let contentStream = Readable.from(contentBuffer);
      let contentLength = contentBuffer.length;

      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'type': 144, 'parent_id': parentId, 'name': remoteFileName};
      if (this._hasEntries(categories)) {
        data['roles'] = { 'categories': categories };
      }

      let params = { 'body': JSON.stringify(data) };

      //let files = [{ 'param': 'file', 'filename': remoteFileName, 'mimetype': 'application/octet-stream', 'data': contentBuffer }];
      let files = [];

      let post_data = this._getFormData(params, files);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'],
            'Content-Length': post_data['formdata'].length
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        // res = await this.doCallHttps(post_data['formdata'], options);
        res = await this.doUploadHttps(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      } else {
        // res = await this.doCallHttp(post_data['formdata'], options);
        res = await this.doUploadHttp(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          const item = jres['results']['data'];
          if(item['properties']) {
            retval = item['properties']['id'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_upload_bytes() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_upload_bytes() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Apply Category to a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The node id to which the category is applied.
   * @param {object} category The category values. I.e. {"category_id":9830} (apply category and use default values) or {"category_id":9830,"9830_2":"new value"} (apply category and set a value) or {"category_id":9830,"9830_3_2_4":["","","new value"]} (apply category and set values in a set of a text field)
   * @returns {number} the node id of the changed node
   */
  node_category_add = async(baseUrlCS, nodeId, category) => {
    if (this._isDebug()) {
      this._log('debug', `node_category_add() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, category=${JSON.stringify(category)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/nodes/${nodeId}/categories`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/categories`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'body': JSON.stringify(category) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_category_add() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_category_add() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Update Category values of a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The node id to which the category is applied.
   * @param {number} categoryId  The category id to which the values are applied.
   * @param {object} category The category values. I.e. {"category_id":9830} (apply category and use default values) or {"category_id":9830,"9830_2":"new value"} (apply category and set a value) or {"category_id":9830,"9830_3_2_4":["","","new value"]} (apply category and set values in a set of a text field)
   * @returns {number} the node id of the changed node
   */
  node_category_update = async(baseUrlCS, nodeId, categoryId, category) => {
    if (this._isDebug()) {
      this._log('debug', `node_category_update() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, categoryId=${categoryId}, category=${JSON.stringify(category)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/nodes/${nodeId}/categories/${categoryId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/categories/${categoryId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let params = { 'body': JSON.stringify(category) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_category_update() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_category_update() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Delete a Category from a Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The node id to which the category is applied.
   * @param {number} categoryId The category id which is removed from the node.
   * @returns {number} the node id of the changed node
   */
  node_category_delete = async(baseUrlCS, nodeId, categoryId) => {
    if (this._isDebug()) {
      this._log('debug', `node_category_delete() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, categoryId=${categoryId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/categories/${categoryId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/categories/${categoryId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_category_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_category_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Classifications of Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @param {Array} filterFields The List to fetch only certain properties. I.e. ['data']
   * @returns {Array} list of classifications
   */
  node_classifications_get = async(baseUrlCS, nodeId, filterFields) => {
    if (this._isDebug()) {
      this._log('debug', `node_classifications_get() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, filterFields=${filterFields}`);
    }

    let retval = [];
    let apiendpoint = `api/v1/nodes/${nodeId}/classifications`;
    if (this._apimEnabled) {
      apiendpoint = `v1/nodes/${nodeId}/classifications`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {};
      if (filterFields && filterFields.length > 0) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        for(let i=0; i<filterFields.length; i++) {
          params['fields'].push(filterFields[i]);
        }
      }

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString('utf8'));

        if (jres && jres.hasOwnProperty('data')) {
          let classList = jres['data'];
          if(classList && classList.length > 0) {
            for(let i=0; i<classList.length; i++) {
              let item = classList[i];
              if (item.hasOwnProperty('cell_metadata')) {
                delete item['cell_metadata'];
              }
              retval.push(item);
            }
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_classifications_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_classifications_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Apply (Update/Delete) Classifications to Node.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @param {boolean} applyToSubitems If set, apply the classifications to all sub-items.
   * @param {Array} classificationIds The List of classifications to be added to the node. I.e. [120571,120570]
   * @returns {number} the node id of the changed node
   */
  node_classifications_apply = async(baseUrlCS, nodeId, applyToSubitems, classificationIds) => {
    if (this._isDebug()) {
      this._log('debug', `node_classifications_apply() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, applyToSubitems=${applyToSubitems}, classificationIds=${JSON.stringify(classificationIds)}`);
    }

    let retval = -1;
    let apiendpoint = `api/v1/nodes/${nodeId}/classifications`;
    if (this._apimEnabled) {
      apiendpoint = `v1/nodes/${nodeId}/classifications`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = { 'apply_to_sub_items': applyToSubitems, 'class_id': classificationIds}
      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        retval = nodeId;
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_classifications_apply() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_classifications_apply() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Get Details of serveral Nodes. Maximum of 250 Node IDs supported.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {Array} nodeIds The List of Nodes to get the details
   * @returns {object} node information with structure: { '<nodeid1>': {}, '<nodeid2>': {}}
   */
  nodes_get_details = async(baseUrlCS, nodeIds) => {
    if (this._isDebug()) {
      this._log('debug', `nodes_get_details() start: baseUrlCS=${baseUrlCS}, nodeIds=${nodeIds}`);
    }

    let retval = { };
    let apiendpoint = `api/v2/nodes/list`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/list`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = { 'ids': nodeIds };
      let params = { 'body' : JSON.stringify(data) };

      let post_data = this._getFormData(params, []);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'],
            'Content-Length': post_data['formdata'].length
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data['formdata'], options);
      } else {
        res = await this.doCallHttp(post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const nodes = jres['results'];

          for (let i=0; i<nodes.length; i++) {
            let node = nodes[i];
            if(node['data'] && node['data']['properties']) {

              let nodeId = node['data']['properties']['id'];
              if (nodeId && nodeId > 0) {
                retval[nodeId] = node['data'];
              }
            }
          }
        }

      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in nodes_get_details() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `nodes_get_details() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Sub Nodes - optionally include property filter, load category information, load permissions, load classifications.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @param {Array} filterProperties The List to fetch only certain properties. I.e. ['id', 'name'] or ['id', 'name', 'type', 'type_name', 'name_multilingual', 'description_multilingual'] or [] for all properties
   * @param {boolean} loadCategories Optionally load categories of node.
   * @param {boolean} loadPermissions Optionally load permissions of node.
   * @param {boolean} loadClassifications Optionally load classifications of node.
   * @param {number} page The page number to fetch in the results
   * @param {number} limit Optional: the number of sub nodes per page. Not set: 200 - or 20 when categories or permissions are loaded and 10 when classifications are loaded. Content Server limits the page size itself (i.e. to 100): the result tells the page size the server used.
   * @param {string} sort Optional: the sort order. I.e. 'asc_name', 'desc_name', 'asc_modify_date', 'desc_modify_date'
   * @param {string} whereName Optional: only sub nodes whose name contains this text
   * @param {number|Array} whereType Optional: only sub nodes of this type or these types. I.e. 0 (folder), 144 (document) or [0, 144]
   * @returns {object} list of sub nodes with structure: { 'results': [{ 'properties': {}, 'categories': [], 'permissions': [], 'classifications': []}], 'page_total': 0, 'total_count': 0, 'page': 1, 'limit': 200 }
   */
  subnodes_get = async(baseUrlCS, nodeId, filterProperties, loadCategories, loadPermissions, loadClassifications, page, limit, sort, whereName, whereType) => {
    if (this._isDebug()) {
      this._log('debug', `subnodes_get() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, filterProperties=${filterProperties}, loadCategories=${loadCategories}, loadPermissions=${loadPermissions}, loadClassifications=${loadClassifications}, page=${page}, limit=${limit}, sort=${sort}, whereName=${whereName}, whereType=${whereType}`);
    }

    let retval = { 'results': [], 'page_total': 0, 'total_count': 0, 'page': 1, 'limit': 0 };
    let apiendpoint = `api/v2/nodes/${nodeId}/nodes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/nodes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let pageSize = 200;
      let params = {};
      if (filterProperties && filterProperties.length > 0) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'properties{' + filterProperties.join(',') + '}';
        params['fields'].push(param);
      }

      if (loadCategories) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'categories';
        params['fields'].push(param);
        pageSize = 20;
      }

      if (loadPermissions) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'permissions';
        params['fields'].push(param);

        if (!params.hasOwnProperty('expand')) {
          params['expand'] = [];
        }
        params['expand'].push('permissions{right_id}');
        pageSize = 20;
      }

      if (loadClassifications) {
        pageSize = 10;
      }

      // an own page size replaces the automatic one
      if (limit && limit > 0) {
        pageSize = limit;
      }

      params['limit'] = pageSize;
      if (page && page > 0) {
        params['page'] = page;
      }
      if (sort) {
        params['sort'] = sort;
      }
      if (whereName) {
        params['where_name'] = whereName;
      }
      if (whereType !== undefined && whereType !== null && whereType !== '') {
        params['where_type'] = Array.isArray(whereType) ? whereType : [whereType];
      }

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const items = jres['results'];
          for (let i=0; i<items.length; i++) {
            let item = items[i];
            if(item['data'] && item['data']['properties']) {
              let line = {'properties': item["data"]["properties"], 'categories': [], 'permissions': { 'owner': {}, 'group': {}, 'public': {}, 'custom': [] }, 'classifications': []};

              if (loadCategories) {
                line['categories'] = item['data']['categories'];
              }

              if (loadPermissions && item['data']['permissions'] && item['data']['permissions'].length > 0) {
                for(let i=0; i<item['data']['permissions'].length; i++) {
                  const perms = item['data']['permissions'][i];
                  if (perms['type'] === 'owner') {
                    line['permissions']['owner'] = perms;
                  } else if(perms['type'] === 'group') {
                    line['permissions']['group'] = perms;
                  } else if(perms['type'] === 'public') {
                    line['permissions']['public'] = perms;
                  } else if(perms['type'] === 'custom') {
                    line['permissions']['custom'].push(perms);
                  } else {
                    throw new Error(`Error in subnodes_get() - permission type ${perms['type']} is not supported.`);
                  }
                }
              }

              if (loadClassifications) {
                try {
                  line['classifications'] = await this.node_classifications_get(baseUrlCS, item["data"]["properties"]["id"], ['data']);
                } catch(itemError) {
                  let error_message = `Error in subnodes_get() while getting classifications -> ${item["data"]["properties"]} -> ${itemError}`;
                  this._log('error', error_message);
                }
              }

              retval['results'].push(line);

            }
          }
        }

        const paging = (jres && jres['collection'] && jres['collection']['paging']) ? jres['collection']['paging'] : {};
        if (paging['page_total']) {
            retval['page_total'] = paging['page_total'];
        }
        retval['total_count'] = (paging['total_count'] !== undefined && paging['total_count'] !== null) ? paging['total_count'] : retval['results'].length;
        retval['page'] = paging['page'] || ((page && page > 0) ? page : 1);
        retval['limit'] = paging['limit'] || pageSize;
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in subnodes_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `subnodes_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  // subnodes_filter
  /**
   * Filter for specific Sub Nodes. Max 200 entries are returned.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Parent Node ID to load the Sub Nodes
   * @param {string} filterName Filter result on the provided name: I.e. "OTHCM_WS_Employee_Categories"
   * @param {boolean} filterContainerOnly Apply filter only on Containers (i.e. Folders).
   * @param {boolean} exactMatch The name is matched fully -> filter out partial matches.
   * @returns {Array} list of sub nodes with structure: [{ 'properties': {'id', 'name'}}]
   */
  subnodes_filter = async(baseUrlCS, nodeId, filterName, filterContainerOnly, exactMatch) => {
    if (this._isDebug()) {
      this._log('debug', `subnodes_filter() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, filterName=${filterName}, filterContainerOnly=${filterContainerOnly}, exactMatch=${exactMatch}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/nodes/${nodeId}/nodes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/nodes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'limit': 200, 'fields': ['properties{id,name}'], 'where_name': filterName };
      if (filterContainerOnly) {
        params['where_type'] = -1;
      }

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const items = jres['results'];
          for (let i=0; i<items.length; i++) {
            let item = items[i];
            if(item['data'] && item['data']['properties']) {
              if (exactMatch && item["data"]["properties"]['name'] === filterName) {
                let line = {'properties': item["data"]["properties"]};
                retval.push(line);
              } else if (!exactMatch) {
                let line = {'properties': item["data"]["properties"]};
                retval.push(line);
              }
            }
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in subnodes_filter() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `subnodes_filter() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Category Definition of a Category.
   * 
   * @param {string} baseUrlCS 
   * @param {number} nodeId 
   * @returns {object} category definition of category with structure: { 'properties': {'id', 'name', 'type', 'type_name'}, 'forms': []}
   */
  category_definition_get = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `category_definition_get() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = { 'properties': {}, 'forms': []};
    let apiendpoint = `api/v2/nodes/${nodeId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let filterProperties = ['id', 'name', 'type', 'type_name'];

      let params = { };

      if (filterProperties && filterProperties.length > 0) {
        if (!params.hasOwnProperty('fields')) {
          params['fields'] = [];
        }
        let param = 'properties{' + filterProperties.join(',') + '}';
        params['fields'].push(param);
      }


      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const item = jres['results'];
          if(item['data'] && item['data']['properties']) {
            retval['properties'] = item['data']['properties'];
            if (item["data"]["properties"]['type'] && item["data"]["properties"]['type'] === 131) {
              retval['forms'] = await this.specific_get(baseUrlCS, nodeId);
            } else {
              throw new Error(`node_id ${nodeId} was expected to be a Category, but it is a ${item["data"]["properties"]['type_name']}`);
            }
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in category_definition_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `category_definition_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Specific information of Node. I.e. category definition of a category node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @returns {Array} specific information of node
   */
  specific_get = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `specific_get() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = [];
    let apiendpoint = `api/v1/forms/nodes/properties/specific`;
    if (this._apimEnabled) {
      apiendpoint = `v1/forms/nodes/properties/specific`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'id': nodeId };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('forms')) {
          const items = jres['forms'];
          for (let i=0; i<items.length; i++) {
            const item = items[i];
            let line = {'fields': {}, 'data': {}};
            if (item['schema']) {
              line['fields'] = item["schema"];
            }
            if (item['data']) {
              line['data'] = item["data"];
            }
            retval.push(line);
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in specific_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `specific_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Category mappings of the attributes with id and name as a dict object
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to get the information
   * @returns {object} dictionaries to map the ids and names of a category attributes with the structure: { 'main_name': '', 'main_id': 0, 'map_names': {}, 'map_ids': {}}
   */
  category_get_mappings = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `category_get_mappings() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = { 'main_name': '', 'main_id': 0, 'map_names': {}, 'map_ids': {}};

    let res = await this.category_definition_get(baseUrlCS, nodeId);

    let categoryName = res['properties']['name'];
    let categoryId = res['properties']['id'];

    retval['main_name'] = categoryName;
    retval['main_id'] = categoryId;

    if (res['forms'] && res['forms'].length > 0) {
      for(let i=0; i<res['forms'].length; i++) {
        let f = res['forms'][i];
        if (f && f['fields'] && f['fields']['properties']) {
          let props = f['fields']['properties'];

          for (let prop in props) {
            if (props[prop]['title']) {
              let fieldId = `${prop}`;
              let fieldName = props[prop]['title'];
              retval['map_names'][fieldName] = fieldId;
              retval['map_ids'][fieldId] = fieldName;

              if (props[prop]['items'] && props[prop]['items']['properties']) {
                let subprops = props[prop]['items']['properties'];

                for (let subprop in subprops) {
                  if (subprops[subprop]['title']) {
                    let subFieldId = `${subprop}`;
                    let subFieldName = subprops[subprop]['title'];
                    retval['map_names'][`${fieldName}:${subFieldName}`] = subFieldId;
                    retval['map_ids'][subFieldId] = `${fieldName}:${subFieldName}`;
                  }
                }
              }
            }
          }
        }
      }
    }

    if (this._isDebug()) {
      this._log('debug', `category_get_mappings() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  // volumes_get
  /**
   * Get Volumes of Content Server
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @returns {Array} all available volumes of Content Server
   */
  volumes_get = async(baseUrlCS) => {
    if (this._isDebug()) {
      this._log('debug', `volumes_get() start: baseUrlCS=${baseUrlCS}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/volumes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/volumes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {'fields': ['properties{id,name}']};

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = [];
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const items = jres['results'];
          for (let i=0; i<items.length; i++) {
            const item = items[i];
            if (item['data'] && item["data"]["properties"]) {
              let line = {'properties': item["data"]["properties"]};
              retval.push(line);
            }
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in volumes_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `volumes_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get ID and Name of a Node by Path Information
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} csPath The path of the node. I.e. Content Server Categories:SuccessFactors:OTHCM_WS_Employee_Categories:Personal Information
   * @returns {object} ID and Name of the last node of the given path
   */
  path_to_id = async(baseUrlCS, csPath) => {
    if (this._isDebug()) {
      this._log('debug', `path_to_id() start: baseUrlCS=${baseUrlCS}, csPath=${csPath}`);
    }

    let retval = { };

    if (csPath) {
      let volName = '';
      let volId = 0;
      let pathLst = csPath.split(':');
      if (pathLst.length > 0){
        volName = pathLst[0];
      }

      if (volName) {
        if (!this._volumesHash || !this._volumesHash.hasOwnProperty(baseUrlCS)) {
          let res = await this.volumes_get(baseUrlCS);
          this._volumesHash[baseUrlCS] = {};

          for (let i=0; i<res.length; i++) {
            let item = res[i];
            if (item['properties']) {
              let line = item['properties'];
              this._volumesHash[baseUrlCS][line["name"]] = line["id"];
              this._volumesHash[baseUrlCS][line["id"]] = line["name"];
            }
          }
        }

        if (this._volumesHash.hasOwnProperty(baseUrlCS) && this._volumesHash[baseUrlCS].hasOwnProperty(volName)) {
          volId = this._volumesHash[baseUrlCS][volName];
        }
      }

      if (volId > 0) {
        if (pathLst.length > 1) {
          let cnt = 1;
          let parentNode = volId;
          for(let i=1; i<pathLst.length; i++) {
            let pathItem = pathLst[i];
            cnt ++;

            if (cnt < pathLst.length) {
              // container
              let itemRes = await this.subnodes_filter(baseUrlCS, parentNode, pathItem, true, true);
              if (itemRes && itemRes.length > 0 && itemRes[0]['properties']) {
                parentNode = itemRes[0]['properties']['id'];
              } else {
                throw new Error(`Error in path_to_id() -> ${pathItem} not found in path.`);
              }
            } else {
              // last item -> might be no container
              let itemRes = await this.subnodes_filter(baseUrlCS, parentNode, pathItem, false, true);
              if (itemRes && itemRes.length > 0 && itemRes[0]['properties']) {
                parentNode = itemRes[0]['properties']['id'];
                retval = {'id': itemRes[0]['properties']['id'], 'name': itemRes[0]['properties']['name']};
              } else {
                throw new Error(`Error in path_to_id() -> last item ${pathItem} not found in path.`);
              }
            }
          }
        }
      } else {
        throw new Error(`Error in path_to_id() -> ${volName} not found in volumes.`);
      }

    } else {
      throw new Error(`Error in path_to_id() -> please provide a valid path with the format: i.e. "Content Server Categories:SuccessFactors:OTHCM_WS_Employee_Categories:Personal Information"`);
    }

    if (this._isDebug()) {
      this._log('debug', `path_to_id() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Information on a Group Member
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} groupId The Group ID.
   * @returns {object} Details of the Member Group
   */
  member_get = async(baseUrlCS, groupId) => {
    if (this._isDebug()) {
      this._log('debug', `member_get() start: baseUrlCS=${baseUrlCS}, groupId=${groupId}`);
    }

    let retval = {};
    let apiendpoint = `api/v1/members/${groupId}`;
    if (this._apimEnabled) {
      apiendpoint = `v1/members/${groupId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'expand': 'member' };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = [];
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('data')) {
          retval = jres['data'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in member_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `member_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  // search
  /**
   * Search in Content Server
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} searchTerm The search term: I.e. Personal Information
   * @param {number} subType The sub_type of the node to be searched for: 0=folder, 144=document, 131=category, ...
   * @param {number} locationNode The location (node_id) to be search in
   * @param {number} page The page number to fetch in the results
   * @returns {object} found nodes that correspond to the search criteria with structure: { 'results': [{'id', 'name', 'parent_id'}], 'page_total': 0 }
   */
  search = async(baseUrlCS, searchTerm, subType, locationNode, page) => {
    if (this._isDebug()) {
      this._log('debug', `search() start: baseUrlCS=${baseUrlCS}, searchTerm=${searchTerm}, subType=${subType}, locationNode=${locationNode}, page=${page}`);
    }

    let retval = { 'results': [], 'page_total': 0 };
    let apiendpoint = `api/v2/search`;
    if (this._apimEnabled) {
      apiendpoint = `v2/search`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'limit': 100, 'where': ''};
      data['where'] = `OTName: "${searchTerm.replaceAll('"', '\\"')}" and OTSubType: ${subType} and OTLocation: ${locationNode}`;
      let params = { 'body': JSON.stringify(data)};
      
      if (page && page > 0) {
        params['page'] = page;
      }

      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          const items = jres['results'];
          for (let i=0; i<items.length; i++) {
            let item = items[i];
            if(item['data'] && item['data']['properties']) {
              let line = {'id': item["data"]["properties"]["id"], 'name': item["data"]["properties"]["name"], 'parent_id': item["data"]["properties"]["parent_id"]};
              retval['results'].push(line);
            }
          }

          if (jres['collection'] && jres['collection']['paging'] && jres['collection']['paging']['page_total']) {
              retval['page_total'] = jres['collection']['paging']['page_total'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in search() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `search() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get ID and Name of a Node by Path Information
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} categoryPath The path of the category. I.e. Content Server Categories:SuccessFactors:OTHCM_WS_Employee_Categories:Personal Information
   * @param {string} attributeName The attribute name inside the category. I.e. 'User ID' or 'Personnel Number'
   * @returns {object} ID, Name of the category and Attribute Key of the attribute_name. I.e. {'category_id': 30643, 'category_name': 'Personal Information', 'attribute_key': '30643_26', 'attribute_name': 'User ID'}
   */
  category_attribute_id_get = async(baseUrlCS, categoryPath, attributeName) => {
    if (this._isDebug()) {
      this._log('debug', `category_attribute_id_get() start: baseUrlCS=${baseUrlCS}, categoryPath=${categoryPath}, attributeName=${attributeName}`);
    }

    let retval = { };

    if (!this._categoryHash || !this._categoryHash.hasOwnProperty(baseUrlCS)) {
      this._categoryHash[baseUrlCS] = { 'category_path_to_id': {} };
    }

    if (!this._categoryHash[baseUrlCS]['category_path_to_id'].hasOwnProperty(categoryPath)) {
      let res = await this.path_to_id(baseUrlCS, categoryPath);

      if (res && res.hasOwnProperty('id')) {
        let catId = res['id'];
        this._categoryHash[baseUrlCS]['category_path_to_id'][categoryPath] = { 'category_id': catId, 'category_name': res['name'], 'attribute_map': {}};
        res = await this.category_get_mappings(baseUrlCS, catId);

        if (res && res.hasOwnProperty('map_names')) {
          this._categoryHash[baseUrlCS]['category_path_to_id'][categoryPath]['attribute_map'] = res['map_names'];
        } else {
          throw new Error(`Error in category_attribute_id_get() -> ${categoryPath} not found. ID = ${catId}.`);
        }
      } else {
        throw new Error(`Error in category_attribute_id_get() -> ${categoryPath} not found. Call to path_to_id() returned an empty result.`);
      }
    }

    let catId = this._categoryHash[baseUrlCS]['category_path_to_id'][categoryPath]['category_id'];
    retval['category_id'] = catId;
    retval['category_name'] = this._categoryHash[baseUrlCS]['category_path_to_id'][categoryPath]['category_name'];

    if (this._categoryHash[baseUrlCS]['category_path_to_id'][categoryPath]['attribute_map'].hasOwnProperty(attributeName)) {
      retval['attribute_key'] = this._categoryHash[baseUrlCS]['category_path_to_id'][categoryPath]['attribute_map'][attributeName];
      retval['attribute_name'] = attributeName;
    } else {
      throw new Error(`Error in category_attribute_id_get() -> attribute "${attributeName}" not found in (${catId}) ${categoryPath}.`);
    }

    if (this._isDebug()) {
      this._log('debug', `category_attribute_id_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get all Smart Document Types of Content Server
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @returns {Array} all available Smart Document Types of Content Server
   */
  smartdoctypes_get_all = async(baseUrlCS) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctypes_get_all() start: baseUrlCS=${baseUrlCS}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/smartdocumenttypes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = [];
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          retval = jres['results']['data'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctypes_get_all() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctypes_get_all() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get Rules of a specific Smart Document Type
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} smartdoctypeId The Smart Document Type ID to get the details.
   * @returns {Array} Rules for the Smart Document Type
   */
  smartdoctypes_rules_get = async(baseUrlCS, smartdoctypeId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctypes_rules_get() start: baseUrlCS=${baseUrlCS}, smartdoctypeId=${smartdoctypeId}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/smartdocumenttypes/smartdocumenttypedetails`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/smartdocumenttypedetails`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'smart_document_type_id': smartdoctypeId };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = [];
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          retval = jres['results']['data'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctypes_rules_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctypes_rules_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get the details of a specific Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to get the details.
   * @returns {Array} Get Details of the Smart Document Type Rule
   */
  smartdoctype_rule_detail_get = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_detail_get() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);
      // CS 26.2 and later read the Referer header to build the form of the bot 'createdocument' - without it the response is empty
      req_headers['Referer'] = this._refererUrl(baseUrl);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = [];
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const body = res['body'].toString("utf8");
        if (body) {
          const jres = JSON.parse(body);

          if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('forms')) {
            retval = jres['results']['forms'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_detail_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_detail_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add a new Smart Document Type
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The Parent ID of the container in which the Smart Document Type is created.
   * @param {number} classificationId The Classification ID the Smart Document Type is referred.
   * @param {string} smartdoctypeName The Name of the Smart Document Type.
   * @returns {number} the ID of the Smart Document Type
   */
  smartdoctype_add = async(baseUrlCS, parentId, classificationId, smartdoctypeName) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_add() start: baseUrlCS=${baseUrlCS}, parentId=${parentId}, classificationId=${classificationId}, smartdoctypeName=${smartdoctypeName}`);
    }

    let retval = -1;
    let apiendpoint = `api/v1/nodes`;
    if (this._apimEnabled) {
      apiendpoint = `v1/nodes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'type': 877, 'type_name': 'Add Smart Document Type', 'container': true, 'parent_id': parentId, 'inactive': true, 'classificationId': classificationId, 'anchorTitle': '', 'anchorTitleShort': smartdoctypeName, 'name': smartdoctypeName, 'classification': classificationId};
      let params = {'body': JSON.stringify(data)};

      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('id')) {
          retval = jres['id'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_add() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_add() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add Workspace Template to a new Smart Document Type
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} smartdoctypeId The Node ID of the Smart Document Type.
   * @param {number} classificationId The Classification ID the Smart Document Type is referred.
   * @param {number} workspacetemplateId The Workspace Template ID.
   * @returns {object} the result of the action. I.e. {'is_othcm_template': True, 'ok': True, 'rule_id': 11, 'statusCode': 200}
   */
  smartdoctype_workspacetemplate_add = async(baseUrlCS, smartdoctypeId, classificationId, workspacetemplateId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_workspacetemplate_add() start: baseUrlCS=${baseUrlCS}, smartdoctypeId=${smartdoctypeId}, classificationId=${classificationId}, workspacetemplateId=${workspacetemplateId}`);
    }

    let retval = { };
    let apiendpoint = `api/v2/smartdocumenttypes/rules`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'smart_document_type_id': smartdoctypeId, 'classification_id': classificationId, 'template_id': workspacetemplateId};

      let post_data = this._getFormData(params, []);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'],
            'Content-Length': post_data['formdata'].length
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data['formdata'], options);
      } else {
        res = await this.doCallHttp(post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_workspacetemplate_add() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_workspacetemplate_add() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Set Context tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {number} basedOnCategoryId The Category ID for the document metadata. I.e. default category can be found under: Content Server Categories:Document Types:Document Type Details
   * @param {number} locationId The Target Location ID in the workspace template.
   * @param {string} botAction (optional) The action: use 'add' to create the tab or 'update' to update the values. Default is 'update' - the tab is created together with the rule.
   * @param {Array} additionalCategoryIds (optional) Further Category IDs for the document metadata. Used by CS 26.4 and later - older versions ignore it.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200, 'updatedAttributeIds': [2], 'updatedAttributeNames': ['Date of Origin']}
   */
  smartdoctype_rule_context_save = async(baseUrlCS, ruleId, basedOnCategoryId, locationId, botAction = 'update', additionalCategoryIds = []) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_context_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, basedOnCategoryId=${basedOnCategoryId}, locationId=${locationId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/context`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/context`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      // 'additional_categories' is a required parameter in CS 26.4 and later
      let additionalCategories = (additionalCategoryIds && additionalCategoryIds.length > 0) ? additionalCategoryIds.map(catId => `${catId}`) : [''];
      let data = {'location': locationId, 'based_on_category': `${basedOnCategoryId}`, 'additional_categories': additionalCategories, 'rule_expression': {'expressionText': '', 'expressionData': [], 'expressionDataKey': ''}, 'mimetype': [''], 'bot_action': botAction};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_context_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_context_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Make Mandatory tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} isMandatory The mandatory flag to be set.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_mandatory_save = async(baseUrlCS, ruleId, isMandatory, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_mandatory_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, isMandatory=${isMandatory}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/makemandatory`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/makemandatory`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'mandatory': isMandatory, 'bot_action': botAction};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_mandatory_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_mandatory_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Make Mandatory tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_mandatory_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_mandatory_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/makemandatory`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/makemandatory`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_mandatory_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_mandatory_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Check Document Expiration tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} validityRequired Is Validity Check Reqired.
   * @param {number} basedOnAttribute Attribute Number for i.e. Date Of Origin to calculate the expiration date. I.e. 2 if default "Category Document Type" Details is used.
   * @param {number} numYears Number of years validity.
   * @param {number} numMonths Number of months validity.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @param {number} expirationAttribute (optional) Attribute Number which receives the calculated expiration date. I.e. 3 for "Document expiration date" if default Category "Document Type Details" is used. Used by CS 26.4 and later - older versions ignore it.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200, 'updatedAttributeIds': [2], 'updatedAttributeNames': ['Date of Origin']}
   */
  smartdoctype_rule_documentexpiration_save = async(baseUrlCS, ruleId, validityRequired, basedOnAttribute, numYears, numMonths, botAction, expirationAttribute = 0) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_documentexpiration_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, validityRequired=${validityRequired}, basedOnAttribute=${basedOnAttribute}, numYears=${numYears}, numMonths=${numMonths}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/completenesscheck`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/completenesscheck`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      // 'expiration_attrid' is a required parameter in CS 26.4 and later
      let data = {'validity_required': validityRequired, 'based_on_attribute': `${basedOnAttribute}`, 'expiration_attrid': expirationAttribute ? `${expirationAttribute}` : '', 'validity_years': numYears, 'validity_months': `${numMonths}`, 'bot_action': botAction};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_documentexpiration_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_documentexpiration_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Check Document Expiration tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_documentexpiration_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_documentexpiration_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/completenesscheck`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/completenesscheck`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_mandatory_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_documentexpiration_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Generate Document tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} isDocGen The document generation flag to be set.
   * @param {boolean} onlyGenDocsAllowed Allow only Generated Documents for Upload.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_generatedocument_save = async(baseUrlCS, ruleId, isDocGen, onlyGenDocsAllowed, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_generatedocument_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, isDocGen=${isDocGen}, onlyGenDocsAllowed=${onlyGenDocsAllowed}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/createdocument`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/createdocument`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = {'docgen': isDocGen, 'docgen_upload_only': onlyGenDocsAllowed, 'bot_action': botAction};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_generatedocument_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_generatedocument_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Generate Document tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_generatedocument_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_generatedocument_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/createdocument`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/createdocument`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_generatedocument_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_generatedocument_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Allow Upload tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {Array} members The list of groups to be set.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_allowupload_save = async(baseUrlCS, ruleId, members, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowupload_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, members=${members}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/uploadcontrol`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/uploadcontrol`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let membersData = [];

      for (let i=0; i<members.length; i++) {
        let grp = members[i];
        let grpDetails = await this.member_get(baseUrlCS, grp);
        let memb = Object.assign({}, grpDetails);  // copy object
        memb['data'] = {};
        memb['data']['properties'] = Object.assign({}, grpDetails); // copy object
        membersData.push(memb)
      }

      let data = {'member': members, 'bot_action': botAction, 'membersData': membersData};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_allowupload_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowupload_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Allow Upload tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_allowupload_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowupload_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/uploadcontrol`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/uploadcontrol`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_allowupload_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowupload_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Upload with Approval tab for a Smart Document Type Rule. An additional Workflow Map is required with the Map > General > Role Implementation being set to Map Based.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} reviewRequired The Review Required flag to be set.
   * @param {number} workflowId The Workflow ID of the Approval Flow.
   * @param {Array} wfRoles The list of workflow roles to be set. I.e. [{'wfrole': 'Approver', 'member': 2001 }]
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_uploadapproval_save = async(baseUrlCS, ruleId, reviewRequired, workflowId, wfRoles, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_uploadapproval_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, reviewRequired=${reviewRequired}, workflowId=${workflowId}, wfRoles=${wfRoles}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/uploadwithapproval`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/uploadwithapproval`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let roleHash = {};
      for (let i=0; i<wfRoles.length; i++) {
        let role = wfRoles[i];
        if (!roleHash.hasOwnProperty(role['wfrole'])) {
            roleHash[role['wfrole']] = [];
        }
        roleHash[role['wfrole']].push(role['member']);
      }

      let roleMappings = [];
      for (let roleKey in roleHash) {
          let roleMap = { 'workflowRole': roleKey, 'member': 0, 'membersData': [] }

          for (let i=0; i<roleHash[roleKey].length; i++) {
            let groupId = roleHash[roleKey][i];
            roleMap['member'] = groupId;
            let grpDetails = await this.member_get(baseUrlCS, groupId);
            let memb = Object.assign({}, grpDetails);
            memb['data'] = {};
            memb['data']['properties'] = Object.assign({}, grpDetails);
            roleMap['membersData'].push(memb);
          }

          roleMappings.push(roleMap);
      }

      let data = {'review_required': reviewRequired, 'review_workflow_location': workflowId, 'role_mappings': roleMappings, 'bot_action': botAction}

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_uploadapproval_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_uploadapproval_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Upload with Approval tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_uploadapproval_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_uploadapproval_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/uploadwithapproval`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/uploadwithapproval`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_uploadapproval_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_uploadapproval_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Reminder tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} isReminder The reminder flag to be set.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @param {number} priority (optional) The priority of the reminder: 100 = High, 50 = Medium (default), 0 = Low. Used by CS 26.2 and later - as all following parameters. Older versions ignore them.
   * @param {number} activation (optional) The number of units after which the reminder gets active. Default is 0.
   * @param {number} activationUnit (optional) The unit of the activation: 1 = Day(s) (default), 2 = Week(s), 3 = Month(s), 4 = Year(s).
   * @param {Array} assignees (optional) The IDs of the users/groups/roles (of the workspace template) which get the reminder. I.e. [2001]
   * @param {boolean} escalationEnabled (optional) Enable the escalation. Default is false.
   * @param {number} escalation (optional) The number of units for the escalation. Default is 0.
   * @param {number} escalationUnit (optional) The unit of the escalation: 1 = Day(s) (default), 2 = Week(s), 3 = Month(s), 4 = Year(s).
   * @param {number} escalationWhen (optional) 1 = prior to (default), -1 = after.
   * @param {boolean} escalationBusinessDay (optional) The escalation date must be a business day. Default is false.
   * @param {boolean} escalationChangeable (optional) The escalation is changeable. Default is false.
   * @param {Array} escalationAssignees (optional) The IDs of the users/groups/roles (of the workspace template) which get the escalation. I.e. [2001]
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_reminder_save = async(baseUrlCS, ruleId, isReminder, botAction, priority = 50, activation = 0, activationUnit = 1, assignees = [], escalationEnabled = false, escalation = 0, escalationUnit = 1, escalationWhen = 1, escalationBusinessDay = false, escalationChangeable = false, escalationAssignees = []) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reminder_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, isReminder=${isReminder}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/reminder`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/reminder`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let reminderAssignees = assignees || [];
      let reminderEscAssignees = escalationAssignees || [];
      let allMembers = reminderAssignees.concat(reminderEscAssignees.filter(member => !reminderAssignees.includes(member)));
      let membersData = [];

      for (let i=0; i<allMembers.length; i++) {
        let grp = allMembers[i];
        let grpDetails = await this.member_get(baseUrlCS, grp);
        let memb = Object.assign({}, grpDetails);  // copy object
        memb['data'] = {};
        memb['data']['properties'] = Object.assign({}, grpDetails); // copy object
        membersData.push(memb)
      }

      // CS 25.4 and prior only read 'rstype' - CS 26.2 and later require the further parameters
      let data = {'rstype': isReminder, 'priority': `${priority}`, 'activation': `${activation}`, 'activation_unit': `${activationUnit}`, 'escalation_enabled': escalationEnabled, 'escalation': `${escalation}`, 'escalation_unit': `${escalationUnit}`, 'escalation_when': `${escalationWhen}`, 'escalation_business_day': escalationBusinessDay, 'escalation_changeable': escalationChangeable, 'member_assignee': reminderAssignees, 'member_esc_assignee': reminderEscAssignees, 'membersData': membersData, 'bot_action': botAction};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        let bodyStr = res['body'].toString("utf8");
        if (bodyStr) {
          const jres = JSON.parse(bodyStr);

          if (jres && jres.hasOwnProperty('results')) {
            retval = jres['results'];
          }
        } else {
          throw new Error(`Missing Permissions to execute this action - check volume Reminders:Successfactors Client - Failed to add Bot "reminder" on template.`);
        }

      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_reminder_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reminder_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Reminder tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_reminder_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reminder_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/reminder`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/reminder`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_reminder_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reminder_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Review Upload tab for a Smart Document Type Rule
   * 
   * @deprecated OBSOLETE: the 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_save() instead.
   * Since CS 25.4 the bot can be disabled on the system (it is on a fresh CS 26.4 installation); the call is then rejected with 'Review uploads bot is not supported'.
   * The function is kept for older Content Server versions.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} reviewRequired The review required flag to be set.
   * @param {string} reviewText Set the review text.
   * @param {Array} members The list of groups to be set.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_reviewuploads_save = async(baseUrlCS, ruleId, reviewRequired, reviewText, members, botAction) => {
    this._obsolete('smartdoctype_rule_reviewuploads_save', "The 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_save().");

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reviewuploads_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, reviewRequired=${reviewRequired}, reviewText=${reviewText}, members=${members}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/reviewoption`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/reviewoption`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let membersData = [];

      for (let i=0; i<members.length; i++) {
        let grp = members[i];
        let grpDetails = await this.member_get(baseUrlCS, grp);
        let memb = Object.assign({}, grpDetails);  // copy object
        memb['data'] = {};
        memb['data']['properties'] = Object.assign({}, grpDetails); // copy object
        membersData.push(memb)
      }

      let data = {'review_required': reviewRequired, 'reviewtext': reviewText, 'member': members, 'bot_action': botAction, 'membersData': membersData};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_reviewuploads_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reviewuploads_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Review Upload tab from a Smart Document Type Rule
   * 
   * @deprecated OBSOLETE: the 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_delete() instead.
   * Since CS 25.4 the bot can be disabled on the system (it is on a fresh CS 26.4 installation); the call is then rejected with 'Review uploads bot is not supported'.
   * The function is kept for older Content Server versions.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_reviewuploads_delete = async(baseUrlCS, ruleId) => {
    this._obsolete('smartdoctype_rule_reviewuploads_delete', "The 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_delete().");

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reviewuploads_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/reviewoption`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/reviewoption`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_reviewuploads_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_reviewuploads_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Allow Delete tab for a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {Array} members The list of groups to be set.
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_allowdelete_save = async(baseUrlCS, ruleId, members, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowdelete_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, members=${members}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/deletecontrol`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/deletecontrol`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let membersData = [];

      for (let i=0; i<members.length; i++) {
        let grp = members[i];
        let grpDetails = await this.member_get(baseUrlCS, grp);
        let memb = Object.assign({}, grpDetails);  // copy object
        memb['data'] = {};
        memb['data']['properties'] = Object.assign({}, grpDetails); // copy object
        membersData.push(memb)
      }

      let data = {'member': members, 'bot_action': botAction, 'membersData': membersData};

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_allowdelete_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowdelete_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Allow Delete tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_allowdelete_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowdelete_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/deletecontrol`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/deletecontrol`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_allowdelete_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_allowdelete_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update the Delete with Approval tab for a Smart Document Type Rule. An additional Workflow Map is required with the Map > General > Role Implementation being set to Map Based.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {boolean} reviewRequired The Review Required flag to be set.
   * @param {number} workflowId The Workflow ID of the Approval Flow.
   * @param {Array} wfRoles The list of workflow roles to be set. I.e. [{'wfrole': 'Approver', 'member': 2001 }]
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_deletewithapproval_save = async(baseUrlCS, ruleId, reviewRequired, workflowId, wfRoles, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_deletewithapproval_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, reviewRequired=${reviewRequired}, workflowId=${workflowId}, wfRoles=${wfRoles}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/deletewithapproval`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/deletewithapproval`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let roleHash = {};
      for (let i=0; i<wfRoles.length; i++) {
        let role = wfRoles[i];
        if (!roleHash.hasOwnProperty(role['wfrole'])) {
            roleHash[role['wfrole']] = [];
        }
        roleHash[role['wfrole']].push(role['member']);
      }

      let roleMappings = [];
      for (let roleKey in roleHash) {
          let roleMap = { 'workflowRole': roleKey, 'member': 0, 'membersData': [] }

          for (let i=0; i<roleHash[roleKey].length; i++) {
            let groupId = roleHash[roleKey][i];
            roleMap['member'] = groupId;
            let grpDetails = await this.member_get(baseUrlCS, groupId);
            let memb = Object.assign({}, grpDetails);
            memb['data'] = {};
            memb['data']['properties'] = Object.assign({}, grpDetails);
            roleMap['membersData'].push(memb);
          }

          roleMappings.push(roleMap);
      }

      let data = {'review_required': reviewRequired, 'review_workflow_location': workflowId, 'role_mappings': roleMappings, 'bot_action': botAction}

      let params = { 'body': JSON.stringify(data) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_deletewithapproval_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_deletewithapproval_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Delete with Approval tab from a Smart Document Type Rule
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_deletewithapproval_delete = async(baseUrlCS, ruleId) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_deletewithapproval_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/deletewithapproval`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/deletewithapproval`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_deletewithapproval_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_deletewithapproval_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get the form (data, schema and options) of one or several tabs (bots) of a Smart Document Type Rule.
   * Use it to find out which parameters a bot expects on your Content Server version - especially for the bots added in newer versions:
   * 'signer' (CS 26.2 and later), 'permissions' and 'renamedocument' (CS 26.4 and later).
   *
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to get the forms.
   * @param {Array} botKeys The keys of the bots. I.e. ['renamedocument']. Known keys: context, makemandatory, completenesscheck, createdocument, uploadcontrol, uploadwithapproval, reminder, deletecontrol, deletewithapproval, signer, permissions, renamedocument
   * @param {boolean} forCreate true: get the form with the default values to add the bot to the rule. false: get the form of the bots which are already added to the rule.
   * @returns {Array} the forms. I.e. [{'bot_key': 'renamedocument', 'title': 'Rename document', 'data': {'rename_rule_expression': ''}, 'schema': {...}, 'options': {...}}]
   */
  smartdoctype_rule_bot_form_get = async(baseUrlCS, ruleId, botKeys, forCreate) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_bot_form_get() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, botKeys=${botKeys}, forCreate=${forCreate}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'bot_key': botKeys };
      if (forCreate) {
        params['action'] = 'create';
      }

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);
      // CS 26.2 and later read the Referer header to build the form of the bot 'createdocument' - without it the response is empty
      req_headers['Referer'] = this._refererUrl(baseUrl);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = [];
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const body = res['body'].toString("utf8");
        if (body) {
          const jres = JSON.parse(body);

          if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('forms')) {
            retval = jres['results']['forms'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_bot_form_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_bot_form_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add/update any tab (bot) of a Smart Document Type Rule with the parameters of the bot.
   * Use it for bots without an own function: 'signer' (CS 26.2 and later), 'permissions' and 'renamedocument' (CS 26.4 and later).
   * The expected parameters are returned by smartdoctype_rule_bot_form_get().
   *
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {string} botKey The key of the bot. I.e. 'renamedocument'
   * @param {object} data The parameters of the bot. I.e. {'rename_rule_expression': {'expressionText': '', 'expressionData': [], 'expressionDataKey': ''}}
   * @param {string} botAction The action: use 'add' to create the tab or 'update' to update the values.
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_bot_save = async(baseUrlCS, ruleId, botKey, data, botAction) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_bot_save() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, botKey=${botKey}, data=${JSON.stringify(data)}, botAction=${botAction}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/${botKey}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/${botKey}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let botData = Object.assign({}, data || {});  // copy object
      botData['bot_action'] = botAction;

      let params = { 'body': JSON.stringify(botData) };
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_bot_save() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_bot_save() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete any tab (bot) from a Smart Document Type Rule.
   * Use it for bots without an own function: 'signer' (CS 26.2 and later), 'permissions' and 'renamedocument' (CS 26.4 and later).
   *
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} ruleId The Rule ID to update.
   * @param {string} botKey The key of the bot. I.e. 'renamedocument'
   * @returns {object} the result of the action. I.e. {'ok': True, 'statusCode': 200}
   */
  smartdoctype_rule_bot_delete = async(baseUrlCS, ruleId, botKey) => {
    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_bot_delete() start: baseUrlCS=${baseUrlCS}, ruleId=${ruleId}, botKey=${botKey}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/smartdocumenttypes/rules/${ruleId}/bots/${botKey}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/smartdocumenttypes/rules/${ruleId}/bots/${botKey}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in smartdoctype_rule_bot_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `smartdoctype_rule_bot_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Search for a Business Workspace by Business Object Type and ID
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} logicalSystem The Logical System customized under the Connections to Business Applications (External Systems). I.e. SuccessFactors
   * @param {string} boType The Business Object Type. I.e. sfsf:user or BUS1065
   * @param {string} boId The Business Object ID. I.e. 2100000
   * @param {number} page The page number to fetch in the results
   * @returns {object} found businessworkspaces that correspond to the search criteria with structure: { 'results': [{'id', 'name', 'parent_id'}], 'page_total': 0 }
   */
  businessworkspace_search = async(baseUrlCS, logicalSystem, boType, boId, page) => {
    if (this._isDebug()) {
      this._log('debug', `businessworkspace_search() start: baseUrlCS=${baseUrlCS}, logicalSystem=${logicalSystem}, boType=${boType}, boId=${boId}, page=${page}`);
    }

    let retval = { 'results': [], 'page_total': 0 };
    let apiendpoint = `api/v2/businessworkspaces`;
    if (this._apimEnabled) {
      apiendpoint = `v2/businessworkspaces`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'where_ext_system_id': logicalSystem, 'where_bo_type': boType, 'where_bo_id': boId, 'expanded_view': 0, 'page': (page && page > 0) ? page : 1, 'limit': 200 };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString('utf8'));

        if (jres && jres.hasOwnProperty('results')) {
          const items = jres['results'];
          for (let i=0; i<items.length; i++) {
            let item = items[i];
            if(item['data'] && item['data']['properties']) {
              let line = {'id': item["data"]["properties"]["id"], 'name': item["data"]["properties"]["name"], 'parent_id': item["data"]["properties"]["parent_id"]};
              retval['results'].push(line);
            }
          }

          if (jres.hasOwnProperty('paging')) {
              retval['page_total'] = jres['paging']['page_total'];
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_search() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_search() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get available Smart Document Types of Business Workspace
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} bwsId The Node ID of the Business Workspace
   * @returns {Array} available Smart Document Types of the requested Business Workspace: available Smart Document Types of the requested Business Workspace: [{ 'classification_id': 0, 'classification_name': '', 'classification_description': '', 'category_id': 0, 'location': '', 'document_generation': false, 'required': false, 'template_id': 0 }]
   */
  businessworkspace_smartdoctypes_get = async(baseUrlCS, bwsId) => {
    if (this._isDebug()) {
      this._log('debug', `businessworkspace_smartdoctypes_get() start: baseUrlCS=${baseUrlCS}, bwsId=${bwsId}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/businessworkspaces/${bwsId}/doctypes`;
    if (this._apimEnabled) {
      apiendpoint = `v2/businessworkspaces/${bwsId}/doctypes`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'skip_validation': false, 'document_type_rule': true, 'document_generation_only': false, 'sort_by': 'DocumentType', 'parent_id': bwsId, 'filter_by_location': true };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString('utf8'));

        if (jres && jres.hasOwnProperty('results')) {
          const items = jres['results'];
          for (let i=0; i<items.length; i++) {
            let item = items[i];
            if(item['data'] && item['data']['properties']) {
              let line = {'classification_id': item["data"]["properties"]["classification_id"], 'classification_name': item["data"]["properties"]["classification_name"], 'classification_description': item["data"]["properties"]["classification_description"], 'category_id': item["data"]["properties"]["category_id"], 'location': item["data"]["properties"]["location"], 'document_generation': item["data"]["properties"]["document_generation"], 'required': item["data"]["properties"]["required"], 'template_id': item["data"]["properties"]["template_id"]};
              if (item['data']['properties'].hasOwnProperty('category_ids')) {
                // CS 26.4 and later: the based on category and the additional categories of the document type
                line['category_ids'] = item['data']['properties']['category_ids'];
              }
              retval.push(line);
            }
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_smartdoctypes_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_smartdoctypes_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get available Smart Document Types of Business Workspace
   * 
   * @param {*} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {*} bwsId The Node ID of the Business Workspace
   * @param {*} categoryId The Node ID of the Category which is applied. Get it from businessworkspace_smartdoctypes_get()
   * @returns {Array} form fields of the category definition: [ { data: { category_id: 6002, '6002_2': null }, options: { fields: [Object], form: [Object] }, schema: { properties: [Object], type: 'object' } } ]
   */
  businessworkspace_categorydefinition_for_upload_get = async(baseUrlCS, bwsId, categoryId) => {
    if (this._isDebug()) {
      this._log('debug', `businessworkspace_categorydefinition_for_upload_get() start: baseUrlCS=${baseUrlCS}, bwsId=${bwsId}, categoryId=${categoryId}`);
    }

    let retval = [];
    let apiendpoint = `api/v1/forms/nodes/categories/create`;
    if (this._apimEnabled) {
      apiendpoint = `v1/forms/nodes/categories/create`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'id': bwsId, 'category_id': categoryId };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString('utf8'));

        if (jres && jres.hasOwnProperty('forms')) {
          retval = jres['forms'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_categorydefinition_for_upload_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_categorydefinition_for_upload_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Upload Document into HR workspace from a Local File. Used in CS Version 24.2 and prior.
   * 
   * @deprecated OBSOLETE: one-shot endpoint v2/businessobjects/<logicalSystem>/<boType>/<boId>/hrdocuments. It is still available in CS 26.4,
   * but businessworkspace_hr_upload_file() is the way to go since CS 24.3.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} logicalSystem The Logical System customized under the Connections to Business Applications (External Systems). I.e. SuccessFactors
   * @param {string} boType The Business Object Type. I.e. sfsf:user or BUS1065
   * @param {string} boId The Business Object ID. I.e. 2100000
   * @param {string} localFolder The local path to store the file.
   * @param {string} localFileName The local file name of the document.
   * @param {string} remoteFileName The remote file name of the document.
   * @param {string} documentType The document type (name of classification) of the document. I.e. 'Application Document'
   * @param {Date} dateOfOrigin The date of origin of the document.
   * @returns {number} the new node id of the uploaded document
   */
  businessworkspace_hr_upload_file_depricated = async(baseUrlCS, logicalSystem, boType, boId, localFolder, localFileName, remoteFileName, documentType, dateOfOrigin) => {
    this._obsolete('businessworkspace_hr_upload_file_depricated', 'Use businessworkspace_hr_upload_file() for CS 24.3 and later.');

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_file_depricated() start: baseUrlCS=${baseUrlCS}, logicalSystem=${logicalSystem}, boType=${boType}, boId=${boId}, localFolder=${localFolder}, localFileName=${localFileName}, remoteFileName=${remoteFileName}, documentType=${documentType}, dateOfOrigin=${dateOfOrigin}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/businessobjects/${logicalSystem}/${boType}/${boId}/hrdocuments`;
    if (this._apimEnabled) {
      apiendpoint = `v2/businessobjects/${logicalSystem}/${boType}/${boId}/hrdocuments`;
    }
    try {
      let filePath = path.join(localFolder, localFileName);
      let contentLength = fs.statSync(filePath).size;
      let contentStream = fs.createReadStream(filePath);

      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'doc_type': documentType, 'date_of_origin': dateOfOrigin.toISOString() };

      //let files = [{ 'param': 'file', 'filename': remoteFileName, 'mimetype': 'application/octet-stream', 'data': fs.readFileSync(path.join(localFolder, localFileName)) }];
      let files = [];

      let post_data = this._getFormData(params, files);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary']
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        // res = await this.doCallHttps(post_data['formdata'], options);
        res = await this.doUploadHttps(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      } else {
        // res = await this.doCallHttp(post_data['formdata'], options);
        res = await this.doUploadHttp(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results']['nodeID'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_hr_upload_file_depricated() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_file_depricated() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Upload Document into HR workspace as Byte Array. Used in CS Version 24.2 and prior.
   * 
   * @deprecated OBSOLETE: one-shot endpoint v2/businessobjects/<logicalSystem>/<boType>/<boId>/hrdocuments. It is still available in CS 26.4,
   * but businessworkspace_hr_upload_bytes() is the way to go since CS 24.3.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} logicalSystem The Logical System customized under the Connections to Business Applications (External Systems). I.e. SuccessFactors
   * @param {string} boType The Business Object Type. I.e. sfsf:user or BUS1065
   * @param {string} boId The Business Object ID. I.e. 2100000
   * @param {Buffer} contentBuffer The bytearray containing the file's content.
   * @param {string} remoteFileName The remote file name of the document.
   * @param {string} documentType The document type (name of classification) of the document. I.e. 'Application Document'
   * @param {Date} dateOfOrigin The date of origin of the document.
   * @returns {number} the new node id of the uploaded document
   */
  businessworkspace_hr_upload_bytes_depricated = async(baseUrlCS, logicalSystem, boType, boId, contentBuffer, remoteFileName, documentType, dateOfOrigin) => {
    this._obsolete('businessworkspace_hr_upload_bytes_depricated', 'Use businessworkspace_hr_upload_bytes() for CS 24.3 and later.');

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_bytes_depricated() start: baseUrlCS=${baseUrlCS}, logicalSystem=${logicalSystem}, boType=${boType}, boId=${boId}, contentBuffer=${contentBuffer}, remoteFileName=${remoteFileName}, documentType=${documentType}, dateOfOrigin=${dateOfOrigin}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/businessobjects/${logicalSystem}/${boType}/${boId}/hrdocuments`;
    if (this._apimEnabled) {
      apiendpoint = `v2/businessobjects/${logicalSystem}/${boType}/${boId}/hrdocuments`;
    }
    try {
      let contentStream = Readable.from(contentBuffer);
      let contentLength = contentBuffer.length;

      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'doc_type': documentType, 'date_of_origin': dateOfOrigin.toISOString() };

      //let files = [{ 'param': 'file', 'filename': remoteFileName, 'mimetype': 'application/octet-stream', 'data': contentBuffer }];
      let files = [];

      let post_data = this._getFormData(params, files);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary']
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        // res = await this.doCallHttps(post_data['formdata'], options);
        res = await this.doUploadHttps(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      } else {
        // res = await this.doCallHttp(post_data['formdata'], options);
        res = await this.doUploadHttp(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results']['nodeID'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_hr_upload_bytes_depricated() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_bytes_depricated() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Upload Document into HR workspace from a Local File. Used in CS Version 24.3 and later.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} bwsId The NodeID of the Business Workspace.
   * @param {string} localFolder The local path to store the file.
   * @param {string} localFileName The local file name of the document.
   * @param {string} remoteFileName The remote file name of the document.
   * @param {number} classificationId The Node ID of the document type (ID of classification) of the document.
   * @param {number} categoryId The Node ID of the category (containing the Date Of Origin) of the document.
   * @param {object} category The category containing usually the date of origin of the document. I.e. { "6002_2": "2025-02-15T00:00:00Z"}
   * @returns {number} the new node id of the uploaded document
   */
  businessworkspace_hr_upload_file = async(baseUrlCS, bwsId, localFolder, localFileName, remoteFileName, classificationId, categoryId, category) => {
    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_file() start: baseUrlCS=${baseUrlCS}, bwsId=${bwsId}, localFolder=${localFolder}, localFileName=${localFileName}, remoteFileName=${remoteFileName}, classificationId=${classificationId}, categoryId=${categoryId}, category=${category}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/businessworkspace/preview`;
    if (this._apimEnabled) {
      apiendpoint = `v2/businessworkspace/preview`;
    }
    try {
      let filePath = path.join(localFolder, localFileName);
      let contentLength = fs.statSync(filePath).size;
      let contentStream = fs.createReadStream(filePath);

      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'bw_id': bwsId };

      //let files = [{ 'param': 'file', 'filename': remoteFileName, 'mimetype': 'application/octet-stream', 'data': fs.readFileSync(path.join(localFolder, localFileName)) }];
      let files = [];

      let post_data = this._getFormData(params, files);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary']
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        // res = await this.doCallHttps(post_data['formdata'], options);
        res = await this.doUploadHttps(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      } else {
        // res = await this.doCallHttp(post_data['formdata'], options);
        res = await this.doUploadHttp(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        let jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results']['docNodeId'];
        }

        if (retval > 0) {
          apiendpoint = `api/v2/businessworkspace/${bwsId}/postupload`;
          if (this._apimEnabled) {
            apiendpoint = `v2/businessworkspace/${bwsId}/postupload`;
          }

          params = {'docNodeId': retval, 'classification_id': classificationId, 'document_name': remoteFileName };

          post_data = this._getUrlEncodedData(params);
          req_headers = {
                'User-Agent': this._userAgent,
                'Content-Type': 'application/x-www-form-urlencoded'
          };

          req_headers = this._addAuthHeader(req_headers);

          options = {
              hostname: baseUrl['host'],
              port: baseUrl['port'],
              path: baseUrl['path'] + apiendpoint,
              method: 'PUT',
              headers: req_headers
          };

          res = "";
          if (baseUrl['protocol'] === "https") {
            res = await this.doCallHttps(post_data, options);
          } else {
            res = await this.doCallHttp(post_data, options);
          }

          if (res['statusCode'] === 200) {
            jres = JSON.parse(res['body'].toString("utf8"));

            if (jres && jres['results']) {
              if (jres['results']['ok'] && !jres['results']['errMsg']) {
                if (this._isDebug()) {
                  this._log('debug', `businessworkspace_hr_upload_file() postupload - successfully applied classification`);
                }
              } else {
                let error_message2 = `Error in businessworkspace_hr_upload_file() postupload -> the classification was not applied successfully: ${jres['results']['errMsg']}`;
                this._log('error', error_message2);

                if (retval > 0) {
                  try {
                    // clean up 999 Inbox folder
                    await this.node_delete(baseUrlCS, retval);
                    retval = -1;
                  } catch(innerErr3) {

                    if (innerErr3 instanceof LoginTimeoutException) {
                      throw innerErr3;
                    } else {
                      let error_message3 = `Error in businessworkspace_hr_upload_file() postupload - cleanup failed: the file could not deleted from 999 Inbox: ${innerErr3}.`;
                      this._log('error', error_message3);
                    }
                  }
                }
                throw new Error(error_message2);
              }
            }

            if (this._isDebug()) {
              this._log('debug', `businessworkspace_hr_upload_file() postupload finished: ${JSON.stringify(jres)}`);
            }

            if (this._hasEntries(category)) {
              res = await this.node_category_update(baseUrlCS, retval, categoryId, category);
              if (this._isDebug()) {
                this._log('debug', `businessworkspace_hr_upload_file() -> node_category_add() finished: ${JSON.stringify(res)}`);
              }
            }
          } else if(res['statusCode'] === 401) {
            throw this._httpError(res, true);
          } else {
            throw this._httpError(res);
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_hr_upload_file() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_file() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Upload Document into HR workspace as Byte Array. Used in CS Version 24.3 and later.
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} bwsId The NodeID of the Business Workspace.
   * @param {Buffer} localFolder The bytearray containing the file's content.
   * @param {string} remoteFileName The remote file name of the document.
   * @param {number} classificationId The Node ID of the document type (ID of classification) of the document.
   * @param {number} categoryId The Node ID of the category (containing the Date Of Origin) of the document.
   * @param {object} category The category containing usually the date of origin of the document. I.e. { "6002_2": "2025-02-15T00:00:00Z"}
   * @returns {number} the new node id of the uploaded document
   */
  businessworkspace_hr_upload_bytes = async(baseUrlCS, bwsId, contentBuffer, remoteFileName, classificationId, categoryId, category) => {
    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_bytes() start: baseUrlCS=${baseUrlCS}, bwsId=${bwsId}, contentBuffer=${contentBuffer}, remoteFileName=${remoteFileName}, classificationId=${classificationId}, categoryId=${categoryId}, category=${category}`);
    }

    let retval = -1;
    let apiendpoint = `api/v2/businessworkspace/preview`;
    if (this._apimEnabled) {
      apiendpoint = `v2/businessworkspace/preview`;
    }
    try {
      let contentStream = Readable.from(contentBuffer);
      let contentLength = contentBuffer.length;

      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'bw_id': bwsId };

      //let files = [{ 'param': 'file', 'filename': remoteFileName, 'mimetype': 'application/octet-stream', 'data': fs.readFileSync(path.join(localFolder, localFileName)) }];
      let files = [];

      let post_data = this._getFormData(params, files);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary']
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        // res = await this.doCallHttps(post_data['formdata'], options);
        res = await this.doUploadHttps(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      } else {
        // res = await this.doCallHttp(post_data['formdata'], options);
        res = await this.doUploadHttp(contentStream, contentLength, 'file', remoteFileName, 'application/octet-stream', post_data['boundary'], post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        let jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results']['docNodeId'];
        }

        if (retval > 0) {
          apiendpoint = `api/v2/businessworkspace/${bwsId}/postupload`;
          if (this._apimEnabled) {
            apiendpoint = `v2/businessworkspace/${bwsId}/postupload`;
          }

          params = {'docNodeId': retval, 'classification_id': classificationId, 'document_name': remoteFileName };

          post_data = this._getUrlEncodedData(params);
          req_headers = {
                'User-Agent': this._userAgent,
                'Content-Type': 'application/x-www-form-urlencoded'
          };

          req_headers = this._addAuthHeader(req_headers);

          options = {
              hostname: baseUrl['host'],
              port: baseUrl['port'],
              path: baseUrl['path'] + apiendpoint,
              method: 'PUT',
              headers: req_headers
          };

          res = "";
          if (baseUrl['protocol'] === "https") {
            res = await this.doCallHttps(post_data, options);
          } else {
            res = await this.doCallHttp(post_data, options);
          }

          if (res['statusCode'] === 200) {
            jres = JSON.parse(res['body'].toString("utf8"));

            if (jres && jres['results']) {
              if (jres['results']['ok'] && !jres['results']['errMsg']) {
                if (this._isDebug()) {
                  this._log('debug', `businessworkspace_hr_upload_bytes() postupload - successfully applied classification`);
                }
              } else {
                let error_message2 = `Error in businessworkspace_hr_upload_bytes() postupload -> the classification was not applied successfully: ${jres['results']['errMsg']}`;
                this._log('error', error_message2);

                if (retval > 0) {
                  try {
                    // clean up 999 Inbox folder
                    await this.node_delete(baseUrlCS, retval);
                    retval = -1;
                  } catch(innerErr3) {

                    if (innerErr3 instanceof LoginTimeoutException) {
                      throw innerErr3;
                    } else {
                      let error_message3 = `Error in businessworkspace_hr_upload_bytes() postupload - cleanup failed: the file could not deleted from 999 Inbox: ${innerErr3}.`;
                      this._log('error', error_message3);
                    }
                  }
                }
                throw new Error(error_message2);
              }
            }

            if (this._isDebug()) {
              this._log('debug', `businessworkspace_hr_upload_bytes() postupload finished: ${JSON.stringify(jres)}`);
            }

            if (this._hasEntries(category)) {
              res = await this.node_category_update(baseUrlCS, retval, categoryId, category);
              if (this._isDebug()) {
                this._log('debug', `businessworkspace_hr_upload_file() -> node_category_add() finished: ${JSON.stringify(res)}`);
              }
            }
          } else if(res['statusCode'] === 401) {
            throw this._httpError(res, true);
          } else {
            throw this._httpError(res);
          }
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in businessworkspace_hr_upload_bytes() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `businessworkspace_hr_upload_bytes() finished: ${retval}`);
    }
    return retval;
  }

  /**
   * Apply the Owner Permissions to a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @param {object} newPerms The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "right_id": 1000, "apply_to":0 }
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_owner_apply = async(baseUrlCS, nodeId, newPerms) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_owner_apply() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newPerms=${JSON.stringify(newPerms)}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/owner`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/owner`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {'body': JSON.stringify(newPerms)};
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_owner_apply() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_owner_apply() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Owner Permissions from a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_owner_delete = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_owner_delete() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/owner`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/owner`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_owner_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_owner_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Apply the Group Permissions to a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @param {object} newPerms The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "right_id": 1000, "apply_to":0 }
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_group_apply = async(baseUrlCS, nodeId, newPerms) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_group_apply() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newPerms=${JSON.stringify(newPerms)}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/group`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/group`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {'body': JSON.stringify(newPerms)};
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_group_apply() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_group_apply() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Group Permissions from a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_group_delete = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_group_delete() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/group`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/group`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_group_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_group_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Apply the Public Permissions to a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @param {object} newPerms The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "apply_to":0 }
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_public_apply = async(baseUrlCS, nodeId, newPerms) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_public_apply() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newPerms=${JSON.stringify(newPerms)}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/public`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/public`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {'body': JSON.stringify(newPerms)};
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_public_apply() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_public_apply() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Public Permissions from a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_public_delete = async(baseUrlCS, nodeId) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_public_delete() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/public`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/public`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_public_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_public_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Add new Custom Permissions to a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @param {Array} newPerms The new Permissions. I.e. [{ "permissions":["see","see_contents"], "right_id": 1001 }] or [{ "permissions":["see","see_contents"], "right_id": 1001, "apply_to":0 }]
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_custom_apply = async(baseUrlCS, nodeId, newPerms) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_custom_apply() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, newPerms=${JSON.stringify(newPerms)}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/custom/bulk`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/custom/bulk`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {'permissions_array': JSON.stringify(newPerms)};
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_custom_apply() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_custom_apply() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Update the Custom Permissions of a specific Right ID to a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @param {object} newPerms The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "apply_to":0 }
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_custom_update = async(baseUrlCS, nodeId, rightId, newPerms) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_custom_update() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, rightId=${rightId}, newPerms=${JSON.stringify(newPerms)}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/custom/${rightId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/custom/${rightId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = {'body': JSON.stringify(newPerms)};
      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_custom_update() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_custom_update() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Delete the Custom Permissions of a specific Right ID from a Node
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The Node ID to update.
   * @param {number} rightId The Content Server User or Group ID to update.
   * @returns {number} the Node ID which is updated.
   */
  node_permissions_custom_delete = async(baseUrlCS, nodeId, rightId) => {
    if (this._isDebug()) {
      this._log('debug', `node_permissions_custom_delete() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, rightId=${rightId}`);
    }

    let retval = {};
    let apiendpoint = `api/v2/nodes/${nodeId}/permissions/custom/${rightId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/nodes/${nodeId}/permissions/custom/${rightId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'DELETE',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres) {
          retval = nodeId;
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in node_permissions_custom_delete() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `node_permissions_custom_delete() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Call WebReport by Nickname and pass Parameters by POST method (form-data)
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {string} nickname The Nickname of the WebReport.
   * @param {object} params The Parameters to be passed to the WebReport. I.e. { "p_name": "name", "p_desc": "description" }
   * @returns {string} the Result of the WebReport
   */
  webreport_nickname_call = async(baseUrlCS, nickname, params) => {
    if (this._isDebug()) {
      this._log('debug', `webreport_nickname_call() start: baseUrlCS=${baseUrlCS}, nickname=${nickname}, params=${JSON.stringify(params)}`);
    }

    let retval = "";
    let apiendpoint = `api/v1/webreports/${nickname}`;
    if (this._apimEnabled) {
      apiendpoint = `v1/webreports/${nickname}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      if (!params.hasOwnProperty('format')) {
        params['format'] = 'webreport';
      }

      let post_data = this._getFormData(params, []);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'],
            'Content-Length': post_data['formdata'].length
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data['formdata'], options);
      } else {
        res = await this.doCallHttp(post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        retval = res['body'].toString("utf8");
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in webreport_nickname_call() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `webreport_nickname_call() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Call WebReport by NodeID and pass Parameters by POST method (form-data)
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The NodeID of the WebReport.
   * @param {object} params The Parameters to be passed to the WebReport. I.e. { "p_name": "name", "p_desc": "description" }
   * @returns {string} the Result of the WebReport
   */
  webreport_nodeid_call = async(baseUrlCS, nodeId, params) => {
    if (this._isDebug()) {
      this._log('debug', `webreport_nodeid_call() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, params=${JSON.stringify(params)}`);
    }

    let retval = "";
    let apiendpoint = `api/v1/nodes/${nodeId}/output`;
    if (this._apimEnabled) {
      apiendpoint = `v1/nodes/${nodeId}/output`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      if (!params.hasOwnProperty('format')) {
        params['format'] = 'webreport';
      }

      let post_data = this._getFormData(params, []);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'],
            'Content-Length': post_data['formdata'].length
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data['formdata'], options);
      } else {
        res = await this.doCallHttp(post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        retval = res['body'].toString("utf8");
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in webreport_nodeid_call() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `webreport_nodeid_call() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get available Document Workflows
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} parentId The Node ID of the Parent in which the Document is stored.
   * @param {number} documentId The Node ID of the Document for which the workflow is looked up for.
   * @returns {Array} available workflows
   */
  workflows_document_get_available = async(baseUrlCS, parentId, documentId) => {
    if (this._isDebug()) {
      this._log('debug', `workflows_document_get_available() start: baseUrlCS=${baseUrlCS}, parentId=${parentId}, documentId=${documentId}`);
    }

    let retval = [];
    let apiendpoint = `api/v2/docworkflows`;
    if (this._apimEnabled) {
      apiendpoint = `v2/docworkflows`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'doc_id': documentId, 'parent_id': parentId };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString('utf8'));

        if (jres && jres.hasOwnProperty('results') && jres['results'].hasOwnProperty('data')) {
          retval = jres['results']['data'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in workflows_document_get_available() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `workflows_document_get_available() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Create a new Draft Process for the Document Workflow
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} workflowId The ID of the workflow to be created.
   * @param {string} documentIds The Node IDs of the Documents for which the workflow is created. I.e. "130480" or "130480,132743"
   * @returns {object} Result of the draftprocess creation. I.e. { "draftprocess_id": 134043, "workflow_type": "1_1" }
   */
  workflows_document_draft_create = async(baseUrlCS, workflowId, documentIds) => {
    if (this._isDebug()) {
      this._log('debug', `workflows_document_draft_create() start: baseUrlCS=${baseUrlCS}, workflowId=${workflowId}, documentIds=${documentIds}`);
    }

    let retval = { };
    let apiendpoint = `api/v2/draftprocesses`;
    if (this._apimEnabled) {
      apiendpoint = `v2/draftprocesses`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = { 'workflow_id': workflowId, 'doc_ids': documentIds };
      let params = { 'body': JSON.stringify(data) };

      let post_data = this._getFormData(params, []);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'],
            'Content-Length': post_data['formdata'].length
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'POST',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data['formdata'], options);
      } else {
        res = await this.doCallHttp(post_data['formdata'], options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString('utf8'));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in workflows_document_draft_create() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `workflows_document_draft_create() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get form for the Draft Process
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} draftId The ID of the Draft Process.
   * @returns {object} Result of the form information of the draftprocess. I.e. { 'data': {...}, 'forms': [...] }
   */
  workflows_document_draft_form_get = async(baseUrlCS, draftId) => {
    if (this._isDebug()) {
      this._log('debug', `workflows_document_draft_form_get() start: baseUrlCS=${baseUrlCS}, draftId=${draftId}`);
    }

    let retval = { };
    let apiendpoint = `api/v1/forms/draftprocesses/update`;
    if (this._apimEnabled) {
      apiendpoint = `v1/forms/draftprocesses/update`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let params = { 'draftprocess_id': draftId };

      let get_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint + ('?' + get_data) || '',
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        retval = JSON.parse(res['body'].toString('utf8'));
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in workflows_document_draft_form_get() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `workflows_document_draft_form_get() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Initiate the Draft Process
   * 
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} draftId The ID of the Draft Process.
   * @param {string} comment The comment to be applied to the Initiation Draft Process.
   * @returns {object} Result of the draftprocess initiation. I.e. {'custom_message': None, 'process_id': 134687, 'WorkID': None, 'WRID': None}
   */
  workflows_document_draft_initiate = async(baseUrlCS, draftId, comment) => {
    if (this._isDebug()) {
      this._log('debug', `workflows_document_draft_initiate() start: baseUrlCS=${baseUrlCS}, draftId=${draftId}, comment=${comment}`);
    }

    let retval = { };
    let apiendpoint = `api/v2/draftprocesses/${draftId}`;
    if (this._apimEnabled) {
      apiendpoint = `v2/draftprocesses/${draftId}`;
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);

      let data = { 'action': 'Initiate', 'comment': comment };
      let params = {'body': JSON.stringify(data)};

      let post_data = this._getUrlEncodedData(params);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/x-www-form-urlencoded'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'PUT',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(post_data, options);
      } else {
        res = await this.doCallHttp(post_data, options);
      }

      if (res['statusCode'] === 200) {
        const jres = JSON.parse(res['body'].toString("utf8"));

        if (jres && jres.hasOwnProperty('results')) {
          retval = jres['results'];
        }
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in workflows_document_draft_initiate() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `workflows_document_draft_initiate() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Do a call of a complete URL with the authentication of this instance and return the response.
   *
   * @param {string} functionName the name of the calling function - for the error message
   * @param {string} method GET, POST, PUT or DELETE
   * @param {string} apiUrl the complete URL to be called
   * @param {string|Buffer} postData the request body or null
   * @param {object} headers the HTTP headers of the call - the authentication is added
   * @returns {object} with structure { 'statusCode': 200, 'body': Buffer, 'url': '', 'headers': {} }
   */
  async _callUrl(functionName, method, apiUrl, postData, headers) {
    let url;
    try {
      url = new URL(apiUrl);
    } catch (innerErr) {
      throw new Error(`Error in ${functionName}(): malformed URL ${apiUrl}`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error(`Error in ${functionName}(): protocol used in URL is not supported. Must be http or https: ${apiUrl}`);
    }
    const isHttps = url.protocol === 'https:';

    let req_headers = Object.assign({ 'User-Agent': this._userAgent }, headers || {});
    req_headers = this._addAuthHeader(req_headers);

    const options = {
        hostname: url.hostname,
        port: url.port ? parseInt(url.port) : (isHttps ? 443 : 80),
        path: url.pathname + url.search,
        method: method,
        headers: req_headers
    };

    try {
      const res = isHttps ? await this.doCallHttps(postData, options) : await this.doCallHttp(postData, options);
      if (res['statusCode'] < 400) {
        return res;
      } else if (res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        const error_message = `Error in ${functionName}() ${url.pathname}: ${innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }
  }

  /**
   * Generic Call Content Server API with GET method. Use it if a function for an endpoint is missing in this library.
   *
   * @param {string} apiUrl The complete URL to be called. I.e. http://content-server/otcs/cs.exe/api/v2/nodes/2000
   * @param {object} params URL parameters as object (optional). I.e. { 'fields': ['properties{id,name}'] } -> ?fields=properties%7Bid%2Cname%7D
   * @param {object} headers Additional HTTP headers (optional). I.e. { 'Referer': 'http://content-server/otcs/cs.exe/app' }
   * @returns {string} JSON result of API call
   */
  call_get = async(apiUrl, params, headers) => {
    let url = apiUrl;
    if (params && Object.keys(params).length > 0) {
      url += (url.includes('?') ? '&' : '?') + this._getUrlEncodedData(params);
    }
    const res = await this._callUrl('call_get', 'GET', url, null, headers);
    return res['body'].toString("utf8");
  }

  /**
   * Generic Call Content Server API with POST method using Content-Type application/x-www-form-urlencoded.
   *
   * @param {string} apiUrl The complete URL to be called. I.e. http://content-server/otcs/cs.exe/api/v2/nodes
   * @param {object} params The form fields. I.e. { 'body': JSON.stringify({ 'type': 0, 'parent_id': 2000, 'name': 'New Folder' }) }
   * @returns {string} JSON result of API call
   */
  call_post_form_url_encoded = async(apiUrl, params) => {
    const post_data = this._getUrlEncodedData(params || {});
    const res = await this._callUrl('call_post_form_url_encoded', 'POST', apiUrl, post_data, { 'Content-Type': 'application/x-www-form-urlencoded' });
    return res['body'].toString("utf8");
  }

  /**
   * Generic Call Content Server API with POST method using Content-Type multipart/form-data.
   *
   * @param {string} apiUrl The complete URL to be called. I.e. http://content-server/otcs/cs.exe/api/v1/nodes
   * @param {object} params The form fields. I.e. { 'body': JSON.stringify({ 'type': 144, 'parent_id': 2000, 'name': 'test.txt' }) }
   * @param {Array} files The files to upload (optional). I.e. [{ 'param': 'file', 'filename': 'test.txt', 'mimetype': 'text/plain', 'data': Buffer.from('content') }]
   * @returns {string} JSON result of API call
   */
  call_post_form_data = async(apiUrl, params, files) => {
    const post_data = this._getFormData(params || {}, files || []);
    const body = post_data['formdata'] ? post_data['formdata'] : Buffer.from('', 'utf8');
    const res = await this._callUrl('call_post_form_data', 'POST', apiUrl, body, { 'Content-Type': 'multipart/form-data; boundary=' + post_data['boundary'] });
    return res['body'].toString("utf8");
  }

  /**
   * Generic Call Content Server API with PUT method using Content-Type application/x-www-form-urlencoded.
   *
   * @param {string} apiUrl The complete URL to be called. I.e. http://content-server/otcs/cs.exe/api/v2/nodes/1234
   * @param {object} params The form fields. I.e. { 'body': JSON.stringify({ 'name': 'New Name' }) }
   * @returns {string} JSON result of API call
   */
  call_put = async(apiUrl, params) => {
    const post_data = this._getUrlEncodedData(params || {});
    const res = await this._callUrl('call_put', 'PUT', apiUrl, post_data, { 'Content-Type': 'application/x-www-form-urlencoded' });
    return res['body'].toString("utf8");
  }

  /**
   * Generic Call Content Server API with DELETE method.
   *
   * @param {string} apiUrl The complete URL to be called. I.e. http://content-server/otcs/cs.exe/api/v2/nodes/1234
   * @returns {string} JSON result of API call
   */
  call_delete = async(apiUrl) => {
    const res = await this._callUrl('call_delete', 'DELETE', apiUrl, null, {});
    return res['body'].toString("utf8");
  }

  /**
   * Get Server Information and Configuration.
   *
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @returns {object} information about server: { 'mobile': {}, 'server': {}, 'sessions': {}, 'smartUIConfig': {}, 'viewer': {}}
   */
  server_info = async(baseUrlCS) => {
    if (this._isDebug()) {
      this._log('debug', `server_info() start: baseUrlCS=${baseUrlCS}`);
    }

    let retval = {};
    let apiendpoint = "api/v1/serverinfo";
    if (this._apimEnabled) {
      apiendpoint = "v1/serverinfo";
    }
    try {
      let baseUrl = this._checkUrl(baseUrlCS);
      let req_headers = {
            'User-Agent': this._userAgent,
            'Content-Type': 'application/json'
      };

      req_headers = this._addAuthHeader(req_headers);

      let options = {
          hostname: baseUrl['host'],
          port: baseUrl['port'],
          path: baseUrl['path'] + apiendpoint,
          method: 'GET',
          headers: req_headers
      };

      let res = "";
      if (baseUrl['protocol'] === "https") {
        res = await this.doCallHttps(null, options);
      } else {
        res = await this.doCallHttp(null, options);
      }

      if (res['statusCode'] === 200) {
        retval = JSON.parse(res['body'].toString("utf8"));
      } else if(res['statusCode'] === 401) {
        throw this._httpError(res, true);
      } else {
        throw this._httpError(res);
      }
    } catch(innerErr) {
      if (innerErr instanceof LoginTimeoutException) {
        throw innerErr;
      } else {
        let error_message = `Error in server_info() ${this._baseUrlDict['path'] + apiendpoint}: ${innerErr.response?.status || ''} ${innerErr.response?.data || innerErr.message}`;
        this._log('error', error_message);
        throw this._wrapError(error_message, innerErr);
      }
    }

    if (this._isDebug()) {
      this._log('debug', `server_info() finished: ${JSON.stringify(retval)}`);
    }
    return retval;
  }

  /**
   * Get the OTCSTicket for a call of the classic UI. The classic UI accepts the OTCSTicket as cookie LLCookie only.
   *
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @returns {string} the OTCSTicket
   */
  async _otcsTicketForClassicUI(baseUrlCS) {
    if (this._loginType === LoginType.OTCS_TICKET || this._loginType === LoginType.APIM_OTCS_TICKET) {
      return this._ticket;
    }

    // login with OTDSTicket or Bearer Token: Content Server returns the OTCSTicket of the session in the header of every REST API response
    const baseUrl = this._checkUrl(baseUrlCS);
    let req_headers = {
          'User-Agent': this._userAgent,
          'Content-Type': 'application/json'
    };
    req_headers = this._addAuthHeader(req_headers);
    const options = {
        hostname: baseUrl['host'],
        port: baseUrl['port'],
        path: baseUrl['path'] + 'api/v1/auth',
        method: 'GET',
        headers: req_headers
    };
    const res = baseUrl['protocol'] === "https" ? await this.doCallHttps(null, options) : await this.doCallHttp(null, options);
    const text = res['body'] ? res['body'].toString("utf8") : '';
    const otcsTicket = (res['statusCode'] < 400 && res['headers']) ? res['headers']['otcsticket'] : '';
    if (otcsTicket) {
      return String(otcsTicket);
    }
    if (res['statusCode'] === 401) {
      throw new LoginTimeoutException(`Error in livereport_run() ${res['url']}: ${res['statusCode']} ${text}`, res['statusCode'], text, res['url']);
    }
    throw new CSRestAPIException(`Error in livereport_run() ${res['url']}: ${res['statusCode']} - Content Server did not return an OTCSTicket in the response header. It is needed to call the classic URL of the LiveReport.`, res['statusCode'], text, res['url']);
  }

  /**
   * Run a LiveReport and return its result - as if there was a REST API endpoint for it.
   *
   * Content Server has no REST API endpoint to run a LiveReport. This function calls the classic URL
   * <baseUrlCS>?func=ll&objId=<nodeId>&objAction=RunReport and reads the result table of the returned page.
   * - The call does not use the REST API path (.../api/...). Behind an API gateway (i.e. Azure APIM) the classic URL is normally not published: the function throws a CSRestAPIException which says so.
   * - Only LiveReports with the display type 'Auto LiveReport' (table) can be read.
   * - Content Server limits the number of rows (Record Limit of the LiveReport): see 'truncated' in the result.
   * - The LiveReport is executed: if its SQL statement changes data, the data is changed.
   *
   * @param {string} baseUrlCS The URL to be called. I.e. http://content-server/otcs/cs.exe
   * @param {number} nodeId The NodeID of the LiveReport.
   * @param {object|Array} inputs The input values of the LiveReport (optional). As object by parameter name, I.e. { "inputLabel1": "0", "inputLabel2": "3000" } - a parameter which has its own name in the LiveReport (URL parameter) is passed with this name. As array in the order of the inputs, I.e. [ "0", "3000" ] -> inputLabel1, inputLabel2.
   * @returns {object} the result of the LiveReport. I.e. { 'node_id': 195085, 'title': 'My LiveReport', 'columns': ['dataid', 'name'], 'data': [{ 'dataid': 2000, 'name': 'Enterprise' }], 'count': 1, 'truncated': false, 'message': '' }
   *                   'data' has one object per row. Integer columns are returned as number, NULL as null and everything else as string (as shown by Content Server, i.e. dates in the format of the user). A second column with the same name gets the suffix _2.
   *                   'truncated' is true if the Record Limit of the LiveReport was reached - 'message' contains the notice of Content Server.
   */
  livereport_run = async(baseUrlCS, nodeId, inputs) => {
    if (this._isDebug()) {
      this._log('debug', `livereport_run() start: baseUrlCS=${baseUrlCS}, nodeId=${nodeId}, inputs=${JSON.stringify(inputs)}`);
    }

    let classicHint = 'LiveReports are run with the classic URL of Content Server (<cs>?func=ll&objId=<id>&objAction=RunReport) - not with the REST API path (.../api/...). '
                    + 'Check that this URL is reachable with the given base URL.';
    if (this._apimEnabled) {
      classicHint += ' The login type APIM_OTCS_TICKET calls an API gateway: a gateway normally publishes the REST API paths only, so a LiveReport cannot be run through it. Call Content Server directly or use a WebReport (webreport_nodeid_call) which has the LiveReport as data source.';
    }

    // no nexturl: RunReport does not need it and a value like / is rejected with 'Invalid nextURL' if the check of the nextURL is enabled
    const params = { 'func': 'll', 'objId': nodeId, 'objAction': 'RunReport' };
    if (Array.isArray(inputs)) {
      inputs.forEach((value, i) => {
        params[`inputLabel${i + 1}`] = (value === null || value === undefined) ? '' : String(value);
      });
    } else if (inputs !== null && inputs !== undefined && typeof inputs === 'object') {
      for (const [key, value] of Object.entries(inputs)) {
        params[key] = (value === null || value === undefined) ? '' : String(value);
      }
    } else if (inputs !== null && inputs !== undefined) {
      throw new CSRestAPIException(`Error in livereport_run(): inputs must be an object or an array - got ${typeof inputs}.`, null, null, baseUrlCS);
    }

    const baseUrl = this._checkUrl(baseUrlCS);
    // the classic URL: the CGI itself without a trailing slash
    const cgiPath = baseUrl['path'].replace(/\/+$/, '');
    const otcsTicket = await this._otcsTicketForClassicUI(baseUrlCS);

    const req_headers = {
          'User-Agent': this._userAgent,
          'Cookie': `LLCookie=${otcsTicket}`
    };
    if (this._apimEnabled) {
      req_headers['Authorization'] = `Bearer ${this._apimBearerToken}`;
    }

    const options = {
        hostname: baseUrl['host'],
        port: baseUrl['port'],
        path: `${cgiPath}?${this._getUrlEncodedData(params)}`,
        method: 'GET',
        headers: req_headers
    };

    const res = baseUrl['protocol'] === "https" ? await this.doCallHttps(null, options) : await this.doCallHttp(null, options);
    const status = res['statusCode'];
    const text = res['body'] ? res['body'].toString("utf8") : '';
    const url = `${baseUrl['protocol']}://${baseUrl['host']}:${baseUrl['port']}${cgiPath}`;

    let error_message = '';
    let loginTimeout = false;
    if ([301, 302, 303, 307, 308].includes(status)) {
      const location = String((res['headers'] || {})['location'] || '');
      if (/otdsws\/login|func=ll\.login|func=otdsintegration/i.test(location)) {
        loginTimeout = true;
        error_message = `Error in livereport_run() ${url}: ${status} - Content Server redirects to the login page: the ticket is not valid anymore or it is not accepted.`;
      } else {
        error_message = `Error in livereport_run() ${url}: ${status} - unexpected redirect to ${location}. ${classicHint}`;
      }
    } else if (status === 401) {
      loginTimeout = true;
      error_message = `Error in livereport_run() ${url}: ${status} ${text}` + (this._apimEnabled ? ` ${classicHint}` : '');
    } else if (status >= 400) {
      error_message = `Error in livereport_run() ${url}: ${status} - the classic URL did not answer with the LiveReport. ${classicHint}`;
    } else {
      const parsed = livereportParse(text);
      if (parsed.kind === 'result') {
        const retval = { 'node_id': nodeId, 'title': parsed.title, 'columns': parsed.columns, 'data': parsed.data, 'count': parsed.count, 'truncated': parsed.truncated, 'message': parsed.message };
        if (this._isDebug()) {
          this._log('debug', `livereport_run() finished: ${JSON.stringify(retval)}`);
        }
        return retval;
      } else if (parsed.kind === 'error') {
        error_message = `Error in livereport_run() ${url}: Content Server answered with an error - ${parsed.message}`;
      } else if (parsed.kind === 'inputs') {
        const names = parsed.inputs.map((x) => x.prompt ? `${x.name} (${x.prompt})` : x.name).join(', ');
        error_message = `Error in livereport_run() ${url}: the LiveReport needs input values - ${names}. Pass all of them with the parameter inputs.`;
      } else if (parsed.kind === 'login') {
        loginTimeout = true;
        error_message = `Error in livereport_run() ${url}: Content Server answered with the login page: the ticket is not valid anymore or it is not accepted.`;
      } else {
        const contentType = String((res['headers'] || {})['content-type'] || '').toLowerCase();
        if (contentType.includes('html') && text.includes('objAction')) {
          error_message = `Error in livereport_run() ${url}: the page "${parsed.title || ''}" has no result table. Only LiveReports with the display type "Auto LiveReport" can be read - change the display type of the LiveReport or use a WebReport (webreport_nodeid_call) which has the LiveReport as data source.`;
        } else {
          error_message = `Error in livereport_run() ${url}: the answer is not a page of Content Server. ${classicHint}`;
        }
      }
    }

    this._log('error', error_message);
    if (loginTimeout) {
      throw new LoginTimeoutException(error_message, status, text, url);
    }
    throw new CSRestAPIException(error_message, status, text, url);
  }
}

module.exports = {
  CSRestAPI,
  LoginType,
  LogType,
  CSRestAPIException,
  LoginTimeoutException
};
