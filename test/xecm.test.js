// Tests without a Content Server: a local http server plays Content Server and OTDS.
//   node --test test/
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');

const xecm = require('../CSRestAPI.js');

const PASSWORD = 'pw-S3cret!value';
const CLIENT_SECRET = 'client-S3cret-0815';
const TICKET = 'OTCS-ticket-1234567890abcdef==';
const OTDS_TICKET = 'OTDS-ticket-abcdef1234567890*';
const CLIENT_TICKET = 'OTDS-client-ticket-0123456789*';
const BEARER = 'bearer-token-0123456789.abcdef';
const CONTENT = Buffer.from('content of the document äöü', 'utf8');

// ---- pages of the classic UI as Content Server writes them - reduced to what surrounds the result of a LiveReport
function lrPage(title, content) {
  return '<!DOCTYPE html>\n<HTML lang="en">\n<HEAD>\n<TITLE>' + title + '</TITLE>\n'
    + '<SCRIPT>var x = "<TR CLASS=\\"reportColumnHeader\\"><TH>&nbsp;no&nbsp;</TH></TR>"; function goReturn() { history.back(); }</SCRIPT>\n'
    + '<STYLE>.reportColumnHeader { color: red; }</STYLE>\n</HEAD>\n<BODY>\n'
    + '<TABLE CLASS="pageBody tightTable"><TR><TD>\n<TABLE CLASS="mastheadTable"><TR><TD STYLE="width: 100%;"></TD></TR></TABLE>\n'
    + '<h1 ID="page-title-text">LiveReport:&nbsp;' + title + '</h1>\n' + content
    + '\n<footer role="contentinfo"><a href="/otcs/cs.exe?func=personal.settings&objAction=x">Accessibility</a></footer>\n</TD></TR></TABLE>\n</BODY>\n</HTML>';
}
const RETURN_ROW = '<TR>\n<TD STYLE="height: 20px;" CLASS="tabForeground" COLSPAN="100">\n<INPUT CLASS="saveButton" TYPE="BUTTON" ONCLICK="goReturn();" VALUE="Return">\n\n</TD>\n</TR>\n'
  + '<TR CLASS="horizontalCellDivider">\n<TD CLASS="featuredItemBG" COLSPAN="100"><IMG HEIGHT="1" alt="" SRC="/img/spacer.gif" WIDTH="2" border="0"></TD>\n</TR>\n';
// 26.2 and later: the header cells are <TH>
const LR_RESULT = lrPage('My LiveReport', '<TABLE style="border:0;border-collapse:separate;border-spacing:1px;">\n' + RETURN_ROW
  + '<TR CLASS="reportColumnHeader">\n'
  + '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="RIGHT">&nbsp;dataid&nbsp;</TH>\n'
  + '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="LEFT">&nbsp;name&nbsp;</TH>\n'
  + '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="CENTER">&nbsp;modified&nbsp;</TH>\n'
  + '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="LEFT">&nbsp;name&nbsp;</TH>\n'
  + '</TR>\n'
  + '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP tabindex="0">&nbsp;2000&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;M&uuml;ller &amp; Söhne &lt;b&gt;x&lt;/b&gt;&nbsp;</TD>\n'
  + '<TD ALIGN="CENTER" NOWRAP tabindex="0">&nbsp;12/04/2026&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;?&nbsp;</TD>\n</TR>\n'
  + '<TR BGCOLOR="#EEEEEE">\n<TD ALIGN="RIGHT" NOWRAP tabindex="0">&nbsp;-17&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp; two  spaces &nbsp;</TD>\n'
  + '<TD ALIGN="CENTER" NOWRAP tabindex="0">&nbsp;?&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;&nbsp;</TD>\n</TR>\n'
  + '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP tabindex="0">&nbsp;90071992547409931&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;big&nbsp;</TD>\n'
  + '<TD ALIGN="CENTER" NOWRAP tabindex="0">&nbsp;?&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;&#228;&#x20AC;&nbsp;</TD>\n</TR>\n'
  + '</TABLE>');
// up to 25.4: the header cells are <TD> - here with the notice of the record limit
const LR_RESULT_OLD = lrPage('Old LiveReport', '<TABLE  style="border:0;border-collapse:separate;border-spacing:1px;">\n'
  + '<TR>\n<TD STYLE="height: 20px;" CLASS="tabForeground">\n<INPUT CLASS="saveButton" TYPE="BUTTON" ONCLICK="goReturn();" VALUE="Return">\n</TD>\n'
  + '<TD STYLE="height: 20px;" CLASS="tabForeground" COLSPAN="100">\n&nbsp;Record limit of 2 was reached: results truncated.\n</TD>\n</TR>\n'
  + '<TR CLASS="horizontalCellDivider">\n<TD CLASS="featuredItemBG" COLSPAN="100"><IMG HEIGHT="1" alt="" SRC="/img/spacer.gif" WIDTH="2" border="0"></TD>\n</TR>\n'
  + '<TR CLASS="reportColumnHeader">\n<TD CLASS="cs-valign-bottom" ALIGN="RIGHT">&nbsp;ID&nbsp;</TD>\n<TD CLASS="cs-valign-bottom" ALIGN="LEFT">&nbsp;Name&nbsp;</TD>\n</TR>\n'
  + '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP>&nbsp;1&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP>&nbsp;one&nbsp;</TD>\n</TR>\n'
  + '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP>&nbsp;2&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP>&nbsp;two&nbsp;</TD>\n</TR>\n'
  + '</TABLE>');
const LR_NO_ROWS = lrPage('Empty LiveReport', '<TR>\n<TD STYLE="height: 20px;" CLASS="tabForeground" COLSPAN="100">\n'
  + '<INPUT CLASS="saveButton" TYPE="BUTTON" ONCLICK="goReturn();" VALUE="Return">\n&nbsp;No results found\n</TD>\n</TR>');
const LR_PROMPTS = lrPage('LiveReport with inputs', '<FORM NAME="ReportPrompts" ACTION="/otcs/cs.exe">\n<INPUT TYPE="hidden" NAME="func" VALUE="ll">\n'
  + '<INPUT TYPE="hidden" NAME="objId" VALUE="5003">\n<INPUT TYPE="hidden" NAME="objAction" VALUE="runReport">\n<INPUT TYPE="hidden" NAME="nextURL" VALUE="">\n<TABLE>\n'
  + '<TR>\n<TD CLASS="label nowrap">&nbsp;Subtype</TD>\n<TD COLSPAN="5"><INPUT CLASS="valueEditable" TYPE="text" SIZE="40" NAME="inputLabel1" VALUE="" MAXLENGTH="255"></TD>\n</TR>\n'
  + '<TR>\n<TD CLASS="label nowrap">&nbsp;Max ID</TD>\n<TD COLSPAN="5"><INPUT CLASS="valueEditable" TYPE="text" SIZE="40" NAME="maxid" VALUE="" MAXLENGTH="255"></TD>\n</TR>\n'
  + '</TABLE>\n<INPUT CLASS="saveButton" type="submit" value="Update">\n</FORM>');
const LR_ERROR = '<!DOCTYPE html>\n<HTML>\n<HEAD><TITLE>Error</TITLE></HEAD>\n<BODY>\n<main tabindex="0">\n<div class="cs-form-container cs-form-message-container">\n<div>\n'
  + '<div class="cs-form-line-text cs-form-message cs-form-message-error" title="Error" id="errMsg" >\n<p>\nError: Error processing request.\n</p>\n'
  + '<p>\nError executing query. Refer to the Content Server logs for more detail.\n</p>\n<p>\nRequest ID: 6a5df131\n</p>\n</div>\n</div>\n</div>\n</MAIN>\n</BODY>\n</HTML>';
const LR_OTHER_DISPLAY = lrPage('Bar chart', '<TABLE class="basicTable" WIDTH="100%" ID="report-run">\n<TR CLASS="browseListHeader"><TD>Type</TD><TD>Name</TD></TR>\n</TABLE>');
const GATEWAY_TOKEN = 'gateway-token-0123456789.abcdef';

/**
 * The stand-in for Content Server and OTDS. Every request is kept in `requests`.
 */
function startServer() {
  const requests = [];
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const url = new URL(req.url, 'http://localhost');
      const entry = { method: req.method, path: url.pathname, query: url.searchParams, headers: req.headers, body };
      requests.push(entry);
      const json = (status, obj) => {
        const text = JSON.stringify(obj);
        res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) });
        res.end(text);
      };
      const p = url.pathname;

      // ---- OTDS
      if (p === '/otdsws/oauth2/token') {
        const expected = 'Basic ' + Buffer.from('my-client:' + CLIENT_SECRET).toString('base64');
        if (req.headers['authorization'] !== expected) return json(401, { error: 'invalid_client' });
        const form = new URLSearchParams(body);
        return json(200, { access_token: form.get('scope') === 'otdsssoticket' ? CLIENT_TICKET : BEARER, token_type: 'Bearer' });
      }
      if (p === '/otdsws/v1/authentication/credentials') {
        const data = JSON.parse(body);
        if (data.password !== PASSWORD) return json(401, { error: 'Authentication failed' });
        return json(200, { ticket: OTDS_TICKET });
      }

      // ---- an API gateway: it knows its token call and nothing of the classic UI
      if (p === '/gateway/token/' || p === '/gateway/token') return json(200, { access_token: GATEWAY_TOKEN, token_type: 'Bearer' });
      if (p.startsWith('/gateway/')) return json(404, { statusCode: 404, message: 'Resource not found' });

      // ---- Content Server, classic UI: only the CGI itself answers, with the cookie LLCookie
      if (url.searchParams.get('func') === 'll') {
        const page = (status, text, headers) => {
          res.writeHead(status, Object.assign({ 'Content-Type': 'text/html;charset=UTF-8', 'Content-Length': Buffer.byteLength(text) }, headers || {}));
          res.end(text);
        };
        if (p !== '/otcs/cs.exe') return json(404, { error: 'not found in the test server: ' + p });
        if (req.headers['cookie'] !== 'LLCookie=' + TICKET) return page(302, '<html>redirect</html>', { Location: 'http://127.0.0.1/otdsws/login?RFA=1%3Ahttp' });
        const node = url.searchParams.get('objId');
        if (node === '5001') return page(200, LR_RESULT);
        if (node === '5002') return page(200, LR_RESULT_OLD);
        if (node === '5003') return page(200, (url.searchParams.has('inputLabel1') && url.searchParams.has('maxid')) ? LR_RESULT_OLD : LR_PROMPTS);
        if (node === '5004') return page(200, LR_NO_ROWS);
        if (node === '5006') return page(200, LR_OTHER_DISPLAY);
        return page(200, LR_ERROR);
      }

      // ---- Content Server
      if (p === '/otcs/cs.exe/api/v1/auth' && req.method === 'GET') {                // a session of OTDS: Content Server returns its OTCSTicket in the header
        if (req.headers['otdsticket'] !== OTDS_TICKET) return json(401, { error: 'Authentication Required.' });
        const text = JSON.stringify({ data: { name: 'myuser' } });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text), 'OTCSTicket': TICKET });
        return res.end(text);
      }
      if (p === '/otcs/cs.exe/api/v1/auth' && req.method === 'POST') {
        const form = new URLSearchParams(body);
        if (form.get('password') !== PASSWORD) return json(401, { error: 'Invalid username/password specified.' });
        return json(200, { ticket: TICKET });
      }
      if (p === '/otcs/cs.exe/api/v1/ping') return json(200, { rest_api: [{ build: 2, href: 'api/v1', version: 1 }] });
      if (p === '/otcs/cs.exe/api/v1/stall') return;                               // never answers
      const authorized = req.headers['otcsticket'] || req.headers['otdsticket'] || req.headers['authorization'];
      if (!authorized) return json(401, { error: 'Authentication Required.' });

      let m = p.match(/^\/otcs\/cs\.exe\/api\/v2\/nodes\/(\d+)\/nodes$/);
      if (m) {
        const limit = parseInt(url.searchParams.get('limit'));
        const page = parseInt(url.searchParams.get('page') || '1');
        if (m[1] === '2001') {                                                     // a server without paging information
          return json(200, { results: [{ data: { properties: { id: 1, name: 'a' } } }] });
        }
        return json(200, {
          collection: { paging: { limit: limit, page: page, page_total: 3, range_min: 1, range_max: 2, total_count: 5 } },
          results: [{ data: { properties: { id: 11, name: 'a' } } }, { data: { properties: { id: 12, name: 'b' } } }]
        });
      }
      m = p.match(/^\/otcs\/cs\.exe\/api\/v2\/nodes\/(\d+)\/content$/);
      if (m) {
        if (m[1] === '404') return json(404, { error: 'Sorry, the item you requested could not be accessed.' });
        if (m[1] === '401') return json(401, { error: 'Authentication Required.' });
        if (m[1] === '500') {                                                      // sends a part and stalls
          res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': 1000 });
          res.write('only the beginning');
          return;
        }
        if (m[1] === '501') {                                                      // sends a part and cuts the connection
          res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': 1000 });
          res.write('only the beginning');
          setTimeout(() => req.socket.destroy(), 30);
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': CONTENT.length });
        return res.end(CONTENT);
      }
      m = p.match(/^\/otcs\/cs\.exe\/api\/v2\/nodes\/(\d+)$/);
      if (m) {
        if (req.method === 'DELETE') return json(200, { results: {} });
        if (m[1] === '404') return json(404, { error: 'Sorry, the item you requested could not be accessed.' });
        if (m[1] === '401') return json(401, { error: 'Authentication Required.' });
        if (m[1] === '400') return json(400, { error: 'Invalid datatype specified for argument.' });
        if (m[1] === '700') {                                                      // headers, then nothing
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 500 });
          res.write('{"results":');
          return;
        }
        if (req.method === 'PUT') return json(200, { results: { data: { properties: { id: parseInt(m[1]) } } } });
        return json(200, { results: { data: { properties: { id: parseInt(m[1]), name: 'node ' + m[1], type: 144, type_name: 'Document' } } } });
      }
      if (p === '/otcs/cs.exe/api/v2/businessworkspace/preview') return json(200, { results: { docNodeId: 5555 } });
      if (p === '/otcs/cs.exe/api/v1/serverinfo') return json(200, { mobile: {}, server: { version: '26.4.0' }, sessions: {}, viewer: {} });
      if (p === '/otcs/cs.exe/api/v2/echo') {
        return json(200, { method: req.method, query: url.search, contentType: req.headers['content-type'] || '', length: req.headers['content-length'] || '', body: body, referer: req.headers['referer'] || '' });
      }
      if (p === '/otcs/cs.exe/api/v2/denied') return json(403, { error: 'You do not have permission.' });
      m = p.match(/^\/otcs\/cs\.exe\/api\/v2\/businessworkspace\/(\d+)\/postupload$/);
      if (m) {
        if (m[1] === '91') return json(200, { results: { ok: false, errMsg: 'classification missing' } });
        return json(200, { results: { ok: true, errMsg: '' } });
      }
      return json(404, { error: 'not found in the test server: ' + p });
    });
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        port,
        requests,
        cs: `http://127.0.0.1:${port}/otcs/cs.exe`,
        ds: `http://127.0.0.1:${port}`,
        close: () => new Promise((done) => { for (const s of sockets) s.destroy(); server.close(done); })
      });
    });
  });
}

/** A port on which nobody listens. */
function closedPort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const port = s.address().port; s.close(() => resolve(port)); });
  });
}

/** Run fn while everything written to the console is collected instead of printed. */
async function captureConsole(fn) {
  const lines = [];
  const saved = {};
  for (const name of ['log', 'info', 'debug', 'error', 'warn']) {
    saved[name] = console[name];
    console[name] = (...args) => { lines.push(args.map(String).join(' ')); };
  }
  try {
    await fn();
  } finally {
    for (const name of Object.keys(saved)) console[name] = saved[name];
  }
  return lines.join('\n');
}

/** A logger object which keeps everything. */
function memoryLogger() {
  const lines = [];
  return {
    lines,
    text: () => lines.map((l) => l[1]).join('\n'),
    info: (m) => lines.push(['info', m]),
    debug: (m) => lines.push(['debug', m]),
    error: (m) => lines.push(['error', m])
  };
}

const quiet = { error: () => {} };                    // a logger which only swallows the error messages of expected failures

let srv;
test.before(async () => { srv = await startServer(); });
test.after(async () => { await srv.close(); });

async function loggedIn(logger = quiet, options = {}) {
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, 'myuser', PASSWORD, true, logger, '', '', '', '', '', options);
  await api.doLogin();
  return api;
}

// ------------------------------------------------------------------------------------------- existing calls keep working

test('existing constructor calls and doLogin keep working', async () => {
  const before = srv.requests.length;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, 'myuser', PASSWORD, true, null);
  const out = await captureConsole(() => api.doLogin());
  assert.equal(out, '', 'without a logger nothing is written');
  const res = await api.node_get(srv.cs, 130480, ['id', 'name'], false, false, false);
  assert.equal(res.properties.id, 130480);
  const calls = srv.requests.slice(before);
  assert.deepEqual(calls.map((c) => c.path), ['/otcs/cs.exe/api/v1/auth', '/otcs/cs.exe/api/v2/nodes/130480']);
  assert.equal(calls[1].headers['otcsticket'], TICKET);
  assert.equal(calls[1].headers['user-agent'], 'Chrome xECM');
  assert.equal(api.timeout, 0, 'no time limit unless asked for');

  // the long form with the apim parameters, still without options
  const api2 = new xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, srv.ds, 'myuser@partition', PASSWORD, true, xecm.LogType.ERROR, '', '', '', '', '');
  await api2.doLogin();
  assert.equal(api2.ticket, OTDS_TICKET);
});

test('doCallHttp still resolves for every status and now tells url and headers', async () => {
  const api = await loggedIn();
  const options = { hostname: '127.0.0.1', port: srv.port, path: '/otcs/cs.exe/api/v2/nodes/404', method: 'GET', headers: api._addAuthHeader({ 'User-Agent': api._userAgent }) };
  const res = await api.doCallHttp(null, options);
  assert.equal(res.statusCode, 404);
  assert.ok(Buffer.isBuffer(res.body));
  assert.equal(res.url, `http://127.0.0.1:${srv.port}/otcs/cs.exe/api/v2/nodes/404`);
  assert.equal(res.headers['content-type'], 'application/json');
});

test('a request body is sent with Content-Length', async () => {
  const api = await loggedIn();
  const before = srv.requests.length;
  await api.node_update(srv.cs, 77, 0, 'new name', '', {}, {}, {});
  const put = srv.requests.slice(before).find((r) => r.method === 'PUT');
  assert.equal(parseInt(put.headers['content-length']), Buffer.byteLength(put.body));
  assert.equal(put.headers['transfer-encoding'], undefined);
});

// ------------------------------------------------------------------------------------------- 1 time limit

test('timeout: a server which does not answer ends the call', async () => {
  const api = await loggedIn(quiet, { timeout: 150 });
  assert.equal(api.timeout, 150);
  const options = { hostname: '127.0.0.1', port: srv.port, path: '/otcs/cs.exe/api/v1/stall', method: 'GET', headers: {} };
  const t0 = Date.now();
  await assert.rejects(api.doCallHttp(null, options), (err) => {
    assert.ok(err instanceof Error);
    assert.ok(!(err instanceof xecm.CSRestAPIException), 'a call without response stays a plain Error');
    assert.equal(err.code, 'ETIMEDOUT');
    assert.match(err.message, /timed out after 150 ms/);
    return true;
  });
  assert.ok(Date.now() - t0 < 2000, 'the call ended in time');
});

test('timeout: a response which stops in the middle ends the call, also in a function', async () => {
  const api = await loggedIn(quiet, { timeout: 150 });
  await assert.rejects(api.node_get(srv.cs, 700, [], false, false, false), (err) => {
    assert.ok(err instanceof Error);
    assert.ok(!(err instanceof xecm.CSRestAPIException));
    assert.equal(err.code, 'ETIMEDOUT');
    assert.match(err.message, /^Error in node_get\(\) .*timed out after 150 ms/);
    return true;
  });
});

test('timeout: property can be read and set, a wrong value is refused', async () => {
  const api = await loggedIn();
  api.timeout = 100;
  assert.equal(api.timeout, 100);
  const options = { hostname: '127.0.0.1', port: srv.port, path: '/otcs/cs.exe/api/v1/stall', method: 'GET', headers: {} };
  await assert.rejects(api.doCallHttp(null, options), /timed out after 100 ms/);
  api.timeout = 0;
  assert.equal(api.timeout, 0);
  assert.throws(() => { api.timeout = 'soon'; }, /timeout must be a number of milliseconds/);
  assert.throws(() => new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, 'u', PASSWORD, true, quiet, '', '', '', '', '', { timeout: -1 }), /timeout must be a number/);
});

test('timeout: a download which stops in the middle ends and leaves no file', async () => {
  const api = await loggedIn(quiet, { timeout: 150 });
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'xecm-test-'));
  try {
    await assert.rejects(api.node_download_file(srv.cs, 500, '', folder, 'stalled.bin'), (err) => {
      assert.ok(err instanceof xecm.CSRestAPIException);
      assert.equal(err.code, 'ETIMEDOUT');
      return true;
    });
    assert.deepEqual(fs.readdirSync(folder), []);
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------------------------------------- 2 ticket

test('ticket: can be read after the login, loginType too', async () => {
  const api = await loggedIn();
  assert.equal(api.ticket, TICKET);
  assert.equal(api.loginType, xecm.LoginType.OTCS_TICKET);
  assert.throws(() => { 'use strict'; api.loginType = xecm.LoginType.OTDS_TICKET; }, TypeError, 'loginType is read only');
});

test('ticket: a given ticket is used without a login', async () => {
  const before = srv.requests.length;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, '', '', true, quiet, '', '', '', '', '', { ticket: 'ticket-from-elsewhere' });
  assert.equal(api.ticket, 'ticket-from-elsewhere');
  await api.doLogin();                                                     // allowed, but does not call the server
  const res = await api.node_get(srv.cs, 12, ['id'], false, false, false);
  assert.equal(res.properties.id, 12);
  const calls = srv.requests.slice(before);
  assert.deepEqual(calls.map((c) => c.path), ['/otcs/cs.exe/api/v2/nodes/12'], 'no call to api/v1/auth');
  assert.equal(calls[0].headers['otcsticket'], 'ticket-from-elsewhere');
});

test('ticket: the given one goes into the header of its login type; it can be replaced', async () => {
  const before = srv.requests.length;
  const bearer = new xecm.CSRestAPI(xecm.LoginType.OTDS_BEARER, srv.ds, '', '', true, quiet, '', '', '', '', '', { ticket: 'given-bearer' });
  await bearer.node_get(srv.cs, 13, ['id'], false, false, false);
  const otds = new xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, srv.ds, '', '', true, quiet, '', '', '', '', '', { ticket: 'given-otds' });
  await otds.node_get(srv.cs, 14, ['id'], false, false, false);
  otds.ticket = 'replaced-otds';
  await otds.node_get(srv.cs, 15, ['id'], false, false, false);
  const calls = srv.requests.slice(before);
  assert.equal(calls[0].headers['authorization'], 'Bearer given-bearer');
  assert.equal(calls[1].headers['otdsticket'], 'given-otds');
  assert.equal(calls[2].headers['otdsticket'], 'replaced-otds');
});

// ------------------------------------------------------------------------------------------- 3 OTDS ticket of an oAuth2 client

test('OTDS_CLIENT_TICKET: token call with scope otdsssoticket, the ticket goes into the header OTDSTicket', async () => {
  const before = srv.requests.length;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTDS_CLIENT_TICKET, srv.ds, 'my-client', CLIENT_SECRET, true, quiet);
  await api.doLogin();
  assert.equal(api.ticket, CLIENT_TICKET);
  await api.node_get(srv.cs, 21, ['id'], false, false, false);
  const calls = srv.requests.slice(before);
  assert.equal(calls[0].method + ' ' + calls[0].path, 'POST /otdsws/oauth2/token');
  const form = new URLSearchParams(calls[0].body);
  assert.equal(form.get('grant_type'), 'client_credentials');
  assert.equal(form.get('scope'), 'otdsssoticket');
  assert.equal(calls[0].headers['authorization'], 'Basic ' + Buffer.from('my-client:' + CLIENT_SECRET).toString('base64'));
  assert.equal(calls[1].headers['otdsticket'], CLIENT_TICKET);
  assert.equal(calls[1].headers['authorization'], undefined);
});

test('OTDS_BEARER is unchanged: no scope, Bearer header', async () => {
  const before = srv.requests.length;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTDS_BEARER, srv.ds, 'my-client', CLIENT_SECRET, true, quiet);
  await api.doLogin();
  await api.node_get(srv.cs, 22, ['id'], false, false, false);
  const calls = srv.requests.slice(before);
  assert.equal(new URLSearchParams(calls[0].body).get('scope'), null);
  assert.equal(calls[1].headers['authorization'], 'Bearer ' + BEARER);
});

test('OTDS_CLIENT_TICKET: a wrong secret is one refused call with status', async () => {
  const before = srv.requests.length;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTDS_CLIENT_TICKET, srv.ds, 'my-client', 'wrong-secret', true, quiet);
  await assert.rejects(api.doLogin(), (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException);
    assert.equal(err.statusCode, 401);
    assert.match(err.message, /^XECMLogin Error during init: Login Error on \/otdsws\/oauth2\/token/);
    return true;
  });
  assert.equal(srv.requests.length - before, 1, 'exactly one attempt');
});

// ------------------------------------------------------------------------------------------- 4 exceptions with status

test('exception: a refused call tells status, response text and url; the message is the one of before', async () => {
  const api = await loggedIn();
  await assert.rejects(api.node_get(srv.cs, 404, [], false, false, false), (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException);
    assert.ok(err instanceof Error);
    assert.ok(!(err instanceof xecm.LoginTimeoutException));
    assert.equal(err.statusCode, 404);
    assert.equal(JSON.parse(err.responseText).error, 'Sorry, the item you requested could not be accessed.');
    assert.equal(err.url, `http://127.0.0.1:${srv.port}/otcs/cs.exe/api/v2/nodes/404?`);
    assert.equal(err.message, 'Error in node_get() /otcs/cs.exe/api/v2/nodes/404:  statusCode: 404: {"error":"Sorry, the item you requested could not be accessed."}');
    return true;
  });
  await assert.rejects(api.node_update(srv.cs, 400, 0, 'x', '', {}, {}, {}), (err) => err instanceof xecm.CSRestAPIException && err.statusCode === 400);
});

test('exception: 401 is a LoginTimeoutException, which is a CSRestAPIException with status 401', async () => {
  const api = await loggedIn();
  await assert.rejects(api.node_get(srv.cs, 401, [], false, false, false), (err) => {
    assert.ok(err instanceof xecm.LoginTimeoutException);
    assert.ok(err instanceof xecm.CSRestAPIException);
    assert.equal(err.statusCode, 401);
    assert.equal(err.message, 'statusCode: 401: {"error":"Authentication Required."}');
    assert.match(err.responseText, /Authentication Required/);
    return true;
  });
  const own = new xecm.LoginTimeoutException('made by a caller');          // the form of the README
  assert.equal(own.statusCode, 401);
  assert.equal(own.message, 'made by a caller');
});

test('exception: a refused login tells the status and is not repeated', async () => {
  const before = srv.requests.length;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, 'myuser', 'wrong', true, quiet);
  await assert.rejects(api.doLogin(), (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException);
    assert.ok(!(err instanceof xecm.LoginTimeoutException));
    assert.equal(err.statusCode, 401);
    assert.match(err.message, /^XECMLogin Error during init: Login Error on \/otcs\/cs.exe\/api\/v1\/auth:  statusCode: 401/);
    return true;
  });
  assert.equal(srv.requests.length - before, 1);
});

// ------------------------------------------------------------------------------------------- 5 no response at all

test('connection refused: calls end with the Error of before, login and downloads with a CSRestAPIException without status', async () => {
  const port = await closedPort();
  const dead = `http://127.0.0.1:${port}/otcs/cs.exe`;
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, dead, '', '', true, quiet, '', '', '', '', '', { ticket: 'x-ticket' });
  // a call: the Error of before, with the code of the network error
  const plain = (err) => {
    assert.ok(err instanceof Error, String(err));
    assert.ok(!(err instanceof xecm.CSRestAPIException), 'no CSRestAPIException without an answer of the server');
    assert.equal(err.code, 'ECONNREFUSED');
    assert.match(err.message, /ECONNREFUSED/);
    return true;
  };
  // login and download: a CSRestAPIException without status
  const refused = (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException, String(err));
    assert.equal(err.statusCode, null);
    assert.equal(err.responseText, null);
    assert.equal(err.code, 'ECONNREFUSED');
    assert.match(err.message, /ECONNREFUSED/);
    return true;
  };
  await assert.rejects(api.node_get(dead, 1, [], false, false, false), plain);
  await assert.rejects(api.node_upload_bytes(dead, 2000, Buffer.from('abc'), 'a.txt', {}), plain);
  const raw = await api.doCallHttp(null, { hostname: '127.0.0.1', port: port, path: '/otcs/cs.exe/api/v1/ping', method: 'GET', headers: {} }).catch((e) => e);
  assert.ok(!(raw instanceof xecm.CSRestAPIException) && raw.code === 'ECONNREFUSED' && raw.syscall === 'connect', 'doCallHttp rejects with the error of Node');
  await assert.rejects(api.node_download_bytes(dead, 1, ''), (err) => refused(err) && err.url.startsWith(`http://127.0.0.1:${port}/`));
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'xecm-test-'));
  try {
    await assert.rejects(api.node_download_file(dead, 1, '', folder, 'never.bin'), refused);
    assert.deepEqual(fs.readdirSync(folder), [], 'no empty file is left');
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
  const login = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, dead, 'myuser', PASSWORD, true, quiet);
  await assert.rejects(login.doLogin(), refused);
});

test('download: works, and a refused or broken one ends with the right exception and no file', async () => {
  const api = await loggedIn();
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'xecm-test-'));
  try {
    const ok = await api.node_download_file(srv.cs, 30, '', folder, 'ok.bin');
    assert.equal(ok.location, path.join(folder, 'ok.bin'));
    assert.ok(fs.readFileSync(path.join(folder, 'ok.bin')).equals(CONTENT));
    const bytes = await api.node_download_bytes(srv.cs, 30, '');
    assert.equal(bytes.file_size, CONTENT.length);
    assert.ok(Buffer.from(bytes.base64, 'base64').equals(CONTENT));

    await assert.rejects(api.node_download_file(srv.cs, 404, '', folder, 'missing.bin'), (err) => {
      assert.ok(err instanceof xecm.CSRestAPIException);
      assert.equal(err.statusCode, 404);
      assert.match(err.responseText, /could not be accessed/);
      assert.match(err.message, /^Error in node_download_file\(\) .*Request Failed With a Status Code: 404/);
      return true;
    });
    await assert.rejects(api.node_download_file(srv.cs, 401, '', folder, 'timeout.bin'), (err) => err instanceof xecm.LoginTimeoutException && err.statusCode === 401);
    await assert.rejects(api.node_download_bytes(srv.cs, 401, ''), (err) => err instanceof xecm.LoginTimeoutException);
    await assert.rejects(api.node_download_bytes(srv.cs, 404, ''), (err) => err instanceof xecm.CSRestAPIException && err.statusCode === 404);
    await assert.rejects(api.node_download_file(srv.cs, 501, '', folder, 'cut.bin'), (err) => {
      assert.ok(err instanceof xecm.CSRestAPIException);
      assert.equal(err.statusCode, null);
      return true;
    });
    await assert.rejects(api.node_download_bytes(srv.cs, 501, ''), (err) => err instanceof xecm.CSRestAPIException && err.statusCode === null);
    assert.deepEqual(fs.readdirSync(folder), ['ok.bin'], 'only the complete download is there');

    // the local folder does not exist: an exception, not a crash
    await assert.rejects(api.node_download_file(srv.cs, 30, '', path.join(folder, 'no-such-folder'), 'x.bin'), (err) => {
      assert.ok(err instanceof xecm.CSRestAPIException);
      assert.equal(err.code, 'ENOENT');
      return true;
    });
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
});

test('upload: a local file which does not exist ends with an Error, nothing is sent', async () => {
  const api = await loggedIn();
  const before = srv.requests.length;
  await assert.rejects(api.node_upload_file(srv.cs, 2000, os.tmpdir(), 'xecm-no-such-file.bin', 'a.bin', {}), (err) => {
    assert.ok(err instanceof Error && !(err instanceof xecm.CSRestAPIException));
    assert.equal(err.code, 'ENOENT');
    assert.match(err.message, /^Error in node_upload_file\(\)/);
    return true;
  });
  assert.equal(srv.requests.length, before);
});

// ------------------------------------------------------------------------------------------- 6 logger without secrets

const SECRETS = [PASSWORD, encodeURIComponent(PASSWORD), CLIENT_SECRET, TICKET, encodeURIComponent(TICKET), OTDS_TICKET, CLIENT_TICKET, BEARER,
  Buffer.from('my-client:' + CLIENT_SECRET).toString('base64'), 'ticket-from-elsewhere'];

async function everyKindOfCall(logger) {
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, 'myuser', PASSWORD, true, logger);
  await api.doLogin();
  await api.node_get(srv.cs, 41, ['id', 'name'], false, false, false);
  await api.node_update(srv.cs, 42, 0, 'renamed', '', {}, {}, {});
  await api.node_download_bytes(srv.cs, 43, '');
  await api.node_upload_bytes(srv.cs, 2000, Buffer.from('abc'), 'a.txt', {}).catch(() => {});
  await api.node_get(srv.cs, 404, [], false, false, false).catch(() => {});
  await api.node_get(srv.cs, 401, [], false, false, false).catch(() => {});
  const otds = new xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, srv.ds, 'myuser@partition', PASSWORD, true, logger);
  await otds.doLogin();
  await otds.node_get(srv.cs, 44, ['id'], false, false, false);
  const bearer = new xecm.CSRestAPI(xecm.LoginType.OTDS_BEARER, srv.ds, 'my-client', CLIENT_SECRET, true, logger);
  await bearer.doLogin();
  await bearer.node_get(srv.cs, 45, ['id'], false, false, false);
  const client = new xecm.CSRestAPI(xecm.LoginType.OTDS_CLIENT_TICKET, srv.ds, 'my-client', CLIENT_SECRET, true, logger);
  await client.doLogin();
  await client.node_get(srv.cs, 46, ['id'], false, false, false);
  const given = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, '', '', true, logger, '', '', '', '', '', { ticket: 'ticket-from-elsewhere' });
  await given.doLogin();
  await given.node_get(srv.cs, 47, ['id'], false, false, false);
  const wrong = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, 'myuser', 'wrong-' + PASSWORD.substring(3), true, logger);
  await wrong.doLogin().catch(() => {});
}

function assertNoSecret(text) {
  for (const secret of SECRETS) {
    assert.ok(!text.includes(secret), `a secret is in the log output: ${secret.substring(0, 6)}...`);
  }
}

test('logger: LogType.DEBUG writes requests and responses to the console, without any secret', async () => {
  const out = await captureConsole(() => everyKindOfCall(xecm.LogType.DEBUG));
  assert.match(out, /XECMLogin successful\./);
  assert.match(out, /Request\n========\nPOST http:\/\/127\.0\.0\.1:\d+\/otcs\/cs\.exe\/api\/v1\/auth/);
  assert.match(out, /username=myuser&password=\*\*\*/);
  assert.match(out, /OTCSTicket: \*\*\*/);
  assert.match(out, /OTDSTicket: \*\*\*/);
  assert.match(out, /Authorization: \*\*\*/);
  assert.match(out, /"ticket":"\*\*\*"/);
  assert.match(out, /"access_token":"\*\*\*"/);
  assert.match(out, /Response\n========\nHTTP 200/);
  assert.match(out, /node_get\(\) finished/);
  assertNoSecret(out);
});

test('logger: LogType.INFO writes the steps of the login but no debug output; without logger only errors', async () => {
  const info = await captureConsole(() => everyKindOfCall(xecm.LogType.INFO));
  assert.match(info, /Create OTCSTicket with username and password\./);
  assert.match(info, /Ticket provided - no login\./);
  assert.match(info, /XECMLogin successful\./);
  assert.doesNotMatch(info, /========/);
  assert.doesNotMatch(info, /node_get\(\) start/);
  assertNoSecret(info);

  const none = await captureConsole(() => everyKindOfCall(null));
  assert.doesNotMatch(none, /XECMLogin successful/);
  assert.match(none, /Error in node_get\(\)/, 'errors are written as before');
  assertNoSecret(none);
});

test('logger: an object with info, debug and error gets everything, masked', async () => {
  const logger = memoryLogger();
  const out = await captureConsole(() => everyKindOfCall(logger));
  assert.equal(out, '', 'nothing goes to the console');
  const text = logger.text();
  assert.ok(logger.lines.some((l) => l[0] === 'info' && l[1] === 'XECMLogin successful.'));
  assert.ok(logger.lines.some((l) => l[0] === 'debug' && l[1].startsWith('========\nRequest')));
  assert.ok(logger.lines.some((l) => l[0] === 'error' && l[1].startsWith('Error in node_get()')));
  assert.match(text, /OTCSTicket: \*\*\*/);
  assertNoSecret(text);

  // a logger without debug() gets no debug output at all
  const lines = [];
  const small = { info: (m) => lines.push(m), error: (m) => lines.push(m) };
  await everyKindOfCall(small);
  assert.ok(lines.includes('XECMLogin successful.'));
  assert.ok(!lines.some((l) => l.includes('========')));
  assertNoSecret(lines.join('\n'));
});

test('logger: the text of an exception keeps the message of the server but no secret of this session', async () => {
  const api = await loggedIn();
  const err = await api.node_get(srv.cs, 404, [], false, false, false).catch((e) => e);
  assert.ok(!err.message.includes(TICKET));
  assert.ok(!String(err.url).includes(TICKET));
});

// ------------------------------------------------------------------------------------------- 7 sub nodes

test('subnodes_get: unchanged without the new parameters, with paging information in the result', async () => {
  const api = await loggedIn();
  let before = srv.requests.length;
  let res = await api.subnodes_get(srv.cs, 2000, ['id', 'name'], false, false, false, 1);
  let q = srv.requests[before].query;
  assert.equal(q.get('limit'), '200');
  assert.equal(q.get('page'), '1');
  assert.equal(q.get('sort'), null);
  assert.equal(q.get('where_name'), null);
  assert.equal(q.get('where_type'), null);
  assert.equal(res.results.length, 2);
  assert.equal(res.page_total, 3);
  assert.deepEqual([res.total_count, res.page, res.limit], [5, 1, 200]);

  before = srv.requests.length;
  res = await api.subnodes_get(srv.cs, 2000, ['id', 'name'], true, false, false, 2);
  assert.equal(srv.requests[before].query.get('limit'), '20', 'the automatic page size with categories');
  assert.deepEqual([res.total_count, res.page, res.limit], [5, 2, 20]);
});

test('subnodes_get: limit, sort, whereName and whereType', async () => {
  const api = await loggedIn();
  let before = srv.requests.length;
  let res = await api.subnodes_get(srv.cs, 2000, ['id', 'name'], true, false, false, 3, 50, 'desc_modify_date', 'Bewerbung 2026', [0, 144]);
  let q = srv.requests[before].query;
  assert.equal(q.get('limit'), '50', 'the own limit replaces the automatic one');
  assert.equal(q.get('page'), '3');
  assert.equal(q.get('sort'), 'desc_modify_date');
  assert.equal(q.get('where_name'), 'Bewerbung 2026');
  assert.deepEqual(q.getAll('where_type'), ['0', '144']);
  assert.deepEqual([res.total_count, res.page, res.limit], [5, 3, 50]);

  before = srv.requests.length;
  await api.subnodes_get(srv.cs, 2000, [], false, false, false, 1, undefined, 'asc_name', '', 144);
  q = srv.requests[before].query;
  assert.equal(q.get('limit'), '200');
  assert.equal(q.get('sort'), 'asc_name');
  assert.equal(q.get('where_name'), null);
  assert.deepEqual(q.getAll('where_type'), ['144']);

  before = srv.requests.length;
  await api.subnodes_get(srv.cs, 2000, [], false, false, false, 1, 0, '', '', 0);       // type 0 (folder) is a filter, too
  q = srv.requests[before].query;
  assert.equal(q.get('limit'), '200');
  assert.deepEqual(q.getAll('where_type'), ['0']);
});

test('subnodes_get: a server without paging information gives the count of the page', async () => {
  const api = await loggedIn();
  const res = await api.subnodes_get(srv.cs, 2001, ['id'], false, false, false, 1, 25);
  assert.deepEqual([res.results.length, res.page_total, res.total_count, res.page, res.limit], [1, 0, 1, 1, 25]);
});

// ------------------------------------------------------------------------------------------- 8 user agent

test('userAgent: default, option and property', async () => {
  let before = srv.requests.length;
  const api = await loggedIn(quiet, { userAgent: 'my-tool/1.0' });
  assert.equal(api.userAgent, 'my-tool/1.0');
  await api.node_get(srv.cs, 51, ['id'], false, false, false);
  let calls = srv.requests.slice(before);
  assert.deepEqual(calls.map((c) => c.headers['user-agent']), ['my-tool/1.0', 'my-tool/1.0'], 'login and call');

  api.userAgent = 'my-tool/2.0';
  before = srv.requests.length;
  await api.ping(srv.cs);
  await api.node_download_bytes(srv.cs, 52, '');
  assert.deepEqual(srv.requests.slice(before).map((c) => c.headers['user-agent']), ['my-tool/2.0', 'my-tool/2.0']);

  api.userAgent = '';
  assert.equal(api.userAgent, 'Chrome xECM', 'empty means the default');
  assert.equal((await loggedIn()).userAgent, 'Chrome xECM');
});

// ------------------------------------------------------------------------------------------- HR upload

test('hr upload: the result of postupload decides, whatever the log level is', async () => {
  for (const logger of [quiet, memoryLogger()]) {
    const api = await loggedIn(logger);
    let before = srv.requests.length;
    const id = await api.businessworkspace_hr_upload_bytes(srv.cs, 90, Buffer.from('abc'), 'a.txt', 4711, 0, {});
    assert.equal(id, 5555);
    assert.ok(!srv.requests.slice(before).some((r) => r.method === 'DELETE'));

    before = srv.requests.length;
    await assert.rejects(api.businessworkspace_hr_upload_bytes(srv.cs, 91, Buffer.from('abc'), 'a.txt', 4711, 0, {}), (err) => {
      assert.ok(err instanceof Error && !(err instanceof xecm.CSRestAPIException), 'the server answered 200: not an error of a call');
      assert.match(err.message, /the classification was not applied successfully: classification missing/);
      return true;
    });
    assert.ok(srv.requests.slice(before).some((r) => r.method === 'DELETE' && r.path === '/otcs/cs.exe/api/v2/nodes/5555'), 'the uploaded document is removed again');
  }
});

// ------------------------------------------------------------------------------------------- server_info and the generic calls

test('server_info: returns the information of the server', async () => {
  const api = await loggedIn();
  const before = srv.requests.length;
  const res = await api.server_info(srv.cs);
  assert.equal(res.server.version, '26.4.0');
  const call = srv.requests[before];
  assert.equal(call.path, '/otcs/cs.exe/api/v1/serverinfo');
  assert.equal(call.headers['otcsticket'], TICKET);
});

test('generic calls: call_get, call_post_form_url_encoded, call_post_form_data, call_put and call_delete', async () => {
  const api = await loggedIn();
  const echo = srv.cs + '/api/v2/echo';

  let res = JSON.parse(await api.call_get(echo, { fields: ['properties{id,name}', 'versions'], where_name: 'a b&c' }, { Referer: srv.cs + '/app' }));
  assert.equal(res.method, 'GET');
  assert.equal(res.query, '?fields=properties%7Bid%2Cname%7D&fields=versions&where_name=a%20b%26c');
  assert.equal(res.referer, srv.cs + '/app');
  res = JSON.parse(await api.call_get(echo + '?a=1', { b: 2 }));
  assert.equal(res.query, '?a=1&b=2');
  res = JSON.parse(await api.call_get(echo));
  assert.equal(res.query, '');

  res = JSON.parse(await api.call_post_form_url_encoded(echo, { body: JSON.stringify({ name: 'äöü & more' }) }));
  assert.equal(res.method, 'POST');
  assert.equal(res.contentType, 'application/x-www-form-urlencoded');
  assert.equal(new URLSearchParams(res.body).get('body'), '{"name":"äöü & more"}');

  res = JSON.parse(await api.call_put(echo, { body: JSON.stringify({ description: 'new' }) }));
  assert.equal(res.method, 'PUT');
  assert.ok(parseInt(res.length) > 0, 'a PUT is sent with Content-Length');
  assert.equal(new URLSearchParams(res.body).get('body'), '{"description":"new"}');

  res = JSON.parse(await api.call_post_form_data(echo, { type: 144, name: 'a.txt' }, [{ param: 'file', filename: 'a.txt', mimetype: 'text/plain', data: Buffer.from('content äöü', 'utf8') }]));
  assert.match(res.contentType, /^multipart\/form-data; boundary=/);
  assert.match(res.body, /name="file"; filename="a\.txt"/);
  assert.match(res.body, /content äöü/);
  assert.match(res.body, /name="name"\r\n\r\na\.txt/);

  res = JSON.parse(await api.call_delete(echo));
  assert.equal(res.method, 'DELETE');

  const calls = srv.requests.filter((c) => c.path === '/otcs/cs.exe/api/v2/echo');
  assert.ok(calls.every((c) => c.headers['otcsticket'] === TICKET), 'every call is authenticated');
});

test('generic calls: a refused call is a CSRestAPIException with status, 401 a LoginTimeoutException', async () => {
  const api = await loggedIn();
  await assert.rejects(api.call_get(srv.cs + '/api/v2/denied'), (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException && !(err instanceof xecm.LoginTimeoutException));
    assert.equal(err.statusCode, 403);
    assert.match(err.responseText, /You do not have permission/);
    assert.match(err.message, /Error in call_get\(\)/);
    return true;
  });
  await assert.rejects(api.call_delete(srv.cs + '/api/v2/nodes/401/content'), (err) => err instanceof xecm.LoginTimeoutException && err.statusCode === 401);
  await assert.rejects(api.call_get('ftp://somewhere/x'), /Must be http or https/);
});

// ------------------------------------------------------------------------------------------- LiveReport

test('livereport_run: the result is returned like the one of an endpoint', async () => {
  const api = await loggedIn();
  const before = srv.requests.length;
  const res = await api.livereport_run(srv.cs + '/', 5001);
  assert.equal(res.node_id, 5001);
  assert.equal(res.title, 'My LiveReport');
  assert.deepEqual(res.columns, ['dataid', 'name', 'modified', 'name_2']);
  assert.deepEqual(res.data, [
    { dataid: 2000, name: 'Müller & Söhne <b>x</b>', modified: '12/04/2026', name_2: '?' },
    { dataid: -17, name: ' two  spaces ', modified: null, name_2: '' },
    { dataid: '90071992547409931', name: 'big', modified: null, name_2: 'ä€' }]);
  assert.deepEqual([res.count, res.truncated, res.message], [3, false, '']);

  // the classic URL with the cookie and without nexturl
  const call = srv.requests[before];
  assert.equal(call.path, '/otcs/cs.exe');
  assert.deepEqual(Object.fromEntries(call.query), { func: 'll', objId: '5001', objAction: 'RunReport' });
  assert.equal(call.headers['cookie'], 'LLCookie=' + TICKET);
});

test('livereport_run: page of older versions and the record limit', async () => {
  const res = await (await loggedIn()).livereport_run(srv.cs, 5002);
  assert.deepEqual(res.columns, ['ID', 'Name']);
  assert.deepEqual(res.data, [{ ID: 1, Name: 'one' }, { ID: 2, Name: 'two' }]);
  assert.equal(res.truncated, true);
  assert.equal(res.message, 'Record limit of 2 was reached: results truncated.');
});

test('livereport_run: inputs by name and by position, missing inputs are named', async () => {
  const api = await loggedIn();
  let before = srv.requests.length;
  await api.livereport_run(srv.cs, 5003, { inputLabel1: 144, maxid: 'a b&c' });
  assert.deepEqual(Object.fromEntries(srv.requests[before].query), { func: 'll', objId: '5003', objAction: 'RunReport', inputLabel1: '144', maxid: 'a b&c' });

  before = srv.requests.length;
  await assert.rejects(api.livereport_run(srv.cs, 5003, [144, 3000]), (err) => {              // the second input has its own name in this LiveReport
    assert.ok(err instanceof xecm.CSRestAPIException && !(err instanceof xecm.LoginTimeoutException));
    assert.equal(err.statusCode, 200);
    assert.match(err.message, /needs input values - inputLabel1 \(Subtype\), maxid \(Max ID\)/);
    return true;
  });
  assert.equal(srv.requests[before].query.get('inputLabel2'), '3000');
  await assert.rejects(api.livereport_run(srv.cs, 5003), /needs input values/);
  await assert.rejects(api.livereport_run(srv.cs, 5001, 'inputLabel1=1'), /must be an object or an array/);
});

test('livereport_run: no rows, the error page and another display type', async () => {
  const api = await loggedIn();
  const res = await api.livereport_run(srv.cs, 5004);
  assert.deepEqual([res.columns, res.data, res.count, res.truncated, res.message], [[], [], 0, false, 'No results found']);

  await assert.rejects(api.livereport_run(srv.cs, 5005), (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException);
    assert.equal(err.statusCode, 200);
    assert.match(err.message, /Error executing query\. Refer to the Content Server logs for more detail\./);
    assert.match(err.url, /\/otcs\/cs\.exe$/);
    return true;
  });
  await assert.rejects(api.livereport_run(srv.cs, 5006), /Auto LiveReport/);
});

test('livereport_run: a ticket which is not accepted is a LoginTimeoutException', async () => {
  const api = new xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, srv.cs, '', '', true, quiet, '', '', '', '', '', { ticket: 'expired-ticket' });
  await assert.rejects(api.livereport_run(srv.cs, 5001), (err) => err instanceof xecm.LoginTimeoutException && err.statusCode === 302);
});

test('livereport_run: a login with OTDSTicket fetches the OTCSTicket first', async () => {
  const api = new xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, srv.ds, 'myuser@partition', PASSWORD, true, quiet);
  await api.doLogin();
  const before = srv.requests.length;
  const res = await api.livereport_run(srv.cs, 5001);
  assert.equal(res.count, 3);
  const calls = srv.requests.slice(before);
  assert.deepEqual(calls.map((c) => c.path), ['/otcs/cs.exe/api/v1/auth', '/otcs/cs.exe']);
  assert.equal(calls[0].headers['otdsticket'], OTDS_TICKET);
  assert.equal(calls[1].headers['cookie'], 'LLCookie=' + TICKET);
});

test('livereport_run: behind a gateway and with a wrong base URL the error explains the classic URL', async () => {
  const gateway = `http://127.0.0.1:${srv.port}/gateway`;
  const api = new xecm.CSRestAPI(xecm.LoginType.APIM_OTCS_TICKET, srv.cs, '', '', true, quiet, gateway + '/token', 'client_credentials', 'gw-client', 'gw-S3cret-value', 'api://unit/.default', { ticket: TICKET });
  await api.doLogin();
  const before = srv.requests.length;
  await assert.rejects(api.livereport_run(gateway + '/cs', 5001), (err) => {
    assert.ok(err instanceof xecm.CSRestAPIException);
    assert.equal(err.statusCode, 404);
    assert.match(err.message, /classic URL/);
    assert.match(err.message, /API gateway/);
    assert.match(err.message, /not with the REST API path/);
    return true;
  });
  const call = srv.requests.slice(before).find((c) => c.path === '/gateway/cs');
  assert.equal(call.headers['authorization'], 'Bearer ' + GATEWAY_TOKEN);

  await assert.rejects((await loggedIn()).livereport_run(`http://127.0.0.1:${srv.port}/somewhere`, 5001), (err) => {
    assert.match(err.message, /classic URL/);
    assert.doesNotMatch(err.message, /API gateway/);
    return true;
  });
});

test('livereport_run: no secret in the log', async () => {
  const logger = memoryLogger();
  const api = new xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, srv.ds, 'myuser@partition', PASSWORD, true, logger);
  await api.doLogin();
  await api.livereport_run(srv.cs, 5001);
  const text = JSON.stringify(logger);
  assert.match(text, /livereport_run\(\) finished/);
  for (const secret of [TICKET, OTDS_TICKET, PASSWORD]) {
    assert.ok(!text.includes(secret), 'secret in the log');
  }
});
