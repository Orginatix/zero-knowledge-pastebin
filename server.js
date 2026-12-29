// ===== SECTION 1: Tools we need (all built into Node.js) =====
const http = require('http');              // makes a web server
const fs = require('fs');                  // reads files
const path = require('path');              // builds file paths
const crypto = require('crypto');          // makes random ids
const sqlite = require('node:sqlite');     // the database

const PORT = process.env.PORT || 4000;

// ===== SECTION 2: Database =====
const database = new sqlite.DatabaseSync(path.join(__dirname, 'pastes.db'));

// Overwrite deleted data, so it does not stay on the disk
database.exec('PRAGMA secure_delete = ON');

database.exec(`
  CREATE TABLE IF NOT EXISTS pastes (
    id         TEXT PRIMARY KEY,
    ciphertext TEXT,
    iv         TEXT,
    salt       TEXT,
    burn       INTEGER,
    expires_at INTEGER
  )
`);

// The current time in seconds
function currentTime() {
  return Math.floor(Date.now() / 1000);
}

function deleteExpiredPastes() {
  database.prepare('DELETE FROM pastes WHERE expires_at <= ?').run(currentTime());
}

deleteExpiredPastes();
setInterval(deleteExpiredPastes, 60 * 1000); // repeat every minute

// ===== SECTION 3: Helper for replying =====
function sendJson(response, status, data) {
  response.writeHead(status, { 'Content-Type': 'application/json' });
  response.end(JSON.stringify(data));
}

// ===== SECTION 4: Create a paste =====
function createPaste(request, response) {
  let body = '';

  // The data arrives in pieces, so we join them
  request.on('data', function (piece) {
    body = body + piece;
    if (body.length > 500000) {
      request.destroy(); // too big, hang up
    }
  });

  // All pieces have arrived
  request.on('end', function () {
    try {
      const paste = JSON.parse(body);
      const allowedTimes = [600, 3600, 86400]; // 10 minutes, 1 hour, 1 day

      if (typeof paste.ciphertext !== 'string' ||
          typeof paste.iv !== 'string' ||
          (paste.salt !== null && typeof paste.salt !== 'string') ||
          typeof paste.burn !== 'boolean' ||
          !allowedTimes.includes(paste.expiresIn)) {
        sendJson(response, 400, { error: 'Invalid data' });
        return;
      }

      const id = crypto.randomBytes(8).toString('hex');
      const expiresAt = currentTime() + paste.expiresIn;

      let burnNumber = 0;
      if (paste.burn) {
        burnNumber = 1;
      }

      database.prepare('INSERT INTO pastes VALUES (?, ?, ?, ?, ?, ?)')
        .run(id, paste.ciphertext, paste.iv, paste.salt, burnNumber, expiresAt);

      sendJson(response, 201, { id: id });
    } catch (error) {
      sendJson(response, 400, { error: 'Could not save the paste' });
    }
  });
}

// ===== SECTION 5: Look at a paste without opening it =====
function checkPaste(id, response) {
  const paste = database.prepare('SELECT * FROM pastes WHERE id = ? AND expires_at > ?')
    .get(id, currentTime());

  if (!paste) {
    sendJson(response, 404, { error: 'Not found' });
    return;
  }

  sendJson(response, 200, { burn: paste.burn === 1, hasPassword: paste.salt !== null });
}

// ===== SECTION 6: Open a paste (burn after reading happens here) =====
function openPaste(id, response) {
  // ATOMIC: deleting and reading happen in ONE database step.
  // If two people ask together, only one of them gets the paste.
  let paste = database
    .prepare('DELETE FROM pastes WHERE id = ? AND burn = 1 AND expires_at > ? RETURNING *')
    .get(id, currentTime());

  // Nothing deleted? Then it may be a normal paste, so only read it.
  if (!paste) {
    paste = database
      .prepare('SELECT * FROM pastes WHERE id = ? AND burn = 0 AND expires_at > ?')
      .get(id, currentTime());
  }

  if (!paste) {
    sendJson(response, 404, { error: 'Not found' });
    return;
  }

  sendJson(response, 200, { ciphertext: paste.ciphertext, iv: paste.iv, salt: paste.salt });
}

// ===== SECTION 7: Send the web page and its files =====
function sendFile(fileName, type, response) {
  const content = fs.readFileSync(path.join(__dirname, 'public', fileName));
  response.writeHead(200, { 'Content-Type': type });
  response.end(content);
}

// ===== SECTION 8: Decide what to do with each request =====
function handleRequest(request, response) {
  const url = request.url;
  const method = request.method;
  const parts = url.split('/'); // "/api/pastes/abc" becomes ["", "api", "pastes", "abc"]

  // Safety rules for the browser
  response.setHeader('Content-Security-Policy', "default-src 'self'");
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Cache-Control', 'no-store');

  if (method === 'POST' && url === '/api/pastes') {
    createPaste(request, response);
  } else if (method === 'GET' && url.startsWith('/api/pastes/') && parts.length === 4) {
    checkPaste(parts[3], response);
  } else if (method === 'POST' && url.startsWith('/api/pastes/') && parts[4] === 'open') {
    openPaste(parts[3], response);
  } else if (method === 'GET' && (url === '/' || url.startsWith('/p/'))) {
    sendFile('index.html', 'text/html; charset=utf-8', response);
  } else if (method === 'GET' && url === '/style.css') {
    sendFile('style.css', 'text/css', response);
  } else if (method === 'GET' && url === '/app.js') {
    sendFile('app.js', 'text/javascript', response);
  } else if (method === 'GET' && url === '/encryption.js') {
    sendFile('encryption.js', 'text/javascript', response);
  } else if (method === 'GET' && url === '/highlight.min.js') {
    sendFile('highlight.min.js', 'text/javascript', response);
  } else if (method === 'GET' && url === '/github-dark.min.css') {
    sendFile('github-dark.min.css', 'text/css', response);
  } else {
    sendJson(response, 404, { error: 'Not found' });
  }
}

const server = http.createServer(handleRequest);
server.listen(PORT, function () {
  console.log('Open http://localhost:' + PORT + ' in your browser');
});
