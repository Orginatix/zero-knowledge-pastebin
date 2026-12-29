// ===== SECTION 1: Small helpers =====
function getElement(id) {
  return document.getElementById(id);
}

function showMessage(text) {
  getElement('message').textContent = text;
}

// ===== SECTION 2: Create a paste =====
async function createPaste() {
  const text = getElement('text').value;
  const language = getElement('language').value;
  const password = getElement('password').value;

  if (text === '') {
    showMessage('Please type something first.');
    return;
  }
  if (text.length > 50000) {
    showMessage('The text is too long (limit: 50,000 characters).');
    return;
  }

  showMessage('Encrypting...');

  try {
    // The language is encrypted along with the text
    const content = JSON.stringify({ text: text, language: language });
    const locked = await encryptText(content, password);

    // The secret key and the password are NOT in this list
    const dataForServer = {
      ciphertext: locked.ciphertext,
      iv: locked.iv,
      salt: locked.salt,
      burn: getElement('burn').checked,
      expiresIn: Number(getElement('expiry').value)
    };

    const response = await fetch('/api/pastes', {
      method: 'POST',
      body: JSON.stringify(dataForServer)
    });

    if (!response.ok) {
      showMessage('The server could not save the paste.');
      return;
    }

    const result = await response.json();

    getElement('link').value = location.origin + '/p/' + result.id + '#' + locked.secret;
    getElement('create-section').hidden = true;
    getElement('link-section').hidden = false;
    showMessage('');
  } catch (error) {
    showMessage('Something went wrong. Is the server running?');
  }
}

// ===== SECTION 3: Get ready to open a paste =====
async function prepareToOpen(id, secret) {
  if (secret.length !== 64) {
    showMessage('This link is incomplete. The key after # is missing or cut off.');
    return;
  }

  const response = await fetch('/api/pastes/' + id);
  if (!response.ok) {
    showMessage('This paste does not exist, has expired, or was already burned.');
    return;
  }
  const information = await response.json();

  getElement('open-section').hidden = false;

  if (information.hasPassword) {
    getElement('password-section').hidden = false;
  }
  if (information.burn) {
    getElement('warning').textContent =
      'This paste can be opened only once. Do not reload after opening it.';
  }

  // We keep the downloaded paste, so a wrong password can be tried again
  let savedPaste = null;

  getElement('open-button').addEventListener('click', async function () {
    showMessage('Decrypting...');

    try {
      if (savedPaste === null) {
        const reply = await fetch('/api/pastes/' + id + '/open', { method: 'POST' });
        if (!reply.ok) {
          showMessage('This paste is no longer available.');
          return;
        }
        savedPaste = await reply.json();
      }

      const password = getElement('open-password').value;
      const content = JSON.parse(await decryptText(savedPaste, secret, password));

      showPaste(content);
    } catch (error) {
      showMessage('Could not decrypt. Check the password and the link.');
    }
  });
}

// ===== SECTION 4: Show the paste with colours =====
function showPaste(content) {
  const output = getElement('output');

  // textContent shows the paste as plain text, so it can never run as code
  output.textContent = content.text;
  output.className = 'language-' + content.language;
  hljs.highlightElement(output);

  getElement('open-section').hidden = true;
  getElement('output-section').hidden = false;
  showMessage('');
}

// ===== SECTION 5: Decide which screen to show =====
window.addEventListener('hashchange', function () {
  location.reload();
});

if (location.pathname.startsWith('/p/')) {
  const id = location.pathname.substring(3);       // the text after "/p/"
  const secret = location.hash.substring(1);       // the text after "#"
  prepareToOpen(id, secret);
} else {
  getElement('create-section').hidden = false;
  getElement('create-button').addEventListener('click', createPaste);
}
