var crypto = require('crypto');

var templates = {
  'encrypted-key': require('./templates/encrypted-key.tpl.xml'),
  'keyinfo': require('./templates/keyinfo.tpl.xml'),
};

function renderTemplate(file, data) {
  return templates[file](data);
}

function pemToCert(pem) {
  var cert = /-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/g.exec(pem);
  if (cert.length > 0) {
    return cert[1].replace(/[\n|\r\n]/g, '');
  }

  return null;
};

function warnInsecureAlgorithm(algorithm, enabled = true) {
  if (enabled) {
    console.warn(algorithm + " is no longer recommended due to security reasons. Please deprecate its use as soon as possible.")
  }
}

// Whether crypto.publicEncrypt/privateDecrypt honour the `mgf1Hash` option
// (added in Node 24.22.0 and 26.8.0, nodejs/node#65073). Runtimes without it
// silently ignore the option and use MGF1 = oaepHash, so detect the behaviour
// rather than the version: wrap with OAEP-SHA256/MGF1-SHA1 using a throwaway
// key, then require that decrypting without mgf1Hash fails and decrypting with
// it succeeds. Run lazily (only when the digests differ) and cached per process.
// Any unexpected error counts as unsupported, which selects the JS fallback.
var mgf1HashSupported;

function probeMgf1Hash() {
  var OAEP = crypto.constants.RSA_PKCS1_OAEP_PADDING;
  var pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  var msg = Buffer.from('mgf1Hash probe');
  var ct = crypto.publicEncrypt(
    { key: pair.publicKey, padding: OAEP, oaepHash: 'sha256', mgf1Hash: 'sha1' }, msg);

  try {
    crypto.privateDecrypt({ key: pair.privateKey, padding: OAEP, oaepHash: 'sha256' }, ct);
    return false; // decoded as SHA256/SHA256: mgf1Hash was ignored
  } catch (e) {
    // expected: the ciphertext really uses MGF1-SHA1
  }

  var pt = crypto.privateDecrypt(
    { key: pair.privateKey, padding: OAEP, oaepHash: 'sha256', mgf1Hash: 'sha1' }, ct);
  return pt.equals(msg);
}

function nodeSupportsMgf1Hash() {
  if (mgf1HashSupported === undefined) {
    try {
      mgf1HashSupported = probeMgf1Hash();
    } catch (e) {
      mgf1HashSupported = false;
    }
  }
  return mgf1HashSupported;
}

// Test hook: forget the cached probe result.
function resetMgf1HashProbe() {
  mgf1HashSupported = undefined;
}

module.exports = {
  renderTemplate: renderTemplate,
  pemToCert: pemToCert,
  warnInsecureAlgorithm: warnInsecureAlgorithm,
  nodeSupportsMgf1Hash: nodeSupportsMgf1Hash,
  resetMgf1HashProbe: resetMgf1HashProbe
};
