let fs = require("fs");
let path = require("path");
let crypto = require("crypto");

let keyDir = path.join(__dirname, "..", "keys");
let privateKeyPath = process.env.JWT_PRIVATE_KEY_PATH || path.join(keyDir, "jwtRS256.key");
let publicKeyPath = process.env.JWT_PUBLIC_KEY_PATH || path.join(keyDir, "jwtRS256.key.pub");

let keyCache = null;

function ensureKeyPair() {
    if (keyCache) {
        return keyCache;
    }

    if (fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
        keyCache = {
            privateKey: fs.readFileSync(privateKeyPath, "utf8"),
            publicKey: fs.readFileSync(publicKeyPath, "utf8"),
        };
        return keyCache;
    }

    fs.mkdirSync(path.dirname(privateKeyPath), { recursive: true });
    fs.mkdirSync(path.dirname(publicKeyPath), { recursive: true });

    let generated = crypto.generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: {
            type: "pkcs1",
            format: "pem",
        },
        privateKeyEncoding: {
            type: "pkcs1",
            format: "pem",
        },
    });

    fs.writeFileSync(privateKeyPath, generated.privateKey, { mode: 0o600 });
    fs.writeFileSync(publicKeyPath, generated.publicKey, { mode: 0o644 });

    keyCache = {
        privateKey: generated.privateKey,
        publicKey: generated.publicKey,
    };

    return keyCache;
}

module.exports = {
    getJwtPrivateKey: function () {
        return ensureKeyPair().privateKey;
    },
    getJwtPublicKey: function () {
        return ensureKeyPair().publicKey;
    },
};
