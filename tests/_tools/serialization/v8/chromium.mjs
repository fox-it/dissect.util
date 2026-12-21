// Store values in IndexedDB of Chromium and write the stored values to the directory of the first argument.
//
// Runs in a Docker image of Playwright, which has Chromium and Node.js. Chromium stores IndexedDB in LevelDB, or in
// SQLite in newer versions, from which this script reads the values without the key and the storage format around them.
import { execSync, spawn } from "node:child_process";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import { join } from "node:path";
import zlib from "node:zlib";

const out = process.argv[2];
const profile = "/tmp/profile";
const here = new URL(".", import.meta.url).pathname;

// The page, which stores each value of storeValues() with its name as the key
const page = `<!doctype html><script type="module">
import { commonValues, commonViews } from "/common.mjs";

async function blinkValues() {
  const values = {};
  const add = async (name, create) => {
    try {
      values[name] = await create();
    } catch (e) {
      await fetch("/log?" + encodeURIComponent(name + ": " + e));
    }
  };

  await add("blob", () => new Blob(["hello"], { type: "text/plain" }));
  await add("file", () => new File(["hi"], "a.txt", { type: "text/plain", lastModified: 1700000000000 }));
  await add("file_list", () => {
    const transfer = new DataTransfer();
    transfer.items.add(new File(["1"], "one.txt"));
    transfer.items.add(new File(["2"], "two.txt"));
    return transfer.files;
  });
  const bytes = (n) => new Uint8Array([...Array(n).keys()]);
  await add("crypto_aes", () => crypto.subtle.importKey("raw", bytes(16), "AES-GCM", true, ["encrypt", "decrypt"]));
  await add("crypto_hmac", () =>
    crypto.subtle.importKey("raw", bytes(32), { name: "HMAC", hash: "SHA-384" }, false, ["sign", "verify"]),
  );
  await add("crypto_pbkdf2", () => crypto.subtle.importKey("raw", bytes(8), "PBKDF2", false, ["deriveBits"]));
  await add("crypto_ecdsa", () =>
    crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]),
  );
  await add("crypto_rsa", () =>
    crypto.subtle.generateKey(
      { name: "RSA-OAEP", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      false,
      ["encrypt", "decrypt"],
    ),
  );
  await add("crypto_ed25519", () => crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]));
  await add("geometry", () => ({
    point: new DOMPoint(1, 2, 3, 4),
    point_read_only: new DOMPointReadOnly(5, 6),
    rect: new DOMRect(1, 2, 3, 4),
    rect_read_only: new DOMRectReadOnly(-1, -2, 3, 4),
    quad: new DOMQuad(new DOMPoint(1, 2), new DOMPoint(3, 4), new DOMPoint(5, 6), new DOMPoint(7, 8)),
    matrix_2d: new DOMMatrix([1, 2, 3, 4, 5, 6]),
    matrix_3d: new DOMMatrixReadOnly([...Array(16).keys()].map((i) => i + 1)),
  }));
  const pixels = new Uint8ClampedArray([255, 0, 0, 255, 0, 255, 0, 128]);
  await add("image_data", () => new ImageData(pixels, 2, 1));
  await add("image_data_p3", () => new ImageData(pixels, 2, 1, { colorSpace: "display-p3" }));
  await add("image_bitmap", () => createImageBitmap(new ImageData(pixels, 2, 1)));
  await add("dom_exception", () => new DOMException("aborted", "AbortError"));
  await add("quota_exceeded_error", () => new QuotaExceededError("quota", { quota: 10, requested: 20 }));
  await add("certificate", () => RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256" }));
  await add("file_system_handles", async () => {
    const directory = await navigator.storage.getDirectory();
    return { directory, file: await directory.getFileHandle("file.txt", { create: true }) };
  });
  await add("views", () => commonViews());
  // Compressed with Snappy by IndexedDB in LevelDB, and stored in a Blob if it is still too large
  await add("compressed", () => "compressible ".repeat(10000));
  await add("blob_wrapped", () => crypto.getRandomValues(new Uint8Array(65536)).buffer);
  return values;
}

try {
  const values = { ...commonValues(), ...(await blinkValues()) };
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open("v8", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("values");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  for (const [name, value] of Object.entries(values)) {
    try {
      const transaction = db.transaction("values", "readwrite", { durability: "strict" });
      transaction.objectStore("values").put(value, name);
      await new Promise((resolve, reject) => {
        transaction.oncomplete = resolve;
        transaction.onerror = () => reject(transaction.error);
      });
    } catch (e) {
      await fetch("/log?" + encodeURIComponent(name + ": " + e));
    }
  }
  db.close();
  await fetch("/done?" + encodeURIComponent(navigator.userAgent));
} catch (e) {
  await fetch("/done?error " + encodeURIComponent(e.stack));
}
</script>`;

const server = http
  .createServer((request, response) => {
    const [path, query] = request.url.split("?");
    if (path === "/") {
      response.setHeader("content-type", "text/html");
      response.end(page);
    } else if (path === "/common.mjs") {
      response.setHeader("content-type", "text/javascript");
      response.end(readFileSync(join(here, "common.mjs")));
    } else {
      console.log(path, decodeURIComponent(query ?? ""));
      response.end();
      if (path === "/done") {
        browser.kill("SIGTERM");
      }
    }
  })
  .listen(8000, "127.0.0.1");

const chrome = execSync("ls -d /ms-playwright/chromium-*/chrome-linux*/chrome").toString().trim();
// localhost is a secure context, which the Web Cryptography API requires
const browser = spawn(
  chrome,
  ["--headless=new", "--no-sandbox", "--disable-gpu", `--user-data-dir=${profile}`, "http://localhost:8000/"],
  { stdio: "ignore" },
);
const timeout = setTimeout(() => {
  console.log("Timeout");
  process.exit(1);
}, 120000);

browser.on("exit", () => {
  clearTimeout(timeout);
  server.close();
  const directory = join(profile, "Default", "IndexedDB");
  const names = readdirSync(directory).filter((name) => name.startsWith("http_localhost_8000"));
  const leveldb = names.find((name) => name.endsWith(".leveldb"));
  const values = leveldb
    ? readLevelDB(join(directory, leveldb))
    : readSQLite(join(directory, names.find((name) => !name.endsWith(".blob"))));
  // The wrapped values only exist in LevelDB: SQLite compresses and stores them in the database itself
  const wrapped = leveldb ? [] : ["compressed", "blob_wrapped"];
  for (const name of wrapped) {
    values.delete(name);
  }
  for (const [name, value] of values) {
    writeFileSync(join(out, `${name}.bin`), value);
  }
  console.log(`Wrote ${values.size} values`);
});

function readVarint(data, offset) {
  let value = 0;
  let shift = 0;
  while (true) {
    const byte = data[offset++];
    value += (byte & 0x7f) * 2 ** shift;
    shift += 7;
    if (byte < 0x80) {
      return [value, offset];
    }
  }
}

// The values of the records in the log of LevelDB, which has every write since the database was created
function readLevelDB(path) {
  const log = readdirSync(path).find((name) => name.endsWith(".log"));
  const data = readFileSync(join(path, log));

  // Join the fragments of the records, which are split over blocks of 32 KiB
  const records = [];
  let fragments = [];
  for (let block = 0; block < data.length; block += 32768) {
    let offset = block;
    while (offset + 7 <= Math.min(block + 32768, data.length)) {
      const length = data.readUInt16LE(offset + 4);
      const type = data[offset + 6];
      if (type === 0) {
        break;
      }
      fragments.push(data.subarray(offset + 7, offset + 7 + length));
      if (type === 1 || type === 4) {
        records.push(Buffer.concat(fragments));
        fragments = [];
      }
      offset += 7 + length;
    }
  }

  const values = new Map();
  for (const batch of records) {
    let offset = 12;
    const count = batch.readUInt32LE(8);
    for (let i = 0; i < count; i++) {
      const type = batch[offset++];
      let length;
      [length, offset] = readVarint(batch, offset);
      const key = batch.subarray(offset, offset + length);
      offset += length;
      if (type === 0) {
        continue;
      }
      [length, offset] = readVarint(batch, offset);
      const value = batch.subarray(offset, offset + length);
      offset += length;

      // The prefix of the key has the IDs of the database, the object store and the index, of which the sizes are in
      // the first byte. Index 1 has the records of the object store, with the version in front of the value.
      const idSizes = [(key[0] >> 5) + 1, ((key[0] >> 2) & 7) + 1, (key[0] & 3) + 1];
      const indexOffset = 1 + idSizes[0] + idSizes[1];
      const keyOffset = indexOffset + idSizes[2];
      if (key.length <= keyOffset || key.readUIntLE(indexOffset, idSizes[2]) !== 1 || key[keyOffset] !== 0x01) {
        continue;
      }
      // A string key, as UTF-16 big-endian
      const [chars, stringOffset] = readVarint(key, keyOffset + 1);
      const name = Buffer.from(key.subarray(stringOffset, stringOffset + chars * 2)).swap16().toString("utf16le");
      values.set(name, value.subarray(readVarint(value, 0)[1]));
    }
  }
  return values;
}

// The values of the records in SQLite, which are compressed with zstd if compression_type is 1
function readSQLite(path) {
  const { DatabaseSync } = process.getBuiltinModule("node:sqlite");
  const file = readdirSync(path).find((name) => !name.includes("-") && !name.includes("."));
  const db = new DatabaseSync(join(path, file), { readOnly: true });
  const values = new Map();
  for (const row of db.prepare("SELECT key, compression_type, value FROM records").all()) {
    // A string key, of which each byte is one more than the character
    const name = String.fromCharCode(...row.key.subarray(1, -1).map((byte) => byte - 1));
    const value = Buffer.from(row.value);
    values.set(name, row.compression_type === 1 ? zlib.zstdDecompressSync(value) : value);
  }
  return values;
}
