// Write the output of v8.serialize() and v8.Serializer of Node.js to the directory of the first argument.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import v8 from "node:v8";

import { commonValues, commonViews } from "./common.mjs";

const out = process.argv[2];

function write(name, data) {
  writeFileSync(join(out, `${name}.bin`), data);
}

// The default serializer of Node.js, which writes typed arrays as host objects
for (const [name, value] of Object.entries(commonValues())) {
  write(name, v8.serialize(value));
}

write("views_node", v8.serialize({ ...commonViews(), buffer: Buffer.from("buffer") }));

// The serializer of V8 without the host objects of Node.js, which writes views after their ArrayBuffer
function serialize(...values) {
  const serializer = new v8.Serializer();
  serializer.writeHeader();
  for (const value of values) {
    serializer.writeValue(value);
  }
  return serializer.releaseBuffer();
}

write("views_v8", serialize(commonViews()));

// Two values in one stream, of which the second refers to an object of the first
const first = { first: true };
write("multiple", serialize(first, { ref: first }, "third"));

// Deeper than the recursion limit of Python, but not of V8
const deep = [];
let current = deep;
for (let i = 1; i < 3000; i++) {
  const next = [];
  current.push(next);
  current = next;
}
current.push("bottom");
write("deep", v8.serialize(deep));

// A typed array of an immutable ArrayBuffer, which Node.js writes with the ArrayBuffer as a value
if (typeof ArrayBuffer.prototype.sliceToImmutable === "function") {
  write("immutable", v8.serialize(new Uint8Array([7, 8, 9]).buffer.sliceToImmutable()));
  write("immutable_view", v8.serialize(new Uint16Array(new Uint16Array([1, 2]).buffer.sliceToImmutable())));
}

console.log(`Node.js ${process.version}, V8 ${process.versions.v8}`);
