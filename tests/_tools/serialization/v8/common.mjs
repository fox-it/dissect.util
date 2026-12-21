// Values that both Node.js and Chromium serialize, so the tests can compare the output of both.
//
// Part of the values are the test cases of worker-tools/v8-value-serializer:
// https://github.com/worker-tools/v8-value-serializer/blob/master/v8-value-serializer-core/v8-value-serializer.test.ts

export function commonValues() {
  const circular = { name: "root" };
  circular.self = circular;
  circular.list = [circular, circular];

  const errorWithSelfCause = new Error("self");
  errorWithSelfCause.cause = errorWithSelfCause;

  const arrayWithProperties = [1, , 3];
  arrayWithProperties.foo = "bar";

  const sparse = [];
  sparse[1000000] = "last";
  sparse[5] = "five";
  sparse.foo = "bar";

  const mapKey = { key: true };
  const selfMap = new Map();
  selfMap.set(selfMap, selfMap);

  return {
    primitives: {
      null: null,
      undefined: undefined,
      true: true,
      false: false,
      int: 42,
      negative: -31337,
      uint: 2 ** 31,
      double: 1.5,
      negative_zero: -0,
      nan: NaN,
      infinity: -Infinity,
      max_safe: Number.MAX_SAFE_INTEGER + 2,
      max_value: Number.MAX_VALUE,
    },
    strings: [
      "",
      "Hello",
      "Qu\u00e9bec",
      "\u2603",
      "\ud83d\ude0a",
      "\ud834",
      "\udd1e\u0061",
      "a".repeat(129),
      "\u00c3\u00a9",
    ],
    bigints: [0n, 255n, 2n ** 64n, -(2n ** 64n), 2n ** 1024n, BigInt(Number.MIN_SAFE_INTEGER)],
    wrappers: [new String("s"), new Boolean(true), new Boolean(false), new Number(3), Object(1n)],
    arrays: {
      dense: [1, 2, 3],
      holes: [1, , undefined, 4],
      leading_holes: [, , 3, , ,],
      properties: arrayWithProperties,
      sparse: sparse,
    },
    keys: { 0: 255, 1: 255, length: 2, 4294967294: "max index", 4294967295: "not an index", "-1": "negative" },
    dates: [
      new Date(Date.UTC(2024, 0, 2, 3, 4, 5, 678)),
      new Date(-1),
      new Date(-8.64e15),
      new Date(NaN),
    ],
    regexps: [/xyz/, /xyz/dgimsy, /[\p{L}--[a-z]]/v, /\u{1F600}/u],
    collections: {
      map: new Map([
        [1, "number"],
        ["1", "string"],
        [true, "boolean"],
        [mapKey, "object"],
      ]),
      set: new Set([1, "1", true, mapKey, null]),
      self_map: selfMap,
      shared_key: mapKey,
    },
    buffers: {
      empty: new ArrayBuffer(0),
      bytes: new Uint8Array([0, 128, 255]).buffer,
    },
    errors: [
      new Error(),
      new Error("message"),
      new SyntaxError("syntax", { cause: new TypeError("type", { cause: null }) }),
      new EvalError("eval"),
      new RangeError("range"),
      new ReferenceError("reference"),
      new URIError("uri"),
      errorWithSelfCause,
    ],
    circular: circular,
  };
}

// Typed arrays and DataViews, which V8 writes after their ArrayBuffer, and Node.js as host objects by default
export function commonViews() {
  const shared = new ArrayBuffer(16);
  new Uint8Array(shared).set([...Array(16).keys()]);
  const resizable = new ArrayBuffer(8, { maxByteLength: 64 });
  new Uint8Array(resizable).set([1, 2, 3, 4, 5, 6, 7, 8]);

  return {
    int8: new Int8Array([-1, 0, 1]),
    uint8: new Uint8Array([1, 2, 3]),
    clamped: new Uint8ClampedArray([255]),
    int16: new Int16Array([-2, 2]),
    uint16: new Uint16Array([65535]),
    int32: new Int32Array([-3]),
    uint32: new Uint32Array([4294967295]),
    float16: new Float16Array([1.5]),
    float32: new Float32Array([0.5]),
    float64: new Float64Array([0.1]),
    bigint64: new BigInt64Array([-1n]),
    biguint64: new BigUint64Array([2n ** 64n - 1n]),
    dataview: new DataView(shared, 4, 8),
    subarray: new Uint16Array(shared, 2, 3),
    shared_a: new Uint8Array(shared, 0, 4),
    shared_b: new Float32Array(shared, 4, 2),
    resizable: new ArrayBuffer(4, { maxByteLength: 8 }),
    length_tracking: new Uint16Array(resizable, 2),
    fixed_on_resizable: new Uint8Array(resizable, 0, 2),
  };
}
