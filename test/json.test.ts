import { test } from "node:test";
import assert from "node:assert/strict";
import { InputError, isObject, lineColumn, parseJsonc, stripJsonc } from "../src/json.js";

const ok: Array<[string, string, unknown]> = [
  ["plain object", '{"a":1}', { a: 1 }],
  ["line comment", '{"a":1 // note\n}', { a: 1 }],
  ["block comment", '{"a":/* x */1}', { a: 1 }],
  ["multi-line block comment", '{\n/* one\n two */\n"a":1}', { a: 1 }],
  ["trailing comma in object", '{"a":1,}', { a: 1 }],
  ["trailing comma in array", "[1,2,]", [1, 2]],
  ["trailing comma then comment then close", '{"a":1, // x\n}', { a: 1 }],
  ["nested trailing commas", '{"a":[1,{"b":2,},],}', { a: [1, { b: 2 }] }],
  ["comment markers inside a string stay", '{"u":"http://x//y /* z */"}', { u: "http://x//y /* z */" }],
  ["escaped quote before comment marker", '{"s":"a\\"//b"}', { s: 'a"//b' }],
  ["escaped backslash at string end", '{"s":"a\\\\"} // tail', { s: "a\\" }],
  ["BOM is dropped", '﻿{"a":1}', { a: 1 }],
  ["top-level array", "[]", []],
  ["top-level string", '"x"', "x"],
  ["top-level number", "12", 12],
  ["duplicate keys: last wins", '{"a":1,"a":2}', { a: 2 }],
  ["comma inside string before brace", '{"a":",}"}', { a: ",}" }],
  ["unicode escapes", '{"a":"\\u00e9"}', { a: "é" }],
];
for (const [name, input, expected] of ok) {
  test(`parseJsonc accepts: ${name}`, () => {
    assert.deepEqual(JSON.parse(JSON.stringify(parseJsonc(input))), expected);
  });
}

const bad: Array<[string, string, string]> = [
  ["unterminated block comment", '{"a":1} /* oops', "syntax"],
  ["missing value", '{"a":}', "syntax"],
  ["single quotes", "{'a':1}", "syntax"],
  ["bare word", "hello", "syntax"],
  ["empty", "", "empty"],
  ["whitespace only", " \n\t ", "empty"],
  ["only a comment", "// nothing", "empty"],
  ["truncated", '{"a":[1,2', "syntax"],
];
for (const [name, input, kind] of bad) {
  test(`parseJsonc rejects: ${name}`, () => {
    assert.throws(
      () => parseJsonc(input),
      (error: unknown) => error instanceof InputError && error.kind === kind,
    );
  });
}

test("size cap is enforced before parsing", () => {
  assert.throws(
    () => parseJsonc('{"a":1}', { maxBytes: 3, maxDepth: 10 }),
    (error: unknown) => error instanceof InputError && error.kind === "too-large",
  );
});

test("depth cap rejects 100000 nested arrays without overflowing the stack", () => {
  const text = "[".repeat(100_000) + "]".repeat(100_000);
  assert.throws(
    () => parseJsonc(text),
    (error: unknown) => error instanceof InputError && error.kind === "too-deep",
  );
});

test("depth exactly at the cap is accepted, one more is not", () => {
  const limits = { maxBytes: 10_000, maxDepth: 5 };
  assert.deepEqual(parseJsonc("[[[[[]]]]]", limits), [[[[[]]]]]);
  assert.throws(() => parseJsonc("[[[[[[]]]]]]", limits), InputError);
});

test("brackets inside strings do not count towards depth", () => {
  const text = JSON.stringify({ a: "[".repeat(500) });
  assert.deepEqual(JSON.parse(JSON.stringify(parseJsonc(text))), { a: "[".repeat(500) });
});

test("__proto__ stays plain data and does not pollute", () => {
  const value = parseJsonc('{"__proto__":{"polluted":true},"x":1}');
  assert.ok(isObject(value));
  assert.equal(Object.getPrototypeOf(value), null);
  assert.equal(Object.hasOwn(value, "__proto__"), true);
  assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
});

test("nested objects also have a null prototype", () => {
  const value = parseJsonc('{"a":{"b":{"__proto__":1}}}') as Record<string, Record<string, unknown>>;
  assert.equal(Object.getPrototypeOf(value["a"]), null);
  assert.equal(Object.getPrototypeOf(value["a"]?.["b"]), null);
});

test("constructor and prototype keys are ordinary keys", () => {
  const value = parseJsonc('{"constructor":{"prototype":{"x":1}}}') as Record<string, unknown>;
  assert.equal(Object.hasOwn(value, "constructor"), true);
  assert.equal(({} as Record<string, unknown>)["x"], undefined);
});

test("syntax errors never repeat the input, which may hold a secret", () => {
  const secret = "ghp_" + "a1B2c3D4e5".repeat(4);
  const inputs = [`{"token":"${secret}",}}`, `{"token":"${secret}" "x":1}`, `{"token":${secret}}`, `{"token":"${secret}`];
  for (const input of inputs) {
    try {
      parseJsonc(input);
      assert.fail("expected a syntax error");
    } catch (error) {
      assert.ok(error instanceof InputError);
      assert.ok(!error.message.includes(secret), error.message);
      assert.ok(!error.message.includes("ghp_"), error.message);
    }
  }
});

test("syntax errors report a line and column when the engine gives a position", () => {
  try {
    parseJsonc('{\n  "a": 1\n  "b": 2\n}');
    assert.fail("expected a syntax error");
  } catch (error) {
    assert.ok(error instanceof InputError);
    assert.match(error.message, /^Invalid JSON( at line \d+, column \d+)?\.$/);
  }
});

test("stripJsonc keeps offsets: line breaks inside comments survive", () => {
  const stripped = stripJsonc('{"a":1, /* x\ny */ "b":2}', 10);
  assert.equal(stripped.split("\n").length, 2);
  assert.equal(stripped.length, '{"a":1, /* x\ny */ "b":2}'.length);
});

test("lineColumn counts lines and columns from one", () => {
  assert.deepEqual(lineColumn("ab\ncd", 0), { line: 1, column: 1 });
  assert.deepEqual(lineColumn("ab\ncd", 4), { line: 2, column: 2 });
  assert.deepEqual(lineColumn("ab", 99), { line: 1, column: 3 });
});

test("isObject separates objects from arrays, null and scalars", () => {
  assert.equal(isObject({}), true);
  assert.equal(isObject([]), false);
  assert.equal(isObject(null), false);
  assert.equal(isObject("x"), false);
});
