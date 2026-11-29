"use strict";

// The library itself runs on Node >= 18 (see package.json "engines"), but the
// test suite drives timers and Date through node:test's MockTimers using the
// options form `enable({ apis: [...], now })`, which includes "Date". That form
// arrived in Node 20.11.0 and 21.2.0 (earlier releases only accept an array of
// APIs and cannot mock Date). Fail with an explanation instead of a cryptic
// MockTimers error mid-suite.
const [major, minor] = process.versions.node.split(".").map(Number);
const supported =
    major > 21 || (major === 21 && minor >= 2) || (major === 20 && minor >= 11);
if (!supported) {
    console.error(
        `The ui-controls tests need Node >= 20.11 (or >= 21.2); found ${process.versions.node}. ` +
            "They use node:test MockTimers with a mocked Date. The library itself supports Node >= 18."
    );
    process.exit(1);
}
