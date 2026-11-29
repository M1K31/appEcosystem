"use strict";

// The library itself runs on Node >= 18 (see package.json "engines"), but the
// test suite drives timers and Date through node:test's MockTimers, whose
// `{ apis: [...], now }` form (including "Date") exists from Node 20.4. Fail
// with an explanation instead of a cryptic MockTimers error mid-suite.
const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 20 || (major === 20 && minor < 4)) {
    console.error(
        `The ui-controls tests need Node >= 20.4 (found ${process.versions.node}): ` +
            "they use node:test MockTimers with a mocked Date. The library itself supports Node >= 18."
    );
    process.exit(1);
}
