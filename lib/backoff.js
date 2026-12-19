'use strict';
// Exponential backoff with a success reset. Pure, testable.
class Backoff {
  constructor({ baseMs = 60000, maxMs = 6 * 3600 * 1000, factor = 2, initialDelayMs = 0 } = {}) {
    this.baseMs = baseMs;
    this.maxMs = maxMs;
    this.factor = factor;
    this.current = initialDelayMs; // delay to apply on NEXT failure
  }

  // Call after a failure; returns the delay to wait before retrying.
  fail() {
    const delay = this.current === 0 ? this.baseMs : Math.min(this.maxMs, this.current * this.factor);
    this.current = delay;
    return delay;
  }

  // Call after success; resets the sequence.
  success() {
    this.current = 0;
  }

  get currentDelayMs() {
    return this.current;
  }
}

module.exports = { Backoff };
