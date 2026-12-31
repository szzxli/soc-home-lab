// Reusable 95% Wilson score confidence interval helper (no dependencies).
'use strict';

function wilsonCI(k, n, z) {
  z = z || 1.959963984540054; // 95% two-sided
  if (!n || n <= 0) return { k: 0, n: 0, rate: 0, low: 0, high: 1 };
  const p = k / n;
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / denom;
  return {
    k,
    n,
    rate: Number(p.toFixed(4)),
    low: Number(Math.max(0, center - margin).toFixed(3)),
    high: Number(Math.min(1, center + margin).toFixed(3))
  };
}

function fmtCI(ci) {
  return ci.k + '/' + ci.n + ' (' + (ci.rate * 100).toFixed(1) + '%, 95% CI ' + ci.low.toFixed(3) + '-' + ci.high.toFixed(3) + ')';
}

module.exports = { wilsonCI, fmtCI };
