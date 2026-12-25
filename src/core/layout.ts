/** Places the points of a graph so that connected ones sit together. The same graph always looks the same. */
export function layout(keys: string[], edges: { from: string; to: string }[], w: number, h: number, pad = 60): Map<string, { x: number; y: number }> {
  const n = keys.length;
  const at = new Map(keys.map((k, i) => [k, i]));
  const pairs = edges.map((e) => [at.get(e.from), at.get(e.to)]).filter((p): p is [number, number] => p[0] !== undefined && p[1] !== undefined);
  // a sunflower spiral spreads them evenly to start with
  const x = keys.map((_, i) => Math.sqrt(i + 0.5) * Math.cos(i * 2.39996) * 40);
  const y = keys.map((_, i) => Math.sqrt(i + 0.5) * Math.sin(i * 2.39996) * 40);
  const want = 90;
  const steps = 260;
  for (let s = 0; s < steps; s++) {
    const fx = new Float64Array(n), fy = new Float64Array(n);
    for (let i = 0; i < n; i++) {
      fx[i] -= x[i] * 0.05; fy[i] -= y[i] * 0.05 * (w / h);
      for (let j = i + 1; j < n; j++) {
        const dx = x[i] - x[j], dy = y[i] - y[j];
        const f = want * want / Math.max(dx * dx + dy * dy, 25);
        fx[i] += dx * f; fy[i] += dy * f; fx[j] -= dx * f; fy[j] -= dy * f;
      }
    }
    for (const [a, b] of pairs) {
      const dx = x[a] - x[b], dy = y[a] - y[b];
      const f = Math.hypot(dx, dy) / want;
      fx[a] -= dx * f; fy[a] -= dy * f; fx[b] += dx * f; fy[b] += dy * f;
    }
    const heat = 40 * (1 - s / steps) + 1;
    for (let i = 0; i < n; i++) { const d = Math.hypot(fx[i], fy[i]) || 1; const m = Math.min(d, heat); x[i] += fx[i] / d * m; y[i] += fy[i] / d * m; }
  }
  const x0 = Math.min(...x), y0 = Math.min(...y), dx = Math.max(...x) - x0, dy = Math.max(...y) - y0;
  const k = Math.min((w - 2 * pad) / (dx || 1), (h - 2 * pad) / (dy || 1), 2);
  return new Map(keys.map((key, i) => [key, { x: (w - dx * k) / 2 + (x[i] - x0) * k, y: (h - dy * k) / 2 + (y[i] - y0) * k }]));
}
