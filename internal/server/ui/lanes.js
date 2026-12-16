// RA lanes: one horizontal lane per router, one tick per advertisement.
// A tick's height is the router lifetime it announced; a hollow ring on
// the baseline is a lifetime of zero. Color says what the advertisement
// raised: nothing, a warning or a serious finding.
const NS = 'http://www.w3.org/2000/svg';

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v != null) el.setAttribute(k, v);
  }
  for (const k of kids.flat()) {
    if (k == null) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

function niceStep(span) {
  const target = span / 6;
  for (const step of [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400]) {
    if (step * 1000 >= target) return step * 1000;
  }
  return 86400000;
}

function tickLabel(ms) {
  const sec = Math.round(ms / 1000);
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m${sec % 60 ? String(sec % 60).padStart(2, '0') : ''}`;
  return `${Math.floor(sec / 3600)}h${Math.floor((sec % 3600) / 60) ? String(Math.floor((sec % 3600) / 60)).padStart(2, '0') : ''}`;
}

// lanes draws routers over [start, end]. levelOf maps a finding code to
// its level; bands are spans to shade across every lane, such as floods.
export function lanes({ routers, start, end, levelOf, bands = [], width = 1080, label = 250, laneH = 54, onTick, onLane }) {
  const t0 = Date.parse(start);
  const t1 = Math.max(Date.parse(end), t0 + 1000);
  const plotW = width - label - 16;
  const x = (t) => label + ((Date.parse(t) - t0) / (t1 - t0)) * plotW;
  const top = 8;
  const height = top + routers.length * laneH + 26;
  const maxLife = Math.max(1, ...routers.flatMap((r) => r.points.map((p) => p.lifetime)));
  const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, class: 'lanes', role: 'img', 'aria-label': `Router advertisements of ${routers.length} routers over time` });

  for (const b of bands) {
    const x0 = x(b.from);
    const x1 = Math.max(x(b.to), x0 + 3);
    svg.append(s('rect', { x: x0, y: top, width: x1 - x0, height: routers.length * laneH, class: 'band' }));
    svg.append(s('text', { x: x0 + 4, y: top + routers.length * laneH - 6, class: 'band-label' }, b.label));
  }

  const step = niceStep(t1 - t0);
  const axisY = top + routers.length * laneH;
  svg.append(s('line', { x1: label, x2: label + plotW, y1: axisY, y2: axisY, class: 'axis' }));
  for (let ms = 0; ms <= t1 - t0; ms += step) {
    const xx = label + (ms / (t1 - t0)) * plotW;
    svg.append(s('line', { x1: xx, x2: xx, y1: top, y2: axisY + 4, class: 'grid' }));
    svg.append(s('text', { x: xx, y: axisY + 18, class: 'tick-label' }, tickLabel(ms)));
  }

  routers.forEach((r, i) => {
    const y0 = top + i * laneH;
    const base = y0 + laneH - 10;
    const g = s('g', { class: `lane ${r.status}`, tabindex: '0', role: 'link', 'aria-label': `${r.addr}, ${r.ras} advertisements` });
    g.append(s('rect', { x: 0, y: y0, width, height: laneH, class: 'lane-hit' }));
    g.append(s('line', { x1: label, x2: label + plotW, y1: base, y2: base, class: 'baseline' }));
    g.append(s('text', { x: 0, y: y0 + 22, class: 'lane-addr' }, r.addr));
    const sub = [r.name || (r.status === 'unlisted' ? 'not in policy' : r.status === 'allowed' ? 'allowed' : 'seen'), `${r.ras} RA`];
    if (r.spoofed) sub.push(`${r.spoofed} spoofed`);
    g.append(s('text', { x: 0, y: y0 + 39, class: `lane-sub ${r.status}` }, sub.join(' · ')));
    for (const p of r.points) {
      const xx = x(p.at);
      const level = p.mark ? levelOf(p.mark) : 'ok';
      let mark;
      if (p.lifetime === 0) {
        mark = s('circle', { cx: xx, cy: base - 4, r: 3.2, class: `tick hollow ${level}` });
      } else {
        const ht = 6 + (p.lifetime / maxLife) * (laneH - 22);
        mark = s('line', { x1: xx, x2: xx, y1: base, y2: base - ht, class: `tick ${level}` });
      }
      if (onTick) {
        mark.addEventListener('mousemove', (e) => onTick(e, r, p));
        mark.addEventListener('mouseleave', () => onTick(null));
      }
      g.append(mark);
    }
    if (onLane) {
      g.addEventListener('click', () => onLane(r));
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter') onLane(r); });
    }
    svg.append(g);
  });
  return svg;
}
