/** Tiny dependency-free SVG charts (sparklines + bars) for the dashboard. */

export function sparkline(values: number[], opts: { width?: number; height?: number; color?: string } = {}): string {
    const width = opts.width ?? 240;
    const height = opts.height ?? 56;
    if (values.length < 2) return `<div class="spark-empty dim">not enough data yet</div>`;

    const max = Math.max(...values, 1);
    const min = Math.min(...values, 0);
    const span = max - min || 1;
    const stepX = width / (values.length - 1);
    const points = values.map((v, i) => `${(i * stepX).toFixed(1)},${(height - ((v - min) / span) * (height - 8) - 4).toFixed(1)}`);
    const color = opts.color ?? "var(--accent)";

    return `<svg class="spark" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" aria-hidden="true">
        <polyline points="${points.join(" ")}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>
        <polygon points="${points.join(" ")},${width},${height} 0,${height}" fill="${color}" opacity="0.08"/>
    </svg>`;
}

export function barChart(items: { label: string; value: number; color?: string }[], opts: { height?: number } = {}): string {
    if (items.length === 0) return `<div class="empty dim">no data</div>`;
    const height = opts.height ?? 160;
    const max = Math.max(...items.map((i) => i.value), 1);

    return `<div class="bars" style="--bar-h:${height}px">
        ${items.map((item) => `
            <div class="bar-col" title="${item.label}: ${item.value}">
                <div class="bar-fill" style="height:${Math.max(2, (item.value / max) * 100)}%;background:${item.color ?? "var(--accent)"}"></div>
                <div class="bar-label">${item.label}</div>
            </div>`).join("")}
    </div>`;
}

/** Horizontal capacity meter (e.g. scheduled lead time, port usage). */
export function meter(fraction: number, color = "var(--accent)"): string {
    const pct = Math.round(Math.min(Math.max(fraction, 0), 1) * 100);
    return `<div class="meter"><div class="meter-fill" style="width:${pct}%;background:${color}"></div></div>`;
}