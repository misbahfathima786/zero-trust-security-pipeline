// ========================================================
// REPORTS MODULE INTERACTIONS & CHARTS (reports.js)
// ========================================================

document.addEventListener("DOMContentLoaded", function () {
    // 0. Auto-submit filters when select or date inputs change
    const filterForm = document.getElementById("reports-filter-form");
    if (filterForm) {
        filterForm.querySelectorAll("select, input[type='date']").forEach(function (el) {
            el.addEventListener("change", function () {
                filterForm.submit();
            });
        });
    }

    // 1. Report section tabs
    const tabs = document.querySelectorAll(".reports-tab");
    const panels = document.querySelectorAll(".reports-tab-panel");

    tabs.forEach(function (tab) {
        tab.addEventListener("click", function () {
            const target = tab.getAttribute("data-tab");
            tabs.forEach(function (t) {
                const active = t === tab;
                t.classList.toggle("is-active", active);
                t.setAttribute("aria-selected", String(active));
            });
            panels.forEach(function (panel) {
                const show = panel.id === `reports-tab-${target}`;
                panel.hidden = !show;
                panel.classList.toggle("is-active", show);
            });
        });
    });

    // 2. Render Security Findings Trend SVG Chart
    const trendBox = document.getElementById("reports-trend-chart");
    if (trendBox) {
        let series = [];
        try {
            series = JSON.parse(trendBox.getAttribute("data-series") || "[]");
        } catch (err) {
            series = [];
        }

        if (series.length === 0) {
            trendBox.innerHTML = '<span class="reports-muted">No scan trend data available for the selected filters.</span>';
        } else {
            const width = 460;
            const height = 180;
            const padL = 32;
            const padR = 16;
            const padT = 18;
            const padB = 28;
            const maxVal = Math.max(
                1,
                ...series.map(d => Math.max(Number(d.vulns || 0), Number(d.secrets || 0)))
            );
            const plotW = width - padL - padR;
            const plotH = height - padT - padB;
            const stepX = series.length > 1 ? plotW / (series.length - 1) : plotW / 2;

            const vulnPoints = series.map((d, i) => {
                const x = series.length > 1 ? padL + i * stepX : padL + plotW / 2;
                const y = padT + plotH - (Number(d.vulns || 0) / maxVal) * plotH;
                return { x, y, label: d.label, val: d.vulns };
            });

            const secPoints = series.map((d, i) => {
                const x = series.length > 1 ? padL + i * stepX : padL + plotW / 2;
                const y = padT + plotH - (Number(d.secrets || 0) / maxVal) * plotH;
                return { x, y, label: d.label, val: d.secrets };
            });

            const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
            svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
            svg.setAttribute("width", "100%");
            svg.setAttribute("height", String(height));

            // Baseline
            const base = document.createElementNS("http://www.w3.org/2000/svg", "line");
            base.setAttribute("x1", String(padL));
            base.setAttribute("y1", String(padT + plotH));
            base.setAttribute("x2", String(width - padR));
            base.setAttribute("y2", String(padT + plotH));
            base.setAttribute("stroke", "var(--border)");
            svg.appendChild(base);

            function drawLine(points, color) {
                if (points.length > 1) {
                    const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
                    poly.setAttribute("fill", "none");
                    poly.setAttribute("stroke", color);
                    poly.setAttribute("stroke-width", "2.4");
                    poly.setAttribute("points", points.map(p => `${p.x},${p.y}`).join(" "));
                    svg.appendChild(poly);
                }
                points.forEach(p => {
                    const dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
                    dot.setAttribute("cx", String(p.x));
                    dot.setAttribute("cy", String(p.y));
                    dot.setAttribute("r", "4");
                    dot.setAttribute("fill", color);
                    const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
                    title.textContent = `${p.label}: ${p.val}`;
                    dot.appendChild(title);
                    svg.appendChild(dot);
                });
            }

            drawLine(vulnPoints, "var(--primary)");
            drawLine(secPoints, "var(--danger-color)");

            vulnPoints.forEach(p => {
                const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
                txt.setAttribute("x", String(p.x));
                txt.setAttribute("y", String(height - 8));
                txt.setAttribute("text-anchor", "middle");
                txt.setAttribute("font-size", "10.5");
                txt.setAttribute("fill", "var(--text-secondary)");
                txt.textContent = p.label;
                svg.appendChild(txt);
            });

            trendBox.innerHTML = "";
            trendBox.appendChild(svg);
        }
    }

    // 3. Render Vulnerability Severity Bar Chart
    const sevBox = document.getElementById("reports-severity-chart");
    if (sevBox) {
        let sev = {};
        try {
            sev = JSON.parse(sevBox.getAttribute("data-severity") || "{}");
        } catch (err) {
            sev = {};
        }

        const items = [
            { label: "Critical", count: Number(sev.critical || 0), color: "var(--severity-critical)" },
            { label: "High", count: Number(sev.high || 0), color: "var(--severity-high)" },
            { label: "Medium", count: Number(sev.medium || 0), color: "var(--severity-medium)" },
            { label: "Low", count: Number(sev.low || 0), color: "var(--severity-low)" }
        ];
        const maxSev = Math.max(1, ...items.map(i => i.count));
        const width = 460;
        const height = 180;
        const barW = 58;
        const gap = 38;
        const startX = 56;
        const baseY = 148;
        const maxH = 110;

        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
        svg.setAttribute("width", "100%");
        svg.setAttribute("height", String(height));

        items.forEach((item, idx) => {
            const x = startX + idx * (barW + gap);
            const h = item.count > 0 ? Math.max(8, (item.count / maxSev) * maxH) : 4;
            const y = baseY - h;

            const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
            rect.setAttribute("x", String(x));
            rect.setAttribute("y", String(y));
            rect.setAttribute("width", String(barW));
            rect.setAttribute("height", String(h));
            rect.setAttribute("rx", "6");
            rect.setAttribute("fill", item.color);
            svg.appendChild(rect);

            const valTxt = document.createElementNS("http://www.w3.org/2000/svg", "text");
            valTxt.setAttribute("x", String(x + barW / 2));
            valTxt.setAttribute("y", String(y - 6));
            valTxt.setAttribute("text-anchor", "middle");
            valTxt.setAttribute("font-size", "12");
            valTxt.setAttribute("font-weight", "700");
            valTxt.setAttribute("fill", "var(--text-primary)");
            valTxt.textContent = String(item.count);
            svg.appendChild(valTxt);

            const lblTxt = document.createElementNS("http://www.w3.org/2000/svg", "text");
            lblTxt.setAttribute("x", String(x + barW / 2));
            lblTxt.setAttribute("y", String(baseY + 18));
            lblTxt.setAttribute("text-anchor", "middle");
            lblTxt.setAttribute("font-size", "11.5");
            lblTxt.setAttribute("fill", "var(--text-secondary)");
            lblTxt.textContent = item.label;
            svg.appendChild(lblTxt);
        });

        sevBox.innerHTML = "";
        sevBox.appendChild(svg);
    }
});
