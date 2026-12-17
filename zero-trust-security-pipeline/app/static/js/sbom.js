// ========================================================
// PAGE 6: SOFTWARE BILL OF MATERIALS (SBOM) INTERACTION SCRIPT
// ========================================================

document.addEventListener("DOMContentLoaded", function () {
    const runSelect = document.getElementById("sbom-run-select");
    const exportBtn = document.getElementById("export-sbom-btn");
    const exportMenu = document.getElementById("sbom-export-menu");

    const searchInput = document.getElementById("sbom-search-input");
    const statusFilter = document.getElementById("sbom-status-filter");
    const typeFilter = document.getElementById("sbom-type-filter");
    const licenseFilter = document.getElementById("sbom-license-filter");
    const resetBtn = document.getElementById("reset-sbom-filter");
    const noMatchBox = document.getElementById("sbom-no-match");
    const tableEl = document.getElementById("sbom-table");
    const tableWrap = tableEl ? tableEl.closest(".table-wrap") : null;
    const paginationWrap = document.getElementById("sbom-pagination");
    const paginationInfo = document.getElementById("sbom-pagination-info");
    const pageControls = document.getElementById("sbom-page-controls");

    const modal = document.getElementById("component-modal");
    const modalClose = document.getElementById("comp-modal-close");
    const modalName = document.getElementById("comp-modal-name");
    const modalBadge = document.getElementById("comp-modal-badge");
    const modalVersion = document.getElementById("comp-modal-version");
    const modalLicense = document.getElementById("comp-modal-license");
    const modalPurl = document.getElementById("comp-modal-purl");
    const modalType = document.getElementById("comp-modal-type");
    const modalEcosystem = document.getElementById("comp-modal-ecosystem");
    const modalVuln = document.getElementById("comp-modal-vuln");
    const modalDesc = document.getElementById("comp-modal-desc");

    const graphModal = document.getElementById("graph-modal");
    const graphModalClose = document.getElementById("graph-modal-close");

    // 1. Project / Build selector
    if (runSelect) {
        runSelect.addEventListener("change", function () {
            const url = new URL(window.location.href);
            url.searchParams.set("run_id", runSelect.value);
            window.location.href = url.toString();
        });
    }

    // 2. Export SBOM dropdown
    if (exportBtn && exportMenu) {
        exportBtn.addEventListener("click", function (e) {
            e.stopPropagation();
            const isOpen = !exportMenu.hidden;
            exportMenu.hidden = isOpen;
            exportBtn.setAttribute("aria-expanded", String(!isOpen));
        });

        document.addEventListener("click", function (e) {
            if (!exportMenu.hidden && !e.target.closest("#sbom-export-dropdown")) {
                exportMenu.hidden = true;
                exportBtn.setAttribute("aria-expanded", "false");
            }
        });
    }

    // 3. Render Security Insights Donut Chart
    const donutSvg = document.getElementById("sbom-insights-donut");
    if (donutSvg) {
        const segments = [
            { count: Number(donutSvg.dataset.critical || 0), color: "var(--severity-critical)" },
            { count: Number(donutSvg.dataset.high || 0), color: "var(--severity-high)" },
            { count: Number(donutSvg.dataset.medium || 0), color: "var(--severity-medium)" },
            { count: Number(donutSvg.dataset.low || 0), color: "var(--severity-low)" }
        ];
        const total = segments.reduce((sum, s) => sum + s.count, 0);
        const radius = 44;
        const circumference = 2 * Math.PI * radius;
        let offset = 0;

        if (total > 0) {
            segments.forEach(function (seg) {
                if (seg.count <= 0) return;
                const len = (seg.count / total) * circumference;
                const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
                circle.setAttribute("class", "sbom-donut-segment");
                circle.setAttribute("cx", "60");
                circle.setAttribute("cy", "60");
                circle.setAttribute("r", String(radius));
                circle.setAttribute("stroke", seg.color);
                circle.setAttribute("stroke-dasharray", `${len} ${circumference - len}`);
                circle.setAttribute("stroke-dashoffset", String(-offset));
                donutSvg.appendChild(circle);
                offset += len;
            });
        }
    }

    // 4. Filtering & Pagination
    const PAGE_SIZE = 5;
    let currentPage = 1;

    function getMatchingRows() {
        const query = (searchInput ? searchInput.value : "").trim().toLowerCase();
        const selectedStatus = statusFilter ? statusFilter.value : "all";
        const selectedType = typeFilter ? typeFilter.value : "all";
        const selectedLicense = licenseFilter ? licenseFilter.value : "all";

        const allRows = Array.from(document.querySelectorAll("#sbom-table-body tr"));
        const matching = [];

        allRows.forEach(function (row) {
            const name = row.getAttribute("data-name") || "";
            const depType = row.getAttribute("data-type") || "";
            const lic = row.getAttribute("data-license") || "";
            const sev = row.getAttribute("data-severity") || "none";
            const vulnCount = Number(row.getAttribute("data-vuln-count") || 0);

            const matchesQuery = !query || name.includes(query);
            const matchesType = selectedType === "all" || depType === selectedType;
            const matchesLic = selectedLicense === "all" || lic === selectedLicense;
            let matchesStatus = true;
            if (selectedStatus === "vulnerable") {
                matchesStatus = vulnCount > 0;
            } else if (selectedStatus !== "all") {
                matchesStatus = sev === selectedStatus;
            }

            if (matchesQuery && matchesType && matchesLic && matchesStatus) {
                matching.push(row);
            } else {
                row.hidden = true;
            }
        });

        return { allRows, matching };
    }

    function renderPageButtons(totalPages) {
        if (!pageControls) return;
        pageControls.innerHTML = "";
        if (totalPages <= 1) return;

        function makeBtn(label, targetPage, disabled, active) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "sbom-page-btn" + (active ? " is-active" : "");
            btn.textContent = label;
            btn.disabled = disabled;
            btn.addEventListener("click", function () {
                currentPage = targetPage;
                applySbomFilters(false);
            });
            return btn;
        }

        pageControls.appendChild(makeBtn("‹", currentPage - 1, currentPage <= 1, false));
        for (let p = 1; p <= totalPages; p++) {
            pageControls.appendChild(makeBtn(String(p), p, false, p === currentPage));
        }
        pageControls.appendChild(makeBtn("›", currentPage + 1, currentPage >= totalPages, false));
    }

    function applySbomFilters(resetPage = true) {
        if (resetPage) currentPage = 1;
        const { allRows, matching } = getMatchingRows();
        const totalMatching = matching.length;
        const totalPages = Math.max(1, Math.ceil(totalMatching / PAGE_SIZE));
        if (currentPage > totalPages) currentPage = totalPages;

        const startIdx = (currentPage - 1) * PAGE_SIZE;
        const endIdx = startIdx + PAGE_SIZE;

        matching.forEach(function (row, idx) {
            row.hidden = idx < startIdx || idx >= endIdx;
        });

        if (tableWrap) tableWrap.hidden = totalMatching === 0;
        if (noMatchBox) noMatchBox.hidden = totalMatching > 0;
        if (paginationWrap) paginationWrap.hidden = totalMatching === 0;

        if (paginationInfo && totalMatching > 0) {
            const shownStart = startIdx + 1;
            const shownEnd = Math.min(endIdx, totalMatching);
            paginationInfo.textContent = `Showing ${shownStart}–${shownEnd} of ${totalMatching} components` +
                (totalMatching !== allRows.length ? ` (filtered from ${allRows.length})` : "");
        }

        renderPageButtons(totalPages);
    }

    if (searchInput) searchInput.addEventListener("input", () => applySbomFilters(true));
    if (statusFilter) statusFilter.addEventListener("change", () => applySbomFilters(true));
    if (typeFilter) typeFilter.addEventListener("change", () => applySbomFilters(true));
    if (licenseFilter) licenseFilter.addEventListener("change", () => applySbomFilters(true));

    if (resetBtn) {
        resetBtn.addEventListener("click", function () {
            if (searchInput) searchInput.value = "";
            if (statusFilter) statusFilter.value = "all";
            if (typeFilter) typeFilter.value = "all";
            if (licenseFilter) licenseFilter.value = "all";
            applySbomFilters(true);
        });
    }

    if (tableEl) {
        applySbomFilters(true);
    }

    // 5. SBOM Details Tabs
    const tabs = document.querySelectorAll(".sbom-tab");
    const panels = document.querySelectorAll(".sbom-tab-panel");
    tabs.forEach(function (tab) {
        tab.addEventListener("click", function () {
            const target = tab.getAttribute("data-tab");
            tabs.forEach(t => {
                const active = t === tab;
                t.classList.toggle("is-active", active);
                t.setAttribute("aria-selected", String(active));
            });
            panels.forEach(panel => {
                const show = panel.id === `sbom-tab-${target}`;
                panel.hidden = !show;
                panel.classList.toggle("is-active", show);
            });
        });
    });

    // 6. Dependency Graph SVG Renderer
    function renderDependencyGraph(container, width, height) {
        if (!container) return;
        let nodes = [];
        try {
            nodes = JSON.parse(container.getAttribute("data-nodes") || "[]");
        } catch (err) {
            nodes = [];
        }
        const rootName = container.getAttribute("data-root") || "project";
        const cx = width / 2;
        const cy = height / 2;
        const rx = width * 0.36;
        const ry = height * 0.35;

        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
        svg.setAttribute("width", "100%");
        svg.setAttribute("height", String(height));

        nodes.forEach(function (node, idx) {
            const angle = (2 * Math.PI * idx) / Math.max(nodes.length, 1) - Math.PI / 2;
            const nx = cx + rx * Math.cos(angle);
            const ny = cy + ry * Math.sin(angle);

            const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
            const ctrlX = (cx + nx) / 2;
            path.setAttribute("d", `M ${cx} ${cy} Q ${ctrlX} ${ny} ${nx} ${ny}`);
            path.setAttribute("fill", "none");
            path.setAttribute("stroke", node.type === "Direct" ? "var(--primary)" : "var(--border)");
            path.setAttribute("stroke-width", node.type === "Direct" ? "1.8" : "1.2");
            path.setAttribute("stroke-opacity", "0.75");
            svg.appendChild(path);

            const pillW = 112;
            const pillH = 28;
            const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
            rect.setAttribute("x", String(nx - pillW / 2));
            rect.setAttribute("y", String(ny - pillH / 2));
            rect.setAttribute("width", String(pillW));
            rect.setAttribute("height", String(pillH));
            rect.setAttribute("rx", "8");
            rect.setAttribute("fill", "var(--surface)");
            rect.setAttribute("stroke", node.vulnerability_count > 0 ? "var(--danger-color)" : "var(--border)");
            rect.setAttribute("stroke-width", "1.4");
            svg.appendChild(rect);

            const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
            label.setAttribute("x", String(nx));
            label.setAttribute("y", String(ny + 4));
            label.setAttribute("text-anchor", "middle");
            label.setAttribute("font-size", "11.5");
            label.setAttribute("font-weight", "600");
            label.setAttribute("fill", "var(--text-primary)");
            const nameText = node.name.length > 13 ? node.name.slice(0, 12) + "…" : node.name;
            label.textContent = nameText;
            svg.appendChild(label);
        });

        // Root node in center
        const rootCircle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        rootCircle.setAttribute("cx", String(cx));
        rootCircle.setAttribute("cy", String(cy));
        rootCircle.setAttribute("r", "42");
        rootCircle.setAttribute("fill", "var(--primary)");
        rootCircle.setAttribute("stroke", "var(--primary-light)");
        rootCircle.setAttribute("stroke-width", "5");
        svg.appendChild(rootCircle);

        const rootLabel = document.createElementNS("http://www.w3.org/2000/svg", "text");
        rootLabel.setAttribute("x", String(cx));
        rootLabel.setAttribute("y", String(cy + 4));
        rootLabel.setAttribute("text-anchor", "middle");
        rootLabel.setAttribute("font-size", "11");
        rootLabel.setAttribute("font-weight", "700");
        rootLabel.setAttribute("fill", "#ffffff");
        rootLabel.textContent = rootName.length > 12 ? rootName.slice(0, 11) + "…" : rootName;
        svg.appendChild(rootLabel);

        container.innerHTML = "";
        container.appendChild(svg);
    }

    const previewGraph = document.getElementById("sbom-graph-preview");
    const fullGraph = document.getElementById("sbom-graph-full");
    if (previewGraph) renderDependencyGraph(previewGraph, 520, 240);

    document.querySelectorAll(".btn-open-full-graph").forEach(function (btn) {
        btn.addEventListener("click", function () {
            if (!graphModal) return;
            if (fullGraph) renderDependencyGraph(fullGraph, 780, 430);
            graphModal.showModal();
        });
    });

    if (graphModalClose && graphModal) {
        graphModalClose.addEventListener("click", () => graphModal.close());
        graphModal.addEventListener("click", (e) => {
            if (e.target === graphModal) graphModal.close();
        });
    }

    // 7. Component Details Modal
    document.addEventListener("click", function (e) {
        const btn = e.target.closest(".btn-view-component");
        if (!btn || !modal) return;

        try {
            const raw = btn.getAttribute("data-component");
            const comp = JSON.parse(raw);

            if (modalName) modalName.textContent = comp.name;
            if (modalVersion) modalVersion.textContent = comp.version || "N/A";
            if (modalLicense) modalLicense.textContent = comp.license || "Unknown";
            if (modalPurl) modalPurl.textContent = comp.purl || "N/A";
            if (modalType) modalType.textContent = `${comp.type} Dependency`;
            if (modalEcosystem) modalEcosystem.textContent = comp.ecosystem || "Python";
            if (modalVuln) modalVuln.textContent = comp.vulnerability_status || "None";
            if (modalDesc) modalDesc.textContent = comp.description || "No package description available.";

            if (modalBadge) {
                modalBadge.className = `dep-badge dep-badge--${comp.type.toLowerCase()}`;
                modalBadge.textContent = comp.type;
            }

            modal.showModal();
        } catch (err) {
            console.error("Error displaying component modal:", err);
        }
    });

    if (modalClose && modal) {
        modalClose.addEventListener("click", function () {
            modal.close();
        });
        modal.addEventListener("click", function (e) {
            if (e.target === modal) {
                modal.close();
            }
        });
    }
});
