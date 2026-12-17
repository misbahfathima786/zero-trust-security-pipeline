// ========================================================
// SECUREBUILD HOMEPAGE INTERACTIONS (home.js)
// ========================================================

document.addEventListener("DOMContentLoaded", function () {
    const navbar = document.getElementById("sb-navbar");
    const toggleBtn = document.getElementById("sb-nav-toggle");
    const navMenu = document.getElementById("sb-nav-menu");

    // 1. Sticky navbar scroll elevation
    function updateNavState() {
        if (!navbar) return;
        navbar.classList.toggle("is-scrolled", window.scrollY > 12);
    }
    updateNavState();
    window.addEventListener("scroll", updateNavState, { passive: true });

    // 2. Responsive mobile menu toggle
    if (toggleBtn && navMenu) {
        toggleBtn.addEventListener("click", function () {
            const isOpen = navMenu.classList.toggle("is-open");
            toggleBtn.setAttribute("aria-expanded", String(isOpen));
        });

        navMenu.querySelectorAll("a[href^='#']").forEach(function (link) {
            link.addEventListener("click", function () {
                navMenu.classList.remove("is-open");
                toggleBtn.setAttribute("aria-expanded", "false");
            });
        });
    }

    // 3. Scroll reveal animations
    const revealEls = document.querySelectorAll(".sb-reveal");
    if ("IntersectionObserver" in window && revealEls.length > 0) {
        const observer = new IntersectionObserver(
            function (entries, obs) {
                entries.forEach(function (entry) {
                    if (entry.isIntersecting) {
                        entry.target.classList.add("is-visible");
                        obs.unobserve(entry.target);
                    }
                });
            },
            { threshold: 0.12 }
        );
        revealEls.forEach(function (el) {
            observer.observe(el);
        });
    } else {
        revealEls.forEach(function (el) {
            el.classList.add("is-visible");
        });
    }
});
