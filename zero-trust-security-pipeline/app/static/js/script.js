// =========================================
// ZERO TRUST SECURITY PIPELINE
// Frontend interactions
// =========================================

document.addEventListener("DOMContentLoaded", function () {

    const themeToggle = document.getElementById("theme-toggle");
    const root = document.documentElement;

    function syncThemeToggle() {
        if (!themeToggle) return;

        const isDark = root.getAttribute("data-theme") === "dark";
        themeToggle.setAttribute("aria-pressed", String(isDark));
        themeToggle.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
        const label = themeToggle.querySelector("[data-theme-label]");
        if (label) label.textContent = isDark ? "Dark mode" : "Light mode";
    }

    syncThemeToggle();

    if (themeToggle) {
        themeToggle.addEventListener("click", function () {
            const nextTheme = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
            root.setAttribute("data-theme", nextTheme);
            syncThemeToggle();

            try {
                localStorage.setItem("securebuild-theme", nextTheme);
            } catch (error) {
                console.warn("SecureBuild could not save the theme preference.", error);
            }
        });
    }

    // Highlight placeholder modules when clicked.
    const placeholderLinks = document.querySelectorAll(".placeholder-link");

    placeholderLinks.forEach(function (link) {
        link.addEventListener("click", function (event) {
            event.preventDefault();

            alert("This module is under development. It will be connected by the team.");
        });
    });

    // Automatically hide flash messages.
    const flashMessages = document.querySelectorAll(".flash-message");

    flashMessages.forEach(function (message) {
        setTimeout(function () {
            message.style.transition = "opacity 0.5s ease";
            message.style.opacity = "0";

            setTimeout(function () {
                message.remove();
            }, 500);

        }, 4000);
    });

});
