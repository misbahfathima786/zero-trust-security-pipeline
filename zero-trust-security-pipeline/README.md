# 🔐 Software Supply Chain Security – Zero-Trust Security Enforcement Pipeline

## 📌 About the Project

This project aims to improve software supply chain security by automatically checking application code and dependencies for potential security issues.

The pipeline will use security scanning tools and automated workflows to identify risks and enforce defined security policies.

## ⚠️ Problem Statement

Software projects may contain exposed secrets, vulnerable dependencies, and insecure container images. Identifying these issues early helps reduce security risks during software development.

## 🎯 Objectives

- ⚙️ Automate security checks through GitHub Actions.
- 🔑 Detect exposed secrets using Gitleaks.
- 🛡️ Scan dependencies and container images using Trivy.
- 🚦 Enforce configurable security pass/fail rules.
- 📊 Build a Flask-based security dashboard.
- 📦 Generate a Software Bill of Materials (SBOM).
- 📈 Maintain scan history and analyze security trends.

## 🧰 Technology Stack

- 🐍 Python and Flask
- 🐙 Git and GitHub
- 🐳 Docker
- 🔄 GitHub Actions
- 🔍 Gitleaks
- 🛡️ Trivy

## Authentication setup

Email/password registration is enabled without an invitation code.

Google and GitHub login are optional and require OAuth client credentials in the
project `.env` file:

```env
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
```

Configure these callback URLs in the provider's OAuth application settings:

- Google: `http://127.0.0.1:5000/oauth/google/callback`
- GitHub: `http://127.0.0.1:5000/oauth/github/callback`

For a deployed site, replace `http://127.0.0.1:5000` with the deployed base URL.
Restart Flask after changing OAuth credentials.

## 🚧 Project Status

Initial setup and development.

## 👥 Team

- **Kamakshi** — Application and Container
- **Misbah** — GitHub and CI/CD
- **Likhitha** — Security Scanning
- **Meenakshi** — Policy, Testing and Reporting
