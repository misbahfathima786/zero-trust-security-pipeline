# SecureBuild
### Zero-Trust Software Supply Chain Security Platform

<p align="center">
  <strong>Secure your software supply chain. Detect risks before deployment.</strong>
</p>

SecureBuild is a Flask-based software supply chain security platform that helps developers identify security risks throughout the software development lifecycle. It automates security scanning, detects exposed secrets, identifies vulnerable dependencies, generates Software Bills of Materials (SBOMs), and evaluates security policies before software moves through the development pipeline.

---

## Overview

Modern applications depend on open-source libraries, third-party packages, container images, and external tools. These dependencies can introduce vulnerabilities and security risks into software projects.

SecureBuild provides a centralized security workflow to help developers:

- Detect exposed credentials and secrets.
- Identify vulnerable software dependencies.
- Generate and inspect SBOMs.
- Evaluate security policies.
- Review scan results and security reports.
- Understand security findings through an AI Security Assistant.

## Key Features

| Feature | Description |
|---|---|
| Secret Detection | Identifies accidentally exposed secrets using Gitleaks. |
| Vulnerability Scanning | Detects known vulnerabilities in dependencies and supported container images using Trivy. |
| SBOM Generation | Generates software component inventories in CycloneDX and SPDX formats. |
| Policy Center | Defines and evaluates security rules with Pass, Fail, or Review decisions. |
| Security Reports | Presents scan summaries, vulnerabilities, secret findings, and policy results. |
| Scan Management | Tracks scan jobs, execution status, and results. |
| AI Security Assistant | Helps explain security findings and answer security-related questions. |
| Dashboard | Provides a centralized view of project security information. |
| GitHub Integration | Supports the project's GitHub-related development and CI/CD workflows. |

## Architecture

```text
             Developer / Project
                     |
          GitHub Repository / Upload
                     |
                     v
              SecureBuild
               Flask App
                     |
             Scan Management
                     |
          +----------+----------+
          |          |          |
          v          v          v
       Gitleaks    Trivy      SBOM
       Secrets   Vulnerability Generator
       Scan       Scan
          |          |          |
          +----------+----------+
                     |
                     v
              Result Processing
                     |
                     v
               Policy Engine
                     |
             +-------+-------+
             |       |       |
            PASS    FAIL   REVIEW
             |       |       |
             +-------+-------+
                     |
                     v
             Reports & Dashboard
```

## Technology Stack

| Category | Technologies |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML5, CSS3, JavaScript |
| Database | SQLAlchemy-supported database |
| Secret Detection | Gitleaks |
| Vulnerability Scanning | Trivy |
| SBOM Standards | CycloneDX, SPDX |
| Version Control | Git, GitHub |
| CI/CD | GitHub Actions |
| Containerization | Docker |

## Project Structure

```text
zero-trust-security-pipeline/
│
├── app/
│   ├── app.py
│   ├── config.py
│   ├── extensions.py
│   ├── forms.py
│   │
│   ├── models/
│   │   ├── policy.py
│   │   ├── scan_job.py
│   │   └── __init__.py
│   │
│   ├── routes/
│   │   ├── auth.py
│   │   ├── dashboard.py
│   │   ├── features.py
│   │   ├── sbom.py
│   │   └── scans_api.py
│   │
│   ├── services/
│   │   ├── chatbot.py
│   │   ├── pipeline_runner.py
│   │   ├── policy_engine.py
│   │   ├── reports.py
│   │   ├── result_schema.py
│   │   ├── scan_queue.py
│   │   └── sbom.py
│   │
│   ├── static/
│   │   ├── css/
│   │   └── js/
│   │
│   └── templates/
│
├── security/
│   ├── policies/
│   └── sbom/
│
├── reports/
├── tests/
├── Dockerfile
├── README.md
└── .gitignore
```

## Getting Started

### 1. Prerequisites

Install the following:

- Python 3.10 or later (use a version compatible with the project dependencies).
- Git.
- Gitleaks.
- Trivy.
- Docker (optional, for containerized execution).

### 2. Clone the Repository

```bash
git clone https://github.com/misbahfathima786/zero-trust-security-pipeline.git

cd zero-trust-security-pipeline
```

### 3. Create a Virtual Environment

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r app/requirements.txt
```

### 5. Configure Environment Variables

Create a `.env` file in the project root.

```env
SECRET_KEY=replace-with-a-secure-random-secret
```

Add other required environment variables according to your application configuration.

**Security:** Never commit `.env` files, passwords, API keys, access tokens, or other sensitive credentials.

### 6. Run the Application

From the project root:

```bash
python -m app.app
```

Open your browser:

```text
http://127.0.0.1:5000
```

## Security Scanning Tools

### Gitleaks

Used to identify exposed credentials and secrets in source code.

```bash
gitleaks detect --source .
```

### Trivy

Used to identify known vulnerabilities in supported project dependencies and container images.

Example filesystem scan:

```bash
trivy fs .
```

### SBOM Generation

SecureBuild supports software component inventory generation using SBOM standards such as:

- CycloneDX
- SPDX

Generated SBOMs help developers understand project dependencies, component versions, and associated security information.

## Policy Enforcement

SecureBuild's Policy Center evaluates security findings against configured security rules.

Example policy scenarios:

| Security Finding | Example Action |
|---|---|
| Critical vulnerability | Block |
| High vulnerability | Warn |
| Exposed secret | Block |
| Unknown license | Review |
| Missing SBOM | Block |

Policy outcomes:

- **PASS:** Configured blocking rules are satisfied.
- **FAIL:** One or more blocking rules are violated.
- **REVIEW:** Findings require further investigation.

Actual decisions depend on the enabled policies and their configured actions.

## Testing

Run the project tests using:

```bash
python -m pytest
```

For detailed test output:

```bash
python -m pytest -v
```

## Security Considerations

- Keep API keys, credentials, and secrets outside source control.
- Use least-privilege permissions for repository access.
- Avoid executing untrusted repository scripts during scanning.
- Process uploaded projects in isolated workspaces.
- Protect scan reports and sensitive findings.
- Mask detected secret values in logs and reports.
- Keep scanning tools and dependencies updated.

## Future Enhancements

- Expanded GitHub App integration.
- Advanced vulnerability remediation recommendations.
- Improved asynchronous scanning and worker management.
- Additional SBOM analysis and dependency visualization.
- Enhanced security analytics and reporting.
- More customizable organizational security policies.

## Contributing

Contributions, suggestions, and improvements are welcome.

1. Fork the repository or create a feature branch.
2. Make your changes.
3. Test your implementation.
4. Commit your changes with a meaningful message.
5. Open a pull request for review.

## Project Information

**Project:** SecureBuild – Zero-Trust Software Supply Chain Security Platform

**Domain:** Cybersecurity | Software Supply Chain Security | DevSecOps

**Purpose:** Academic Mini Project

**Repository:** [GitHub – zero-trust-security-pipeline](https://github.com/misbahfathima786/zero-trust-security-pipeline)

---

<p align="center">
  <strong>SecureBuild — Building security into every stage of software development.</strong>
</p>
