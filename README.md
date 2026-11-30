# 🛡️ OfferTrust — Recruitment Offer Verification Portal

> **Transparent, secure, AI-powered verification of job offer letters.**

OfferTrust solves the growing problem of fraudulent offer letters in India's recruitment ecosystem. Candidates upload offer letters; HR teams verify them; admins oversee the entire pipeline — with full audit trails, AI fraud detection, and privacy-first consent controls.

---

## 📋 Problem Summary

Fake offer letters are increasingly common — inflating CTCs, forging company logos, and misleading placement statistics. OfferTrust provides:
- **End-to-end verification** of offer authenticity
- **SHA-256 hash + fingerprint deduplication** to detect copy-paste fraud
- **AI-assisted risk scoring** with Gemini API (rule-based fallback)
- **Privacy-first consent controls** — candidates decide what HR can see
- **Transparent, anonymized compensation data** for the ecosystem

---

## 🏗️ Architecture

```mermaid
flowchart TD
    U[User Browser] --> N[Navbar / Auth]
    N --> |candidate| C[Candidate Portal]
    N --> |hr/company| H[HR Portal]
    N --> |admin| A[Admin Portal]
    
    C --> UPL[Upload Offer Letter]
    C --> VW[View & Track Offers]
    C --> CON[Consent Controls]
    C --> NOT[Notifications]
    
    H --> VER[Verify / Reject Offers]
    H --> ISO[Issue Official Offers]
    H --> SRH[Search Candidates]
    
    A --> ORG[Org Verification]
    A --> RPT[Fraud Reports]
    A --> APL[Appeals]
    A --> AUD[Audit Log]
    
    UPL --> VE[Verification Engine]
    VE --> HASH[SHA-256 Hash]
    VE --> FP[Fingerprint]
    VE --> DUP[Duplicate Check]
    VE --> AI[AI Fraud Check]
    AI --> |GEMINI_API_KEY set| GEM[Gemini API]
    AI --> |fallback| RB[Rule-Based Analysis]
    
    VE --> DB[(SQLite DB)]
    DB --> AGL[audit_log]
    DB --> OFF[offers]
    DB --> USR[users]
    DB --> COT[offer_consents]
    DB --> NTF[notifications]
    
    PUB[Public] --> TRN[Transparency Dashboard]
    TRN --> DB
```

---

## 📊 Feature → Requirement Mapping

| Feature | Requirement |
|---------|------------|
| Candidate upload + profile | Register, upload PDF/PNG/JPG (5MB max, MIME validated) |
| Offer tracking | Statuses: Offered / Accepted / Declined / Withdrawn / Joined |
| Per-offer consent | Toggle per-field visibility for HR searches |
| In-app notifications | On verification, rejection, or status update |
| HR verification | Org must be admin-verified; verify/reject letters |
| Issue official offers | Unique OT-YYYY-XXXXXX ID, candidate notification |
| Candidate search | Returns ONLY consented fields |
| Verification engine | SHA-256 + fingerprint, Verified/Pending/Rejected/Expired |
| Duplicate detection | File hash + normalized fingerprint |
| AI fraud check | Gemini API or rule-based fallback, colored risk badge |
| Audit log | Append-only, records every action with actor + timestamp |
| Transparency dashboard | Anonymized, groups ≥ 3 records only |
| Fraud reporting | Report form → admin queue → decision + reason |
| Blacklist + appeal | Blacklist with reason, appeal flow, admin resolution |
| CSRF protection | All POST forms use CSRF tokens |
| Security headers | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Session auth | bcrypt passwords, httponly+samesite cookies |
| Rate limiting | Max 5 failed login attempts per 15 min per IP |
| Upload security | Random filenames, stored outside static/, authorized route |
| RBAC | Role checked on every route; 403 on violation |
| Accessibility | Semantic HTML, aria-live, skip link, focus styles, WCAG AA |

---

## 🔧 Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.12 |
| Framework | FastAPI 0.115 |
| Templates | Jinja2 3.1 |
| Database | SQLite (stdlib `sqlite3`) |
| Auth | bcrypt 4.2 + session cookies |
| AI | Google Gemini API (`google-generativeai`) |
| Styling | Vanilla CSS (WCAG AA) |
| Testing | pytest 8.3 + FastAPI TestClient |
| Deployment | Docker + Google Cloud Run |

---

## 🚀 Local Setup

```bash
# 1. Clone
git clone <repo-url>
cd offertrust

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate       # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment (optional)
cp .env.example .env
# Edit .env to add GEMINI_API_KEY for AI fraud detection

# 5. Run the app (DB auto-initialized with demo data)
uvicorn app.main:app --reload --port 8080

# 6. Open http://localhost:8080
```

---

## 🧪 Demo Accounts

| Role | Email | Password |
|------|-------|----------|
| Candidate | `candidate@demo.com` | `Demo@123` |
| HR | `hr@demo.com` | `Demo@123` |
| Company | `company@demo.com` | `Demo@123` |
| Admin | `admin@demo.com` | `Demo@123` |

> All demo accounts are pre-seeded with sample offers and data.

---

## 🧪 Running Tests

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --tb=short -q
```

---

## 🌐 Cloud Run Deployment

```bash
# Build and push Docker image
docker build -t offertrust .
docker tag offertrust gcr.io/YOUR_PROJECT_ID/offertrust
docker push gcr.io/YOUR_PROJECT_ID/offertrust

# Deploy to Cloud Run
gcloud run deploy offertrust \
  --image gcr.io/YOUR_PROJECT_ID/offertrust \
  --platform managed \
  --region asia-south1 \
  --allow-unauthenticated \
  --set-env-vars GEMINI_API_KEY=your_key_here \
  --port 8080
```

---

## 📁 Project Structure

```
offertrust/
├── app/
│   ├── main.py              # FastAPI app entrypoint
│   ├── dependencies.py      # Auth/CSRF dependencies
│   ├── models/
│   │   └── database.py      # SQLite schema + seeding
│   ├── services/
│   │   ├── auth.py          # Passwords, sessions, CSRF
│   │   ├── offers.py        # Verification engine, AI check
│   │   ├── notifications.py # In-app notifications
│   │   └── audit.py         # Append-only audit log
│   ├── routes/
│   │   ├── auth.py          # Login, logout, register
│   │   ├── candidate.py     # Candidate portal
│   │   ├── hr.py            # HR & company portal
│   │   ├── admin.py         # Admin portal
│   │   └── public.py        # Transparency, reporting, appeals
│   ├── templates/           # Jinja2 HTML templates
│   └── static/              # CSS, JS
├── tests/                   # pytest suite
├── uploads_store/           # Uploaded files (gitignored)
├── Dockerfile
├── requirements.txt
└── README.md
```

---

## 🔒 Security Features

- **CSRF tokens** on all state-mutating forms
- **bcrypt** password hashing
- **httponly + samesite=lax** session cookies
- **CSP, X-Frame-Options, X-Content-Type-Options** headers
- **Parameterized SQL** only — no string interpolation
- **Login rate limiting** — 5 attempts per 15 min per IP
- **Upload security** — random filenames, served via authorized route
- **Secrets from env vars only**

---

## ♿ Accessibility

- Semantic HTML5 elements throughout
- `<label>` for every form input
- `aria-live` region for in-app notifications
- Skip-to-content link
- Visible focus styles (`outline: 3px solid primary`)
- WCAG AA contrast ratios
- Full keyboard navigation

---

## 🤖 Built with Google Antigravity

This project was built end-to-end using **[Google Antigravity](https://antigravity.google)** — an agentic AI platform that orchestrated the full-stack development including architecture design, code generation, testing, and deployment configuration.

---

*OfferTrust — Making recruitment transparent, one verified offer at a time.* 🛡️
