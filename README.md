# ThreatLens — Multi-Vector Cyber Threat Analysis Platform

ThreatLens is a defensive cybersecurity platform that allows analysts and users to submit indicators (URLs, IPv4/IPv6 addresses, domain names, email addresses, file hashes, and safe file uploads) and receive a comprehensive security assessment.

The application combines local technical analysis, threat-intelligence information, and a transparent, explainable 0–100 risk-scoring engine that categorizes targets as:
* **LOW RISK** (0–30)
* **SUSPICIOUS** (31–60)
* **HIGH RISK** (61–100)

Instead of displaying generic "malicious" or "safe" tags, ThreatLens explains *why* an indicator received its score by listing granular positive and negative score contributors and technical findings.

---

## Key Features

1. **Automatic Input Detection**: Instantly detects IPv4, IPv6, URL, Domain, Email, MD5, SHA-1, SHA-256, or File upload format as you type.
2. **URL Analyzer**: Checks URL structure, scheme, excessive redirects, suspicious encoding, IP-in-URL, phishing keywords, DNS resolution, TLS certificates, and HTTP security headers.
3. **IP Address Analyzer**: Reverse DNS PTR lookup, ASN, ISP, country metadata, and proxy/VPN exit node detection.
4. **Domain Analyzer**: Full DNS record retrieval (A, AAAA, MX, NS, TXT, CNAME), TLS expiration & CA issuer check, HTTPS availability, and security headers.
5. **Email Analyzer**:
   - **Mode A (Address)**: Syntax, domain DNS, MX records, SPF (`v=spf1`), DMARC policy check.
   - **Mode B (File)**: Safe `.eml` header parsing (`From`, `To`, `Reply-To`, `Return-Path`, `Received` chain), DKIM authentication, attachment extension audit, and embedded link extraction.
6. **Hash Analyzer**: MD5/SHA-1/SHA-256 cryptographic check and threat intelligence signature lookup.
7. **Safe File Static Analyzer**: MD5/SHA-1/SHA-256 computation, Shannon entropy calculation (detecting packed/encrypted code), MIME type, magic bytes verification, and URL string extraction. Automatically deletes files post-analysis.
8. **Transparent Risk Scoring Engine**: Dynamic 0–100 risk score breakdown with clear `+` / `-` contributor points.
9. **Threat Intelligence Abstraction Layer**: Safe integration with VirusTotal, AbuseIPDB, URLhaus, Google Safe Browsing, and AlienVault OTX. Gracefully falls back to local static analysis when API keys are absent.
10. **PDF Report Export**: Professional ThreatLens security assessment report PDF generation.

---

## Architecture & Technology Stack

### Frontend
- **Framework**: React 18 with TypeScript & Vite
- **Styling**: Tailwind CSS with custom glassmorphic cybersecurity dark theme
- **Icons**: Lucide React
- **Visualization**: Recharts

### Backend
- **Framework**: Python 3.11+ with FastAPI & Pydantic v2
- **Database**: SQLAlchemy ORM with SQLite (PostgreSQL compatible)
- **Security & Inspection**: `httpx`, `dnspython`, `ssl`, `socket`, `hashlib`, `tldextract`, `reportlab`
- **Testing**: `pytest`

---

## Installation & Setup

### Prerequisites
- Python 3.11+
- Node.js 18+ & npm

### 1. Backend Setup

```bash
# Navigate to backend folder
cd backend

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run backend server
python -m uvicorn backend.app.main:app --reload --port 8000
```

Backend API will be accessible at: `http-[#127.0.0.1:8000](http://127.0.0.1:8000)`  
Swagger API Documentation: `http-[#127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)`

### 2. Frontend Setup

```bash
# Navigate to frontend folder
cd frontend

# Install dependencies
npm install

# Run Vite dev server
npm run dev
```

Frontend application will be accessible at: `http-[#localhost:3000](http://localhost:3000)`

---

## Environment Variables Configuration

Copy `.env.example` to `.env` in the project root:

```ini
VIRUSTOTAL_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key
OTX_API_KEY=your_alienvault_otx_api_key
```

If an API key is left blank, ThreatLens operates seamlessly using local static analysis and clearly displays provider status as **"Not Available"**.

---

## Running Unit Tests

```bash
# Run pytest on backend
cd backend
pytest tests/
```

---

## Defensive Safety & Security Statement

- Uploaded files are strictly analyzed for static metadata/entropy and **never executed**.
- Network requests are limited to non-destructive HTTP HEAD/GET metadata and DNS lookups.
- API keys are protected on the backend and never exposed in client code.

---

## Future Improvements

- Browser extension for real-time URL inspection
- Isolated sandbox YARA static rule engine
- Machine-learning phishing score model
- Enterprise role-based access control (RBAC)
