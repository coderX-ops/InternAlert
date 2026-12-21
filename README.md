# InternAlert 🛡️

### AI-Based Internship and Job Fraud Detection Platform

InternAlert is a web-based platform designed to help students identify suspicious internship opportunities and potentially fraudulent job offers.

It analyzes internship details, recruiter information, job descriptions, and uploaded offer letters to identify warning signs and generate a risk score.

## 🚀 Features

- **Internship Risk Assessment:** Evaluates internship opportunities using predefined fraud-detection rules.
- **Suspicious Keyword Detection:** Identifies payment requests, unrealistic promises, and urgency-related language.
- **Company and Recruiter Details:** Analyzes submitted website and recruiter email information.
- **PDF Offer Letter Analysis:** Extracts text from uploaded PDF offer letters and checks for suspicious phrases.
- **Risk Score:** Generates a score between 1 and 100.
- **Risk Explanations:** Displays detected warning signs to help users understand the result.
- **Dashboard:** Displays internship scan statistics.
- **Scan History:** Stores previous analysis results using SQLite.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend logic |
| Flask | Web application framework |
| HTML | Webpage structure |
| CSS | Styling and responsive design |
| JavaScript | Frontend interactions |
| SQLite | Database |
| PyPDF | PDF text extraction |
| Flask-WTF | CSRF protection |

## 📁 Project Structure

```text
InternAlert/
│
├── backend/
│   ├── app.py
│   ├── database.py
│   ├── risk_engine.py
│   ├── offer_analyzer.py
│   └── internalert.db
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── templates/
│   ├── index.html
│   ├── analyze.html
│   ├── result.html
│   ├── dashboard.html
│   └── history.html
│
├── .gitignore
├── README.md
└── requirements.txt
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/coderX-ops/InternAlert.git
```

### 2. Open the project folder

```bash
cd InternAlert
```

### 3. Install dependencies

```bash
py -m pip install -r requirements.txt
```

### 4. Configure the secret key

In PowerShell, set your own secret key:

```powershell
$env:SECRET_KEY = "your-own-secret-key"
```

Never commit your actual secret key to GitHub.

### 5. Run the application

```bash
py backend/app.py
```

### 6. Open InternAlert

Visit:

```text
http://127.0.0.1:5000/
```

## 📊 Risk Assessment

InternAlert uses predefined rule-based checks to calculate a risk score.

| Risk Score | Risk Level |
|---|---|
| 1–39 | Low Risk |
| 40–69 | Medium Risk |
| 70–100 | High Risk |

The platform checks for warning signs such as:

- Registration fees and security deposits.
- Suspicious job guarantees.
- Unrealistic earning promises.
- Urgency and pressure tactics.
- Missing company website details.
- Recruiter email and website domain mismatches.

## 🔒 Security

The application includes security measures such as:

- CSRF protection.
- Input validation.
- PDF upload validation.
- File size restrictions.
- Security response headers.
- Environment-based secret key configuration.

## 🔮 Future Improvements

- Machine learning-based fraud detection.
- Real-time company verification.
- Browser extension for internship checking.
- Email-based offer verification.
- Verified company directory.
- Community-based scam reporting.
- Improved recruiter identity verification.

## ⚠️ Disclaimer

InternAlert is a prototype that uses predefined rule-based checks. Its risk score is an indicator of detected warning signs, not a definitive verification of a company or internship.

A low-risk result does not guarantee that an opportunity is genuine. Always independently verify companies, recruiters, and internship offers before sharing personal information or making payments.

## 👨‍💻 Project Information

**Project:** InternAlert

**Category:** Internship and Job Fraud Detection

**Repository:** https://github.com/coderX-ops/InternAlert

**Developed as:** A student project.
