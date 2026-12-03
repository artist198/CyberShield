# CyberShield

CyberShield is a local/demo security analysis dashboard with analyst tools and an admin activity view.

## Project structure
- `frontend/` contains accessible, responsive HTML pages, shared CSS, and JavaScript modules.
- `backend/` contains the Python API and its requirements.

## Run locally
1. Create a virtual environment in `backend/` and install `requirements.txt`.
2. Copy `backend/.env.example` to `backend/.env`, then set the demo admin credentials if you need the admin role.
3. From the `backend/` folder, start the app with `python app.py`.
4. Open `http://127.0.0.1:5000` in your browser. Flask serves both the frontend and API from the same origin. Do not open `frontend/index.html` directly as a `file://` URL.

The initial administrator is created in SQLite on the first run using `DEMO_ADMIN_EMAIL` and `DEMO_ADMIN_PASSWORD` from `backend/.env`. Change these values before the first launch. The default example values are for local development only. Public signups always create normal Analyst accounts.

## Roles and demo scope
- Public signups create Analyst accounts. Admin credentials are provisioned through backend environment variables.
- Email and password authentication only; no OTP or two-step verification.
- Analysis tools are demo workflows. They do not execute uploaded files or perform live security scans.
- Do not commit production secrets.

## Frontend notes
The existing app is a static multi-page HTML/CSS/JavaScript frontend connected to the Python API. The refresh preserves that structure and does not introduce React, jQuery, or Bootstrap dependencies into the current working flows.


## Client Download
The phishing webpage now includes a **Download Browser Extension** button.
The downloadable file is the same `CyberShield_Phishing_Link_Extension.zip`
used for Chrome/Edge installation.


## Browser Extension Download Area
The Phishing Link Checker now has a **Download Extension** option beside the **Check Link** button,
plus a compact download card below it. Both buttons download the same latest high-alert browser extension.


## Profile, theme, and admin log updates
- Profile supports editing full name, email, and a user-defined role/occupation. Name and role are validated in the browser and API. The user-entered role is a display label only; it never grants elevated permissions.
- Settings includes a persistent Dark / White theme switch shared by all pages.
- Admin Activity includes **Download Log PDF**. The PDF endpoint requires an authenticated ADMIN account. Install the updated backend requirements (including ReportLab) before running the server.


Signup/login identifier validation: the Email/User ID field now accepts alphanumeric characters only (A–Z, a–z, 0–9). Characters such as @ and . are rejected. This is an alphanumeric account ID, not a conventional email address.


### White mode readability update
- Changed the light theme from stark white to a soft cream-white palette.
- Improved contrast for the Protect your browser banner, description, icon, and extension download buttons.


## Persistent accounts and administrator controls
- User accounts, password hashes, roles, activation status, join dates, last-login times, and activity logs are stored in SQLite (`backend/cybershield.db`). Data survives server restarts.
- On first launch, the backend creates one administrator using `DEMO_ADMIN_EMAIL` and `DEMO_ADMIN_PASSWORD`. If a database already exists, it is not overwritten.
- Signups cannot choose their access level. Only an authenticated administrator can promote a normal user to ADMIN or downgrade an administrator to ANALYST.
- The Admin Activity navigation item is shown only to administrators. Directly opening `admin.html` also checks the server-side role and redirects non-admin users. All admin API endpoints enforce authorization on the backend.
- Admins can activate/deactivate accounts. Deactivated accounts cannot log in. An administrator cannot deactivate their own account or remove their own admin role.
- To install: `python -m pip install -r requirements.txt`; copy `.env.example` to `.env`, set a strong secret and admin password, then run `python app.py`.
