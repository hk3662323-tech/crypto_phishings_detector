# Crypto Phishing Detector

Flask backend (`LogisticRegression` model + `/check-url` endpoint) with a browser extension package.

## Files in This Repository
- `app.py` — Flask API server (`/check-url`)
- `best_model.joblib` — Trained `LogisticRegression` model
- `extensions.zip` — Browser extension package (including icons and manifest)

## Run Backend Locally
```bash
python app.py
