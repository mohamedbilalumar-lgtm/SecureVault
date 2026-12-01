# SecureVault — Desktop + Streamlit Web Edition

This project preserves the original CustomTkinter desktop app and adds a Streamlit web interface.

## Run the web version locally

1. Open this `SecureVault` folder in VS Code.
2. Install dependencies:
   `python -m pip install -r requirements.txt`
3. Start the web app:
   `python -m streamlit run app.py`

The app opens at `http://localhost:8501`.

## Run the original desktop version

`python main.py`

## Existing data

Both versions use the same `database/securevault.db` path. If you already have a desktop database, copy its `database` folder into this project folder before running the web version. Back it up first.

## Security and deployment notes

- Master passwords are hashed with Argon2id; vault fields are encrypted with Fernet using the existing `security.py`.
- The app is a learning project, not an independently audited password manager.
- Do not upload a real `database/securevault.db` file to a public GitHub repository.
- Streamlit Community Cloud's local filesystem should not be treated as durable database storage. For an online deployment, use a properly secured persistent database and review authentication, session, secrets, and hosting configuration first.
- Do not use this demo to store important real credentials.
