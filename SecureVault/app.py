import secrets
import string
import streamlit as st

from database import Database
from security import Security

st.set_page_config(
    page_title="SecureVault",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

security = Security()


def get_db():
    return Database()


def logout():
    for key in ("authenticated", "user", "vault_key", "selected_item_id"):
        st.session_state.pop(key, None)
    st.rerun()


def register_account(username, password):
    username = username.strip()
    if len(username) < 3:
        return False, "Username must contain at least 3 characters."
    if len(password) < 12:
        return False, "Use a master password with at least 12 characters."
    db = get_db()
    try:
        role = "admin" if db.user_count() == 0 else "user"
        db.create_user(
            username,
            security.hash_master(password),
            security.new_salt(),
            role,
        )
        return True, "Account created. You can now sign in."
    except ValueError as exc:
        return False, str(exc)
    finally:
        db.close()


def authenticate(username, password):
    db = get_db()
    try:
        user = db.get_user(username.strip())
        if not user or not security.verify_master(password, user["password_hash"]):
            return None
        key = security.derive_key(password, user["key_salt"])
        return user, key
    finally:
        db.close()


def make_password(length):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def encrypt_form_fields(website, login, password, notes, key):
    return (
        security.encrypt(website, key),
        security.encrypt(login, key),
        security.encrypt(password, key),
        security.encrypt(notes, key),
    )


def decrypt_item(row, key):
    return {
        "website": security.decrypt(row["website_enc"], key),
        "login": security.decrypt(row["login_enc"], key),
        "password": security.decrypt(row["password_enc"], key),
        "notes": security.decrypt(row["notes_enc"] or "", key),
    }


def login_screen():
    st.markdown(
        """
        <style>
        .main .block-container {max-width: 900px; padding-top: 3rem;}
        .sv-brand {font-size: 2.4rem; font-weight: 800; letter-spacing: -1px;}
        .sv-muted {color: #9ca3af;}
        </style>
        """,
        unsafe_allow_html=True,
    )
    st.markdown('<div class="sv-brand">◈ SecureVault</div>', unsafe_allow_html=True)
    st.caption("Your credentials, protected with encryption")
    login_tab, register_tab = st.tabs(["Unlock vault", "Create account"])

    with login_tab:
        with st.form("login_form"):
            username = st.text_input("Username")
            master_password = st.text_input("Master password", type="password")
            submitted = st.form_submit_button("Unlock vault", type="primary", use_container_width=True)
        if submitted:
            if not username or not master_password:
                st.error("Enter both username and master password.")
            else:
                result = authenticate(username, master_password)
                if result is None:
                    st.error("Incorrect username or master password.")
                else:
                    user, key = result
                    st.session_state.authenticated = True
                    st.session_state.user = user
                    st.session_state.vault_key = key
                    st.session_state.selected_item_id = None
                    st.rerun()
        st.info("Your master password cannot be recovered if forgotten.")

    with register_tab:
        with st.form("register_form"):
            new_username = st.text_input("Choose a username", key="register_username")
            new_password = st.text_input("Master password (12+ characters)", type="password", key="register_password")
            confirm_password = st.text_input("Confirm master password", type="password", key="register_confirm")
            create = st.form_submit_button("Create encrypted account", type="primary", use_container_width=True)
        if create:
            if new_password != confirm_password:
                st.error("The master passwords do not match.")
            else:
                ok, message = register_account(new_username, new_password)
                (st.success if ok else st.error)(message)


def vault_screen():
    user = st.session_state.user
    key = st.session_state.vault_key

    with st.sidebar:
        st.markdown("## ◈ SecureVault")
        st.caption(f'{user["username"]} · {user["role"].upper()}')
        st.divider()
        page = st.radio("Navigation", ["My vault", "Password generator"], label_visibility="collapsed")
        if user["role"] == "admin":
            st.divider()
            st.caption("ADMIN")
            if st.button("User overview", use_container_width=True):
                st.session_state.show_users = not st.session_state.get("show_users", False)
        st.divider()
        st.caption("Encrypted credential storage")
        if st.button("Lock / Logout", type="secondary", use_container_width=True):
            logout()

    if st.session_state.get("show_users", False) and user["role"] == "admin":
        st.title("Registered users")
        db = get_db()
        try:
            users = db.list_users()
        finally:
            db.close()
        st.dataframe(users, use_container_width=True, hide_index=True)
        st.caption("The admin can view account names and roles, but cannot read other users' vaults.")
        st.divider()

    if page == "Password generator":
        st.title("Password generator")
        st.write("Generate a random password locally in this browser session.")
        length = st.slider("Password length", min_value=12, max_value=64, value=20)
        if st.button("Generate password", type="primary"):
            st.session_state.generated_password = make_password(length)
        generated = st.session_state.get("generated_password", "")
        if generated:
            st.code(generated)
            st.caption("Copy it manually and store it in your vault if needed.")
        return

    st.title("Your password vault")
    db = get_db()
    try:
        rows = db.get_items(user["id"])
        count = db.item_count(user["id"])
    finally:
        db.close()

    metric_col, search_col = st.columns([1, 2])
    metric_col.metric("Saved credentials", count)
    query = search_col.text_input("Search website or username", placeholder="Type to filter...")
    decoded_rows = []
    for row in rows:
        try:
            values = decrypt_item(row, key)
            if query.lower() in (values["website"] + " " + values["login"]).lower():
                decoded_rows.append((row, values))
        except ValueError:
            continue

    labels = {"➕ Add a new credential": None}
    for row, values in decoded_rows:
        labels[f'{values["website"]} — {values["login"] or "(no username)"} · ID {row["id"]}'] = row["id"]

    label_list = list(labels.keys())
    current_id = st.session_state.get("selected_item_id")
    current_label = next((label for label, item_id in labels.items() if item_id == current_id), label_list[0])
    chosen_label = st.selectbox("Select a saved account", label_list, index=label_list.index(current_label))
    selected_id = labels[chosen_label]
    st.session_state.selected_item_id = selected_id

    selected_values = {"website": "", "login": "", "password": "", "notes": ""}
    if selected_id is not None:
        selected_row = next(row for row, _ in decoded_rows if row["id"] == selected_id)
        selected_values = decrypt_item(selected_row, key)

    left, right = st.columns([1, 1], gap="large")
    with left:
        st.subheader("Saved accounts")
        if not decoded_rows:
            st.info("No matching credentials. Add your first credential using the form.")
        else:
            for row, values in decoded_rows:
                st.markdown(f'**{values["website"]}**')
                st.caption(values["login"] or "No username saved")
                st.divider()

    with right:
        st.subheader("Credential details")
        with st.form("credential_form", clear_on_submit=False):
            website = st.text_input("Website / service", value=selected_values["website"])
            login = st.text_input("Username / email", value=selected_values["login"])
            password = st.text_input("Password", value=selected_values["password"], type="password")
            show_password = st.checkbox("Show password")
            if show_password:
                st.code(password if password else "(empty)")
            notes = st.text_area("Notes (optional)", value=selected_values["notes"])
            save_col, update_col, delete_col = st.columns(3)
            with save_col:
                save_new = st.form_submit_button("Save new", type="primary", use_container_width=True)
            with update_col:
                update_selected = st.form_submit_button("Update", use_container_width=True)
            with delete_col:
                delete_selected = st.form_submit_button("Delete", use_container_width=True)

        if save_new:
            if not website.strip() or not password:
                st.error("Website and password are required.")
            else:
                encrypted = encrypt_form_fields(website, login, password, notes, key)
                db = get_db()
                try:
                    db.add_item(user["id"], *encrypted)
                finally:
                    db.close()
                st.session_state.selected_item_id = None
                st.success("Credential encrypted and saved.")
                st.rerun()

        if update_selected:
            if selected_id is None:
                st.error("Select an existing credential before updating.")
            elif not website.strip() or not password:
                st.error("Website and password are required.")
            else:
                encrypted = encrypt_form_fields(website, login, password, notes, key)
                db = get_db()
                try:
                    db.update_item(selected_id, user["id"], *encrypted)
                finally:
                    db.close()
                st.success("Credential updated.")
                st.rerun()

        if delete_selected:
            if selected_id is None:
                st.error("Select an existing credential before deleting.")
            else:
                st.session_state.confirm_delete_id = selected_id
                st.rerun()

        confirm_id = st.session_state.get("confirm_delete_id")
        if confirm_id == selected_id and confirm_id is not None:
            st.warning("Permanently delete this credential?")
            confirm_col, cancel_col = st.columns(2)
            if confirm_col.button("Confirm delete", type="primary"):
                db = get_db()
                try:
                    db.delete_item(confirm_id, user["id"])
                finally:
                    db.close()
                st.session_state.selected_item_id = None
                st.session_state.pop("confirm_delete_id", None)
                st.success("Credential deleted.")
                st.rerun()
            if cancel_col.button("Cancel"):
                st.session_state.pop("confirm_delete_id", None)
                st.rerun()


if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if st.session_state.authenticated:
    vault_screen()
else:
    login_screen()
