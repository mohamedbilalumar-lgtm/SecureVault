import customtkinter as ctk
from tkinter import messagebox
from database import Database
from security import Security
from vault_ui import VaultApp

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class AuthApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SecureVault | Password Manager")
        self.geometry("520x650")
        self.minsize(480, 600)
        self.db = Database()
        self.security = Security()
        self.current_user = None
        self.show_login()

    def clear(self):
        for w in self.winfo_children():
            w.destroy()

    def shell(self, title, subtitle):
        self.clear()
        frame = ctk.CTkFrame(self, corner_radius=18)
        frame.pack(fill="both", expand=True, padx=35, pady=35)
        ctk.CTkLabel(frame, text="◈", font=ctk.CTkFont(size=42, weight="bold"),
                     text_color="#7C8CFF").pack(pady=(28, 5))
        ctk.CTkLabel(frame, text=title, font=ctk.CTkFont(size=27, weight="bold")).pack()
        ctk.CTkLabel(frame, text=subtitle, text_color="gray").pack(pady=(4, 22))
        return frame

    def show_login(self):
        f = self.shell("Welcome to SecureVault", "Your credentials, protected locally")
        self.login_email = ctk.CTkEntry(f, placeholder_text="Username", height=42)
        self.login_email.pack(fill="x", padx=35, pady=8)
        self.login_master = ctk.CTkEntry(f, placeholder_text="Master password", show="●", height=42)
        self.login_master.pack(fill="x", padx=35, pady=8)
        ctk.CTkButton(f, text="Unlock Vault", height=43, command=self.login).pack(fill="x", padx=35, pady=(18, 9))
        ctk.CTkButton(f, text="Create account", height=40, fg_color="transparent",
                      border_width=1, command=self.show_register).pack(fill="x", padx=35, pady=5)
        ctk.CTkLabel(f, text="Your master password cannot be recovered if forgotten.",
                     text_color="#D6A85A", wraplength=350).pack(pady=(22, 8))

    def show_register(self):
        f = self.shell("Create your vault", "The first account on this installation becomes Admin")
        self.reg_username = ctk.CTkEntry(f, placeholder_text="Choose a username", height=42)
        self.reg_username.pack(fill="x", padx=35, pady=7)
        self.reg_master = ctk.CTkEntry(f, placeholder_text="Master password (12+ characters)", show="●", height=42)
        self.reg_master.pack(fill="x", padx=35, pady=7)
        self.reg_confirm = ctk.CTkEntry(f, placeholder_text="Confirm master password", show="●", height=42)
        self.reg_confirm.pack(fill="x", padx=35, pady=7)
        ctk.CTkButton(f, text="Create encrypted account", height=43, command=self.register).pack(fill="x", padx=35, pady=(17, 8))
        ctk.CTkButton(f, text="Back to login", fg_color="transparent", border_width=1,
                      command=self.show_login).pack(fill="x", padx=35, pady=5)

    def register(self):
        username = self.reg_username.get().strip()
        password = self.reg_master.get()
        confirm = self.reg_confirm.get()
        if len(username) < 3:
            messagebox.showerror("Invalid username", "Username must contain at least 3 characters.")
            return
        if len(password) < 12:
            messagebox.showerror("Weak master password", "Use at least 12 characters.")
            return
        if password != confirm:
            messagebox.showerror("Mismatch", "The master passwords do not match.")
            return
        try:
            self.db.create_user(username, self.security.hash_master(password),
                                self.security.new_salt(),
                                "admin" if self.db.user_count() == 0 else "user")
            messagebox.showinfo("Account created", "Your encrypted account is ready. Sign in to unlock it.")
            self.show_login()
        except ValueError as e:
            messagebox.showerror("Could not create account", str(e))

    def login(self):
        username = self.login_email.get().strip()
        password = self.login_master.get()
        user = self.db.get_user(username)
        if not user or not self.security.verify_master(password, user["password_hash"]):
            messagebox.showerror("Login failed", "Incorrect username or master password.")
            return
        key = self.security.derive_key(password, user["key_salt"])
        self.withdraw()
        VaultApp(self, self.db, user, key)

if __name__ == "__main__":
    AuthApp().mainloop()
