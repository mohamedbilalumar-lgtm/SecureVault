import customtkinter as ctk
from tkinter import messagebox
import secrets
import string
import pyperclip
from security import Security

class VaultApp(ctk.CTkToplevel):
    def __init__(self, parent, db, user, key):
        super().__init__(parent)
        self.parent, self.db, self.user, self.key = parent, db, user, key
        self.security = Security()
        self.selected_id = None
        self.title("SecureVault | " + user["username"])
        self.geometry("1120x720")
        self.minsize(900, 620)
        self.protocol("WM_DELETE_WINDOW", self.logout)
        self.build()
        self.refresh()

    def build(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        side = ctk.CTkFrame(self, width=220, corner_radius=0)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)
        ctk.CTkLabel(side, text="◈ SecureVault", font=ctk.CTkFont(size=24, weight="bold"),
                     text_color="#8794FF").pack(pady=(28, 8), padx=15)
        ctk.CTkLabel(side, text=self.user["username"] + "  •  " + self.user["role"].upper(),
                     text_color="gray").pack(pady=(0, 25))
        ctk.CTkButton(side, text="＋  Add credential", command=self.clear_form).pack(fill="x", padx=15, pady=6)
        ctk.CTkButton(side, text="↻  Refresh vault", fg_color="transparent", border_width=1,
                      command=self.refresh).pack(fill="x", padx=15, pady=6)
        ctk.CTkButton(side, text="⚙  Password generator", fg_color="transparent", border_width=1,
                      command=self.generator).pack(fill="x", padx=15, pady=6)
        if self.user["role"] == "admin":
            ctk.CTkButton(side, text="♙  User overview", fg_color="transparent", border_width=1,
                          command=self.user_overview).pack(fill="x", padx=15, pady=6)
        ctk.CTkLabel(side, text="Local encrypted storage\nMaster password never stored.",
                     text_color="gray", justify="left").pack(side="bottom", pady=20, padx=15)
        ctk.CTkButton(side, text="Lock / Logout", fg_color="#8B3445", hover_color="#6D2937",
                      command=self.logout).pack(side="bottom", fill="x", padx=15, pady=8)

        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=22, pady=22)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)
        top = ctk.CTkFrame(main)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 15))
        top.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(top, text="Your password vault", font=ctk.CTkFont(size=25, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=18, pady=(14, 2))
        self.count_label = ctk.CTkLabel(top, text="0 saved credentials", text_color="gray")
        self.count_label.grid(row=1, column=0, sticky="w", padx=18, pady=(0, 14))
        self.search = ctk.CTkEntry(top, placeholder_text="Search website...", width=230)
        self.search.grid(row=0, column=1, rowspan=2, padx=15)
        self.search.bind("<KeyRelease>", lambda e: self.refresh())

        body = ctk.CTkFrame(main, fg_color="transparent")
        body.grid(row=1, column=0, sticky="nsew")
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)
        left = ctk.CTkFrame(body)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 9))
        ctk.CTkLabel(left, text="Saved accounts", font=ctk.CTkFont(size=17, weight="bold")).pack(
            anchor="w", padx=15, pady=12)
        self.list_frame = ctk.CTkScrollableFrame(left)
        self.list_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        right = ctk.CTkFrame(body)
        right.grid(row=0, column=1, sticky="nsew", padx=(9, 0))
        ctk.CTkLabel(right, text="Credential details", font=ctk.CTkFont(size=17, weight="bold")).pack(
            anchor="w", padx=16, pady=12)
        form = ctk.CTkFrame(right, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=16)
        self.website = self.field(form, "Website / service")
        self.login_name = self.field(form, "Username / email")
        self.password = self.field(form, "Password", secret=True)
        self.notes = self.field(form, "Notes (optional)", multiline=True)
        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(form, text="Show password", variable=self.show_var,
                        command=self.toggle_password).pack(anchor="w", pady=(3, 8))
        actions = ctk.CTkFrame(right, fg_color="transparent")
        actions.pack(fill="x", padx=16, pady=(3, 16))
        ctk.CTkButton(actions, text="Save new", command=self.save).pack(fill="x", pady=4)
        ctk.CTkButton(actions, text="Update selected", fg_color="#4754A8",
                      command=self.update).pack(fill="x", pady=4)
        ctk.CTkButton(actions, text="Copy password", fg_color="#26765D",
                      command=self.copy_password).pack(fill="x", pady=4)
        ctk.CTkButton(actions, text="Delete selected", fg_color="#8B3445",
                      command=self.delete).pack(fill="x", pady=4)

    def field(self, parent, label, secret=False, multiline=False):
        ctk.CTkLabel(parent, text=label, text_color="gray").pack(anchor="w", pady=(5, 2))
        if multiline:
            widget = ctk.CTkTextbox(parent, height=75)
        else:
            widget = ctk.CTkEntry(parent, height=37, show="●" if secret else "")
        widget.pack(fill="x", pady=(0, 4))
        return widget

    def get_value(self, widget):
        return widget.get("1.0", "end-1c") if isinstance(widget, ctk.CTkTextbox) else widget.get()

    def set_value(self, widget, value):
        if isinstance(widget, ctk.CTkTextbox):
            widget.delete("1.0", "end")
            widget.insert("1.0", value)
        else:
            widget.delete(0, "end")
            widget.insert(0, value)

    def toggle_password(self):
        self.password.configure(show="" if self.show_var.get() else "●")

    def encrypted_fields(self):
        return [self.security.encrypt(self.get_value(w), self.key)
                for w in (self.website, self.login_name, self.password, self.notes)]

    def refresh(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        rows = self.db.get_items(self.user["id"])
        decoded = []
        for row in rows:
            try:
                website = self.security.decrypt(row["website_enc"], self.key)
                login = self.security.decrypt(row["login_enc"], self.key)
                decoded.append((row, website, login))
            except ValueError:
                continue
        query = self.search.get().strip().lower() if hasattr(self, "search") else ""
        shown = 0
        for row, website, login in decoded:
            if query and query not in (website + " " + login).lower():
                continue
            shown += 1
            ctk.CTkButton(self.list_frame, text=f"{website}\n{login}",
                          anchor="w", height=58, fg_color="#252A3A",
                          hover_color="#343B55",
                          command=lambda r=row: self.select_item(r)).pack(fill="x", pady=4)
        self.count_label.configure(text=f"{len(rows)} saved credentials  •  {shown} shown")

    def select_item(self, row):
        self.selected_id = row["id"]
        try:
            self.set_value(self.website, self.security.decrypt(row["website_enc"], self.key))
            self.set_value(self.login_name, self.security.decrypt(row["login_enc"], self.key))
            self.set_value(self.password, self.security.decrypt(row["password_enc"], self.key))
            self.set_value(self.notes, self.security.decrypt(row["notes_enc"] or "", self.key))
            self.show_var.set(False)
            self.toggle_password()
        except ValueError as e:
            messagebox.showerror("Decryption error", str(e))

    def clear_form(self):
        self.selected_id = None
        for w in (self.website, self.login_name, self.password, self.notes):
            self.set_value(w, "")
        self.show_var.set(False)
        self.toggle_password()

    def validate(self):
        if not self.get_value(self.website).strip() or not self.get_value(self.password):
            messagebox.showwarning("Missing information", "Website and password are required.")
            return False
        return True

    def save(self):
        if not self.validate():
            return
        self.db.add_item(self.user["id"], *self.encrypted_fields())
        self.clear_form()
        self.refresh()
        messagebox.showinfo("Saved", "Credential encrypted and saved to your local vault.")

    def update(self):
        if not self.selected_id:
            messagebox.showwarning("Select a record", "Choose a saved account first.")
            return
        if not self.validate():
            return
        self.db.update_item(self.selected_id, self.user["id"], *self.encrypted_fields())
        self.refresh()
        messagebox.showinfo("Updated", "Credential updated successfully.")

    def delete(self):
        if not self.selected_id:
            messagebox.showwarning("Select a record", "Choose a saved account first.")
            return
        if messagebox.askyesno("Delete credential", "Permanently delete this saved credential?"):
            self.db.delete_item(self.selected_id, self.user["id"])
            self.clear_form()
            self.refresh()

    def copy_password(self):
        value = self.get_value(self.password)
        if not value:
            messagebox.showwarning("No password", "Select a credential first.")
            return
        try:
            pyperclip.copy(value)
            messagebox.showinfo("Copied", "Password copied. Remember to clear your clipboard when finished.")
        except Exception:
            messagebox.showerror("Clipboard unavailable", "Could not access the system clipboard.")

    def generator(self):
        win = ctk.CTkToplevel(self)
        win.title("Password generator")
        win.geometry("420x330")
        win.transient(self)
        ctk.CTkLabel(win, text="Strong password generator",
                     font=ctk.CTkFont(size=20, weight="bold")).pack(pady=18)
        length = ctk.IntVar(value=20)
        ctk.CTkLabel(win, text="Password length").pack()
        ctk.CTkSlider(win, from_=12, to=64, number_of_steps=52, variable=length).pack(fill="x", padx=35, pady=8)
        output = ctk.CTkEntry(win, width=330, height=40)
        output.pack(pady=12)
        def generate():
            alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
            value = "".join(secrets.choice(alphabet) for _ in range(length.get()))
            output.delete(0, "end")
            output.insert(0, value)
        def use_it():
            self.set_value(self.password, output.get())
            self.show_var.set(False)
            self.toggle_password()
            win.destroy()
        ctk.CTkButton(win, text="Generate", command=generate).pack(pady=6)
        ctk.CTkButton(win, text="Use in password field", command=use_it).pack(pady=6)
        generate()

    def user_overview(self):
        win = ctk.CTkToplevel(self)
        win.title("Admin | User overview")
        win.geometry("500x420")
        ctk.CTkLabel(win, text="Registered local users",
                     font=ctk.CTkFont(size=21, weight="bold")).pack(pady=18)
        frame = ctk.CTkScrollableFrame(win)
        frame.pack(fill="both", expand=True, padx=18, pady=12)
        for u in self.db.list_users():
            ctk.CTkLabel(frame, text=f'{u["username"]}   •   {u["role"].upper()}   •   {u["created_at"]}',
                         anchor="w").pack(fill="x", pady=7)

    def logout(self):
        self.key = None
        self.destroy()
        self.parent.deiconify()
        self.parent.show_login()
