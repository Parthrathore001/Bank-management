import hashlib
import html
import json
import os
import secrets
import string
import threading
from datetime import datetime, timedelta, timezone

import streamlit as st


IST = timezone(timedelta(hours=5, minutes=30))


class Bank:
    database = "data.json"

    def __init__(self):
        self.lock = threading.Lock()
        self.data = []
        if os.path.exists(self.database):
            try:
                with open(self.database, "r") as fs:
                    self.data = json.load(fs)
            except json.JSONDecodeError:
                self.data = []

    def _update(self):
        with open(self.database, "w") as fs:
            json.dump(self.data, fs, indent=2)

    @staticmethod
    def _hash(pin, salt):
        return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), 100_000).hex()

    def _generate_account(self):
        existing = {u["accountNo"] for u in self.data}
        while True:
            chars = (
                [secrets.choice(string.digits) for _ in range(3)]
                + [secrets.choice(string.ascii_letters) for _ in range(2)]
                + [secrets.choice("!@#$%^&*()_")]
            )
            secrets.SystemRandom().shuffle(chars)
            account = "".join(chars)
            if account not in existing:
                return account

    @staticmethod
    def _valid_pin(pin):
        return len(pin) == 4 and all(c in string.digits for c in pin)

    @staticmethod
    def _record(user, kind, amount):
        user.setdefault("transactions", []).append({
            "date": datetime.now(IST).strftime("%d %b %Y, %I:%M %p"),
            "type": kind, "amount": amount, "balance": user["balance"],
        })

    def get_user(self, account):
        return next((u for u in self.data if u["accountNo"] == account), None)

    def find_user(self, account, pin):
        for user in self.data:
            if user["accountNo"] == account.strip() and "pin_hash" in user:
                if secrets.compare_digest(user["pin_hash"], self._hash(pin, user["salt"])):
                    return user
        return None

    def create_account(self, name, age, phone, email, pin):
        if not name.strip():
            return False, "Please enter your name."
        if age < 18:
            return False, "You must be at least 18 years old."
        if not (len(phone) == 10 and all(c in string.digits for c in phone)):
            return False, "Phone number must be 10 digits."
        if "@" not in email:
            return False, "Please enter a valid email."
        if not self._valid_pin(pin):
            return False, "PIN must be exactly 4 digits."
        with self.lock:
            salt = secrets.token_hex(8)
            account = self._generate_account()
            self.data.append({
                "name": name.strip(), "age": age, "phone": phone,
                "email": email.strip(), "salt": salt,
                "pin_hash": self._hash(pin, salt),
                "accountNo": account, "balance": 0,
            })
            self._update()
        return True, account

    def deposit(self, account, pin, amount):
        with self.lock:
            user = self.find_user(account, pin)
            if not user:
                return False, "Wrong account number or PIN."
            if amount <= 0 or amount > 10000:
                return False, "Deposit must be between ₹1 and ₹10,000."
            user["balance"] += amount
            self._record(user, "Deposit", amount)
            self._update()
            return True, f"Deposited ₹{amount:,}. New balance: ₹{user['balance']:,}"

    def withdraw(self, account, pin, amount):
        with self.lock:
            user = self.find_user(account, pin)
            if not user:
                return False, "Wrong account number or PIN."
            if amount <= 0:
                return False, "Amount must be more than zero."
            if amount > user["balance"]:
                return False, "Insufficient funds."
            user["balance"] -= amount
            self._record(user, "Withdrawal", amount)
            self._update()
            return True, f"Withdrew ₹{amount:,}. New balance: ₹{user['balance']:,}"


@st.cache_resource
def get_bank():
    return Bank()


STYLE = """
<style>
.block-container { max-width: 960px; padding-top: 3.5rem; }
.brand { font-size: 1.5rem; font-weight: 800; margin-bottom: 4px; }
.banner {
    background: linear-gradient(120deg, #062a4f, #0b5394);
    color: white; border-radius: 16px; padding: 28px; margin-bottom: 20px;
}
.banner .big { font-size: 1.8rem; font-weight: 700; color: white; }
.banner .small { opacity: 0.85; color: white; }
.bankcard {
    background: linear-gradient(135deg, #0a1f44, #123c7c 60%, #1d6fb8);
    color: white; border-radius: 18px; padding: 24px; max-width: 420px;
    min-height: 220px; margin-bottom: 20px;
    box-shadow: 0 12px 28px rgba(10, 31, 68, 0.35);
}
.bankcard .top, .bankcard .bottom { display: flex; justify-content: space-between; gap: 12px; }
.bankcard .chip {
    width: 44px; height: 32px; border-radius: 7px; margin: 22px 0 14px;
    background: linear-gradient(135deg, #f6d77a, #b8902f);
}
.bankcard .number { font-family: monospace; font-size: 1.5rem; letter-spacing: 4px; margin-bottom: 20px; }
.bankcard .caption { font-size: 0.7rem; opacity: 0.7; text-transform: uppercase; }
[data-testid="stFormSubmitButton"] button { border-radius: 10px; font-weight: 600; }
</style>
"""


def money(amount):
    return f"₹{amount:,}"


def login_page(bank):
    st.markdown(
        '<div class="banner"><div class="big">🏦 Nova Bank</div>'
        '<div class="small">Net banking, made simple. A practice project, not a real bank.</div></div>',
        unsafe_allow_html=True,
    )
    st.warning("Demo only. Use made-up details and a PIN you don't use anywhere else.")
    sign_in, register = st.tabs(["🔐 Sign in", "📝 Open an account"])

    with sign_in:
        with st.form("login"):
            account = st.text_input("Account number", key="login_account")
            pin = st.text_input("PIN", type="password", max_chars=4, key="login_pin")
            submitted = st.form_submit_button("Sign in", type="primary")
        if submitted:
            user = bank.find_user(account, pin)
            if user:
                st.session_state["account"] = user["accountNo"]
                st.rerun()
            else:
                st.error("Wrong account number or PIN.")

    with register:
        with st.form("create"):
            left, right = st.columns(2)
            name = left.text_input("Full name")
            age = right.number_input("Age", min_value=1, max_value=120, value=18, step=1)
            phone = left.text_input("Phone (10 digits, made-up)", max_chars=10)
            email = right.text_input("Email (made-up)")
            pin = st.text_input("Choose a 4-digit PIN", type="password", max_chars=4, key="new_pin")
            submitted = st.form_submit_button("Open account", type="primary")
        if submitted:
            ok, result = bank.create_account(name, int(age), phone, email, pin)
            if ok:
                st.success("Account created! Copy your account number, then sign in.")
                st.code(result, language=None)
            else:
                st.error(result)


def overview_page(user):
    history = user.get("transactions", [])
    st.markdown(
        f'''<div class="bankcard">
<div class="top"><b>NOVA BANK</b><span>DEMO</span></div>
<div class="chip"></div>
<div class="number">{html.escape(user["accountNo"])}</div>
<div class="bottom">
<div><div class="caption">Account holder</div>{html.escape(user["name"])}</div>
<div><div class="caption">Type</div>Savings</div>
</div></div>''',
        unsafe_allow_html=True,
    )
    deposited = sum(t["amount"] for t in history if t["type"] == "Deposit")
    withdrawn = sum(t["amount"] for t in history if t["type"] == "Withdrawal")
    for column, label, value in zip(
        st.columns(3),
        ("Available balance", "Total deposits", "Total withdrawals"),
        (user["balance"], deposited, withdrawn),
    ):
        with column.container(border=True):
            st.metric(label, money(value))

    st.subheader("Recent activity")
    if not history:
        st.info("No transactions yet. Make your first deposit from the menu.")
    for item in reversed(history[-5:]):
        with st.container(border=True):
            left, right = st.columns([3, 1])
            incoming = item["type"] == "Deposit"
            left.write(f"**{item['type']}**")
            left.caption(item["date"])
            sign, colour = ("+", "green") if incoming else ("-", "red")
            right.write(f":{colour}[**{sign} {money(item['amount'])}**]")


def transaction_page(bank, user, label, action):
    st.subheader(f"{label} money")
    st.metric("Available balance", money(user["balance"]))
    with st.form(label, clear_on_submit=True):
        amount = st.number_input("Amount (₹)", min_value=1, value=500, step=100, key=f"{label}_amount")
        pin = st.text_input("Confirm with PIN", type="password", max_chars=4, key=f"{label}_pin")
        submitted = st.form_submit_button(f"{label} now", type="primary")
    if submitted:
        ok, message = action(user["accountNo"], pin, int(amount))
        if ok:
            st.session_state["flash"] = message
            st.rerun()
        else:
            st.error(message)


def statement_page(user):
    st.subheader("Account statement")
    history = user.get("transactions", [])
    if not history:
        st.info("No transactions yet.")
        return
    st.line_chart([t["balance"] for t in history])
    st.caption("Balance after each transaction")
    rows = [
        {"Date": t["date"], "Type": t["type"], "Amount (₹)": t["amount"], "Balance (₹)": t["balance"]}
        for t in reversed(history)
    ]
    st.dataframe(rows, hide_index=True)


def profile_page(user):
    st.subheader("My profile")
    with st.container(border=True):
        for label, key in (("Name", "name"), ("Age", "age"), ("Phone", "phone"),
                           ("Email", "email"), ("Account number", "accountNo")):
            left, right = st.columns([1, 2])
            left.caption(label)
            right.text(user[key])


def main():
    st.set_page_config(page_title="Nova Bank (Demo)", page_icon="🏦")
    st.markdown(STYLE, unsafe_allow_html=True)
    bank = get_bank()
    user = bank.get_user(st.session_state.get("account"))
    if not user:
        login_page(bank)
        return

    with st.sidebar:
        st.markdown('<div class="brand">🏦 Nova Bank</div>', unsafe_allow_html=True)
        st.caption("Demo net banking")
        page = st.radio("Menu", ["🏠 Overview", "💰 Deposit", "💸 Withdraw", "📄 Statement", "👤 Profile"])
        st.divider()
        if st.button("Log out"):
            st.session_state.clear()
            st.rerun()

    st.title("Welcome back")
    st.text(user["name"])
    if "flash" in st.session_state:
        st.success(st.session_state.pop("flash"))

    if page.endswith("Overview"):
        overview_page(user)
    elif page.endswith("Deposit"):
        transaction_page(bank, user, "Deposit", bank.deposit)
    elif page.endswith("Withdraw"):
        transaction_page(bank, user, "Withdraw", bank.withdraw)
    elif page.endswith("Statement"):
        statement_page(user)
    else:
        profile_page(user)


main()