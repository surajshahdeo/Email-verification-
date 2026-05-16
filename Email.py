"""
Email Verification Project
===========================
Checks email validity using:
1. Regex format validation
2. MX record (DNS) lookup
3. SMTP connection check (optional)
"""

import re
import dns.resolver
import smtplib
import socket
from dataclasses import dataclass


# ──────────────────────────────────────────────
# Data class to hold verification result
# ──────────────────────────────────────────────
@dataclass
class VerificationResult:
    email: str
    is_valid_format: bool
    has_mx_record: bool
    is_smtp_reachable: bool | None  # None = not checked
    error: str | None = None

    @property
    def is_valid(self) -> bool:
        """Overall verdict"""
        return self.is_valid_format and self.has_mx_record

    def summary(self) -> str:
        lines = [
            f"\n📧 Email         : {self.email}",
            f"✅ Format Valid   : {self.is_valid_format}",
            f"📡 MX Record Found: {self.has_mx_record}",
            f"🔌 SMTP Reachable : {'Not checked' if self.is_smtp_reachable is None else self.is_smtp_reachable}",
            f"🏁 Overall Valid  : {self.is_valid}",
        ]
        if self.error:
            lines.append(f"⚠️  Error         : {self.error}")
        return "\n".join(lines)


# ──────────────────────────────────────────────
# Step 1: Regex format check
# ──────────────────────────────────────────────
EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
)

def is_valid_format(email: str) -> bool:
    """Check basic email format using regex."""
    return bool(EMAIL_REGEX.match(email.strip()))


# ──────────────────────────────────────────────
# Step 2: DNS MX record lookup
# ──────────────────────────────────────────────
def has_mx_record(domain: str) -> tuple[bool, str | None]:
    """
    Check if the domain has MX (Mail Exchange) records.
    Returns (True, None) if found, (False, error_message) if not.
    """
    try:
        answers = dns.resolver.resolve(domain, "MX")
        return bool(answers), None
    except dns.resolver.NXDOMAIN:
        return False, "Domain does not exist"
    except dns.resolver.NoAnswer:
        return False, "No MX records found"
    except dns.resolver.Timeout:
        return False, "DNS lookup timed out"
    except Exception as e:
        return False, str(e)


# ──────────────────────────────────────────────
# Step 3: SMTP check (optional, can be slow)
# ──────────────────────────────────────────────
def check_smtp(email: str, domain: str, timeout: int = 10) -> tuple[bool, str | None]:
    """
    Try to connect to the mail server and verify the address exists.
    NOTE: Many servers block this — treat result as a hint, not a guarantee.
    """
    try:
        records = dns.resolver.resolve(domain, "MX")
        mx_host = str(sorted(records, key=lambda r: r.preference)[0].exchange)

        with smtplib.SMTP(timeout=timeout) as smtp:
            smtp.connect(mx_host)
            smtp.helo(socket.getfqdn())
            smtp.mail("verify@example.com")
            code, _ = smtp.rcpt(email)
            return code == 250, None

    except smtplib.SMTPConnectError:
        return False, "Could not connect to SMTP server"
    except smtplib.SMTPServerDisconnected:
        return False, "SMTP server disconnected"
    except Exception as e:
        return False, str(e)


# ──────────────────────────────────────────────
# Main verifier function
# ──────────────────────────────────────────────
def verify_email(email: str, check_smtp_flag: bool = False) -> VerificationResult:
    """
    Full email verification pipeline.

    Args:
        email           : Email address to verify
        check_smtp_flag : If True, also attempt SMTP check (slower)

    Returns:
        VerificationResult object
    """
    email = email.strip().lower()

    # Step 1: Format
    fmt_valid = is_valid_format(email)
    if not fmt_valid:
        return VerificationResult(
            email=email,
            is_valid_format=False,
            has_mx_record=False,
            is_smtp_reachable=None,
            error="Invalid email format",
        )

    domain = email.split("@")[1]

    # Step 2: MX Record
    mx_found, mx_error = has_mx_record(domain)

    # Step 3: SMTP (optional)
    smtp_ok = None
    smtp_error = None
    if check_smtp_flag and mx_found:
        smtp_ok, smtp_error = check_smtp(email, domain)

    return VerificationResult(
        email=email,
        is_valid_format=fmt_valid,
        has_mx_record=mx_found,
        is_smtp_reachable=smtp_ok,
        error=mx_error or smtp_error,
    )


# ──────────────────────────────────────────────
# Batch verification
# ──────────────────────────────────────────────
def verify_bulk(emails: list[str], check_smtp_flag: bool = False) -> list[VerificationResult]:
    """Verify a list of emails and return results."""
    results = []
    for email in emails:
        print(f"Checking: {email} ...", end=" ", flush=True)
        result = verify_email(email, check_smtp_flag)
        print("✅ Valid" if result.is_valid else "❌ Invalid")
        results.append(result)
    return results


# ──────────────────────────────────────────────
# CLI Entry Point
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 50)
    print("       📬 Email Verifier Tool")
    print("=" * 50)

    # --- Single email check ---
    test_emails = [
        "suraj@gmail.com",         # Valid
        "invalid-email",           # Bad format
        "test@nonexistentxyz.com", # Domain doesn't exist
        "hello@yahoo.com",         # Valid
        "bad@.com",                # Bad format
    ]

    print("\n🔍 Running bulk verification...\n")
    results = verify_bulk(test_emails, check_smtp_flag=False)

    print("\n📊 Detailed Results:")
    print("=" * 50)
    for r in results:
        print(r.summary())
        print("-" * 50)

    # --- Interactive mode ---
    print("\n💬 Interactive Mode (type 'quit' to exit)")
    while True:
        user_input = input("\nEnter email to verify: ").strip()
        if user_input.lower() in ("quit", "exit", "q"):
            print("Bye! 👋")
            break
        result = verify_email(user_input)
        print(result.summary())