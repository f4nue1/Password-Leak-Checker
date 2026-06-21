"""
    Author - Fanueal Gessese
"""
import hashlib
import sys
from getpass import getpass

import requests

API_ROOT = "https://api.pwnedpasswords.com/range/"
REQUEST_TIMEOUT = 10


def sha1_hash(password):
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def request_api_data(prefix, session=None):
    # Add-Padding hides the response size so a match can't be inferred.
    headers = {"Add-Padding": "true", "User-Agent": "password-leak-checker"}
    requester = session or requests
    response = requester.get(API_ROOT + prefix, headers=headers, timeout=REQUEST_TIMEOUT)
    if response.status_code != 200:
        raise RuntimeError(f"Error fetching data: {response.status_code} {response.reason}")
    return response


def get_leak_count(response_text, hash_suffix):
    for line in response_text.splitlines():
        suffix, _, count = line.partition(":")
        if suffix == hash_suffix:
            return int(count)
    return 0


def pwned_api_check(password, session=None):
    # Only the first 5 chars of the hash are sent; the rest is matched locally.
    prefix, suffix = (h := sha1_hash(password))[:5], h[5:]
    return get_leak_count(request_api_data(prefix, session).text, suffix)


def report(label, count):
    if count:
        print(f"  [LEAKED]  {label}: found {count:,} times — choose a different password.")
    else:
        print(f"  [SAFE]    {label}: not found in any known breach.")


def prompt_password():
    # getpass only hides input on a real terminal; on PyCharm's run console fall back to input().
    if sys.stdin.isatty():
        return getpass("Enter password to check (input hidden): ")
    print("Note: this console cannot hide input, so the password will be visible.")
    return input("Enter password to check: ")


def collect_passwords(argv):
    if argv == ["-"]:
        return [line.rstrip("\n") for line in sys.stdin if line.strip()]
    if argv:
        return argv
    entered = prompt_password()
    return [entered] if entered else []


def main(argv):
    passwords = collect_passwords(argv)
    if not passwords:
        print("No password provided. Nothing to check.")
        return 1
    with requests.Session() as session:
        for index, password in enumerate(passwords, start=1):
            label = f"password #{index}"
            try:
                count = pwned_api_check(password, session)
            except (requests.RequestException, RuntimeError) as exc:
                print(f"  [ERROR]   {label}: {exc}")
                return 2
            report(label, count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
