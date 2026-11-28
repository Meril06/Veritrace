"""Account management from the command line.

  python manage.py add-user --username ana --role analyst [--org default]
  python manage.py list-users
  python manage.py reset-password --username ana
  python manage.py disable-user --username ana
  python manage.py reset-mfa --username ana

Passwords are asked for without echo, so they never appear in your shell history.
"""
import argparse
import getpass
import sys

from app.security import store


def ask_password() -> str:
    pw = getpass.getpass("Password: ")
    if pw != getpass.getpass("Repeat it: "):
        sys.exit("The two passwords differ.")
    return pw


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add-user")
    a.add_argument("--username", required=True)
    a.add_argument("--role", required=True, choices=store.ROLES)
    a.add_argument("--org", default="default")
    a.add_argument("--display")
    sub.add_parser("list-users")
    r = sub.add_parser("reset-password")
    r.add_argument("--username", required=True)
    m = sub.add_parser("reset-mfa")
    m.add_argument("--username", required=True)
    d = sub.add_parser("disable-user")
    d.add_argument("--username", required=True)
    args = p.parse_args()
    try:
        if args.cmd == "add-user":
            u = store.create_user(args.username, args.role, args.org, ask_password(), args.display)
            print(f"Created {u['username']} ({u['role']}) in organisation {u['org']}.")
        elif args.cmd == "list-users":
            conn = store.connect()
            for row in conn.execute("SELECT username, role, org, disabled, last_login FROM users ORDER BY org, username"):
                print(f"{row['org']:<14}{row['username']:<20}{row['role']:<10}{'disabled' if row['disabled'] else 'active':<10}{row['last_login'] or 'never signed in'}")
        elif args.cmd == "reset-password":
            u = store.get_user(args.username)
            if not u:
                sys.exit("No such user.")
            pw = ask_password()
            bad = store.check_password_rules(pw, u["username"])
            if bad:
                sys.exit(bad)
            store.update_user(u["username"], pw_hash=store.hash_password(pw))
            print("Password changed; the user's sessions were ended.")
        elif args.cmd == "reset-mfa":
            store.update_user(args.username.lower(), totp_enabled=0, totp_secret=None, totp_step=0)
            print("Two-step sign-in removed; the user's sessions were ended.")
        elif args.cmd == "disable-user":
            store.update_user(args.username.lower(), disabled=1)
            print("Disabled; the user's sessions were ended.")
    except ValueError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
