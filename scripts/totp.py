import argparse

import pyotp

DEFAULT_SYNTHETIC_SECRET = "JBSWY3DPEHPK3PXP"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the current four-digit code used by the local MFA lab."
    )
    parser.add_argument(
        "--secret",
        default=DEFAULT_SYNTHETIC_SECRET,
        help="Synthetic Base32 TOTP secret (defaults to victim@mfa-lab.invalid)",
    )
    args = parser.parse_args()
    print(pyotp.TOTP(args.secret, digits=4).now())


if __name__ == "__main__":
    main()
