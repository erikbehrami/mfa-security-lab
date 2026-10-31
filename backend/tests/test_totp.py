import pyotp


def test_seeded_totp_secret_produces_four_digit_lab_codes() -> None:
    totp = pyotp.TOTP("JBSWY3DPEHPK3PXP", digits=4)
    code = totp.at(1_700_000_000)

    assert len(code) == 4
    assert code.isdigit()
    assert totp.verify(code, for_time=1_700_000_000)

