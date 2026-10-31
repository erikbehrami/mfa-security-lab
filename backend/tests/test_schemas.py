from mfa_lab.schemas import ExperimentRequest, PasswordLogin


def test_normal_login_has_no_client_controlled_profile() -> None:
    payload = PasswordLogin(email="victim@mfa-lab.invalid", password="secret")
    assert payload.email == "victim@mfa-lab.invalid"
    assert "profile_id" not in payload.model_dump()


def test_experiment_compare_runs_one_profile_pair() -> None:
    payload = ExperimentRequest(
        scenario="mfa_fatigue",
        mechanism="push",
        profile_id="compare",
        target_email="victim@mfa-lab.invalid",
    )

    assert payload.profile_id == "compare"
    assert set(payload.model_dump()) == {
        "scenario",
        "mechanism",
        "profile_id",
        "target_email",
        "known_password",
        "seed",
    }
