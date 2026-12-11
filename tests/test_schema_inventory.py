from scripts.schema_audit import audit


def test_schema_inventory_reports_known_gap_without_hiding_it():
    result = audit()
    assert result["candidate_count"] == 37
    assert result["orm_count"] == 17
    assert "roles" not in result["missing_from_orm"]
    assert "payment_attempts" in result["missing_from_orm"]
    assert "vpn_accounts" in result["missing_from_orm"]
    assert "auth_sessions" in result["orm_not_in_candidate"]
    assert "login_throttle_buckets" in result["orm_not_in_candidate"]
    assert "webauthn_credentials" in result["orm_not_in_candidate"]
    assert "webauthn_challenges" in result["orm_not_in_candidate"]
