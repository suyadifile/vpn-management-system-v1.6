from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_initial_migration_upgrade_and_downgrade(tmp_path):
    db_path = tmp_path / "migration-test.sqlite"
    engine = create_engine(f"sqlite:///{db_path}")
    cfg = Config("alembic.ini")

    with engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")
        inspector = inspect(connection)
        expected = {
            "users", "server_nodes", "enrollment_tokens", "audit_events",
            "capacity_reservations", "auth_sessions", "alembic_version",
        }
        assert expected.issubset(set(inspector.get_table_names()))
        command.check(cfg)

        command.downgrade(cfg, "base")
        assert "users" not in inspect(connection).get_table_names()

        command.upgrade(cfg, "head")
        assert expected.issubset(set(inspect(connection).get_table_names()))

    engine.dispose()


def test_uuid_shadow_backfill_preserves_legacy_relationships_and_rbac(tmp_path):
    from sqlalchemy import text
    db_path = tmp_path / "populated-migration.sqlite"
    engine = create_engine(f"sqlite:///{db_path}")
    cfg = Config("alembic.ini")

    with engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "78341ffc3a00")
        connection.execute(text("""INSERT INTO users (id, email, password_hash, role, is_active, created_at)
            VALUES (101, 'legacy@example.com', 'hash', 'SUPER_ADMIN', 1, CURRENT_TIMESTAMP)"""))
        connection.execute(text("""INSERT INTO server_nodes (id, label, provider, region, endpoint, os_arch,
            max_accounts, status, agent_status, xray_status, created_at)
            VALUES (202, 'legacy-node', 'lab', 'test', '192.0.2.22', 'amd64', 50,
            'PENDING_ENROLLMENT', 'PENDING_ENROLLMENT', 'UNKNOWN', CURRENT_TIMESTAMP)"""))
        connection.execute(text("""INSERT INTO auth_sessions (id, jti, user_id, expires_at, revoked_at, created_at)
            VALUES (303, 'legacy-jti', 101, '2030-01-01 00:00:00', NULL, CURRENT_TIMESTAMP)"""))
        connection.execute(text("""INSERT INTO enrollment_tokens (id, node_id, token_hash, status, expires_at,
            consumed_at, created_by, created_at)
            VALUES (404, 202, 'abc', 'UNUSED', '2030-01-01 00:00:00', NULL, 101, CURRENT_TIMESTAMP)"""))
        connection.execute(text("""INSERT INTO audit_events (id, actor_user_id, action, target_type, target_id,
            reason, result, created_at)
            VALUES (505, 101, 'LEGACY_TEST', 'User', '101', NULL, 'SUCCESS', CURRENT_TIMESTAMP)"""))
        connection.execute(text("""INSERT INTO capacity_reservations (id, reservation_key, node_id, account_ref,
            state, expires_at, fencing_version)
            VALUES (606, 'legacy-reservation', 202, 'acct-1', 'RESERVED', '2030-01-01 00:00:00', 1)"""))
        command.upgrade(cfg, "head")
        user = connection.execute(text("SELECT uuid_id, status FROM users WHERE id=101")).one()
        node_uuid = connection.execute(text("SELECT uuid_id FROM server_nodes WHERE id=202")).scalar_one()
        session_user_uuid = connection.execute(text("SELECT user_uuid_id FROM auth_sessions WHERE id=303")).scalar_one()
        token_refs = connection.execute(text("SELECT node_uuid_id, created_by_uuid_id FROM enrollment_tokens WHERE id=404")).one()
        audit_actor_uuid = connection.execute(text("SELECT actor_uuid_id FROM audit_events WHERE id=505")).scalar_one()
        reservation_node_uuid = connection.execute(text("SELECT node_uuid_id FROM capacity_reservations WHERE id=606")).scalar_one()
        assert user.status == "ACTIVE"
        assert session_user_uuid == user.uuid_id
        assert token_refs.node_uuid_id == node_uuid
        assert token_refs.created_by_uuid_id == user.uuid_id
        assert audit_actor_uuid == user.uuid_id
        assert reservation_node_uuid == node_uuid
        assert connection.execute(text("SELECT count(*) FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=:uid AND r.code='SUPER_ADMIN'"), {"uid": user.uuid_id}).scalar_one() == 1
        assert connection.execute(text("SELECT count(*) FROM role_permissions")).scalar_one() > 0

    engine.dispose()
