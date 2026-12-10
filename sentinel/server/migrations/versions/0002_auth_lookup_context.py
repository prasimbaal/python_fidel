"""Add constrained authentication lookup contexts and login throttling."""
from alembic import op
import sqlalchemy as sa

revision = "0002_auth_lookup_context"
down_revision = "0001_organizational_schema"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "login_attempts",
        sa.Column("email_key", sa.String(64), nullable=False),
        sa.Column("source_key", sa.String(64), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("email_key", "source_key", name="pk_login_attempts"),
        sa.CheckConstraint("failed_attempts >= 0", name="ck_login_attempts_nonnegative"),
    )
    op.create_index(
        "ix_login_attempts_window", "login_attempts", ["window_started_at"]
    )

    op.execute("ALTER TABLE users ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY user_lookup_scope ON users "
        "USING (id = current_setting('app.user_id', true) "
        "OR email_normalized = current_setting('app.login_email', true)) "
        "WITH CHECK (id = current_setting('app.user_id', true))"
    )
    op.execute("DROP POLICY user_session_scope ON user_sessions")
    op.execute(
        "CREATE POLICY user_session_scope ON user_sessions "
        "USING (user_id = current_setting('app.user_id', true) "
        "OR token_hash = current_setting('app.session_token_hash', true)) "
        "WITH CHECK (user_id = current_setting('app.user_id', true))"
    )
    op.execute("DROP POLICY organization_scope ON organizations")
    op.execute(
        "CREATE POLICY organization_scope ON organizations "
        "USING (id = current_setting('app.organization_id', true) OR EXISTS ("
        "SELECT 1 FROM memberships m "
        "WHERE m.organization_id = organizations.id "
        "AND m.user_id = current_setting('app.user_id', true) "
        "AND m.status = 'active')) "
        "WITH CHECK (id = current_setting('app.organization_id', true))"
    )
    op.execute("DROP POLICY organization_scope ON invitations")
    op.execute(
        "CREATE POLICY organization_scope ON invitations "
        "USING (organization_id = current_setting('app.organization_id', true) "
        "OR token_hash = current_setting('app.invitation_token_hash', true)) "
        "WITH CHECK (organization_id = current_setting('app.organization_id', true))"
    )


def downgrade():
    raise RuntimeError(
        "Authentication migrations are forward-only to preserve account data"
    )
