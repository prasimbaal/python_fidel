"""Add exact-token lookup contexts for device enrollment and authentication."""
from alembic import op

revision = "0003_device_lookup_context"
down_revision = "0002_auth_lookup_context"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "CREATE POLICY device_enrollment_lookup_scope ON device_enrollments "
        "FOR SELECT USING (token_hash = "
        "current_setting('app.device_enrollment_token_hash', true))"
    )
    op.execute(
        "CREATE POLICY device_credential_lookup_scope ON devices "
        "FOR SELECT USING (credential_hash = "
        "current_setting('app.device_credential_hash', true))"
    )


def downgrade():
    raise RuntimeError(
        "Device authentication migrations are forward-only to preserve credentials"
    )
