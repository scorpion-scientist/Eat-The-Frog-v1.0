"""${message}

Revision: ${up_revision}; parent: ${down_revision | comma,n}
"""
from alembic import op
import sqlalchemy as sa
${imports if imports else ""}
revision = ${repr(up_revision)}
down_revision = ${repr(down_revision)}
branch_labels = ${repr(branch_labels)}
depends_on = ${repr(depends_on)}

def upgrade():
    """Apply this version's immutable schema changes."""
    ${upgrades if upgrades else "pass"}

def downgrade():
    """Rollback schema only after backing up data affected by removal."""
    ${downgrades if downgrades else "pass"}
