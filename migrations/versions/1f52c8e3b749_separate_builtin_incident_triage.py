"""Separate the incident triage playbook from user-defined playbooks."""

from alembic import op

revision = "1f52c8e3b749"
down_revision = "c1b2a3d4e5f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        UPDATE playbook_definitions
        SET name = 'opensoar.triage:run_triage', trigger_type = 'incident_triage'
        WHERE name = 'agent_triage'
          AND module_path = 'opensoar.triage.playbook' AND function_name = 'run_triage'
        """
    )


def downgrade() -> None:
    op.execute(
        """
        UPDATE playbook_definitions
        SET name = 'agent_triage', trigger_type = 'manual'
        WHERE name = 'opensoar.triage:run_triage'
          AND module_path = 'opensoar.triage.playbook' AND function_name = 'run_triage'
          AND NOT EXISTS (SELECT 1 FROM playbook_definitions WHERE name = 'agent_triage')
        """
    )
