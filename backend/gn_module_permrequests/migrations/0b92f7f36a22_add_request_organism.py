"""Add the beneficiary organism to permission requests

Revision ID: 0b92f7f36a22
Revises: 7f3a1c8e0d92
Create Date: 2026-12-01 00:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

from gn_module_permrequests import MODULE_CODE

revision = "0b92f7f36a22"
down_revision = "7f3a1c8e0d92"
branch_labels = None
depends_on = None

SCHEMA_NAME = f"pr_{MODULE_CODE.lower()}"


def upgrade():
    print("-> Adding id_organism to permission requests...")
    op.add_column(
        "t_requests",
        sa.Column(
            "id_organism",
            sa.Integer,
            sa.ForeignKey("utilisateurs.bib_organismes.id_organisme", ondelete="SET NULL"),
            nullable=True,
        ),
        schema=SCHEMA_NAME,
    )

    print("-> Filling id_organism of requests granted to an organism group...")
    op.execute(
        f"""
        UPDATE {SCHEMA_NAME}.t_requests AS r
        SET id_organism = g.id_organisme
        FROM {SCHEMA_NAME}.cor_request_permission AS c
        JOIN gn_permissions.t_permissions AS p ON p.id_permission = c.id_permission
        JOIN utilisateurs.t_roles AS g ON g.id_role = p.id_role
        WHERE c.id_request = r.id_request
            AND p.id_role <> r.id_author
            AND g.groupe IS TRUE
            AND g.id_organisme IS NOT NULL
        """
    )


def downgrade():
    op.drop_column("t_requests", "id_organism", schema=SCHEMA_NAME)
