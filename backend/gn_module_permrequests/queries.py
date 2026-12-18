from enum import Enum

import sqlalchemy as sa
from geonature.core.gn_permissions.models import Permission
from pypnusershub.db.models import User
from sqlalchemy import asc, case, desc
from sqlalchemy.orm import aliased
from werkzeug.exceptions import BadRequest

from .models import SCOPE_ORGANISM, SCOPE_USER, PermissionRequest
from .status_utils import Status, status_filter_expression, status_order_case


class SortOrder(Enum):
    ASC = "asc"
    DESC = "desc"


def build_list_query(
    scope: int,
    *,
    orderby: str,
    sort: SortOrder,
    statuses: list[Status],
    scopes: list[str],
    validated: list[bool | str],
    sensitivity: list[bool],
    id_validator: int | None = None,
) -> sa.Select:
    """Select the requests visible within the CRUVED scope, filtered and ordered."""
    query = PermissionRequest.filter_by_scope(scope)

    # every permission of a request shares its role, validation and sensitivity
    if orderby == "scope" or scopes or validated or sensitivity:
        permission = aliased(Permission)
        query = query.outerjoin(permission, PermissionRequest.permissions)

    if orderby == "scope" or scopes:
        author = aliased(User)
        role = aliased(User)
        query = query.outerjoin(author, PermissionRequest.author.of_type(author))
        query = query.outerjoin(role, permission.role.of_type(role))
        is_user_scope = permission.id_role == PermissionRequest.id_author
        is_organism_scope = sa.and_(
            role.groupe.is_(True),
            role.id_organisme.isnot(None),
            author.id_organisme.isnot(None),
            role.id_organisme == author.id_organisme,
        )

    if orderby == "scope":
        order_by = [
            case((is_user_scope, 0), (is_organism_scope, 1), else_=2),
            PermissionRequest.id_permission_request,
        ]
    elif orderby == "status":
        order_by = [
            status_order_case(
                PermissionRequest.validated,
                PermissionRequest.created_on,
                PermissionRequest.expiration_date,
                PermissionRequest.id_validator,
            ),
            PermissionRequest.expiration_date,
        ]
    elif orderby == "author.nom_complet":
        query = query.join(User, PermissionRequest.author.of_type(User))
        order_by = [User.nom_complet]
    elif orderby == "validator.nom_complet":
        query = query.outerjoin(User, PermissionRequest.validator.of_type(User))
        order_by = [User.nom_complet]
    else:
        column = getattr(PermissionRequest, orderby, None)
        if column is None:
            raise BadRequest(f"Invalid orderby value '{orderby}'.")
        order_by = [column]
    direction = asc if sort == SortOrder.ASC else desc
    query = query.order_by(*(direction(column) for column in order_by))

    if statuses:
        query = query.where(
            sa.or_(
                *[
                    status_filter_expression(
                        status,
                        validated_column=PermissionRequest.validated,
                        created_on_column=PermissionRequest.created_on,
                        expiration_column=PermissionRequest.expiration_date,
                        id_validator_column=PermissionRequest.id_validator,
                    )
                    for status in set(statuses)
                ]
            )
        )

    if scopes:
        clauses = {SCOPE_USER: is_user_scope, SCOPE_ORGANISM: is_organism_scope}
        scope_clauses = [clauses[value] for value in set(scopes) if value in clauses]
        if scope_clauses:
            query = query.where(sa.or_(*scope_clauses))

    if sensitivity:
        query = query.where(
            sa.or_(*[permission.sensitivity_filter.is_(value) for value in set(sensitivity)])
        )

    if validated:
        query = query.where(
            sa.or_(
                *[
                    permission.validated.is_(None if value == "none" else value)
                    for value in set(validated)
                ]
            )
        )

    if id_validator is not None:
        query = query.where(PermissionRequest.id_validator == id_validator)

    return query
