import json
from datetime import date, datetime

import sqlalchemy as sa
from apptax.taxonomie.models import Taxref
from flask import Blueprint, Response, current_app, g, request
from geonature.core.gn_commons.models.base import TModules
from geonature.core.gn_permissions import decorators as permissions
from geonature.core.gn_permissions.decorators import login_required
from geonature.core.gn_permissions.models import PermAction, Permission, PermObject
from geonature.core.notifications.utils import dispatch_notifications
from geonature.utils.env import db
from pypnusershub.db.models import User
from ref_geo.models import LAreas
from sqlalchemy import select
from utils_flask_sqla.response import json_resp
from werkzeug.exceptions import BadRequest, Forbidden, InternalServerError, NotFound

from . import MODULE_CODE
from .custom_area import parse_custom_area, sync_custom_area_to_l_areas
from .models import SCOPE_ORGANISM, SCOPE_USER, PermissionRequest
from .notifications_utils import PermissionRequestCodes
from .queries import SortOrder, build_list_query
from .schemas import PermissionRequestSchema
from .status_utils import Status

blueprint = Blueprint("permission_request", __name__, cli_group="permission_request")
permission_requests_schema = PermissionRequestSchema(many=True)
permission_request_schema = PermissionRequestSchema()

_EDITABLE_FIELDS = {
    "description",
    "expiration_date",
    "taxa",
    "areas",
    "sensitivity_filter",
    "scope",
    "custom_area",
    "additional_data",
}


def _normalize_scope(value):
    if isinstance(value, str):
        return value.strip().upper()
    return None


def _resolve_permission_role(scope_value, *, author_role_id, author_organism_id):
    if scope_value == SCOPE_USER:
        if author_role_id is None:
            raise InternalServerError("Author role is missing.")
        return author_role_id

    if scope_value == SCOPE_ORGANISM:
        if author_organism_id is None:
            raise BadRequest("Author is not associated with any organism.")
        group_role_id = db.session.scalar(
            select(User.id_role)
            .where(User.groupe.is_(True), User.id_organisme == author_organism_id)
            .limit(1)
        )
        if group_role_id is None:
            raise BadRequest(
                "No group role found for the author's organism to assign the permission."
            )
        return group_role_id

    raise BadRequest(f"Unsupported scope value '{scope_value}'.")


def _parse_boolean_param(value, field_name):
    if value is None:
        return None
    lowered = value.lower()
    if lowered in {"true", "1", "yes", "y"}:
        return True
    if lowered in {"false", "0", "no", "n"}:
        return False
    raise BadRequest(f"Parameter '{field_name}' must be a boolean value.")


def _normalize_validated_filter(value):
    if value.lower() in {"none", "null"}:
        return "none"
    return _parse_boolean_param(value, "validated")


def _get_current_user() -> User:
    current_user = g.current_user
    if current_user is None or not hasattr(current_user, "id_role"):
        raise Forbidden("Current user context is missing.")
    return current_user


def _get_request_or_404(scope: int, id_permission_request: int) -> PermissionRequest:
    query = PermissionRequest.filter_by_scope(scope)
    permission_request = (
        db.session.scalars(query.filter_by(id_permission_request=id_permission_request))
        .unique()
        .one_or_none()
    )
    if permission_request is None:
        raise NotFound(f"Permission request {id_permission_request} not found")
    return permission_request


def _get_module_id(module_code: str) -> int:
    module_id = db.session.scalar(
        select(TModules.id_module).where(TModules.module_code == module_code)
    )
    if module_id is None:
        raise InternalServerError(f"Module '{module_code}' not found in configuration.")
    return module_id


def _get_action_id(action_code: str) -> int:
    action_id = db.session.scalar(
        select(PermAction.id_action).where(PermAction.code_action == action_code)
    )
    if action_id is None:
        raise InternalServerError(f"Action '{action_code}' not found in configuration.")
    return action_id


def _get_validator_role_ids() -> list[int]:
    role_query = (
        select(Permission.id_role)
        .where(
            Permission.id_module == _get_module_id(MODULE_CODE),
            Permission.id_action == _get_action_id("V"),
            Permission.active_filter(),
        )
        .distinct()
    )
    return list(db.session.scalars(role_query).all())


def _notify(
    code: PermissionRequestCodes, role_ids: list[int | None], permission_request: PermissionRequest
) -> None:
    role_ids = [role_id for role_id in dict.fromkeys(role_ids) if role_id is not None]
    if role_ids:
        dispatch_notifications(
            code_categories=[code],
            id_roles=role_ids,
            context={"permission_request": permission_request, "user": g.current_user},
        )
    db.session.commit()


## ########################################################################
## PAYLOAD PARSING
## ########################################################################


def _parse_expiration_date(value) -> date:
    if not isinstance(value, str):
        raise BadRequest("expiration_date is required and must be a string (YYYY-MM-DD).")
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError as exc:
        raise BadRequest("expiration_date must follow the YYYY-MM-DD format.") from exc


def _parse_description(value) -> str | None:
    if value is not None and not isinstance(value, str):
        raise BadRequest("description must be a string or null.")
    return value


def _parse_additional_data(value) -> dict | None:
    if value is not None and not isinstance(value, dict):
        raise BadRequest("additional_data must be a JSON object or null.")
    return value


def _parse_scope(value) -> str:
    scope_value = _normalize_scope(value)
    if scope_value is None:
        raise BadRequest("scope must be provided as a string.")
    allowed_scopes = (
        current_app.config[MODULE_CODE].get("SCOPE_FILTER", {}).get("ALLOWED_VALUES", [])
    )
    if scope_value not in allowed_scopes:
        raise BadRequest(f"Unsupported scope value '{value}'.")
    return scope_value


def _parse_sensitivity_filter(value) -> bool:
    if not isinstance(value, bool):
        raise BadRequest("sensitivity_filter must be a boolean value.")
    return value


def _parse_ids(value, field_name: str) -> list[int]:
    if not isinstance(value, list):
        raise BadRequest(f"{field_name} must be an array of integers.")
    try:
        return [int(item) for item in value]
    except (TypeError, ValueError) as exc:
        raise BadRequest(f"{field_name} must contain only integer values.") from exc


def _load_taxa(value) -> list[Taxref]:
    taxa_ids = _parse_ids(value, "taxa")
    taxa_by_id = {
        taxon.cd_nom: taxon
        for taxon in db.session.scalars(select(Taxref).where(Taxref.cd_nom.in_(taxa_ids)))
    }
    missing = sorted(set(taxa_ids) - taxa_by_id.keys())
    if missing:
        raise BadRequest(
            f"Some taxa identifiers are invalid or unknown: {', '.join(map(str, missing))}."
        )
    return [taxa_by_id[taxon_id] for taxon_id in taxa_ids]


def _load_areas(value) -> list[LAreas]:
    area_ids = _parse_ids([] if value is None else value, "areas")
    areas_by_id = (
        {
            area.id_area: area
            for area in db.session.scalars(select(LAreas).where(LAreas.id_area.in_(area_ids)))
        }
        if area_ids
        else {}
    )
    missing = sorted(set(area_ids) - areas_by_id.keys())
    if missing:
        raise BadRequest(
            f"Some area identifiers are invalid or unknown: {', '.join(map(str, missing))}."
        )
    allowed_codes = current_app.config[MODULE_CODE].get("ALLOWED_AREA_TYPE_CODES")
    invalid = sorted(
        area_id
        for area_id, area in areas_by_id.items()
        if getattr(area.area_type, "type_code", None) not in allowed_codes
    )
    if invalid:
        raise BadRequest(
            f"Areas must belong to one of the allowed types ({', '.join(sorted(allowed_codes))}). "
            f"Invalid areas: {', '.join(map(str, invalid))}."
        )
    return [areas_by_id[area_id] for area_id in area_ids]


## ########################################################################
## MAP DATA
## ########################################################################


@blueprint.route("/<int(signed=True):id_permission_request>/map-data", methods=["GET"])
@login_required
@permissions.check_cruved_scope("R", get_scope=True, module_code=MODULE_CODE)
@json_resp
def map_data(scope, id_permission_request):
    permission_request = _get_request_or_404(scope, id_permission_request)

    if permission_request.custom_area is not None:
        return permission_request.custom_area.geojson_data

    ref = permission_request._ref_permission
    areas = ref.areas_filter if ref is not None else []
    if not areas:
        return {"type": "FeatureCollection", "features": []}

    features = (
        db.session.execute(
            sa.text("""
            SELECT json_build_object(
                'type', 'Feature',
                'geometry', ST_AsGeoJSON(geom_4326)::json,
                'properties', json_build_object('area_name', area_name, 'area_code', area_code)
            )
            FROM ref_geo.l_areas
            WHERE id_area = ANY(:ids)
            """),
            {"ids": [area.id_area for area in areas]},
        )
        .scalars()
        .all()
    )

    return {"type": "FeatureCollection", "features": [f for f in features]}


## ########################################################################
## CUSTOM AREA DOWNLOAD
## ########################################################################


@blueprint.route("/<int(signed=True):id_permission_request>/custom-area/download", methods=["GET"])
@login_required
@permissions.check_cruved_scope("R", get_scope=True, module_code=MODULE_CODE)
def download_custom_area(scope, id_permission_request):
    permission_request = _get_request_or_404(scope, id_permission_request)
    if permission_request.custom_area is None:
        raise NotFound("No custom area for this permission request")

    file_name = permission_request.custom_area.file_name or "custom_area.geojson"
    return Response(
        json.dumps(permission_request.custom_area.geojson_data),
        mimetype="application/geo+json",
        headers={"Content-Disposition": f'attachment; filename="{file_name}"'},
    )


## ########################################################################
## COLLECTION
## ########################################################################


@blueprint.route("/", methods=["GET"])
@login_required
@permissions.check_cruved_scope("R", get_scope=True, module_code=MODULE_CODE)
@json_resp
def list_permission_requests(scope):
    page = request.args.get("page", default=1, type=int)
    per_page = request.args.get("per_page", default=20, type=int)
    if page <= 0:
        raise BadRequest(f"Invalid page {page} requested")
    if per_page <= 0:
        raise BadRequest(f"Invalid per_page {per_page} requested")

    statuses = []
    for status_value in request.args.getlist("status"):
        try:
            statuses.append(Status(status_value.upper()))
        except ValueError as exc:
            raise BadRequest(f"Unsupported status value '{status_value}'.") from exc

    allowed_scopes = {
        scope_value.strip().upper()
        for scope_value in current_app.config[MODULE_CODE]
        .get("SCOPE_FILTER", {})
        .get("ALLOWED_VALUES", [])
    }
    scopes = []
    for scope_value in request.args.getlist("scope"):
        normalized_scope = _normalize_scope(scope_value)
        if normalized_scope not in allowed_scopes:
            raise BadRequest(f"Unsupported scope value '{scope_value}'.")
        scopes.append(normalized_scope)

    my_validations = _parse_boolean_param(request.args.get("my_validations"), "my_validations")

    query = build_list_query(
        scope,
        orderby=request.args.get("orderby", "created_on"),
        sort=request.args.get("sort", SortOrder.ASC, SortOrder),
        statuses=statuses,
        scopes=scopes,
        validated=[
            _normalize_validated_filter(value) for value in request.args.getlist("validated")
        ],
        sensitivity=[
            _parse_boolean_param(value, "sensitivity_filter")
            for value in request.args.getlist("sensitivity_filter")
        ],
        id_validator=_get_current_user().id_role if my_validations else None,
    )

    # Paginate
    pagination = db.paginate(query, page=page, per_page=per_page, error_out=False)

    return {
        "items": permission_requests_schema.dump(pagination.items),
        "total": pagination.total,
        "page": pagination.page,
        "per_page": pagination.per_page,
    }


## ########################################################################
## ENTITY - GET
## ########################################################################


@blueprint.route("/<int(signed=True):id_permission_request>", methods=["GET"])
@login_required
@permissions.check_cruved_scope("R", get_scope=True, module_code=MODULE_CODE)
@json_resp
def permission_request(scope, id_permission_request):
    return permission_request_schema.dump(_get_request_or_404(scope, id_permission_request))


## ########################################################################
## ENTITY - POST
## ########################################################################


@blueprint.route("/", methods=["POST"])
@login_required
@permissions.check_cruved_scope("C", module_code=MODULE_CODE)
@json_resp
def create_permission_request():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise BadRequest("A JSON object is required.")

    forbidden_fields = {
        "status",
        "validated",
        "id_validator",
        "id_author",
        "author",
        "validator",
    }
    if forbidden_fields.intersection(payload.keys()):
        raise BadRequest(
            f"Fields {', '.join(sorted(forbidden_fields))} are not allowed during creation."
        )

    unexpected_fields = set(payload.keys()) - _EDITABLE_FIELDS
    if unexpected_fields:
        raise BadRequest(f"Unsupported fields provided: {', '.join(sorted(unexpected_fields))}.")

    expiration_date = _parse_expiration_date(payload.get("expiration_date"))
    created_on = date.today()
    if created_on > expiration_date:
        raise BadRequest("expiration_date must be on or after today's date.")

    description_value = _parse_description(payload.get("description"))
    additional_data_value = _parse_additional_data(payload.get("additional_data"))
    scope_value = _parse_scope(payload.get("scope", SCOPE_USER))
    taxa_list = _load_taxa(payload.get("taxa", []))
    areas_list = _load_areas(payload.get("areas", []))
    sensitivity_filter_value = _parse_sensitivity_filter(payload.get("sensitivity_filter", True))

    current_user = _get_current_user()
    permission_role_id = _resolve_permission_role(
        scope_value,
        author_role_id=current_user.id_role,
        author_organism_id=current_user.id_organisme,
    )

    object_id = db.session.scalars(
        select(PermObject.id_object).where(PermObject.code_object == "ALL")
    ).one_or_none()
    if object_id is None:
        raise InternalServerError("Permission object 'ALL' not found in permissions configuration.")

    created_on_value = datetime.combine(created_on, datetime.min.time())
    expire_on_value = datetime.combine(expiration_date, datetime.min.time())

    custom_area_value = payload.get("custom_area")
    custom_area = parse_custom_area(custom_area_value) if custom_area_value is not None else None

    if not areas_list and custom_area is None:
        raise BadRequest("At least one area or a custom GeoJSON area is required.")

    permissions_to_create = current_app.config[MODULE_CODE].get("PERMISSIONS_TO_CREATE", [])
    if not permissions_to_create:
        raise InternalServerError("PERMISSIONS_TO_CREATE is empty in module configuration.")

    permission_request = PermissionRequest(
        id_author=current_user.id_role,
        id_validator=None,
        description=description_value,
        additional_data=additional_data_value,
    )
    if custom_area is not None:
        permission_request.custom_area = custom_area

    for perm_def in permissions_to_create:
        perm = Permission(
            id_role=permission_role_id,
            id_action=_get_action_id(perm_def["action"]),
            id_module=_get_module_id(perm_def["module"]),
            id_object=object_id,
            scope_value=None,
            sensitivity_filter=sensitivity_filter_value,
            created_on=created_on_value,
            expire_on=expire_on_value,
            validated=None,
        )
        perm.taxons_filter = list(taxa_list)
        perm.areas_filter = list(areas_list)
        permission_request.permissions.append(perm)

    db.session.add(permission_request)

    # WARNING: force NULL (=None) to all permissions validated field to
    # enable PENDING status by default.
    desired_validated = None
    db.session.flush()
    for p in permission_request.permissions:
        if p.validated != desired_validated:
            p.validated = desired_validated

    db.session.commit()

    _notify(
        PermissionRequestCodes.PERMISSION_REQUEST_NEW,
        [*_get_validator_role_ids(), current_user.id_role],
        permission_request,
    )

    return permission_request_schema.dump(permission_request), 201


## ########################################################################
## ENTITY - PATCH
## ########################################################################


@blueprint.route("/<int(signed=True):id_permission_request>", methods=["PATCH"])
@login_required
@permissions.check_cruved_scope("U", get_scope=True, module_code=MODULE_CODE)
@json_resp
def update_permission_request(scope, id_permission_request):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise BadRequest("A JSON object is required.")

    forbidden_fields = {"status", "validated", "id_validator", "created_on"}
    if forbidden_fields.intersection(payload.keys()):
        raise BadRequest("Fields status, validated, id_validator and created_on cannot be updated.")

    if not _EDITABLE_FIELDS.intersection(payload.keys()):
        raise BadRequest("No updatable fields were provided.")

    permission_request = _get_request_or_404(scope, id_permission_request)
    if not permission_request.permissions:
        raise InternalServerError("No permission is linked to this permission request.")

    if permission_request.validated is not None:
        permission_request.validated = None
        permission_request.id_validator = None
        permission_request.validation_description = None
        sync_custom_area_to_l_areas(permission_request)

    if "description" in payload:
        permission_request.description = _parse_description(payload["description"])

    if "additional_data" in payload:
        permission_request.additional_data = _parse_additional_data(payload["additional_data"])

    if "expiration_date" in payload:
        expiration_date = _parse_expiration_date(payload["expiration_date"])
        created_on = permission_request.created_on
        if created_on is not None and created_on > expiration_date:
            raise BadRequest("created_on must be before or equal to expiration_date.")
        permission_request.expiration_date = expiration_date

    if "scope" in payload:
        scope_value = _parse_scope(payload["scope"])
        author = permission_request.author
        new_role_id = _resolve_permission_role(
            scope_value,
            author_role_id=author.id_role,
            author_organism_id=author.id_organisme,
        )
        for p in permission_request.permissions:
            p.id_role = new_role_id

    if "sensitivity_filter" in payload:
        permission_request.sensitivity_filter = _parse_sensitivity_filter(
            payload["sensitivity_filter"]
        )

    if "taxa" in payload:
        permission_request.taxa = _load_taxa(payload["taxa"])

    if "areas" in payload:
        new_areas = _load_areas(payload["areas"])
        for p in permission_request.permissions:
            p.areas_filter = list(new_areas)

    if "custom_area" in payload:
        custom_area_value = payload["custom_area"]
        if custom_area_value is None:
            permission_request.custom_area = None
        else:
            new_custom_area = parse_custom_area(custom_area_value)
            if permission_request.custom_area is not None:
                permission_request.custom_area.geojson_data = new_custom_area.geojson_data
                permission_request.custom_area.file_name = new_custom_area.file_name
            else:
                permission_request.custom_area = new_custom_area

    ref = permission_request._ref_permission
    if not ref.areas_filter and permission_request.custom_area is None:
        raise BadRequest("At least one area or a custom GeoJSON area is required.")

    db.session.commit()

    _notify(
        PermissionRequestCodes.PERMISSION_REQUEST_MODIFICATION,
        [permission_request.id_author, permission_request.id_validator],
        permission_request,
    )

    return permission_request_schema.dump(permission_request)


## ########################################################################
## ENTITY - DELETE
## ########################################################################


@blueprint.route("/<int(signed=True):id_permission_request>", methods=["DELETE"])
@permissions.check_cruved_scope("D", get_scope=True, module_code=MODULE_CODE)
@json_resp
def delete_permission_request(scope, id_permission_request):
    permission_request = _get_request_or_404(scope, id_permission_request)
    notification_role_ids = [permission_request.id_author, permission_request.id_validator]

    permission_request.validated = None
    sync_custom_area_to_l_areas(permission_request)
    db.session.delete(permission_request)
    db.session.commit()

    _notify(
        PermissionRequestCodes.PERMISSION_REQUEST_DELETE,
        notification_role_ids,
        permission_request,
    )

    return None, 204


## ########################################################################
## VALIDATION FLAG
## ########################################################################


@blueprint.route("/<int(signed=True):id_permission_request>/validated", methods=["PATCH"])
@login_required
@permissions.check_cruved_scope("V", get_scope=True, module_code=MODULE_CODE)
@json_resp
def update_validated(scope, id_permission_request):
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise BadRequest("A JSON object is required.")

    allowed_fields = {"validated", "validation_description"}
    unexpected_fields = set(payload.keys()) - allowed_fields
    if unexpected_fields:
        raise BadRequest(f"Unsupported fields provided: {', '.join(sorted(unexpected_fields))}.")

    permission_request = _get_request_or_404(scope, id_permission_request)
    current_user = _get_current_user()

    if not permission_request.permissions:
        raise InternalServerError("No permission is linked to this permission request.")

    reset_payload = len(payload) == 0

    validated_value = None
    validation_description = None
    if reset_payload:
        validated_value = None
    else:
        if "validated" not in payload:
            raise BadRequest("Field 'validated' must be provided.")

        validated_value = payload.get("validated")
        if validated_value not in (True, False, None):
            raise BadRequest("validated must be true, false or null.")

        description_provided = "validation_description" in payload
        if description_provided:
            raw_description = payload.get("validation_description")
            if raw_description is not None and not isinstance(raw_description, str):
                raise BadRequest("validation_description must be a string or null.")
            if isinstance(raw_description, str):
                trimmed = raw_description.strip()
                validation_description = trimmed or None
        else:
            validation_description = permission_request.validation_description

    permission_request.validated = validated_value
    if reset_payload:
        permission_request.id_validator = None
        permission_request.validation_description = None
    else:
        permission_request.id_validator = current_user.id_role
        if validated_value is None:
            permission_request.validation_description = None
        else:
            permission_request.validation_description = validation_description

    sync_custom_area_to_l_areas(permission_request)
    db.session.commit()

    _notify(
        PermissionRequestCodes.PERMISSION_REQUEST_VALIDATION_UPDATE,
        [permission_request.id_author, permission_request.id_validator],
        permission_request,
    )

    return permission_request_schema.dump(permission_request)
