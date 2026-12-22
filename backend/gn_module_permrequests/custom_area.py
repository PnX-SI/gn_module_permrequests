import json

import sqlalchemy as sa
from flask import current_app
from geonature.utils.env import db
from ref_geo.models import LAreas
from werkzeug.exceptions import BadRequest, InternalServerError

from . import MODULE_CODE
from .models import CustomArea, PermissionRequest

AREA_TYPE_CODE = MODULE_CODE.upper()
_INVALID_GEOJSON_MSG = "Le GeoJSON fourni n'est pas valide."


def geometries_from_geojson(geojson: dict) -> list:
    """
    Return all geometries from a GeoJson object, whether it is a
    FeatureCollection, a Feature or a raw geometry.
    """
    if geojson.get("type") == "FeatureCollection":
        return [
            feature["geometry"]
            for feature in geojson.get("features", [])
            if feature.get("geometry") is not None
        ]
    if geojson.get("type") == "Feature":
        geometry = geojson.get("geometry")
        return [geometry] if geometry is not None else []
    return [geojson]


def parse_custom_area(value) -> CustomArea:
    if not current_app.config[MODULE_CODE].get("ALLOW_CUSTOM_AREA", False):
        raise BadRequest("Custom area is not allowed by the module configuration.")
    if not isinstance(value, dict):
        raise BadRequest("custom_area must be an object with a 'geojson' field.")
    geojson = value.get("geojson")
    if not isinstance(geojson, dict):
        raise BadRequest("custom_area.geojson is required and must be a GeoJSON object.")
    raw_file_name = value.get("file_name")
    file_name = raw_file_name.strip() or None if isinstance(raw_file_name, str) else None

    if geojson.get("type") not in ("FeatureCollection", "Feature"):
        raise BadRequest(_INVALID_GEOJSON_MSG)

    geometries = geometries_from_geojson(geojson)
    if not geometries:
        raise BadRequest(_INVALID_GEOJSON_MSG)

    # Only polygons survive the ST_CollectionExtract when stored in the database
    if not any(geom.get("type") in ("Polygon", "MultiPolygon") for geom in geometries):
        raise BadRequest("Le GeoJSON fourni ne contient aucun polygone.")

    return CustomArea(geojson_data=geojson, file_name=file_name)


def _get_area_type_id() -> int:
    result = db.session.execute(
        sa.text("SELECT id_type FROM ref_geo.bib_areas_types WHERE type_code = :code"),
        {"code": AREA_TYPE_CODE},
    ).scalar_one_or_none()
    if result is None:
        raise InternalServerError(
            f"Area type '{AREA_TYPE_CODE}' not found in ref_geo.bib_areas_types. "
            "Run the module migration to create it."
        )
    return result


def _area_name_for(custom_area: CustomArea) -> str:
    if custom_area.file_name:
        name = custom_area.file_name
        for ext in (".geojson", ".json"):
            if name.lower().endswith(ext):
                name = name[: -len(ext)]
                break
        return name
    return f"Zone personnalisée PR-{custom_area.id_permission_request}"


def sync_custom_area_to_l_areas(permission_request: PermissionRequest) -> None:
    """
    If the request is validated and has a custom_area: creates or updates the entry in l_areas
    and associates it with permission.areas_filter.
    Otherwise: removes the associated l_areas entry (if it exists).
    """
    if permission_request.custom_area is None and permission_request.validated is not True:
        return

    area_code = f"PR-{permission_request.id_permission_request}"
    id_type = _get_area_type_id()

    if permission_request.validated is True and permission_request.custom_area is not None:
        custom_area = permission_request.custom_area
        geometries = geometries_from_geojson(custom_area.geojson_data)
        if not geometries:
            raise InternalServerError(
                "Impossible d'extraire une géométrie du GeoJSON de la custom_area."
            )

        # A single geometry stored in the database, aggregating all features from the uploaded layer
        id_area = db.session.execute(
            sa.text("""
                INSERT INTO ref_geo.l_areas (id_type, area_code, area_name, geom, geom_4326, enable)
                SELECT
                    :id_type,
                    :area_code,
                    :area_name,
                    ST_Multi(ST_Transform(geom, Find_SRID('ref_geo', 'l_areas', 'geom'))),
                    ST_Multi(geom),
                    true
                FROM (
                    SELECT ST_SetSRID(ST_CollectionExtract(ST_GeomFromGeoJSON(:geom), 3), 4326)
                        AS geom
                ) AS source
                ON CONFLICT (id_type, area_code) DO UPDATE
                SET area_name = EXCLUDED.area_name,
                    geom = EXCLUDED.geom,
                    geom_4326 = EXCLUDED.geom_4326,
                    meta_update_date = now()
                RETURNING id_area
                """),
            {
                "id_type": id_type,
                "area_code": area_code,
                "area_name": _area_name_for(custom_area),
                "geom": json.dumps({"type": "GeometryCollection", "geometries": geometries}),
            },
        ).scalar_one()

        # Associate the area with all permissions of the request
        area = db.session.get(LAreas, id_area)
        if area is not None:
            for perm in permission_request.permissions:
                current_ids = {a.id_area for a in perm.areas_filter}
                if id_area not in current_ids:
                    perm.areas_filter.append(area)

    else:
        # Remove from areas_filter first (deletes cor_permission_area),
        # then flush before deleting from l_areas (FK constraint).
        for perm in permission_request.permissions:
            perm.areas_filter = [
                a
                for a in perm.areas_filter
                if not (getattr(a.area_type, "type_code", None) == AREA_TYPE_CODE)
            ]
        db.session.flush()
        db.session.execute(
            sa.text(
                "DELETE FROM ref_geo.l_areas WHERE id_type = :id_type AND area_code = :area_code"
            ),
            {"id_type": id_type, "area_code": area_code},
        )
