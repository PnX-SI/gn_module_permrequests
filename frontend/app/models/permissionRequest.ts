import { STATUS } from './status';

export interface PermissionRequestCustomField {
  key: string;
  label: string;
  value: unknown;
  type: string;
  icon?: string;
  icon_set?: string;
}

export interface PermissionRequest {
  id_permission_request: number;
  id_author: number;
  id_validator: number | null;
  created_on: string | null;
  expiration_date: string | null;
  validated: boolean | null;
  sensitivity_filter: boolean;
  beneficiary_type: PermissionRequestBeneficiaryType | null;
  description: string | null;
  additional_data: object | null;
  custom_fields: PermissionRequestCustomField[] | null;
  validation_description: string | null;
  taxa: PermissionRequestTaxon[];
  areas: PermissionRequestArea[];
  custom_area: PermissionRequestCustomArea | null;
  permissions: number[];
  status: STATUS | null;
  author: PermissionRequestRole | null;
  validator: PermissionRequestRole | null;
  beneficiaries: PermissionRequestBeneficiary[];
  organism_name: string | null;
  cruved: Cruved | null;
}

export interface PermissionRequestRole {
  nom_complet: string | null;
}

export interface PermissionRequestBeneficiary extends PermissionRequestRole {
  active: boolean;
  left_organism: boolean;
}

export interface PermissionRequestTaxon {
  cd_nom: number;
  cd_ref: number;
  lb_nom: string;
  nom_valide: string | null;
  display_name: string;
}

export interface PermissionRequestArea {
  id_area: number;
  area_name: string;
  area_code: string | null;
  type_code: string | null;
}

export interface PermissionRequestCustomArea {
  id_custom_area: number;
  id_permission_request: number | null;
  geojson_data: object;
  file_name: string | null;
}

export enum PermissionRequestBeneficiaryType {
  USER = 'USER',
  ORGANISM = 'ORGANISM',
}

export const DEFAULT_BENEFICIARY_TYPE = PermissionRequestBeneficiaryType.USER;

export interface Cruved {
  C: boolean;
  R: boolean;
  U: boolean;
  V: boolean;
  D: boolean;
}
