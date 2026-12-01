import { Injectable } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ConfigService } from '@geonature/services/config.service';
import {
  PermissionRequest,
  PermissionRequestRole,
  PermissionRequestBeneficiaryType,
} from '../models/permissionRequest';
import { ModuleService } from '@geonature/services/module.service';

export interface PermissionRequestListResponse {
  total: number;
  page: number;
  per_page: number;
  items: PermissionRequest[];
}

export type PermissionRequestResponse = PermissionRequest;

export interface CustomAreaPayload {
  geojson: object;
  file_name?: string | null;
}

export interface PermissionRequestPayload {
  description: string | null;
  expiration_date: string;
  beneficiary_type: PermissionRequestBeneficiaryType;
  sensitivity_filter?: boolean;
  taxa: number[];
  areas: number[];
  custom_area?: CustomAreaPayload | null;
  additional_data?: object | null;
}

export interface OrganismMembers {
  organism_name: string | null;
  members: PermissionRequestRole[];
}

export interface ValidatedPayload {
  validated: boolean | null;
  validation_description?: string | null;
}

@Injectable()
export class PermissionRequestService {
  constructor(
    private _http: HttpClient,
    private _config: ConfigService,
    private _moduleService: ModuleService
  ) {}

  getPermissionRequests(params: HttpParams): Observable<PermissionRequestListResponse> {
    return this._http.get<PermissionRequestListResponse>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/`,
      { params: params }
    );
  }

  getPermissionRequest(id_permission_request: number): Observable<PermissionRequestResponse> {
    return this._http.get<PermissionRequestResponse>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${id_permission_request}`
    );
  }

  getOrganismMembers(): Observable<OrganismMembers> {
    return this._http.get<OrganismMembers>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/organism-members`
    );
  }

  private _serializePayload(payload: PermissionRequestPayload) {
    const normalizedTaxa = Array.from(
      new Set((payload.taxa ?? []).map((taxonId) => Number(taxonId)))
    ).filter((taxonId) => Number.isFinite(taxonId));
    const normalizedAreas = Array.from(
      new Set((payload.areas ?? []).map((areaId) => Number(areaId)))
    ).filter((areaId) => Number.isFinite(areaId));
    return {
      ...payload,
      taxa: normalizedTaxa,
      areas: normalizedAreas,
    };
  }

  createPermissionRequest(
    payload: PermissionRequestPayload
  ): Observable<PermissionRequestResponse> {
    return this._http.post<PermissionRequestResponse>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/`,
      this._serializePayload(payload)
    );
  }

  updatePermissionRequest(
    permissionRequest: PermissionRequest,
    payload: PermissionRequestPayload
  ): Observable<PermissionRequestResponse> {
    return this._http.patch<PermissionRequestResponse>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${permissionRequest.id_permission_request}`,
      this._serializePayload(payload)
    );
  }

  deletePermissionRequest(permissionRequest: PermissionRequest): Observable<void> {
    return this._http.delete<void>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${permissionRequest.id_permission_request}`
    );
  }

  updateValidated(
    id_permission_request: number,
    payload: ValidatedPayload
  ): Observable<PermissionRequestResponse> {
    return this._http.patch<PermissionRequestResponse>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${id_permission_request}/validated`,
      payload
    );
  }

  resetValidated(id_permission_request: number): Observable<PermissionRequestResponse> {
    return this._http.patch<PermissionRequestResponse>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${id_permission_request}/validated`,
      null
    );
  }

  getMapData(id_permission_request: number): Observable<object> {
    return this._http.get<object>(
      `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${id_permission_request}/map-data`
    );
  }

  getCustomAreaDownloadUrl(id_permission_request: number): string {
    return `${this._config.API_ENDPOINT}/${this._moduleService.currentModule.module_url}/${id_permission_request}/custom-area/download`;
  }

  canCreate(cruvedStoreForModule: any): boolean {
    // Cruved is 0 (=none), 1 (=me), 2 (=my organism), 3 (=all)
    // The creation is not really scoped: 0 forbidden, else is authorized
    const canCreateScope = cruvedStoreForModule?.cruved?.C ?? 0;
    return canCreateScope > 0;
  }

  canValidate(cruvedStoreForModule: any): boolean {
    // Cruved is 0 (=none), 1 (=me), 2 (=my organism), 3 (=all)
    // The validation is not really scoped: 0 forbidden, else is authorized
    const canValidateScope = cruvedStoreForModule?.cruved?.V ?? 0;
    return canValidateScope > 0;
  }
}
